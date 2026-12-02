// SPDX-License-Identifier: BUSL-1.1

// Package storetest contains disposable PostgreSQL fixtures for integration tests.
// Production packages must not import it.
package storetest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

type RewrapCutoverFixture struct {
	DSN     string
	Cutover store.RewrapFleetCutover
}

var bundledRewrapPeerMu sync.Mutex

// ProvisionRewrapCutover creates two unique login roles in the test's own
// embedded PostgreSQL and disables the old login. The admin Store must outlive
// this fixture for exact-role cleanup.
func ProvisionRewrapCutover(t *testing.T, admin *store.Store, adminDSN string) RewrapCutoverFixture {
	t.Helper()
	ctx := t.Context()
	roleName := func(prefix string) string {
		return prefix + strings.ReplaceAll(uuid.NewString(), "-", "")[:20]
	}
	oldRole, newRole := roleName("r2_old_"), roleName("r2_new_")
	quotedOld := pgx.Identifier{oldRole}.Sanitize()
	quotedNew := pgx.Identifier{newRole}.Sanitize()
	for _, fixture := range []struct {
		quoted, attributes string
	}{{quotedOld, "LOGIN"}, {quotedNew, "LOGIN SUPERUSER"}} {
		if _, err := admin.SystemPool().Exec(ctx,
			"CREATE ROLE "+fixture.quoted+" "+fixture.attributes+" PASSWORD 'fixture-pass'"); err != nil {
			t.Fatal(err)
		}
		quoted := fixture.quoted
		t.Cleanup(func() {
			if _, err := admin.SystemPool().Exec(context.Background(), "DROP ROLE IF EXISTS "+quoted); err != nil {
				t.Errorf("drop disposable rewrap login %s: %v", quoted, err)
			}
		})
		if _, err := admin.SystemPool().Exec(ctx, "GRANT trstctl_app TO "+fixture.quoted); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.SystemPool().Exec(ctx, "ALTER ROLE "+quotedOld+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	allowBundledRewrapPeerLogin(t, admin, parsed.Query().Get("host"), newRole)
	parsed.User = url.UserPassword(newRole, "fixture-pass")
	return RewrapCutoverFixture{DSN: parsed.String(), Cutover: store.RewrapFleetCutover{
		OldLoginRole: oldRole, NewLoginRole: newRole,
		MaintenanceAttestation: "disposable-test-cutover",
	}}
}

// allowBundledRewrapPeerLogin gives one disposable role the test cluster's
// private peer mapping. The production bundled configuration remains
// postgres-only; the original files are restored before the test ends.
func allowBundledRewrapPeerLogin(t *testing.T, admin *store.Store, socketDir, role string) {
	t.Helper()
	if socketDir == "" {
		return // the password-authenticated PostgreSQL fixtures need no peer map
	}
	info, err := os.Stat(socketDir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 ||
		!strings.HasPrefix(filepath.Base(socketDir), "trstctl-pg-socket-") ||
		!strings.HasPrefix(role, "r2_new_") || strings.Trim(role, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
		t.Fatal("rewrap fixture needs a private test socket and disposable login")
	}
	bundledRewrapPeerMu.Lock()
	cleanupRegistered := false
	defer func() {
		if !cleanupRegistered {
			bundledRewrapPeerMu.Unlock()
		}
	}()
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(socketDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	hba, err := root.ReadFile("pg_hba.conf")
	if err != nil || string(hba) != "local all postgres peer map=trstctl_bundled\n" {
		t.Fatal("rewrap fixture could not verify the bundled test HBA")
	}
	ident, err := root.ReadFile("pg_ident.conf")
	if err != nil || string(ident) != "trstctl_bundled "+account.Username+" postgres\n" {
		t.Fatal("rewrap fixture could not verify the bundled test peer map")
	}
	write := func(name string, body []byte) error {
		f, err := os.CreateTemp(socketDir, ".rewrap-peer-*")
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(f.Name()) }()
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return err
		}
		if _, err := f.Write(body); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Rename(f.Name(), filepath.Join(socketDir, name))
	}
	reload := func() error {
		var ok bool
		if err := admin.SystemPool().QueryRow(context.Background(), `SELECT pg_reload_conf()`).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("PostgreSQL did not reload the disposable peer mapping")
		}
		return nil
	}
	t.Cleanup(func() {
		defer bundledRewrapPeerMu.Unlock()
		if err := write("pg_hba.conf", hba); err != nil {
			t.Errorf("restore bundled test HBA: %v", err)
		}
		if err := write("pg_ident.conf", ident); err != nil {
			t.Errorf("restore bundled test peer map: %v", err)
		}
		if err := reload(); err != nil {
			t.Errorf("reload bundled test peer map: %v", err)
		}
	})
	cleanupRegistered = true
	if err := write("pg_hba.conf", append(append([]byte(nil), hba...), []byte("local all "+role+" peer map=trstctl_bundled\n")...)); err != nil {
		t.Fatal(err)
	}
	if err := write("pg_ident.conf", append(append([]byte(nil), ident...), []byte("trstctl_bundled "+account.Username+" "+role+"\n")...)); err != nil {
		t.Fatal(err)
	}
	if err := reload(); err != nil {
		t.Fatal(err)
	}
}

// OpenRewrapCutoverStore opens the configured Store as the new login.
func OpenRewrapCutoverStore(t *testing.T, admin *store.Store, adminDSN string) *store.Store {
	t.Helper()
	fixture := ProvisionRewrapCutover(t, admin, adminDSN)
	s, err := store.Open(t.Context(), fixture.DSN, store.WithRewrapFleetCutover(fixture.Cutover))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}
