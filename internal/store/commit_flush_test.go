// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/store"
)

// Only the commits of a marked command that say so leave their wait to a later one: its
// claims and nested results, and the projection of an event it published. The command's
// own result waits, and so does any other transaction it opens.
func TestOnlyNamedCommitsLeaveTheirDiskWait(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	plain := t.Context()
	command, delivery := store.LeaveFlushToCompletion(plain), store.LeaveFlushToDelivery(plain)

	statement := func(ctx context.Context) (setting string) {
		t.Helper()
		if _, err := s.ExecTenant(ctx, tenantA, `INSERT INTO owners (id, tenant_id, kind, name)
			VALUES (gen_random_uuid(), $1, 'team', 'commit ' || current_setting('synchronous_commit'))`, tenantA); err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(plain, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(plain, `DELETE FROM owners WHERE tenant_id=$1 AND name LIKE 'commit %' RETURNING substr(name, 8)`, tenantA).Scan(&setting)
		}); err != nil {
			t.Fatal(err)
		}
		return setting
	}
	read := func(ctx context.Context, tx pgx.Tx) (setting string) {
		t.Helper()
		if err := tx.QueryRow(ctx, `SHOW synchronous_commit`).Scan(&setting); err != nil {
			t.Fatal(err)
		}
		return setting
	}
	event := func(ctx context.Context) (setting string) {
		t.Helper()
		if err := s.WithTenantEvent(ctx, tenantA, func(ctx context.Context, tx pgx.Tx) error {
			setting = read(ctx, tx)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return setting
	}
	own := func(ctx context.Context) (setting string) {
		t.Helper()
		if err := s.WithTenantEventProjection(ctx, tenantA, func(tx pgx.Tx) error {
			setting = read(ctx, tx)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return setting
	}
	other := func(ctx context.Context) (setting string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			setting = read(ctx, tx)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return setting
	}
	for _, c := range []struct{ what, got, want string }{
		{"a statement of unmarked work", statement(plain), "on"},
		{"a command's claim", statement(command), "off"},
		{"a delivery's nested result", statement(store.FlushCompletion(delivery)), "off"},
		{"a command's own result", statement(store.FlushCompletion(command)), "on"},
		{"a value kept before a signature", statement(store.FlushHere(delivery)), "on"},
		{"an event of unmarked work", event(plain), "on"},
		{"an event of a command", event(command), "off"},
		{"an event of a delivery", event(delivery), "off"},
		{"an event after FlushHere", event(store.FlushHere(command)), "on"},
		{"an event outside a producer's transaction", own(command), "off"},
		{"any other transaction of a command", other(command), "on"},
	} {
		if c.got != c.want {
			t.Errorf("%s commits with synchronous_commit=%s, want %s", c.what, c.got, c.want)
		}
	}
}

// A PostgreSQL that does not keep what it has confirmed undoes all of the above, so the
// server says so when it starts.
func TestLossyPostgreSQLSettingsAreReported(t *testing.T) {
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	config, err := pgconn.ParseConfig(testDSN)
	if err != nil {
		t.Fatal(err)
	}
	lossy := fmt.Sprintf("host='%s' port=%d dbname='%s' user='%s' password='%s' options='-c synchronous_commit=off'",
		config.Host, config.Port, config.Database, config.User, config.Password)
	// The test server itself does not force its writes to disk, so two settings are always named.
	for _, always := range []string{"setting=fsync", "setting=full_page_writes"} {
		defer func() {
			if !strings.Contains(logged.String(), always) {
				t.Errorf("%s of the test server is not reported:\n%s", always, logged.String())
			}
		}()
	}
	for dsn, want := range map[string]int{testDSN: 0, lossy: 1} {
		logged.Reset()
		opened, err := store.Open(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		opened.Close()
		if got := strings.Count(logged.String(), "setting=synchronous_commit"); got != want || strings.Count(logged.String(), "setting=") != want+2 {
			t.Errorf("the server reported synchronous_commit %d times, want %d:\n%s", got, want, logged.String())
		}
	}
}
