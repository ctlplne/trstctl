// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package server

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/store"
)

func stoppedFixture(t *testing.T) (string, string, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "evaluation")
	for _, d := range []string{"postgres/db/global", "postgres/db/pg_wal", "nats/jetstream", "signer/keys", "auth", "secrets", "tls"} {
		if err := os.MkdirAll(filepath.Join(home, "data", d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"postgres/db/PG_VERSION", "postgres/db/global/pg_control", "nats/.trstctl-embedded.lock", "signer/sign-auth.bin", "secrets/kek.bin", "auth/session.secret", "tls/internal-server.pem"} {
		if err := os.WriteFile(filepath.Join(home, "data", file), []byte("16\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := seal.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(raw)
	k := filepath.Join(root, "key")
	if err = secretfile.Create(k, raw); err != nil {
		t.Fatal(err)
	}
	return home, filepath.Join(root, "backup.trstctl"), k
}

func recoveryFixtureRoot(t *testing.T, home string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(filepath.Dir(home))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestStandaloneRecoveryPublishesOnlyVerifiedCopies(t *testing.T) {
	home, path, k := stoppedFixture(t)
	ctx := t.Context()
	start := time.Now()
	result, err := BackupStandalone(ctx, home, path, k)
	if err != nil {
		t.Fatal(err)
	}
	if result.Files < 7 || result.TakenAt.Before(start) {
		t.Fatal("bad inventory", result)
	}
	checked, err := VerifyStandalone(ctx, path, k)
	if err != nil || checked != result {
		t.Fatal("verification", checked, err)
	}
	dst := filepath.Join(filepath.Dir(home), "restored")
	if _, err = RestoreStandalone(ctx, dst, path, k); err != nil {
		t.Fatal(err)
	}
	root := recoveryFixtureRoot(t, home)
	saved, err := root.ReadFile("restored/data/postgres/db/PG_VERSION")
	if err != nil || !bytes.Equal(saved, []byte("16\n")) {
		t.Fatal("bad restore", err)
	}
	if _, err = BackupStandalone(ctx, home, path, k); err == nil {
		t.Fatal("overwrote a backup")
	}
	if _, err = RestoreStandalone(ctx, dst, path, k); err == nil {
		t.Fatal("overwrote an installation")
	}
	b, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	if err = root.WriteFile(filepath.Base(path), b, 0600); err != nil {
		t.Fatal(err)
	}
	bad := dst + "-partial"
	if _, err = RestoreStandalone(ctx, bad, path, k); err == nil {
		t.Fatal("accepted modified archive")
	}
	if _, err = os.Lstat(bad); !os.IsNotExist(err) {
		t.Fatal("partial tree visible")
	}
	entries, err := os.ReadDir(filepath.Dir(dst))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".trstctl-") {
			t.Fatal("left staging files")
		}
	}
}

func TestStandaloneRecoveryRefusesBusyAndOverlappingPaths(t *testing.T) {
	home, path, k := stoppedFixture(t)
	fail := func(dst, key string) {
		t.Helper()
		if _, err := BackupStandalone(context.Background(), home, dst, key); err == nil {
			t.Fatal("unsafe backup", dst)
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatal("failed attempt left a backup")
		}
	}
	fail(filepath.Join(home, "nested"), k)
	alias := home + "-alias"
	if err := os.Symlink(home, alias); err != nil {
		t.Fatal(err)
	}
	fail(filepath.Join(alias, "nested"), k)
	pg := filepath.Join(home, "data/postgres")
	lease, err := lockBundledDirectory(pg, false)
	if err != nil {
		t.Fatal(err)
	}
	fail(path, k)
	if err = lease.Close(); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(pg, "db/postmaster.pid")
	if err = os.WriteFile(marker, []byte("99999999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fail(path, k)
	if _, err = os.Stat(marker); err != nil {
		t.Fatal("altered PID marker")
	}
	if err = os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	guard, err := lockBundledDirectory(pg, true)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockBundledDirectory(pg, false); err == nil {
		_ = second.Close()
		t.Fatal("database startup allowed during backup")
	}
	if err = guard.Close(); err != nil {
		t.Fatal(err)
	}
	badkey := filepath.Join(home, "key")
	if err = os.Rename(k, badkey); err != nil {
		t.Fatal(err)
	}
	fail(path, badkey)
	if err = os.Rename(badkey, k); err != nil {
		t.Fatal(err)
	}
	if err = recoveryFixtureRoot(t, home).Chmod(filepath.Base(k), 0644); err != nil {
		t.Fatal(err)
	}
	fail(path, k)
}

func TestStandaloneRecoveryHonorsBrokerAndPublicationLocks(t *testing.T) {
	home, path, k := stoppedFixture(t)
	f, err := recoveryFixtureRoot(t, home).OpenFile("evaluation/data/nats/.trstctl-embedded.lock", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupStandalone(t.Context(), home, path, k); err == nil || !strings.Contains(err.Error(), "embedded event store is in use") {
		t.Fatal("live broker", err)
	}
	src, dst := home+"-staged", home+"-racing"
	for _, d := range []string{src, dst} {
		if err = os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := publishStandalone(src, dst); err == nil {
		t.Fatal("overwrote a concurrently created destination")
	}
}

func TestStandaloneRecoveryUpgradeUsesAuthenticatedTime(t *testing.T) {
	now := time.Now()
	p := store.UpgradePlan{SchemaVersion: 5, BinaryVersion: 6, Pending: []store.UpgradeMigration{{Name: "migration", Version: 6, Destructive: true}}}
	fresh := standaloneUpgradePlan(p, now, now)
	if !fresh.Ready || fresh.Rollback.Method != "restore_backup" || !strings.Contains(fresh.Rollback.Detail, "standalone restore") {
		t.Fatalf("bad verdict %+v", fresh)
	}
	// One rule for every preflight and the server's log: additive migrations are
	// undone by the previous programs, and the text says why.
	additive := store.UpgradePlan{SchemaVersion: 5, BinaryVersion: 6, Pending: []store.UpgradeMigration{{Name: "migration", Version: 6, Transactional: true}}}
	got := standaloneUpgradePlan(additive, now, now)
	served := EvaluateUpgradePreflight(additive, got.Backup, now)
	logged := startupUpgradeAttrs(additive, recoveryStandalone)
	if got.Rollback.Method != "redeploy_previous_binary" || served.Rollback.Method != got.Rollback.Method ||
		!strings.Contains(got.Rollback.Detail, "every pending migration is additive") || !slices.Contains(logged, any(got.Rollback.Detail)) {
		t.Fatalf("verdicts differ: standalone %+v, served %+v, log %v", got.Rollback, served.Rollback, logged)
	}
	for _, delta := range []time.Duration{-27 * time.Hour, time.Hour} {
		denied := standaloneUpgradePlan(p, now.Add(delta), now)
		if denied.Ready || denied.Backup.Fresh || len(denied.Blockers) != 1 || strings.Contains(denied.Blockers[0].Detail, "--full-backup") {
			t.Fatalf("bad refusal %+v", denied)
		}
	}
	p.ChecksumMismatches = []string{"wrong migration"}
	if standaloneUpgradePlan(p, now, now).Ready {
		t.Fatal("allowed checksum mismatch")
	}
	if standaloneUpgradePlan(store.UpgradePlan{}, now, now).Ready {
		t.Fatal("allowed empty installation")
	}
}

// A system package makes the state folder before anything is in it: a restore goes
// into it, and into nothing that already holds something.
func TestStandaloneRestoreIntoAnEmptyStateFolder(t *testing.T) {
	home, path, k := stoppedFixture(t)
	ctx := t.Context()
	if _, err := BackupStandalone(ctx, home, path, k); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(filepath.Dir(home), "packaged-state")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreStandalone(ctx, empty, path, k); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(empty)
	if err != nil || len(entries) != 1 || entries[0].Name() != "data" {
		t.Fatal("restored tree or left staging files", entries, err)
	}
	if _, err := RestoreStandalone(ctx, empty, path, k); err == nil {
		t.Fatal("wrote over an installation")
	}
}
