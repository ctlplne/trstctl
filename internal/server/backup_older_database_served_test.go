// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/store"
)

// The upgrade guide asks for a backup before the upgrade, so the new program has
// to read the database of the release that is still there, and the set has to be
// one that release can restore.
func TestFullBackupOfAnOlderDatabase(t *testing.T) {
	info := eventProtectionPostgresBackupFixture(t, time.Hour, false)
	cfg := *info.Config
	cfg.Backup.AllowUnencrypted = false
	cfg.Backup.EncryptionKeyFile = filepath.Join(t.TempDir(), "backup.key")
	if err := os.WriteFile(cfg.Backup.EncryptionKeyFile, []byte(strings.Repeat("k", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateAPIToken(ctx, store.APITokenRecord{TenantID: info.Tenant, Subject: "older-database", MintedBy: "older-database", TokenHash: strings.Repeat("h", 32)}); err != nil {
		t.Fatal(err)
	}
	// Take the schema back to what release 0.7.5 left, as far as the export sees it:
	// its two missing tables, a column that came later with a NOT NULL default, and
	// the ledger.
	for _, statement := range []string{
		"DROP TABLE own_ca_certificates",
		"DROP TABLE projection_held_erasures",
		"ALTER TABLE api_tokens DROP COLUMN limit_authority_id, DROP COLUMN limit_profile_name",
		"DELETE FROM schema_migrations WHERE version > 624 AND version < 900000",
	} {
		if _, err := st.SystemPool().Exec(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}

	dir := filepath.Join(t.TempDir(), "set")
	manifest, err := RunFullBackup(ctx, &cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.DatabaseSchema() != backup.LastPlainStreamSchema || manifest.CutAt != nil {
		t.Fatalf("the manifest says schema %d and cut %v", manifest.DatabaseSchema(), manifest.CutAt)
	}
	for _, name := range []string{eventLogArtifact, postgresStateArtifact} {
		if a, ok := manifestArtifact(manifest, name); !ok || a.Sensitive || a.Encryption != nil {
			t.Errorf("%s is not in the form 0.7.5 reads: %+v", name, a)
		}
	}
	if a, ok := manifestArtifact(manifest, "signer-keystore"); !ok || a.Encryption == nil {
		t.Errorf("the signing keys are not encrypted: %+v", a)
	}
	if report, err := verifyConfiguredFullBackup(&cfg, dir); err != nil || !report.Verified {
		t.Fatalf("the set does not verify: %+v %v", report, err)
	}

	// This program restores it and brings the schema forward.
	target := protectedSQLRestoreTarget(t, &cfg)
	if _, err := RunFullRestore(ctx, target, dir); err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(ctx, target.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var limit string
	if err := restored.SystemPool().QueryRow(ctx, "SELECT limit_authority_id FROM api_tokens WHERE tenant_id = $1 AND subject = 'older-database'",
		info.Tenant).Scan(&limit); err != nil || limit != "" {
		t.Fatalf("the restored token: limit %q, %v", limit, err)
	}

	// A database that a newer release migrated is refused, and nothing is left.
	if _, err := st.SystemPool().Exec(ctx, "INSERT INTO schema_migrations (version) VALUES (8999)"); err != nil {
		t.Fatal(err)
	}
	refused := filepath.Join(t.TempDir(), "refused")
	if _, err := RunFullBackup(ctx, &cfg, refused); err == nil || !strings.Contains(err.Error(), "schema version 8999") {
		t.Fatalf("a newer database = %v, want the refusal that names its version", err)
	}
	if _, err := os.Stat(refused); !os.IsNotExist(err) {
		t.Fatalf("the refused backup left a folder behind: %v", err)
	}
	if _, err := st.SystemPool().Exec(ctx, "DELETE FROM schema_migrations WHERE version = 8999"); err != nil {
		t.Fatal(err)
	}

	// A backup that fails halfway takes its files away; an earlier one stays.
	if _, err := st.SystemPool().Exec(ctx, "DROP TABLE secret_shares"); err != nil {
		t.Fatal(err)
	}
	half := filepath.Join(t.TempDir(), "half")
	if _, err := RunFullBackup(ctx, &cfg, half); err == nil {
		t.Fatal("a backup without one of its tables succeeded")
	}
	if _, err := os.Stat(half); !os.IsNotExist(err) {
		t.Fatalf("the failed backup left a folder behind: %v", err)
	}
	if _, err := RunFullBackup(ctx, &cfg, dir); err == nil || !strings.Contains(err.Error(), "holds a backup already") {
		t.Fatalf("a second backup into the same folder = %v", err)
	}
	if report, err := verifyConfiguredFullBackup(&cfg, dir); err != nil || !report.Verified {
		t.Fatalf("the earlier set no longer verifies: %+v %v", report, err)
	}
}
