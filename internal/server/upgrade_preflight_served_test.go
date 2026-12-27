// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// The running console must choose a procedure from the active storage,
// never infer it from a backup directory or the current schema version.
func TestServedUpgradePreflightRecoveryMode(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		configure  func(*config.Config)
	}{
		{"installer", "standalone", func(*config.Config) {}},
		{"external", "external", func(c *config.Config) { c.Postgres.Mode = config.PostgresExternal; c.NATS.Mode = config.NATSExternal }},
		{"mixed", "custom", func(c *config.Config) { c.Postgres.Mode = config.PostgresExternal }},
		{"moved store", "custom", func(c *config.Config) { c.NATS.StoreDir = "/custom/store" }},
		{"moved keys", "custom", func(c *config.Config) { c.Signer.KeyStoreDir = "/custom/keys" }},
		{"moved session", "custom", func(c *config.Config) { c.Auth.SessionSecretFile = "/custom/session" }},
		{"external signer", "custom", func(c *config.Config) { c.Signer.Mode = config.SignerExternal }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			tc.configure(cfg)
			mode := upgradeRecoveryMode(cfg)
			if mode != tc.mode {
				t.Fatalf("mode %q, want %q", mode, tc.mode)
			}
			if tc.name != "installer" && tc.name != "mixed" && tc.name != "external" {
				return
			}
			h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
				d.UpgradeRecoveryMode = mode
				d.BackupDirectory = "another-site"
				d.BackupVerifier = func() (backup.VerifyReport, error) {
					if tc.mode != "external" {
						t.Error("read external backup for an incompatible site")
					}
					return backup.VerifyReport{}, os.ErrNotExist
				}
			})
			registerServedTenant(t, h, "Upgrade storage "+tc.name)
			tok := seedScopedToken(t, h.store, h.tenant, "access:read")
			status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/platform/upgrade-preflight", tok, nil)
			var result UpgradePreflight
			// A named backup folder that holds no backup blocks; the other sites name none.
			ready := tc.mode != "external"
			if status != http.StatusOK || json.Unmarshal(raw, &result) != nil || result.RecoveryMode != tc.mode || result.Ready != ready || result.SchemaVersion == 0 || result.SchemaVersion != result.BinaryVersion {
				t.Fatalf("unexpected verdict %d %s", status, raw)
			}
			if result.Backup.Configured != (tc.mode == "external") || result.Backup.Verified || result.Backup.Fresh || bytes.Contains(raw, []byte("another-site")) {
				t.Fatalf("backup scope %s", raw)
			}
		})
	}
}

func TestUpgradePreflightRecoveryPreservesBlockers(t *testing.T) {
	for _, mode := range []string{"standalone", "custom", "external"} {
		for _, destructive := range []bool{false, true} {
			plan := store.UpgradePlan{SchemaVersion: 1, BinaryVersion: 2, Pending: []store.UpgradeMigration{{Version: 2, Name: "0002_change.sql", Transactional: true, Destructive: destructive}}}
			v := servedUpgradePreflight(plan, mode, "", nil, time.Now())
			if v.Ready == destructive || v.RecoveryMode != mode {
				t.Fatalf("wrong readiness %+v", v)
			}
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte("--full-backup-dir")) != (mode == "external") || bytes.Contains(raw, []byte("--full-restore-dir")) != (mode == "external" && destructive) {
				t.Fatalf("wrong command %s", raw)
			}
			if destructive {
				if len(v.Blockers) != 1 || v.Blockers[0].Code != "backup_required" || v.Rollback.Method != "restore_backup" {
					t.Fatalf("lost blocker %s", raw)
				}
			} else if len(v.Warnings) != 1 || v.Warnings[0].Code != "no_fresh_backup" {
				t.Fatalf("lost warning %s", raw)
			}
		}
	}
}

// TestServedUpgradePreflightIsOneVerdictForPipelinesAndTheConsoleA246L1 is
// A246-L1. The upgrade preflight a pipeline runs (`trstctl --upgrade-preflight
// --upgrade-preflight-format json`) and the one the console reads
// (GET /api/v1/platform/upgrade-preflight, `trstctl-cli platform
// upgrade-preflight`) are the same verdict in the same JSON form: against a
// database at this binary's version, ready, nothing to apply, rolled back by
// running the previous binary, every list present.
func TestServedUpgradePreflightIsOneVerdictForPipelinesAndTheConsoleA246L1(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "A246-L1 upgrade preflight tenant")
	tok := seedScopedToken(t, h.store, h.tenant, "access:read")
	now := time.Now()

	// What the binary's preflight writes for a pipeline.
	verdict, err := RunUpgradePreflight(t.Context(), &config.Config{Postgres: config.Postgres{Mode: config.PostgresExternal, DSN: serverTestPostgresDSN(t)}}, nil, now)
	if err != nil {
		t.Fatalf("run the preflight against the test database: %v", err)
	}
	// The JSON form a pipeline reads is the verdict's own encoding.
	var pipeline bytes.Buffer
	if err := json.NewEncoder(&pipeline).Encode(verdict); err != nil {
		t.Fatal(err)
	}
	type doc struct {
		Format        string            `json:"format"`
		Ready         bool              `json:"ready"`
		SchemaVersion int64             `json:"schema_version"`
		BinaryVersion int64             `json:"binary_version"`
		Pending       []json.RawMessage `json:"pending"`
		Blockers      []json.RawMessage `json:"blockers"`
		Rollback      struct {
			Method string `json:"method"`
		} `json:"rollback"`
	}
	read := func(stage string, raw []byte) doc {
		t.Helper()
		var d doc
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("%s: %v (%s)", stage, err, raw)
		}
		if d.Format != "trstctl.upgrade-preflight.v1" || !d.Ready || d.SchemaVersion == 0 || d.SchemaVersion != d.BinaryVersion ||
			d.Pending == nil || len(d.Pending) != 0 || d.Blockers == nil || len(d.Blockers) != 0 || d.Rollback.Method != "none" {
			t.Fatalf("%s: a database at this binary's version reads %+v (%s)", stage, d, raw)
		}
		return d
	}
	fromBinary := read("the binary's JSON form", pipeline.Bytes())

	// The console's route reads the same verdict from the running process.
	status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/platform/upgrade-preflight", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/platform/upgrade-preflight: %d %s", status, raw)
	}
	fromAPI := read("the served route", raw)
	if fromAPI.SchemaVersion != fromBinary.SchemaVersion || fromAPI.BinaryVersion != fromBinary.BinaryVersion {
		t.Fatalf("the route reads schema %d/%d, the binary %d/%d", fromAPI.SchemaVersion, fromAPI.BinaryVersion, fromBinary.SchemaVersion, fromBinary.BinaryVersion)
	}

	// And the CLI prints it.
	var stdout, stderr bytes.Buffer
	if code := cli.Run(t.Context(), []string{"--server", h.ts.URL, "--token", tok, "--tenant", h.tenant,
		"platform", "upgrade-preflight"}, cli.Env{HTTPClient: h.ts.Client()}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("trstctl-cli platform upgrade-preflight: %s%s", stdout.String(), stderr.String())
	}
	read("the CLI", stdout.Bytes())
	t.Logf("A246L1_PREFLIGHT_OK schema=%d binary=%d", fromAPI.SchemaVersion, fromAPI.BinaryVersion)
}
