// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// The upgrade preflight (A246). The new binary runs it against the database
// before it migrates: what it would apply, what would stop it, and how the
// upgrade is undone. It changes nothing, and it carries names, versions, flags
// and times only — never a migration's SQL, a connection string or a row — so
// its report is safe to paste into a ticket.

// UpgradeFinding is one blocker or warning.
type UpgradeFinding struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// UpgradePendingMigration is one migration the upgrade would apply.
type UpgradePendingMigration struct {
	Version       int64  `json:"version"`
	Name          string `json:"name"`
	Destructive   bool   `json:"destructive"`
	Transactional bool   `json:"transactional"`
}

// UpgradeBackup is the backup a rollback would restore.
type UpgradeBackup struct {
	// Configured reports a backup directory (TRSTCTL_BACKUP_DIRECTORY).
	Configured bool `json:"configured"`
	// Verified reports the latest backup's bytes matching its manifest.
	Verified bool   `json:"verified"`
	TakenAt  string `json:"taken_at,omitempty"`
	// Fresh is a verified backup taken within backup.FreshFor.
	Fresh  bool   `json:"fresh"`
	Detail string `json:"detail,omitempty"`
	// unusable marks a named folder that was checked and holds no backup that
	// could be restored. A check that has not finished does not set it.
	unusable bool
}

// UpgradeRollback is how this upgrade is undone.
type UpgradeRollback struct {
	// Method is none (nothing to apply), rerun (a new database: a failed run
	// is continued by the next), redeploy_previous_binary (every pending
	// migration is compatible with that binary) or restore_backup (a
	// schema or worker protocol change prevents an in-place downgrade).
	Method string `json:"method"`
	Detail string `json:"detail"`
}

// UpgradePreflightFormat names the verdict's JSON form (A246-L1). A pipeline
// checks it before reading the fields, and a change that a pipeline would
// read differently gets a new name.
const UpgradePreflightFormat = "trstctl.upgrade-preflight.v1"

// UpgradePreflight is the verdict.
type UpgradePreflight struct {
	// RecoveryMode is present on the live API. Offline and pipeline JSON retain their existing contract.
	RecoveryMode string `json:"recovery_mode,omitempty"`
	// Format is UpgradePreflightFormat.
	Format             string                    `json:"format"`
	GeneratedAt        time.Time                 `json:"generated_at"`
	Ready              bool                      `json:"ready"`
	SchemaVersion      int64                     `json:"schema_version"`
	BinaryVersion      int64                     `json:"binary_version"`
	Pending            []UpgradePendingMigration `json:"pending"`
	ChecksumMismatches []string                  `json:"checksum_mismatches"`
	NewerThanBinary    []int64                   `json:"newer_than_binary"`
	InvalidIndexes     []string                  `json:"invalid_indexes"`
	LockHeld           bool                      `json:"lock_held"`
	// ReadModelThrough is the number that a stopping server logs. Before going
	// back to an older release, the two must agree.
	ReadModelThrough uint64           `json:"read_model_complete_through_record,omitempty"`
	Backup           UpgradeBackup    `json:"backup"`
	Blockers         []UpgradeFinding `json:"blockers"`
	Warnings         []UpgradeFinding `json:"warnings"`
	Rollback         UpgradeRollback  `json:"rollback"`
}

// A schema check on the live database cannot authenticate an offline
// archive. Only the external recovery path uses the full-backup verifier.
// Pass a small classification to the API, never paths or connection details.
const (
	recoveryExternal   = "external"
	recoveryStandalone = "standalone"
	recoveryCustom     = "custom"
)

func upgradeRecoveryMode(cfg *config.Config) string {
	if cfg.Postgres.Mode == config.PostgresExternal && cfg.NATS.Mode == config.NATSExternal {
		return recoveryExternal
	}
	defaults := config.Default()
	if cfg.Postgres.Mode == config.PostgresBundled && cfg.NATS.Mode == config.NATSEmbedded &&
		cfg.Signer.Mode == config.SignerChild && cfg.Postgres.DataDir == defaults.Postgres.DataDir &&
		cfg.NATS.StoreDir == defaults.NATS.StoreDir && cfg.Signer.KeyStoreDir == defaults.Signer.KeyStoreDir &&
		cfg.Signer.AuthSecretFile == defaults.Signer.AuthSecretFile && cfg.Secrets.KEKFile == defaults.Secrets.KEKFile &&
		cfg.CA.CertFile == defaults.CA.CertFile && cfg.EffectiveAuthSessionSecretFile() == config.DefaultAuthSessionSecretFile {
		return recoveryStandalone
	}
	return recoveryCustom
}

func servedUpgradePreflight(plan store.UpgradePlan, mode, dir string, verify func() (backup.VerifyReport, error), now time.Time) UpgradePreflight {
	var bk UpgradeBackup
	switch mode {
	case recoveryExternal:
		bk = upgradeBackupState(dir, now, verify)
	case recoveryStandalone:
		bk.Detail = "This check covers the running database. Verify a stopped installation with the target build using trstctl standalone preflight."
	default:
		mode = recoveryCustom
		bk.Detail = "Confirm the backup and restore procedure for all configured data stores and signing keys before upgrading."
	}
	return evaluateUpgradePreflight(plan, bk, now, mode)
}

// EvaluateUpgradePreflight turns the database's position against this binary
// and the backup it would fall back on into the verdict.
func EvaluateUpgradePreflight(plan store.UpgradePlan, bk UpgradeBackup, now time.Time) UpgradePreflight {
	return evaluateUpgradePreflight(plan, bk, now, "")
}

func evaluateUpgradePreflight(plan store.UpgradePlan, bk UpgradeBackup, now time.Time, mode string) UpgradePreflight {
	out := UpgradePreflight{
		RecoveryMode: mode,
		Format:       UpgradePreflightFormat,
		GeneratedAt:  now.UTC(), SchemaVersion: plan.SchemaVersion, BinaryVersion: plan.BinaryVersion,
		Pending:            []UpgradePendingMigration{},
		ChecksumMismatches: append([]string{}, plan.ChecksumMismatches...),
		NewerThanBinary:    append([]int64{}, plan.NewerThanBinary...),
		InvalidIndexes:     append([]string{}, plan.InvalidIndexes...),
		LockHeld:           plan.LockHeld, Backup: bk,
		ReadModelThrough: plan.ReadModelThrough,
		Blockers:         []UpgradeFinding{}, Warnings: []UpgradeFinding{},
	}
	var destructive, outside []string
	var scheduleChange bool
	for _, m := range plan.Pending {
		scheduleChange = scheduleChange || m.ChangesScheduleProtocol()
		out.Pending = append(out.Pending, UpgradePendingMigration{Version: m.Version, Name: m.Name, Destructive: m.Destructive, Transactional: m.Transactional})
		if m.Destructive {
			destructive = append(destructive, m.Name)
		}
		if !m.Transactional {
			outside = append(outside, m.Name)
		}
	}
	block := func(code, detail string) {
		out.Blockers = append(out.Blockers, UpgradeFinding{Code: code, Detail: detail})
	}
	warn := func(code, detail string) {
		out.Warnings = append(out.Warnings, UpgradeFinding{Code: code, Detail: detail})
	}
	fresh := plan.SchemaVersion == 0

	if len(plan.ChecksumMismatches) > 0 {
		block("checksum_mismatch", "applied migrations changed since they ran ("+strings.Join(plan.ChecksumMismatches, ", ")+"); the runner will not start until each is confirmed (docs/migrations.md, \"If a node refuses to start\")")
	}
	if plan.LockHeld {
		block("migration_running", "another run holds the migration lock: wait for it to finish, then run the preflight again")
	}
	if len(plan.NewerThanBinary) > 0 {
		warn("schema_newer_than_binary", fmt.Sprintf("a newer binary migrated this database (versions %v); this binary runs against it only because those migrations were additive", plan.NewerThanBinary))
	}
	// Somebody named a folder to fall back on. Saying "ready" over it would have
	// them upgrade with nothing to go back to.
	if bk.unusable && !fresh {
		block("backup_unusable", "the backup folder that TRSTCTL_BACKUP_DIRECTORY names holds no complete backup that verifies: "+bk.Detail)
	}
	if len(plan.InvalidIndexes) > 0 {
		warn("invalid_index", strings.Join(plan.InvalidIndexes, ", ")+" was left invalid by a failed concurrent build; the migration that builds it drops and rebuilds it, and any other must be dropped by hand")
	}
	if len(outside) > 0 && !fresh {
		warn("outside_transaction", strings.Join(outside, ", ")+" run outside a transaction: a failure keeps what they did so far, the next run completes them, and an index a failed build left is dropped at once")
	}

	backupHint := "take one first (trstctl --full-backup-dir)"
	restoreHint := "restoring the pre-upgrade backup (trstctl --full-restore-dir)"
	switch mode {
	case recoveryStandalone:
		backupHint = "stop the installation, take an encrypted backup with trstctl standalone backup and check it with trstctl standalone preflight"
		restoreHint = "restoring the pre-upgrade archive into a fresh directory with trstctl standalone restore"
	case recoveryCustom:
		backupHint = "verify your deployment's recovery plan for all data stores and signing keys"
		restoreHint = "restoring all data stores and signing keys together using your deployment's recovery plan"
	}
	// SQL compatibility alone does not mean older schedulers are safe.
	// An old restored database has none of the new worker policies.
	const workerCaution = "Stop older workers and relays and block external access before changing versions. Earlier workers can resume CBOM collection, AD CS reads and ServiceNow writes. To return to a build without these schedule controls, restore a compatible pre-upgrade backup in isolation and reconcile later changes and uncertain creates before reconnecting."
	if !fresh && (scheduleChange || plan.ScheduleProtocolApplied) {
		warn("worker_protocol_change", workerCaution)
	}
	switch {
	case len(plan.Pending) == 0:
		out.Rollback = UpgradeRollback{Method: "none", Detail: "this binary applies no migrations: rolling back is running the previous binary"}
		if plan.ScheduleProtocolApplied {
			out.Rollback.Detail = "This binary applies no migrations. " + workerCaution
		}
	case fresh:
		out.Rollback = UpgradeRollback{Method: "rerun", Detail: "a new database: a failed run keeps the migrations before the failure, and the next run continues from there"}
	case scheduleChange:
		detail := workerCaution + " Rollback requires " + restoreHint + "."
		if len(destructive) != 0 {
			detail += " Destructive migrations: " + strings.Join(destructive, ", ") + "."
		}
		out.Rollback = UpgradeRollback{Method: "restore_backup", Detail: detail}
		if !bk.Fresh {
			block("backup_required", "these worker changes need a verified backup from before the upgrade and within the last 26 hours: "+backupHint)
		}
	case len(destructive) == 0:
		detail := "every pending migration is additive: one that fails is undone or completed by the next run, and the previous binary runs against whatever was applied"
		if plan.ScheduleProtocolApplied {
			detail = "Pending migrations are additive. Only redeploy a binary that supports the installed schedule controls. " + workerCaution
		} else if mode == recoveryStandalone {
			detail += ". To go back, stop the service and start the previous programs on the same directory; keep the backup from before the upgrade in case they do not start"
		}
		out.Rollback = UpgradeRollback{Method: "redeploy_previous_binary", Detail: detail}
		if !bk.Fresh {
			warn("no_fresh_backup", "no verified backup from the last 26 hours is visible: "+backupHint+" so an unexpected failure still has a restore point")
		}
	default:
		out.Rollback = UpgradeRollback{Method: "restore_backup", Detail: "destructive: " + strings.Join(destructive, ", ") + ". Once applied, the previous binary may not find data it needs: rolling back is " + restoreHint + " and running the previous binary"}
		if plan.ScheduleProtocolApplied {
			out.Rollback.Detail += ". " + workerCaution
		}
		if !bk.Fresh {
			block("backup_required", "a pending migration cannot be undone by running the previous binary, and no verified backup from the last 26 hours is visible to restore: "+backupHint)
		}
	}
	out.Ready = len(out.Blockers) == 0
	return out
}

// upgradeBackupState reads the configured backup directory's latest backup.
func upgradeBackupState(dir string, now time.Time, verify func() (backup.VerifyReport, error)) UpgradeBackup {
	if dir == "" {
		return UpgradeBackup{Detail: "no backup folder is set in the server settings, so a backup taken elsewhere is not visible here"}
	}
	if verify == nil {
		return UpgradeBackup{Configured: true, Detail: "the deployment backup verifier is unavailable"}
	}
	report, err := verify()
	if err != nil {
		if errors.Is(err, backup.ErrVerificationPending) {
			return UpgradeBackup{Configured: true, Detail: "backup verification is still running"}
		}
		return UpgradeBackup{Configured: true, unusable: true, Detail: "the configured backup directory holds no readable backup"}
	}
	out := UpgradeBackup{Configured: true, Verified: report.Verified}
	if !report.CreatedAt.IsZero() {
		out.TakenAt = report.CreatedAt.UTC().Format(time.RFC3339)
		out.Fresh = report.Verified && now.Sub(report.CreatedAt) <= backup.FreshFor
	}
	if !report.Verified {
		out.unusable = true
		out.Detail = "the latest backup did not verify against its manifest"
	}
	return out
}

// unreadableBackup says why a configured directory shows no backup. The usual reason
// is that it is the parent of the backups rather than one of them.
func unreadableBackup(dir string, cause error) string {
	if _, err := os.Stat(filepath.Join(dir, backup.FullManifestName)); err == nil {
		return fmt.Sprintf("the backup in %s could not be checked against the deployment key (TRSTCTL_SECRETS_KEK_FILE): %v", dir, cause)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "the configured backup directory " + dir + " cannot be read"
	}
	latest, taken := "", time.Time{}
	for _, entry := range entries {
		manifest, err := os.Stat(filepath.Join(dir, entry.Name(), backup.FullManifestName))
		if err == nil && manifest.ModTime().After(taken) {
			latest, taken = filepath.Join(dir, entry.Name()), manifest.ModTime()
		}
	}
	if latest != "" {
		return dir + " holds backups but is not one itself; set TRSTCTL_BACKUP_DIRECTORY to the backup's own directory, the newest being " + latest
	}
	return "the configured backup directory " + dir + " holds no readable backup"
}

// RunUpgradePreflight reads where the database stands against this binary's
// migrations, core and every extension source, and the configured backup, and
// returns the verdict. It backs `trstctl --upgrade-preflight` and never
// migrates.
func RunUpgradePreflight(ctx context.Context, cfg *config.Config, extraMigrations []fs.FS, now time.Time, factories ...EditionProjectionOptionsFactory) (UpgradePreflight, error) {
	if err := requireExternalPostgres(cfg); err != nil {
		return UpgradePreflight{}, err
	}
	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return UpgradePreflight{}, fmt.Errorf("open store: %w", err)
	}
	closed := false
	release := func() {
		if !closed {
			closed = true
			st.Close()
		}
	}
	defer release()
	registerExtraMigrations(st, extraMigrations)
	plan, err := st.UpgradePlan(ctx)
	if err != nil {
		return UpgradePreflight{}, fmt.Errorf("read the upgrade plan: %w", err)
	}
	var unreadable error
	state := upgradeBackupState(cfg.Backup.Directory, now, func() (backup.VerifyReport, error) {
		report, err := verifyConfiguredFullBackup(cfg, cfg.Backup.Directory)
		unreadable = err
		return report, err
	})
	if unreadable != nil {
		// Only here: the served verdict names no path of the server.
		state.Detail = unreadableBackup(cfg.Backup.Directory, unreadable)
	}
	var notices []UpgradeFinding
	if plan.SchemaVersion >= issuanceProfileSchema {
		if notices, err = pkiEngineNotices(ctx, st, now); err != nil {
			return UpgradePreflight{}, fmt.Errorf("read the PKI engine's recent use: %w", err)
		}
	}
	// The rehearsal needs connections of its own, and this check is done with
	// these.
	release()
	// Only here as well: the running service leaves rehearsals to its restore drill.
	state = withRestoreRehearsal(state, func() error {
		return rehearseRestore(ctx, cfg, cfg.Backup.Directory, extraMigrations, factories...)
	})
	verdict := EvaluateUpgradePreflight(plan, state, now)
	verdict.Warnings = append(verdict.Warnings, notices...)
	return verdict, nil
}

// WriteJSON writes the verdict as JSON for a pipeline (A246-L1): the same
// verdict, names, versions, flags and times only, with every list present
// (empty rather than absent), so a pipeline can gate on ready and read the
// blockers without parsing the text.
func (p UpgradePreflight) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(p)
}

// WriteText prints the verdict for an operator.
func (p UpgradePreflight) WriteText(w io.Writer) {
	verdict := "ready"
	if !p.Ready {
		verdict = "not ready"
	}
	_, _ = fmt.Fprintf(w, "upgrade preflight: %s\n", verdict)
	_, _ = fmt.Fprintf(w, "schema version %d, this binary %d, %d migration(s) to apply\n", p.SchemaVersion, p.BinaryVersion, len(p.Pending))
	if p.SchemaVersion == 0 && len(p.Pending) > 0 {
		// A new database applies every migration; naming each is noise.
		_, _ = fmt.Fprintln(w, "  a new database: every migration applies")
	}
	for _, m := range p.Pending {
		if p.SchemaVersion == 0 {
			break
		}
		var notes []string
		if m.Destructive {
			notes = append(notes, "destructive")
		}
		if !m.Transactional {
			notes = append(notes, "outside a transaction")
		}
		if len(notes) > 0 {
			_, _ = fmt.Fprintf(w, "  %s (%s)\n", m.Name, strings.Join(notes, ", "))
		} else {
			_, _ = fmt.Fprintf(w, "  %s\n", m.Name)
		}
	}
	if p.ReadModelThrough > 0 {
		_, _ = fmt.Fprintf(w, "read model: complete up to record %d of the event log\n", p.ReadModelThrough)
	}
	switch {
	case p.Backup.Fresh:
		_, _ = fmt.Fprintf(w, "backup: verified, taken %s\n", p.Backup.TakenAt)
		if p.Backup.Detail != "" {
			_, _ = fmt.Fprintf(w, "  %s\n", p.Backup.Detail)
		}
	case p.Backup.TakenAt != "":
		_, _ = fmt.Fprintf(w, "backup: taken %s, verified %t, older than 26 hours or unverified\n", p.Backup.TakenAt, p.Backup.Verified)
	default:
		_, _ = fmt.Fprintf(w, "backup: %s\n", p.Backup.Detail)
	}
	_, _ = fmt.Fprintf(w, "rollback: %s — %s\n", p.Rollback.Method, p.Rollback.Detail)
	for _, f := range p.Blockers {
		_, _ = fmt.Fprintf(w, "blocker %s: %s\n", f.Code, f.Detail)
	}
	for _, f := range p.Warnings {
		_, _ = fmt.Fprintf(w, "warning %s: %s\n", f.Code, f.Detail)
	}
}

// failedUpgradeHint follows a failed migration: what state the database is in
// and the two ways on.
const failedUpgradeHint = "every migration before the failed one is applied and the failed one is not recorded: " +
	"start this binary again once the cause is fixed, or run the previous binary (docs/migrations.md, \"A failed upgrade\")"

// startupUpgradeAttrs are the log fields for the migrations a starting server
// is about to apply: how many, which are destructive or run outside a
// transaction, and how the upgrade is undone and why. Startup does not read the
// backup.
func startupUpgradeAttrs(plan store.UpgradePlan, mode string) []any {
	v := evaluateUpgradePreflight(plan, UpgradeBackup{}, time.Now(), mode)
	attrs := []any{"count", len(v.Pending), "rollback", v.Rollback.Method, "rollback_reason", v.Rollback.Detail}
	if plan.SchemaVersion == 0 {
		return attrs
	}
	var destructive, outside []string
	for _, m := range v.Pending {
		if m.Destructive {
			destructive = append(destructive, m.Name)
		}
		if !m.Transactional {
			outside = append(outside, m.Name)
		}
	}
	if len(destructive) > 0 {
		attrs = append(attrs, "destructive", destructive)
	}
	if len(outside) > 0 {
		attrs = append(attrs, "outside_transaction", outside)
	}
	return attrs
}
