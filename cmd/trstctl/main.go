// SPDX-License-Identifier: BUSL-1.1

// Command trstctl is the trstctl control-plane binary.
//
// It assembles and serves the control plane via server.Run (internal/server):
// the event spine, projections, orchestrator, and REST API, with the isolated
// signing service supervised as a separate out-of-process child in single-node
// mode (AN-4). It reports its version via --version, resolves and validates its
// configuration — including the bundled-vs-external Postgres/NATS switches used by
// the container image and Compose stack (S7.4) — prints it with --check-config,
// exposes the operational flags (--migrate / --migrate-status /
// --upgrade-preflight, --backup /
// --restore, --full-backup-dir / --full-restore-dir, --health-check,
// --ready-check), and shuts down cleanly on SIGINT/SIGTERM.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	osuser "os/user"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	agentorch "trstctl.com/trstctl/internal/agentid/orchestrator"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/cli/doctor"
	"trstctl.com/trstctl/internal/cli/evaluate"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/journalkey"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/hostadmin"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/tenantnames"
)

func main() {
	// The runtime distrust list guards the process default transport too (eMudhra, Part 2).
	netsec.HardenProcessDefaults()
	// Subject references need each tenant's key from the database (N0220).
	privacyref.Strict()
	// A command prints what its operator asked for. The server sets up its own log.
	slog.SetLogLoggerLevel(slog.LevelWarn)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		var exit doctor.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.Code) // doctor's 0/1/2 contract; the report already printed
		}
		var evaluated evaluate.ExitError
		if errors.As(err, &evaluated) {
			os.Exit(evaluated.Code) // evaluate's 0/1/2 contract; the report already printed
		}
		fmt.Fprintf(os.Stderr, "trstctl: %v\n", err)
		if errors.Is(err, errSettings) {
			os.Exit(exitSettings)
		}
		os.Exit(1)
	}
}

// exitSettings is sysexits' EX_CONFIG. The service unit does not start the program
// again after it: the same settings would be refused again.
const exitSettings = 78

var errSettings = errors.New("configuration")

// run is the testable program entry point. It parses args, resolves the
// effective configuration from getenv (injected for testability), and then
// either prints version/config information and returns, or boots the control
// plane and blocks until ctx is canceled (as it is on SIGINT/SIGTERM), then
// returns nil to signal a clean shutdown. A misconfiguration is returned as an
// error before the control plane boots, so a bad deployment fails fast rather
// than starting half-configured.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "prepare-source" {
		return prepareSource(args[1:], getenv, os.Stdin, stdout)
	}
	if len(args) > 0 && args[0] == "standalone" {
		return runStandalone(ctx, args[1:], stdout, stderr)
	}
	// Admin subcommands are positional verbs (e.g. `trstctl token create`), handled
	// before the top-level flag parsing so they can carry their own flag set. The
	// token bootstrap (WIRE-002) is the first-run on-ramp: it mints the first
	// tenant-scoped API token directly against the datastore, needing no existing
	// credential and no network trust.
	if len(args) > 0 && args[0] == "token" {
		return runToken(ctx, args[1:], getenv, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "license" {
		return runLicense(ctx, args[1:], getenv, stdout)
	}
	if len(args) > 0 && args[0] == "admin" {
		return runAdmin(ctx, args[1:], getenv, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "server-certificate" {
		return runServerCertificate(args[1:], getenv, stdout)
	}
	if len(args) > 0 && args[0] == "agent-trust-bundle" {
		return runAgentTrustBundle(args[1:], getenv, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "setup-link" {
		return runSetupLink(ctx, args[1:], getenv, stdout)
	}
	if len(args) > 0 && args[0] == "vault-recovery" {
		return runVaultRecovery(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "journal-key" {
		return runJournalKey(args[1:], getenv, stderr)
	}
	if len(args) > 0 && args[0] == "nats-key" {
		return runNATSKey(args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "stack" {
		return runStack(ctx, args[1:], getenv, os.Stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "connector" {
		return runConnector(ctx, args[1:], getenv, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "ssh" {
		return runSSH(ctx, args[1:], getenv, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "support-bundle" {
		return runSupportBundle(ctx, args[1:], getenv, stdout, stderr)
	}
	// EE-only local subcommands (provider-grant). Returns handled=false on the
	// core build, which links the no-op twin.
	if handled, err := eeLocalCommand(ctx, args, getenv, stdout, stderr); handled || err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "doctor" {
		// Invariant probes against the live deployment (doctor.ExitError
		// carries the 0/1/2 command contract through main's exit path).
		return doctor.Run(ctx, args[1:], getenv, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "evaluate" {
		// The design-partner evaluation journey, through the running control
		// plane's API (evaluate.ExitError carries its 0/1/2 contract).
		return evaluate.Run(ctx, args[1:], getenv, stdout, stderr)
	}

	flags, help, err := parseRootFlags(args, stderr)
	if err != nil || help {
		return err
	}
	if flags.showVersion {
		_, _ = fmt.Fprintln(stdout, buildinfo.String("trstctl"))
		return nil
	}

	cfg, err := config.Load(getenv)
	if err != nil {
		nameMisspelledSettings(stderr, os.Environ(), config.UnknownFileSettings(getenv))
		return fmt.Errorf("%w: %w", errSettings, err)
	}
	// TRSTCTL_FIPS asserts the same requirement as --fips, for --check-config
	// as for serving.
	flags.fipsRequired = flags.fipsRequired || isTruthy(getenv("TRSTCTL_FIPS"))
	if handled, err := runOneShotCommand(ctx, cfg, flags, stdout); handled || err != nil {
		return err
	}
	return serveControlPlane(ctx, cfg, getenv, flags, stderr)
}

// runLicense serves `trstctl license install-id`: it prints this
// installation's ID, the value a license must name (C0432). The ID is minted
// at the first start, or by this command when the database has none yet, and
// never changes afterwards. With the bundled database it asks the one that the
// control plane runs, or starts it for a moment when none runs. The startup log
// and the Editions page show the same ID.
func runLicense(ctx context.Context, args []string, getenv func(string) string, stdout io.Writer) error {
	if len(args) != 1 || args[0] != "install-id" {
		return errors.New("usage: trstctl license install-id")
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	id, err := server.RunLicenseInstallID(ctx, cfg)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, id)
	return err
}

// runJournalKey is the explicit local setup step for the target's versioned
// event-ingress integrity key. Served and recovery paths only read existing keys.
func runJournalKey(args []string, getenv func(string) string, stderr io.Writer) error {
	if len(args) != 1 || args[0] != "provision" {
		return errors.New("usage: trstctl journal-key provision")
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("journal-key: configuration: %w", err)
	}
	activeID, paths, err := cfg.Secrets.IngressJournalKeyFiles()
	if err != nil {
		return fmt.Errorf("journal-key: resolve active version: %w", err)
	}
	if err := journalkey.Provision(paths[activeID]); err != nil {
		return fmt.Errorf("journal-key: provision version %q: %w", activeID, err)
	}
	_, _ = fmt.Fprintf(stderr, "Provisioned ingress journal key version %q at %s.\n", activeID, paths[activeID])
	return nil
}

type rootFlags struct {
	showVersion          bool
	checkConfig          bool
	checkSettings        bool
	expectExternalCA     []string
	healthCheck          bool
	exportAGIDVerdictKey bool
	readyCheck           bool
	backupPath           string
	restorePath          string
	fullBackupDir        string
	fullRestoreDir       string
	fullRestoreCarry     *bool
	fullRestoreFilesOnly bool
	fullBackupUpload     string
	fullBackupDownload   string
	fullBackupFetchDir   string
	backupKeyFile        string
	allowPlainFullBackup bool
	rebuild              bool
	resolveQuarantine    string
	quarantineReference  string
	migrateStatus        bool
	upgradePreflight     bool
	upgradePreflightFmt  string
	migrate              bool
	fipsRequired         bool
	demo                 bool
}

func parseRootFlags(args []string, stderr io.Writer) (rootFlags, bool, error) {
	flags := rootFlags{}
	fs := flag.NewFlagSet("trstctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&flags.demo, "demo", false,
		"single-box evaluation: serve the control plane AND start a colocated host agent (A5). "+
			"Enables the agent channel and a conservative claimable-job set, and reports every "+
			"setting it changes. Refuses to start rather than serving a control plane with no agent.")
	fs.BoolVar(&flags.showVersion, "version", false, "print version information and exit")
	fs.BoolVar(&flags.checkSettings, "check-settings", false, "load the settings and check their values, then exit. It reads no file but the settings file, so a Helm upgrade can run it before the pod is replaced")
	fs.BoolVar(&flags.checkConfig, "check-config", false, "resolve and print the effective configuration, then exit. See trstctl prepare-source --help to add a secret source offline")
	fs.Func("expect-external-ca", "with --check-config, require this exact external CA registry ID in the loaded configuration; give it once for each CA", func(id string) error {
		if id == "" || strings.TrimSpace(id) != id {
			return errors.New("provide one nonempty external CA registry ID without surrounding spaces")
		}
		flags.expectExternalCA = append(flags.expectExternalCA, id)
		return nil
	})
	fs.BoolVar(&flags.healthCheck, "health-check", false, "probe the local control plane's /healthz and exit 0/1 (container health check)")
	fs.BoolVar(&flags.readyCheck, "ready-check", false, "probe the local control plane's /readyz and exit 0/1 (Kubernetes readiness check)")
	fs.StringVar(&flags.backupPath, "backup", "", "back up the event log using external NATS + PostgreSQL history coordination to FILE, then exit")
	fs.StringVar(&flags.restorePath, "restore", "", "event-only restore is refused because independent PostgreSQL records are required. Use --full-restore-dir with a complete backup")
	fs.StringVar(&flags.fullBackupDir, "full-backup-dir", "", "write a full DR artifact directory from external PostgreSQL and external NATS (event log, independent PostgreSQL state, key/cert manifest), then exit. With an external signer, set TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR to the directory that the signer runs with as --keystore (this process needs read access to it); the replicas' own key directory (TRSTCTL_SIGNER_KEY_STORE_DIR) is captured too. A directory that ends with a slash gets a new set inside it, named after the time")
	fs.BoolVar(&flags.fullRestoreFilesOnly, "full-restore-files-only", false, "with --full-restore-dir and an external signer: put the files on this host, and exit 0 when the signer is not running yet, so that a job can start the signer on the restored key store before it runs the restore again")
	carry := fs.Bool("full-restore-carry-uncertain", true, "with --full-restore-dir: bring back a backup that holds deliveries with unknown outcomes; they stay held for a tenant administrator to release. =false refuses such a backup before anything is written")
	fs.StringVar(&flags.fullRestoreDir, "full-restore-dir", "", "restore a full DR artifact directory to external PostgreSQL and external NATS, rebuild projections, import independent PostgreSQL state, then exit. With an external signer the restore writes the signer's key store (TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR) first, stops if the signer is not running and says what to do, and finishes when you run it again with the signer started. A directory that ends with a slash means the newest complete set inside it")
	fs.StringVar(&flags.fullBackupUpload, "full-backup-upload", "", "upload the finished full backup set in DIR to the configured object store as backups/<directory name>/ (manifest last; an interrupted upload resumes), then exit. A directory that ends with a slash means the newest complete set inside it")
	fs.StringVar(&flags.fullBackupDownload, "full-backup-download", "", "download the full backup set NAME from the configured object store into --full-backup-download-dir and re-hash every artifact against its manifest, then exit")
	fs.StringVar(&flags.fullBackupFetchDir, "full-backup-download-dir", "", "new or empty directory --full-backup-download fills; restore it afterwards with --full-restore-dir")
	fs.StringVar(&flags.backupKeyFile, "backup-encryption-key-file", "", "raw key file used to encrypt/decrypt sensitive full-backup artifacts")
	fs.BoolVar(&flags.allowPlainFullBackup, "allow-unencrypted-full-backup", false, "explicit lab override: allow sensitive full-backup artifacts to remain plaintext")
	fs.StringVar(&flags.resolveQuarantine, "resolve-projection-quarantine", "", "record an audited resolution for TENANT's projection quarantine, rebuild the read model without the one failed event, then exit (requires --quarantine-reference)")
	fs.StringVar(&flags.quarantineReference, "quarantine-reference", "", "change-record identifier stored in the quarantine resolution event")
	fs.BoolVar(&flags.rebuild, "rebuild", false, "atomically rebuild the read model from the existing event log, then exit (DR recovery)")
	fs.BoolVar(&flags.migrateStatus, "migrate-status", false, "list pending database migrations (the dry-run plan), then exit")
	fs.BoolVar(&flags.upgradePreflight, "upgrade-preflight", false, "check an external PostgreSQL upgrade plan without applying changes. Report pending migrations, blockers and rollback options. Exit 1 when the upgrade is blocked")
	fs.StringVar(&flags.upgradePreflightFmt, "upgrade-preflight-format", "text", "text, or json: the verdict for a pipeline (format "+server.UpgradePreflightFormat+"), with the same exit code")
	fs.BoolVar(&flags.exportAGIDVerdictKey, "export-agid-verdict-key", false, "create the control plane's sealed AGID verdict key if absent and publish only its public half under the signer key store directory, then exit (deployments that install signer trust before the first start, such as the Compose evaluation stack)")
	fs.BoolVar(&flags.migrate, "migrate", false, "apply pending database migrations under an advisory lock, then exit")
	// --fips asserts the FIPS 140-3 cryptographic module must be active for this
	// process (PKIGOV-007 / EXC-CRYPTO-01). When set (or TRSTCTL_FIPS=1), the
	// power-on self-test FAILS CLOSED at startup if the binary was not built with
	// the FIPS module (GOFIPS140) / run with GODEBUG=fips140=on — so a regulated
	// deployment refuses to start under an unvalidated crypto stack rather than
	// silently issuing credentials with one.
	fs.BoolVar(&flags.fipsRequired, "fips", false, "require the FIPS 140-3 cryptographic module to be active; fail closed at startup if it is not")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// -h/--help already printed usage to stderr; this is a clean exit.
			return flags, true, nil
		}
		return flags, false, err
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "full-restore-carry-uncertain" {
			flags.fullRestoreCarry = carry
		}
	})
	if len(flags.expectExternalCA) > 0 && (!flags.checkConfig || flags.showVersion) {
		return flags, false, errors.New("--expect-external-ca requires --check-config and cannot be used with --version")
	}
	if fs.NArg() != 0 {
		return flags, false, errors.New("unexpected command or argument; use --help for usage. The commands that work with a running control plane, such as 'owners list', belong to trstctl-cli")
	}
	return flags, false, nil
}

// writeChangedSettings prints the value in effect of every setting that was changed
// from its default.
func writeChangedSettings(w io.Writer, cfg *config.Config) {
	changed := config.ChangedSettings(cfg)
	if len(changed) == 0 {
		return
	}
	_, _ = io.WriteString(w, "changed from the defaults:\n")
	for _, setting := range changed {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", setting.Name, setting.Value)
	}
}

// nameMisspelledSettings says which variables were meant to be settings, and which names in the
// settings file no setting has. They have no effect.
func nameMisspelledSettings(w io.Writer, environ []string, inFile []config.UnknownSetting) {
	misspelled := config.MisspelledEnv(environ)
	for _, name := range slices.Sorted(maps.Keys(misspelled)) {
		if misspelled[name] == "" {
			_, _ = fmt.Fprintf(w, "warning: %s is not read by any trstctl program and has no effect.\n", name)
			continue
		}
		_, _ = fmt.Fprintf(w, "warning: %s is not read by any trstctl program and has no effect. Did you mean %s?\n", name, misspelled[name])
	}
	for _, unknown := range inFile {
		_, _ = fmt.Fprintf(w, "warning: the settings file has %q, which is not a setting of this release and has no effect.", unknown.Name)
		if unknown.Meant != "" {
			_, _ = fmt.Fprintf(w, " Did you mean %s?", unknown.Meant)
		}
		_, _ = fmt.Fprintln(w)
	}
}

func runOneShotCommand(ctx context.Context, cfg *config.Config, flags rootFlags, stdout io.Writer) (bool, error) {
	if flags.backupKeyFile != "" {
		cfg.Backup.EncryptionKeyFile = flags.backupKeyFile
	}
	if flags.allowPlainFullBackup {
		cfg.Backup.AllowUnencrypted = true
	}
	// The settings of paid services are checked by the code that reads them.
	if err := eeCheckSettings(cfg); err != nil {
		return true, err
	}
	if flags.checkSettings {
		// Loading the settings has validated every value.
		_, _ = io.WriteString(stdout, "The settings are valid.\n")
		return true, nil
	}
	if flags.checkConfig {
		// --check-config passed a FIPS requirement the start then
		// refused. It checks the module the same way the start does.
		if (flags.fipsRequired || (cfg.CA.GovernanceModeValue() == config.GovernanceRegulated && cfg.CA.RequireFIPS)) && !crypto.FIPSEnabled() {
			return true, fmt.Errorf("check-config: %w", crypto.ErrFIPSRequiredButInactive)
		}
		if err := checkExternalCASetup(cfg.ExternalCAs, flags.expectExternalCA); err != nil {
			return true, err
		}
		if err := server.CheckMetricsTokenFile(cfg.Server); err != nil {
			return true, err
		}
		if err := server.CheckCMPClientFiles(cfg.Protocols); err != nil {
			return true, err
		}
		if err := server.CheckSPIFFESocket(cfg.Protocols); err != nil {
			return true, err
		}
		if err := server.CheckAuthorizationSecretOutOfReach(cfg); err != nil {
			return true, err
		}
		if sources := cfg.SecretIntegrations.DynamicProviders; len(sources) > 0 {
			if err := checkSourceSetup(sources); err != nil {
				return true, err
			}
			_, _ = io.WriteString(stdout, "Dynamic sources passed offline configuration and file metadata checks. No provider contact or credential validation was performed. Test access after restart.\n")
		}
		_, _ = fmt.Fprintf(stdout, "external_cas: %d (offline configuration and file checks only. No provider contact or authorization test.)\n", len(cfg.ExternalCAs))
		_, _ = io.WriteString(stdout, configSummary(cfg))
		writeChangedSettings(stdout, cfg)
		nameMisspelledSettings(stdout, os.Environ(), cfg.UnknownSettings)
		notices := append(cfg.RevocationNotices(), cfg.AlertNotices()...)
		notices = append(notices, cfg.RecordingNotices()...)
		notices = append(notices, databaseHostNotices(context.Background(), cfg.SecretIntegrations.DynamicProviders, net.DefaultResolver.LookupHost)...)
		if found := cfg.EvaluationSettings(); len(found) > 0 {
			_, _ = fmt.Fprintf(stdout, "Not yet a production installation (%s):\n  - %s\n", config.ProductionGuide, strings.Join(found, "\n  - "))
		}
		for _, notice := range notices {
			_, _ = fmt.Fprintf(stdout, "notice: %s\n", notice)
		}
		return true, nil
	}
	if flags.healthCheck {
		return true, healthProbe(cfg)
	}
	if flags.readyCheck {
		return true, readyProbe(cfg, stdout)
	}
	if done, err := runObjectStoreBackupCommand(ctx, cfg, flags, stdout); done {
		return true, err
	}
	if flags.backupPath != "" {
		if err := checkMaintenanceMode(cfg, "--backup"); err != nil {
			return true, err
		}
		var n int
		var err error
		withPrivateUmask(func() { n, err = server.RunBackup(ctx, cfg, flags.backupPath) })
		tightenBackupMode(flags.backupPath, 0o600)
		if err != nil {
			return true, fmt.Errorf("backup: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "backed up %d events to %s\n", n, flags.backupPath)
		return true, nil
	}
	if flags.fullBackupDir != "" {
		if err := checkMaintenanceMode(cfg, "--full-backup-dir"); err != nil {
			return true, err
		}
		var manifest backup.FullManifest
		var err error
		dir := newBackupSetDir(flags.fullBackupDir, time.Now())
		withPrivateUmask(func() { manifest, err = server.RunFullBackup(ctx, cfg, dir) })
		tightenBackupMode(dir, 0o700)
		if err != nil {
			return true, fmt.Errorf("full backup: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "wrote full backup with %d artifacts to %s\n", listedArtifacts(manifest), dir)
		printOlderForm(stdout, manifest)
		return true, nil
	}
	if flags.restorePath != "" {
		if err := checkMaintenanceMode(cfg, "--restore"); err != nil {
			return true, err
		}
		n, err := server.RunRestoreWithMigrations(ctx, cfg, flags.restorePath, extraMigrationSources(), attachEEProjectionOptions)
		if err != nil {
			return true, fmt.Errorf("restore: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "restored %d events from %s and rebuilt the read model\n", n, flags.restorePath)
		return true, nil
	}
	if flags.fullRestoreDir != "" {
		if err := checkMaintenanceMode(cfg, "--full-restore-dir"); err != nil {
			return true, err
		}
		// Only a flag that was typed overrides the configured answer.
		if flags.fullRestoreCarry != nil {
			cfg.Backup.RestoreCarryUncertain = *flags.fullRestoreCarry
		}
		dir, err := newestBackupSetDir(flags.fullRestoreDir)
		if err != nil {
			return true, fmt.Errorf("full restore: %w", err)
		}
		receipt, err := server.RunFullRestoreReceipt(ctx, cfg, dir, extraMigrationSources(), attachEEProjectionOptions)
		var waiting *server.RestoreNeedsSignerError
		if errors.As(err, &waiting) && flags.fullRestoreFilesOnly {
			_, _ = fmt.Fprintf(stdout, "put the files of %s on this host: %s. The restore itself is the next step, with the signer running.\n", dir, strings.Join(waiting.Written, "; "))
			return true, nil
		}
		if err != nil {
			return true, fmt.Errorf("full restore: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "restored full backup from %s (%d independent PostgreSQL rows)\n", dir, receipt.Postgres.Records)
		for _, note := range receipt.Notes {
			_, _ = fmt.Fprintf(stdout, "Note: %s.\n", note)
		}
		_, _ = fmt.Fprint(stdout, fullRestoreNextSteps(receipt.CutAt))
		return true, nil
	}
	if flags.resolveQuarantine != "" {
		resolved, n, err := server.RunResolveProjectionQuarantine(ctx, cfg, flags.resolveQuarantine,
			flags.quarantineReference, extraMigrationSources(), attachEEProjectionOptions)
		if err != nil {
			return true, fmt.Errorf("resolve projection quarantine: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "resolved the projection quarantine of tenant %s (failed event sequence %d, reason %s, resolution event %s) and rebuilt the read model from %d events\n",
			resolved.TenantID, resolved.FailedSequence, resolved.ReasonCode, resolved.EventID, n)
		return true, nil
	}
	if flags.rebuild {
		// Atomically re-derive the read model from the event log already present
		// (RESIL-003): the truncate + replay run in one transaction, so an interrupted
		// rebuild rolls back to the prior read model rather than leaving a partial
		// inventory. This is the failed-restore / divergence recovery — it does not
		// require an empty event store the way --restore does.
		n, err := server.RunRebuildWithMigrations(ctx, cfg, extraMigrationSources(), attachEEProjectionOptions)
		if err != nil {
			return true, fmt.Errorf("rebuild: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "rebuilt the read model from %d events in the log\n", n)
		return true, nil
	}
	if flags.upgradePreflight {
		if flags.upgradePreflightFmt != "text" && flags.upgradePreflightFmt != "json" {
			return true, fmt.Errorf("upgrade-preflight: --upgrade-preflight-format is text or json, not %q", flags.upgradePreflightFmt)
		}
		return true, printUpgradePreflight(ctx, cfg, flags.upgradePreflightFmt, stdout)
	}
	if flags.migrateStatus {
		pending, err := server.MigrateStatusWithExtraMigrations(ctx, cfg, extraMigrationSources())
		if err != nil {
			return true, fmt.Errorf("migrate-status: %w", err)
		}
		if len(pending) == 0 {
			_, _ = fmt.Fprintln(stdout, "no pending migrations")
			return true, nil
		}
		_, _ = fmt.Fprintf(stdout, "%d pending migration(s):\n", len(pending))
		for _, p := range pending {
			_, _ = fmt.Fprintf(stdout, "  %s\n", p)
		}
		return true, nil
	}
	if flags.exportAGIDVerdictKey {
		// The signer creates the deployment KEK on its first start; a one-shot
		// that runs beside it waits (bounded) for the file rather than creating
		// a second one.
		if err := waitForFile(ctx, cfg.Secrets.KEKFile, 2*time.Minute); err != nil {
			return true, fmt.Errorf("export-agid-verdict-key: wait for the deployment KEK: %w", err)
		}
		wrapper, err := kek.LoadOrCreate(cfg.Secrets.KEKFile)
		if err != nil {
			return true, fmt.Errorf("export-agid-verdict-key: load KEK: %w", err)
		}
		defer wrapper.Destroy()
		key, public, err := agentorch.PrepareReachabilityVerdictKey(cfg.Signer.KeyStoreDir, wrapper)
		if err != nil {
			return true, fmt.Errorf("export-agid-verdict-key: %w", err)
		}
		// The signer's operator needs the key itself, often from a container whose
		// files cannot be read from outside.
		_, _ = fmt.Fprintf(stdout, "AGID verdict key %s public key exported to %s (SHA-256 %s)\n%s",
			key.ID, agentorch.ReachabilityPublicKeyPath(cfg.Signer.KeyStoreDir), crypto.SHA256Hex(public.DER), crypto.MarshalPublicKeyPEM(public.DER))
		return true, nil
	}
	if flags.migrate {
		n, err := server.RunMigrateWithExtraMigrations(ctx, cfg, extraMigrationSources())
		if err != nil {
			return true, fmt.Errorf("migrate: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "applied %d migration(s)\n", n)
		return true, nil
	}
	return false, nil
}

// printUpgradePreflight checks the upgrade of an external database to this program and prints
// the verdict. It fails when the upgrade is blocked.
func printUpgradePreflight(ctx context.Context, cfg *config.Config, format string, stdout io.Writer) error {
	if err := checkMaintenanceMode(cfg, "--upgrade-preflight"); err != nil {
		return err
	}
	verdict, err := server.RunUpgradePreflight(ctx, cfg, extraMigrationSources(), time.Now(), attachEEProjectionOptions)
	if err != nil {
		return fmt.Errorf("upgrade-preflight: %w", err)
	}
	if format == "json" {
		if err := verdict.WriteJSON(stdout); err != nil {
			return fmt.Errorf("upgrade-preflight: %w", err)
		}
	} else {
		verdict.WriteText(stdout)
	}
	if !verdict.Ready {
		return fmt.Errorf("upgrade-preflight: not ready: %d blocker(s)", len(verdict.Blockers))
	}
	return nil
}

func serveControlPlane(ctx context.Context, cfg *config.Config, getenv func(string) string, flags rootFlags, stderr io.Writer) error {
	// Cryptographic power-on self-test (POST) before the control plane serves any
	// request (EXC-CRYPTO-01). It always runs a known-answer sign/verify/reject test
	// of the AN-3 boundary, and — when FIPS is required (--fips or TRSTCTL_FIPS=1, or a
	// regulated CA posture declaring ca.require_fips, PKIGOV-003) — additionally
	// asserts the FIPS 140-3 module is active, FAILING CLOSED otherwise. A failure
	// returns before server.Run, so a non-FIPS or broken-crypto build never boots in a
	// configuration that requires validated cryptography.
	fipsReq := flags.fipsRequired || isTruthy(getenv("TRSTCTL_FIPS")) ||
		(cfg.CA.GovernanceModeValue() == config.GovernanceRegulated && cfg.CA.RequireFIPS)
	fipsStatus, err := crypto.PowerOnSelfTest(fipsReq)
	if err != nil {
		return fmt.Errorf("crypto power-on self-test: %w", err)
	}
	cfg.RuntimeFIPSRequired = fipsStatus.Required

	// Assemble and serve the control plane (S7.7). Run starts the event log,
	// projections, orchestrator, and API in order, supervises the signer as a
	// child process (AN-4), serves until ctx is canceled, and then shuts down
	// gracefully (drain the outbox, close connections in order).
	// A5: single-box demo. The config is adjusted BEFORE the summary prints, so
	// what an operator reads is what actually runs — and every change is listed
	// rather than applied quietly.
	var companion server.LocalAgent
	if flags.demo {
		for _, change := range ApplyDemoDefaults(cfg) {
			_, _ = fmt.Fprintf(stderr, "demo: forcing %s\n", change)
		}
		if cfg.AgentChannel.PublicAddress == "" {
			cfg.AgentChannel.PublicAddress = demoDialAddr(cfg.AgentChannel.Addr)
			_, _ = fmt.Fprintf(stderr, "demo: advertising the colocated agent channel at %s\n", cfg.AgentChannel.PublicAddress)
		}
		companion = func(ctx context.Context, bound string, issue func(context.Context) ([]byte, error)) error {
			return runDemoAgent(ctx, cfg, bound, issue, getenv, stderr)
		}
	}

	if err := server.CheckSPIFFESocket(cfg.Protocols); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "starting %s\n", buildinfo.String("trstctl"))
	_, _ = io.WriteString(stderr, configSummary(cfg))
	_, _ = fmt.Fprintf(stderr, "crypto.fips: %s\n", fipsStatus.Summary())

	if err := server.RunWithExtraMigrations(ctx, cfg, extraMigrationSources(), attachAll, server.WithLocalAgent(companion)); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stderr, "trstctl stopped cleanly")
	return nil
}

// runToken dispatches the `trstctl token ...` admin subcommands. Today it serves
// `token create`, the network-trust-free first-run bootstrap (WIRE-002) that mints
// the first tenant-scoped API token so a freshly deployed binary — which fails
// closed (401) until a credential exists and has no OIDC login wired yet — has an
// obtainable credential. It records token creation through the event log and
// projects the hash into the same tenant-scoped store the API authenticates
// against. It never requires an existing HTTP credential.
func runToken(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "create" {
		return errors.New("usage: trstctl token create (--claimed | --tenant <uuid>) [--subject <name>] [--scopes a,b,c] [--tenant-name <label>] [--expires-in <duration>] [--ca <authority id> --profile <rule name>] [--assistant [--owner <owner id>]] [--allow-unassigned-names]")
	}

	fs := flag.NewFlagSet("trstctl token create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	claimed := fs.Bool("claimed", false, "use this installation's own workspace: the one its first administrator claimed or, before that, the one its first start registered. Through the running embedded server, or from the deployment's external PostgreSQL (Compose)")
	tenant := fs.String("tenant", "", "explicit workspace UUID instead of --claimed. An unknown UUID creates a new workspace")
	tenantName := fs.String("tenant-name", "default", "human label recorded for a freshly registered tenant")
	reason := fs.String("reason", "", "why; required in a provider's customer that its own people hold, who read it")
	allowUnassigned := fs.Bool("allow-unassigned-names", false, "register a second tenant although no DNS names are assigned under ca.tenant_dns_namespaces and the first tenant's certificates from the built-in issuing CA then no longer renew")
	subject := fs.String("subject", "bootstrap-admin", "the token's principal subject (who it acts as)")
	scopesCSV := fs.String("scopes", "", "comma-separated permission scopes (see --list-scopes); default is bounded bootstrap administration with capability discovery, EXCLUDING certs:issue and separately delegated high-risk scopes, which you can name here explicitly")
	listScopes := fs.Bool("list-scopes", false, "print every valid scope with what it allows and exit")
	expiresIn := fs.Duration("expires-in", 0, "token lifetime, such as 24h; default and maximum is auth.api_tokens.max_lifetime (90 days unless set)")
	authority := fs.String("ca", "", "limit the token to issue from this certificate authority (its ID); needs --profile. The scope is then exactly certs:issue")
	rule := fs.String("profile", "", "limit the token to issue under this certificate rule (its name); needs --ca")
	assistant := fs.Bool("assistant", false, "make a key for an AI assistant: only the assistant interface accepts it, and it reads no secret, decides no approval and changes nothing by itself. --subject names the assistant; default scopes only read")
	ownerID := fs.String("owner", "", "with --assistant: the ID of the owner (a team or person) that answers for the key")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("token create: unexpected positional argument")
	}
	if *listScopes {
		for _, scope := range authz.KnownPermissions() {
			_, _ = fmt.Fprintf(stdout, "%-28s %s\n", scope, authz.Describe(authz.Permission(scope)))
		}
		return nil
	}
	if *claimed {
		conflict := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "tenant" || f.Name == "tenant-name" {
				conflict = true
			}
		})
		if conflict {
			return errors.New("token create: --claimed cannot be combined with --tenant or --tenant-name")
		}
	} else if *tenant == "" {
		return errors.New("token create: use --claimed for the running local installation or supply --tenant <uuid> for an explicit workspace")
	}

	cfg, err := config.Load(getenv)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}

	var scopes []string
	if s := strings.TrimSpace(*scopesCSV); s != "" {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				if !authz.KnownPermission(p) {
					return fmt.Errorf("token create: unknown scope %q; list the valid scopes with trstctl token create --list-scopes", p)
				}
				scopes = append(scopes, p)
			}
		}
	}

	if *assistant {
		named := false
		fs.Visit(func(f *flag.Flag) { named = named || f.Name == "subject" })
		if !named {
			return errors.New("token create: --assistant needs --subject, a short name for the assistant such as chat")
		}
		*subject = auth.AssistantSubject(*subject)
	}

	writeToken := func(meta hostadmin.Metadata, raw []byte) error {
		target := *tenant
		if *claimed {
			target = meta.TenantID
		}
		if *authority != "" || *rule != "" {
			_, _ = fmt.Fprintf(stderr, "The token issues only from the authority %s under the rule %q, and does nothing else.\n", strings.TrimSpace(*authority), strings.TrimSpace(*rule))
		}
		if *assistant {
			_, _ = fmt.Fprintln(stderr, "This key is for an AI assistant: put it in the assistant's settings. Only the assistant interface accepts it.")
		}
		return printCreatedToken(stdout, stderr, target, *subject, *claimed, raw)
	}
	hostUser, hostName := hostCommandIdentity()
	options := server.TokenCreateOptions{
		HostUser: hostUser, HostName: hostName,
		TenantID:   *tenant,
		TenantName: *tenantName,
		Subject:    *subject,
		Scopes:     scopes,
		ExpiresIn:  *expiresIn,

		AuthorityID: strings.TrimSpace(*authority), ProfileName: strings.TrimSpace(*rule),

		AllowUnassignedNames: *allowUnassigned,
		Reason:               strings.TrimSpace(*reason),
		Assistant:            *assistant,
		OwnerID:              strings.TrimSpace(*ownerID),
	}
	req := hostadmin.Request{Operation: hostadmin.TokenCreate, TenantID: options.TenantID, TenantName: options.TenantName, Subject: options.Subject, Scopes: options.Scopes, ExpiresIn: options.ExpiresIn, AuthorityID: options.AuthorityID, ProfileName: options.ProfileName, OwnerID: options.OwnerID, AllowUnassignedNames: options.AllowUnassignedNames, Reason: options.Reason, HostUser: hostUser, HostName: hostName, IdempotencyKey: getenv("TRSTCTL_HOST_COMMAND_ID")}
	if *claimed {
		req.Operation = hostadmin.ClaimedTokenCreate
		req.TenantName = ""
	}
	if options.Assistant {
		req.Operation = hostadmin.AssistantKeyCreate
		if *claimed {
			req.Operation = hostadmin.ClaimedAssistantKeyCreate
		}
	}
	if live, err := server.CallHostAdmin(ctx, cfg, req, writeToken); live || err != nil {
		return err
	}
	if *claimed {
		if !server.TokenCreateUsesExternalStore(cfg) {
			return errors.New("token create: --claimed requires the running embedded service. Use its working directory, configuration and operating-system account")
		}
		// External PostgreSQL, as in Compose: read the claimed workspace from
		// the deployment's own store. Nothing new is registered.
		options.TenantID, options.TenantName = "", ""
		tenantID, raw, err := server.RunClaimedTokenCreate(ctx, cfg, options)
		if err != nil {
			return fmt.Errorf("token create: %w", err)
		}
		defer secret.Wipe(raw)
		return writeToken(hostadmin.Metadata{TenantID: tenantID}, raw)
	}
	// The host socket of a running embedded service was not found for this
	// configuration. Opening the bundled datastore now would start a separate,
	// new installation if the service runs from another working directory or
	// configuration, and its token would not work against the running service.
	if !server.TokenCreateUsesExternalStore(cfg) {
		if addr, answering := serviceAnswering(cfg); answering {
			return fmt.Errorf("token create: a service is answering on %s, but this configuration's data directory (%s) has no running trstctl host socket. "+
				"Run the command with the running service's working directory, configuration and operating-system account, so the token is created in that installation, "+
				"or stop the service first", addr, localStateDir(cfg))
		}
	}
	raw, err := server.RunTokenCreate(ctx, cfg, options)
	if err != nil {
		return fmt.Errorf("token create: %w", err)
	}
	defer secret.Wipe(raw)

	return writeToken(hostadmin.Metadata{}, raw)
}

// localStateDir is where a running service's host socket would be.
func localStateDir(cfg *config.Config) string {
	if cfg.NATS.Mode == config.NATSExternal {
		return cfg.Postgres.DataDir
	}
	return cfg.NATS.StoreDir
}

// hostCommandIdentity names who runs the command on this host: the operating-system user, or the
// person behind sudo when there is one, and the host name. A token records both.
func hostCommandIdentity() (user, host string) {
	if name := strings.TrimSpace(os.Getenv("SUDO_USER")); name != "" {
		user = name
	} else if current, err := osuser.Current(); err == nil {
		user = current.Username
	}
	host, _ = os.Hostname()
	return strings.TrimSpace(user), strings.TrimSpace(host)
}

// printCreatedToken prints the raw token ONCE, to stdout only, so it can be
// captured by a pipe; it is never logged or stored (only its hash is persisted).
// Operator guidance goes to stderr so `... | read TOKEN` gets the bare secret.
func printCreatedToken(stdout, stderr io.Writer, tenantID, subject string, claimed bool, raw []byte) error {
	_, _ = fmt.Fprintf(stderr, "Created a tenant-scoped API token for tenant %s (subject %q).\n", tenantID, subject)
	_, _ = fmt.Fprintln(stderr, "Store it now — it is shown only once and cannot be recovered. Use it as: Authorization: Bearer <token>")
	if !claimed {
		_, _ = fmt.Fprintln(stderr, api.OtherOrganizationSignInAdvice)
	}
	if _, err := stdout.Write(raw); err != nil {
		return fmt.Errorf("token create: write token: %w", err)
	}
	if _, err := stdout.Write([]byte("\n")); err != nil {
		return fmt.Errorf("token create: write token newline: %w", err)
	}
	return nil
}

// serviceAnswering reports whether something accepts connections on the
// configured server address, on this host.
func serviceAnswering(cfg *config.Config) (string, bool) {
	addr := cfg.Server.Addr
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return addr, false
	}
	_ = conn.Close()
	return addr, true
}

const (
	healthProbePath = "/healthz"
	readyProbePath  = "/readyz"
)

// healthProbe makes a GET to the local control plane's /healthz and returns nil
// only on a 2xx. It is what the container liveness check execs (distroless has no
// shell or curl).
func healthProbe(cfg *config.Config) error {
	return controlPlaneProbe(cfg, healthProbePath, "health check")
}

// readyProbe makes a GET to the local control plane's /readyz and returns nil only
// on a 2xx. It is what Kubernetes readiness execs so dependency outages remove the
// pod from rotation without killing the process.
func readyProbe(cfg *config.Config, stdout io.Writer) error {
	var answer readyAnswer
	if err := controlPlaneProbe(cfg, readyProbePath, "readiness check", &answer); err != nil {
		return err
	}
	return answer.report(stdout)
}

// readyAnswer is what /readyz says about stopped organizations.
type readyAnswer struct {
	Stopped    int  `json:"stopped_organizations"`
	Newer      int  `json:"stopped_by_newer_version"`
	NoneServed bool `json:"no_organization_served"`
}

// report prints why organizations are stopped, and fails when none can be served.
func (a readyAnswer) report(stdout io.Writer) error {
	if a.Stopped == 0 {
		return nil
	}
	reason := fmt.Sprintf("%d organization(s) stopped: a record of their history cannot be applied", a.Stopped)
	if a.Newer > 0 {
		reason += fmt.Sprintf("; %d stopped at a record of a newer version of trstctl, so start the newer version again", a.Newer)
	} else {
		reason += "; follow docs/runbooks/poisoned-event-quarantine.md"
	}
	if a.NoneServed {
		return fmt.Errorf("readiness check: no organization can be served. %s", reason)
	}
	_, err := fmt.Fprintln(stdout, reason)
	return err
}

// controlPlaneProbe matches the server's transport: HTTPS for the TLS modes, over
// a loopback probe client pinned to the certificate the listener serves (internal
// mode's published trust file, or file mode's certificate file), and plaintext
// only when TLS is explicitly disabled.
func controlPlaneProbe(cfg *config.Config, path, label string, answer ...any) error {
	host := cfg.Server.Addr
	if strings.HasPrefix(host, ":") {
		host = "127.0.0.1" + host
	}
	if cfg.Server.TLS.Mode == config.TLSDisabled {
		return probeURL(netsec.InsecureLoopbackClient(3*time.Second), "http://"+host+path, label, answer...)
	}
	servedFile := cfg.Server.TLS.CertFile
	if cfg.Server.TLS.Mode == config.TLSInternal {
		servedFile = cfg.Server.TLS.InternalTrustFile
	}
	served, err := os.ReadFile(servedFile) // #nosec G304 -- the configured public certificate of this process's own listener (CWE-22)
	if err != nil {
		return fmt.Errorf("%s: read the served certificate: %w", label, err)
	}
	client, err := mtls.LoopbackProbeClient(3*time.Second, served)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return probeURL(client, "https://"+host+path, label, answer...)
}

// probeURL fails on a status outside 2xx, and reads a successful answer into answer.
func probeURL(client *http.Client, url, label string, answer ...any) error {
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: status %d", label, resp.StatusCode)
	}
	for _, into := range answer {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(into); err != nil {
			return fmt.Errorf("%s: read the answer: %w", label, err)
		}
	}
	return nil
}

// tenantDNSNamespacesSummary lists the DNS names the built-in CA signs for each
// organization. Whether each listed organization is registered needs the
// database, so this check cannot say; the list gives each one to compare with
// the organizations that were registered.
func tenantDNSNamespacesSummary(grants tenantnames.Grants) string {
	if len(grants) == 0 {
		return "ca.tenant_dns_namespaces: none assigned. The built-in CA signs any name for a single organization; with a second one it signs only assigned names\n"
	}
	ids := make([]string, 0, len(grants))
	for id := range grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	b.WriteString("ca.tenant_dns_namespaces: names the built-in CA signs for each organization (registration of the organizations is not checked here)\n")
	for _, id := range ids {
		fmt.Fprintf(&b, "  %s: %s\n", id, strings.Join(grants[id], ", "))
	}
	return b.String()
}

// configSummary renders the effective configuration for an operator, with any
// datastore credentials redacted so the output is safe to log.
// runObjectStoreBackupCommand handles the two object-store backup commands:
// uploading a finished full backup set, and fetching one into a new directory
// with every artifact re-hashed against its manifest.
func runObjectStoreBackupCommand(ctx context.Context, cfg *config.Config, flags rootFlags, stdout io.Writer) (bool, error) {
	switch {
	case flags.fullBackupUpload != "":
		dir, err := newestBackupSetDir(flags.fullBackupUpload)
		if err != nil {
			return true, fmt.Errorf("full backup upload: %w", err)
		}
		set, err := server.UploadFullBackupSet(ctx, cfg, dir)
		if err != nil {
			return true, fmt.Errorf("full backup upload: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "uploaded %d objects (%d bytes; %d already stored by an earlier attempt) to %s\n",
			set.Objects, set.Bytes, set.Resumed, set.Location)
		return true, nil
	case flags.fullBackupDownload != "":
		if flags.fullBackupFetchDir == "" {
			return true, errors.New("full backup download: --full-backup-download-dir names the new directory to fill")
		}
		report, err := server.FetchFullBackupSet(ctx, cfg, flags.fullBackupDownload, flags.fullBackupFetchDir)
		if err != nil {
			return true, fmt.Errorf("full backup download: %w", err)
		}
		for _, check := range report.Checks {
			if !check.Verified {
				_, _ = fmt.Fprintf(stdout, "artifact %s: %s\n", check.Name, check.Detail)
			}
		}
		if !report.Verified {
			return true, fmt.Errorf("full backup download: the set in %s does not verify against its manifest", flags.fullBackupFetchDir)
		}
		_, _ = fmt.Fprintf(stdout, "downloaded %s into %s; %d artifacts re-hashed against its manifest\n",
			flags.fullBackupDownload, flags.fullBackupFetchDir, len(report.Checks))
		return true, nil
	}
	return false, nil
}

func configSummary(cfg *config.Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "server.addr: %s\n", cfg.Server.Addr)
	fmt.Fprintf(&b, "server.tls.mode: %s\n", cfg.Server.TLS.Mode)
	if cfg.Server.TLS.Mode == config.TLSInternal {
		fmt.Fprintf(&b, "server.tls.internal_trust_file: %s\n", cfg.Server.TLS.InternalTrustFile)
	}
	if cfg.Server.TLS.Mode == config.TLSFile {
		fmt.Fprintf(&b, "server.tls.cert_file: %s\n", cfg.Server.TLS.CertFile)
		fmt.Fprintf(&b, "server.tls.key_file: %s\n", cfg.Server.TLS.KeyFile)
	}
	fmt.Fprintf(&b, "ca.cert_file: %s\n", cfg.CA.CertFile)
	if cfg.CA.PublicCertFile != "" {
		fmt.Fprintf(&b, "ca.public_cert_file: %s\n", cfg.CA.PublicCertFile)
	}
	b.WriteString(tenantDNSNamespacesSummary(cfg.CA.TenantDNSNamespaces))
	fmt.Fprintf(&b, "postgres.mode: %s\n", cfg.Postgres.Mode)
	if cfg.Postgres.Mode == config.PostgresExternal {
		fmt.Fprintf(&b, "postgres.dsn: %s\n", redact(cfg.Postgres.DSN))
	} else {
		fmt.Fprintf(&b, "postgres.data_dir: %s\n", cfg.Postgres.DataDir)
	}
	fmt.Fprintf(&b, "nats.mode: %s\n", cfg.NATS.Mode)
	if cfg.Postgres.Mode == config.PostgresBundled {
		b.WriteString("The bundled PostgreSQL evaluation cannot run --upgrade-preflight, --backup, --full-backup-dir or --full-restore-dir. Production recovery requires external PostgreSQL and external NATS.\n")
		if cfg.NATS.Mode == config.NATSEmbedded {
			b.WriteString("For a stopped installation with local evaluation storage, run trstctl standalone --help for encrypted backup, upgrade checks and restore.\n")
		}
	} else if cfg.NATS.Mode == config.NATSEmbedded {
		b.WriteString("Backup and restore commands require external NATS in addition to external PostgreSQL.\n")
	}
	if cfg.NATS.Mode == config.NATSExternal {
		fmt.Fprintf(&b, "nats.url: %s\n", redactNATSServerList(cfg.NATS.URL))
	} else {
		fmt.Fprintf(&b, "nats.store_dir: %s\n", cfg.NATS.StoreDir)
	}
	fmt.Fprintf(&b, "log.level: %s\n", cfg.Log.Level)
	fmt.Fprintf(&b, "log.format: %s\n", cfg.Log.Format)
	fmt.Fprintf(&b, "migrate.auto: %t\n", cfg.Migrate.Auto)
	fmt.Fprintf(&b, "license.file: %s\n", cfg.License.File)
	fmt.Fprintf(&b, "license.environment: %s\n", cfg.License.Environment)
	for _, limit := range cfg.Bulkheads.Configs() {
		fmt.Fprintf(&b, "bulkheads.%s.workers: %d\n", limit.Name, limit.Workers)
		fmt.Fprintf(&b, "bulkheads.%s.queue: %d\n", limit.Name, limit.Queue)
	}
	fmt.Fprintf(&b, "secrets.kek_file: %s\n", cfg.Secrets.KEKFile)
	// Transit keyring durability (AUD-201 follow-up A1): empty means keys are
	// memory-only and do not survive a restart, so the effective value must be
	// visible to the operator checking the configuration.
	fmt.Fprintf(&b, "transit.keyring_dir: %s\n", cfg.Transit.KeyringDir)
	// Served secrets/identity surface (GAP-006): show whether /api/v1/secrets/* is
	// mounted and whether machine login is configured, so the ops surface reflects the
	// served capability rather than over- or under-claiming.
	fmt.Fprintf(&b, "secrets.enable_api: %t\n", cfg.Secrets.EnableAPI)
	if cfg.Secrets.EnableAPI && cfg.Secrets.AuthSecretFile != "" {
		fmt.Fprintf(&b, "secrets.auth_secret_file: %s\n", cfg.Secrets.AuthSecretFile)
		fmt.Fprintf(&b, "secrets.auth_token_tenant_id: %s\n", cfg.Secrets.AuthTokenTenantID)
		fmt.Fprintf(&b, "secrets.auth_token_scopes: %s\n", strings.Join(cfg.Secrets.AuthTokenScopes, ","))
	}
	b.WriteString(policySecretsAndMachineAuthSummary(cfg))
	fmt.Fprintf(&b, "signer.mode: %s\n", cfg.Signer.Mode)
	fmt.Fprintf(&b, "signer.allow_insecure_dev_nonlinux: %t\n", cfg.Signer.AllowInsecureDevNonLinux)
	if cfg.Signer.Mode == config.SignerExternal {
		fmt.Fprintf(&b, "signer.socket: %s\n", cfg.Signer.Socket)
	}
	switch {
	case cfg.CA.PublicationBaseURL != "":
		fmt.Fprintf(&b, "ca.publication: %s (issuer, CRL and OCSP configured, reachability unchecked)\n", cfg.CA.PublicationBaseURL)
	case len(cfg.CA.IssuerURLs)+len(cfg.CA.CRLDistributionPoints)+len(cfg.CA.OCSPServers) != 0:
		fmt.Fprintf(&b, "ca.publication: custom addresses issuer=%d crl=%d ocsp=%d (reachability unchecked)\n", len(cfg.CA.IssuerURLs), len(cfg.CA.CRLDistributionPoints), len(cfg.CA.OCSPServers))
	default:
		b.WriteString("ca.publication: offline (no issuer, CRL or OCSP links on built-in CA leaves). Set TRSTCTL_CA_PUBLICATION_BASE_URL to an origin clients can reach.\n")
	}
	if addr := cfg.CA.PublicationHTTPAddr; addr != "" {
		fmt.Fprintf(&b, "ca.publication_http_addr: %s (plain HTTP, CRL, OCSP and CA certificates only)\n", addr)
		if cfg.CA.PublicationBaseURL == "" && cfg.CA.HierarchyRevocationBaseURL == "" {
			b.WriteString("  no certificate will point at it: set TRSTCTL_CA_PUBLICATION_BASE_URL and TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL to its http:// address\n")
		}
	}
	// Served issuance protocols (EXC-WIRE-02): show which RFC protocols the binary
	// will mount. They activate only when an issuing CA is provisioned (a signer is
	// configured), and config validation requires a tenant before startup (AN-1).
	protocols, err := cfg.Protocols.Effective()
	if err != nil {
		protocols = cfg.Protocols // Load validates first; retain fail-safe diagnostics for direct callers.
	}
	fmt.Fprintf(&b, "protocols.profile: %s\n", protocols.Profile)
	fmt.Fprintf(&b, "protocols.acme.enabled: %t\n", protocols.ACME.Enabled)
	fmt.Fprintf(&b, "protocols.est.enabled: %t\n", protocols.EST.Enabled)
	fmt.Fprintf(&b, "protocols.scep.enabled: %t\n", protocols.SCEP.Enabled)
	fmt.Fprintf(&b, "protocols.cmp.enabled: %t\n", protocols.CMP.Enabled)
	if protocols.CMP.Enabled {
		if strings.TrimSpace(protocols.CMPClientTrustAnchorFile) == "" {
			b.WriteString("protocols.cmp.client_trust_anchors: unset (enrollment refused)\n")
		} else {
			b.WriteString("protocols.cmp.client_trust_anchors: configured\n")
		}
		fmt.Fprintf(&b, "protocols.cmp.allow_ra_enrollment: %t\n", protocols.CMPAllowRAEnrollment)
	}
	fmt.Fprintf(&b, "protocols.tsa.enabled: %t\n", protocols.TSA.Enabled)
	fmt.Fprintf(&b, "protocols.spiffe.enabled: %t\n", protocols.SPIFFE.Enabled)
	if protocols.SPIFFE.Enabled {
		fmt.Fprintf(&b, "protocols.spiffe.trust_domain: %s\n", protocols.SPIFFE.TrustDomain)
		fmt.Fprintf(&b, "protocols.spiffe.socket_path: %s\n", server.SPIFFESocketPath(protocols.SPIFFE))
	}
	fmt.Fprintf(&b, "protocols.ssh.enabled: %t\n", protocols.SSH.Enabled)
	// Served agent steady-state channel (WIRE-004 / OPS-005): these are
	// redaction-safe fleet rollout knobs. They contain addresses and public CA paths,
	// not tokens or private key material.
	fmt.Fprintf(&b, "agent_channel.enabled: %t\n", cfg.AgentChannel.Enabled)
	fmt.Fprintf(&b, "agent_channel.addr: %s\n", cfg.AgentChannel.Addr)
	fmt.Fprintf(&b, "agent_channel.public_address: %s\n", cfg.AgentChannel.PublicAddress)
	fmt.Fprintf(&b, "agent_channel.server_name: %s\n", cfg.AgentChannel.ServerName)
	fmt.Fprintf(&b, "agent_channel.ca_cert_file: %s\n", cfg.AgentChannel.CACertFile)
	fmt.Fprintf(&b, "agent_channel.heartbeat_interval: %s\n", cfg.AgentChannel.HeartbeatInterval)
	fmt.Fprintf(&b, "agent_channel.claimable_job_kinds: %v\n", cfg.AgentChannel.ClaimableJobKinds)
	// Served OIDC browser login + session + per-user tenant mapping (EXC-WIRE-01):
	// show whether the binary mounts the /auth/* login and, when on, the IdP it trusts
	// and the per-user tenant-mapping mode. Never the client secret or session secret
	// (AN-8) — only the public issuer/client-id.
	fmt.Fprintf(&b, "auth.oidc.enabled: %t\n", cfg.Auth.OIDC.Enabled)
	if cfg.Auth.OIDC.Enabled {
		fmt.Fprintf(&b, "auth.oidc.issuer: %s\n", cfg.Auth.OIDC.Issuer)
		fmt.Fprintf(&b, "auth.oidc.client_id: %s\n", cfg.Auth.OIDC.ClientID)
		mode := "tenant_mappings"
		if cfg.Auth.OIDC.ClaimIsTenant {
			mode = "claim_is_tenant(" + cfg.Auth.OIDC.TenantClaim + ")"
		} else if cfg.Auth.OIDC.TenantClaim != "" {
			mode = "tenant_claim(" + cfg.Auth.OIDC.TenantClaim + ")"
		}
		fmt.Fprintf(&b, "auth.oidc.tenant_mapping: %s\n", mode)
	}
	// Show host settings only. A configured service may still lack a target,
	// an eligible recipient, or a caller with the required permissions.
	fmt.Fprintf(&b, "ai.enable_api: %t\n", cfg.AI.EnableAPI)
	fmt.Fprintf(&b, "ai.mcp_write_tools: %t\n", cfg.AI.MCPWriteTools)
	fmt.Fprintf(&b, "pam.enabled: %t\n", cfg.PAM.Enabled)
	fmt.Fprintf(&b, "pam.allow_empty_targets: %t\n", cfg.PAM.AllowEmptyTargets)
	fmt.Fprintf(&b, "pam.required_approvals: %d\n", cfg.PAM.RequiredApprovals)
	fmt.Fprintf(&b, "notifications.email.enabled: %t\n", cfg.Notifications.Email.Enabled)
	fmt.Fprintf(&b, "notifications.email.named_recipients: %t\n", cfg.Notifications.Email.NamedRecipients)
	fmt.Fprintf(&b, "notifications.email.certificate_owner_notices: %t\n", cfg.Notifications.Email.CertificateOwnerNotices)
	fmt.Fprintf(&b, "telemetry.enabled: %t\n", cfg.Telemetry.Enabled)
	if cfg.Telemetry.Enabled {
		fmt.Fprintf(&b, "telemetry.endpoint: %s\n", cfg.Telemetry.Endpoint)
		fmt.Fprintf(&b, "telemetry.interval: %s\n", cfg.Telemetry.Interval)
	}
	// FIPS module posture (PKIGOV-007 / EXC-CRYPTO-01): whether this build/runtime
	// routes crypto/* through the Go FIPS 140-3 Cryptographic Module. Reported via
	// the AN-3 boundary (crypto.FIPSEnabled), never crypto/fips140 directly.
	fmt.Fprintf(&b, "crypto.fips.module_active: %t\n", crypto.FIPSEnabled())
	return b.String()
}

// isTruthy reports whether an environment-variable value asks to enable a flag.
// It accepts the common affirmative spellings so TRSTCTL_FIPS=1/true/yes/on all
// require FIPS, and treats anything else (including empty) as off.
func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// redact masks credentials in a single URL or libpq keyword/value connection
// string while preserving the endpoint host for the startup summary.
func redact(conn string) string {
	if conn == "" {
		return ""
	}
	// Keyword/value DSN form: mask the value of any credential-bearing keyword.
	if redacted, ok := redactKeywordValueDSN(conn); ok {
		return redacted
	}
	u, err := url.Parse(conn)
	if err != nil {
		return "[unparseable connection string; redacted]"
	}
	// A userinfo with no password is a bare credential (NATS tokens look like
	// this), so the username itself is the secret.
	if u.User != nil {
		if _, hasPassword := u.User.Password(); !hasPassword && u.User.Username() != "" {
			u.User = url.User("xxxxx")
		}
	}
	// A libpq URL may also carry the credential as a query parameter, which
	// url.Redacted() does NOT mask (it only masks the userinfo password). Mask
	// those so no credential form survives into the startup summary.
	if u.RawQuery != "" {
		q := u.Query()
		masked := false
		for keyword := range dsnSecretKeywords {
			if q.Has(keyword) {
				q.Set(keyword, "xxxxx")
				masked = true
			}
		}
		if masked {
			u.RawQuery = q.Encode()
		}
	}
	return u.Redacted()
}

// redactNATSServerList parses each NATS endpoint separately and masks its
// complete userinfo. A malformed entry makes the whole summary value opaque.
func redactNATSServerList(conn string) string {
	if conn == "" {
		return ""
	}
	const hidden = "[unparseable connection string; redacted]"
	parts := strings.Split(conn, ",")
	masked := make([]string, 0, len(parts))
	scheme := ""
	for _, raw := range parts {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return hidden
		}
		if !hasURLScheme(entry) {
			if scheme == "" {
				return hidden
			}
			entry = scheme + "://" + entry
		}
		u, err := url.Parse(entry)
		if err != nil || u.Host == "" || u.Opaque != "" || u.Path != "" ||
			u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(u.Host, "@,") {
			return hidden
		}
		if scheme == "" {
			scheme = u.Scheme
		}
		if u.User != nil {
			u.User = url.User("xxxxx")
		}
		masked = append(masked, u.String())
	}
	return strings.Join(masked, ", ")
}

// dsnSecretKeywords are the libpq keywords whose VALUE is a credential.
var dsnSecretKeywords = map[string]bool{
	"password":    true,
	"passfile":    true,
	"sslpassword": true,
}

// hasURLScheme reports whether conn begins with a URL scheme ("scheme://"), the
// URL DSN form. Per RFC 3986 a scheme is ALPHA *( ALPHA / DIGIT / "+" / "-" /
// "." ). A keyword/value DSN never starts with a scheme (its first token is
// key=value), so this distinguishes the two forms without being fooled by a
// "://" that appears inside a keyword value.
func hasURLScheme(conn string) bool {
	if conn == "" || !isASCIILetter(conn[0]) {
		return false
	}
	for i := 0; i < len(conn); i++ {
		c := conn[i]
		if c == ':' {
			return strings.HasPrefix(conn[i:], "://")
		}
		if !isASCIILetter(c) && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return false
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// redactKeywordValueDSN masks credential values in a libpq keyword/value DSN.
// It reports false when conn is a URL (the caller handles that form).
//
// It lexes per the conninfo rules the repo's own driver implements (pgx
// pgconn): whitespace may surround '=', and a value may be single-quoted with
// backslash escapes and contain spaces. The previous strings.Fields split
// leaked exactly those legal forms (AUD-201 follow-up I1/V10):
// password='correct horse battery' kept every fragment after the first, and
// "password = secret" returned COMPLETELY unmasked — printed to stderr on
// every process start. Anything this lexer cannot parse is redacted
// CONSERVATIVELY as a whole: mask more, never emit the raw string.
func redactKeywordValueDSN(conn string) (string, bool) {
	// Route to the URL redactor only for an actual leading URL scheme
	// ("postgres://"). A keyword/value DSN may legally contain "://" INSIDE a
	// value — a Postgres password can — so a bare Contains check misrouted it to
	// url.Parse, which then parsed the whole string as a path with no userinfo
	// and echoed the credential intact (AUD-201 follow-up, kv-DSN "://" leak).
	if hasURLScheme(conn) {
		return "", false
	}
	const unparseable = "[unparseable connection string; redacted]"
	isSpace := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
	s, i, n := conn, 0, len(conn)
	skipSpace := func() {
		for i < n && isSpace(s[i]) {
			i++
		}
	}
	var out []string
	for {
		skipSpace()
		if i >= n {
			break
		}
		keyStart := i
		for i < n && s[i] != '=' && !isSpace(s[i]) {
			i++
		}
		key := s[keyStart:i]
		skipSpace()
		if key == "" || i >= n || s[i] != '=' {
			return unparseable, true
		}
		i++ // '='
		skipSpace()
		var value string
		if i < n && s[i] == '\'' {
			valStart := i
			i++
			closed := false
			for i < n {
				switch s[i] {
				case '\\':
					i += 2
				case '\'':
					i++
					closed = true
				default:
					i++
				}
				if closed {
					break
				}
			}
			if !closed || i > n {
				return unparseable, true
			}
			value = s[valStart:i]
		} else {
			valStart := i
			for i < n && !isSpace(s[i]) {
				i++
			}
			value = s[valStart:i]
		}
		if dsnSecretKeywords[strings.ToLower(key)] {
			out = append(out, key+"=xxxxx")
		} else {
			out = append(out, key+"="+value)
		}
	}
	if len(out) == 0 {
		return "", false
	}
	return strings.Join(out, " "), true
}

// tightenBackupMode lowers an existing backup artifact's mode to at most mode, so an
// older, looser file or directory is tightened too (C0466). Best effort: a missing path
// is skipped and the backup itself already reported any real failure.
func tightenBackupMode(path string, mode os.FileMode) {
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&^mode != 0 { // #nosec G703 -- the operator's own backup path from the command line (CWE-22)
		_ = os.Chmod(path, info.Mode().Perm()&mode) // #nosec G703 -- only takes rights away from the operator's own backup path (CWE-22)
	}
}

// waitForFile returns once path exists, or fails when the wait runs out or ctx ends.
func waitForFile(ctx context.Context, path string, wait time.Duration) error {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("%s did not appear within %s", path, wait)
		case <-tick.C:
		}
	}
}

// fullRestoreNextSteps is what a finished restore says last: to which moment
// the deployment went back, what that undid, and what to do next.
func fullRestoreNextSteps(cutAt time.Time) string {
	return fmt.Sprintf("Restored to %s. Whatever was revoked, removed or changed after that time is undone: a revoked certificate is active again, and a person or token that you removed can sign in again.\n"+
		"Next:\n"+
		"  1. Start one replica and wait until it is ready, then start the others.\n"+
		"  2. Check, in this order: revocations (trstctl-cli revocation compare --crl <the last CRL you still hold>), people and tokens, certificates issued after that time, settings.\n"+
		"     The checklist is in docs/disaster-recovery.md, section \"After a restore\".\n",
		cutAt.UTC().Format(time.RFC3339))
}
