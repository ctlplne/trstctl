// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/lifecycle"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/cloudauth"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/trust"
	"trstctl.com/trstctl/internal/crypto/weakkey"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/leader"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/logging"
	"trstctl.com/trstctl/internal/memlimit"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/notify"
	notifyemail "trstctl.com/trstctl/internal/notify/email"
	"trstctl.com/trstctl/internal/notify/siem"
	"trstctl.com/trstctl/internal/notify/slack"
	"trstctl.com/trstctl/internal/notify/sms"
	"trstctl.com/trstctl/internal/notify/teams"
	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/observ/otlp"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/spiffe"
	"trstctl.com/trstctl/internal/ratelimit"
	"trstctl.com/trstctl/internal/secrets"
	"trstctl.com/trstctl/internal/secretscan/validity"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/stacksettings"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/telemetry"
	"trstctl.com/trstctl/internal/tenantseal"
)

// EditionAttach is the single edition attach seam. The default cmd/trstctl build
// passes the tagged attachEE implementation; the trstctl_core build passes the
// no-op twin. S-E0 uses it only to prove the seam exists. Later edition cards
// may mutate Deps here before Build wires the API and background workers.
type EditionAttach func(context.Context, *config.Config, *slog.Logger, *license.Manager, *Deps) error

// LocalAgent runs the explicitly requested demo companion after its server binds.
// Its local token issuer uses this installation's running event log and store.
type LocalAgent func(context.Context, string, func(context.Context) ([]byte, error)) error

// WithLocalAgent attaches a companion to the normal server startup sequence.
func WithLocalAgent(agent LocalAgent) EditionAttach {
	return func(_ context.Context, _ *config.Config, _ *slog.Logger, _ *license.Manager, deps *Deps) error {
		deps.localAgent = agent
		return nil
	}
}

// Run opens the datastore and event log, supervises the signer as a child
// process (AN-4), assembles the control plane, and serves until ctx is
// canceled — then shuts down in order (stop accepting → drain the outbox →
// close the event log and datastore). It is the production composition the
// trstctl binary calls.
func Run(ctx context.Context, cfg *config.Config, attachers ...EditionAttach) error {
	return RunWithExtraMigrations(ctx, cfg, nil, attachers...)
}

// RunWithExtraMigrations is the production composition with optional extension
// migration sources registered before the store migrates. It is feature-neutral:
// the core-only binary passes none, while a tagged edition binary may pass its
// own fs.FS migration bundles without importing edition code into core.
func RunWithExtraMigrations(ctx context.Context, cfg *config.Config, extraMigrations []fs.FS, attachers ...EditionAttach) error {
	logger, err := logging.New(logging.Options{Level: cfg.Log.Level, Format: cfg.Log.Format, Service: "trstctl"}, os.Stderr)
	if err != nil {
		return fmt.Errorf("build logger: %w", err)
	}
	// Library code that reports through slog.Default (the outbox's delivery
	// failure log, for one) lands in the same structured stream at the configured
	// level instead of the text handler at INFO.
	slog.SetDefault(logger)
	for name, meant := range config.MisspelledProcessEnv() {
		logger.Warn("no trstctl program reads this variable, so it has no effect", slog.String("name", name), slog.String("did_you_mean", meant))
	}
	for _, unknown := range cfg.UnknownSettings {
		logger.Warn("this name in the settings file is not a setting of this release and has no effect", slog.String("name", unknown.Name), slog.String("did_you_mean", unknown.Meant))
	}
	for _, notice := range cfg.RevocationNotices() {
		logger.Warn(notice)
	}
	// An installation that already runs on its own database and event log is
	// meant for real use: say in one place what is still an evaluation setting.
	if found := cfg.EvaluationSettings(); len(found) > 0 && cfg.Postgres.Mode == config.PostgresExternal && cfg.NATS.Mode == config.NATSExternal {
		logger.Warn("this installation still has evaluation settings; see "+config.ProductionGuide, slog.Any("settings", found))
	}
	if threshold := memlimit.Apply(); threshold > 0 {
		logger.Info("the heap stays inside this container's memory limit", slog.Int64("bytes", threshold))
	}
	// Every certifying path runs the structural weak-key checks; build their
	// one-time tables now, off the request path, so the first issuance after a
	// start is not seconds slower than the rest.
	go crypto.WarmWeakKeyChecks()
	egressGuard, err := egressGuardFromConfig(cfg.AirGap)
	if err != nil {
		return err
	}
	// C0426: in air-gap mode the guard is also the process egress policy, so
	// an outbound client or dial that was never handed the guard is refused
	// the same public destinations.
	if egressGuard.Enabled() {
		netsec.SetProcessEgressPolicy(egressGuard)
		defer netsec.SetProcessEgressPolicy(nil)
	}
	if err := installWeakKeyBlocklists(cfg.Trust, logger); err != nil {
		return err
	}
	if err := installOperatorDistrust(cfg.Trust, logger); err != nil {
		return err
	}

	if err := cfg.ApplyRehearsalCopy(); err != nil {
		return err
	}
	if cfg.RehearsalCopy.Enabled {
		// The PostgreSQL that the copy runs is no outside system of the installation. A new
		// release may not have it yet, so it is fetched before the way out closes.
		if cfg.Postgres.Mode == config.PostgresBundled {
			if err := fetchBundledPostgres(); err != nil {
				return err
			}
		}
		netsec.SetProcessEgressPolicy(rehearsalEgress{})
		defer netsec.SetProcessEgressPolicy(nil)
		logger.Warn("this is a rehearsal copy: it serves the console only where it says below, takes no agents or protocol clients, "+
			"starts no schedules, sends nothing and refuses changes", slog.String("addr", cfg.Server.Addr))
	}
	if err := checkStartupDestinations(cfg); err != nil {
		return err
	}
	if err := CheckAuthorizationSecretOutOfReach(cfg); err != nil {
		return err
	}
	if err := CheckMetricsTokenFile(cfg.Server); err != nil {
		return err
	}
	st, stopPG, err := openMigratedStore(ctx, cfg, logger, extraMigrations)
	if err != nil {
		return err
	}
	defer func() {
		if stopPG != nil {
			if err := stopPG(); err != nil {
				logger.Error("bundled PostgreSQL did not stop cleanly", slog.Any("error", err))
			}
		}
	}()
	for _, notice := range startupAlertNotices(ctx, cfg, st.AnyNotificationChannelEnabled, logger) {
		logger.Warn(notice)
	}
	// Only a start that got this far writes files and uses up what a restore left to say.
	stacksettings.Record(cfg, func(msg string) { logger.Warn(msg) }, func(msg string, err error) {
		logger.Warn(msg, slog.String("error", err.Error()))
	})
	// The license is bound to this installation's ID, which lives in the
	// database, so it loads only now (C0432).
	lic, stopLicenseClock, err := loadInstallationLicense(ctx, cfg, st, license.TrustedKeys(), logger)
	if err != nil {
		st.Close()
		return fmt.Errorf("license: %w", err)
	}
	defer stopLicenseClock()
	logger.Info("editions initialized",
		slog.String("tier", string(lic.Tier())),
		slog.String("state", string(lic.State())),
		slog.String("install_id", cfg.License.InstallID))
	// The lifetime restore admission holds a connection from this store until
	// WithRestoreActivityAfterDrain returns. Closing the pool inside its callback
	// would wait for that connection while preventing the callback from returning.
	defer st.Close()
	return st.WithRestoreActivityAfterDrain(ctx, store.RestoreControlTenantID, uuid.NewString(),
		"build", "server-lifetime", func(admitted context.Context) error {
			ctx := admitted

			runSecrets, err := loadRunSecrets(cfg)
			if err != nil {
				return err
			}
			defer runSecrets.Close()
			archiveStore, err := openArchiveObjectStore(cfg)
			if err != nil {
				return err
			}
			defer archiveStore.Destroy()

			runSigner, auditKey, err := openAuditSigningRuntime(ctx, cfg)
			if err != nil {
				return err
			}
			defer runSigner.Close()
			custodyCore, err := newRunTenantCustodyCore(cfg, st, runSecrets.kek, runSigner.signer)
			if err != nil {
				return err
			}
			log, protection, err := openConfiguredEventSourceWithCustody(ctx, cfg, st, auditKey, true, nil, custodyCore)
			if err != nil {
				return fmt.Errorf("open event log: %w", err)
			}
			defer func() { _ = protection.Close() }()
			serverOwnsLog := false
			defer func() {
				if !serverOwnsLog {
					_ = log.Close()
				}
			}()

			deps, err := buildRunDepsWithCustody(ctx, cfg, st, log, runSigner, runSecrets, logger, egressGuard, custodyCore, auditKey)
			if err != nil {
				return err
			}
			deps.eventProtection = protection
			if cfg.RehearsalCopy.Enabled {
				deps.RehearsalCopy, deps.localAgent = true, nil
			}
			// Starting the service may create its internal HTTPS identity. Simply
			// building dependencies must never create a private key in the cwd.
			if setup := deps.FirstRun; setup != nil && setup.Eligible && setup.TLSEnabled {
				setup.Fingerprint, _ = ServerCertFingerprint(cfg.Server.TLS)
			}
			if archiveStore != nil {
				deps.ArchiveObjectStore = archiveStore
			}
			notificationOwner := ensureNotificationChannelOwnership(&deps)
			// Until Build transfers the channels to its Dispatcher, Run owns their
			// credential buffers. This catches edition-attach and any other pre-Build
			// failure. After transfer this is intentionally a no-op.
			defer notificationOwner.closeUntransferred()
			deps.License = lic
			if err := applyEditionAttachers(ctx, cfg, logger, lic, &deps, attachers...); err != nil {
				return err
			}
			if cfg.Signer.TrustOperatorCommand != "" {
				if err := awaitExternalSignerTrust(ctx, cfg, deps, logger); err != nil {
					return fmt.Errorf("external signer trust: %w", err)
				}
			}
			srv, err := Build(ctx, deps)
			if err != nil {
				return err
			}
			serverOwnsLog = true
			if err := recordAutoProvisionedTrust(ctx, st, log, cfg.Signer.KeyStoreDir); err != nil {
				_ = srv.shutdownForRun(ctx)
				return err
			}
			logger.Info("control plane assembled",
				slog.String("addr", cfg.Server.Addr), slog.String("tls_mode", cfg.Server.TLS.Mode))
			warnOfRestore(ctx, st, log, logger)

			if err := configureSnapshotCadence(srv, cfg); err != nil {
				_ = srv.shutdownForRun(ctx)
				return err
			}
			stopBackground, runtimeFailure, err := startBackgroundRuntime(ctx, cfg, srv, st, logger)
			if err != nil {
				_ = srv.shutdownForRun(ctx)
				return err
			}
			stopHost, err := srv.startHostAdmin(ctx, cfg)
			if err != nil {
				stopBackground()
				_ = srv.shutdownForRun(ctx)
				return fmt.Errorf("start host administration: %w", err)
			}
			stopWorkers := func() {
				stopHost()
				stopBackground()
			}
			return serveRuntime(ctx, cfg, srv, logger, stopWorkers, runtimeFailure, deps.localAgent)
		})
}

// openArchiveObjectStore opens the object store when the deployment archives
// audit segments and report artifacts there (audit.archive_object_store). It
// makes no network call; trstctl doctor proves the store. Run destroys the
// store's locked credentials when it returns.
func openArchiveObjectStore(cfg *config.Config) (*objectstore.S3, error) {
	if !cfg.Audit.ArchiveObjectStore {
		return nil, nil
	}
	store, err := objectstore.FromConfig(cfg.ObjectStore)
	if err != nil {
		return nil, fmt.Errorf("object store: %w", err)
	}
	return store, nil
}

// licenseClockInterval is how often the installation records the time it has
// seen, the floor the license clock never reads below.
const licenseClockInterval = 10 * time.Minute

// loadInstallationLicense resolves this installation's ID (minting it at the
// first start), loads the configured license against it and keeps the recorded
// clock floor moving. The returned stop ends the one background ticker.
func loadInstallationLicense(ctx context.Context, cfg *config.Config, st *store.Store, trustedPubPEMs [][]byte, logger *slog.Logger) (*license.Manager, func(), error) {
	candidate := license.BuiltinInstallID()
	if candidate == "" {
		minted, err := license.NewInstallID()
		if err != nil {
			return nil, nil, err
		}
		candidate = minted
	}
	identity, err := st.EnsureInstallationIdentity(ctx, candidate, time.Now())
	if err != nil {
		return nil, nil, err
	}
	floor, err := st.AdvanceInstallationClockFloor(ctx, time.Now())
	if err != nil {
		return nil, nil, err
	}
	cfg.License.InstallID, cfg.License.ClockFloor = identity.InstallID, floor
	lic, err := loadConfiguredLicense(cfg, trustedPubPEMs)
	if err != nil {
		return nil, nil, err
	}
	lic.SetClockFloor(floor)
	tickCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(licenseClockInterval)
		defer ticker.Stop()
		for {
			select {
			case <-tickCtx.Done():
				return
			case now := <-ticker.C:
				next, err := st.AdvanceInstallationClockFloor(tickCtx, now)
				if err != nil {
					if tickCtx.Err() == nil {
						logger.Warn("license clock floor not recorded", slog.Any("error", err))
					}
					continue
				}
				lic.SetClockFloor(next)
			}
		}
	}()
	return lic, func() { cancel(); <-done }, nil
}

// loadConfiguredLicense loads the configured license for the installation ID
// startup resolved into cfg.License.InstallID.
func loadConfiguredLicense(cfg *config.Config, trustedPubPEMs [][]byte) (*license.Manager, error) {
	lic, err := license.LoadForDeployment(cfg.License.File, trustedPubPEMs, license.DeploymentIdentity{
		ID:          cfg.License.InstallID,
		Environment: license.Environment(cfg.License.Environment),
	})
	if err != nil {
		return nil, err
	}
	return lic.WithInstallID(cfg.License.InstallID), nil
}

// RunLicenseInstallID prints nothing itself: it returns this installation's
// ID, minting it when the database has none, for `trstctl license install-id`.
func RunLicenseInstallID(ctx context.Context, cfg *config.Config) (string, error) {
	if cfg.Postgres.Mode == config.PostgresBundled {
		running, err := runningBundledPostgres(cfg.Postgres)
		if err != nil {
			return "", err
		}
		if running != "" {
			st, err := store.Open(ctx, running)
			if err != nil {
				return "", fmt.Errorf("open store: %w", err)
			}
			defer st.Close()
			return ensureInstallID(ctx, st)
		}
	}
	logger := slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelError}))
	st, stopPG, err := openMigratedStore(ctx, cfg, logger, nil)
	if err != nil {
		return "", err
	}
	defer func() {
		st.Close()
		if stopPG != nil {
			_ = stopPG()
		}
	}()
	return ensureInstallID(ctx, st)
}

func ensureInstallID(ctx context.Context, st *store.Store) (string, error) {
	candidate := license.BuiltinInstallID()
	if candidate == "" {
		var err error
		if candidate, err = license.NewInstallID(); err != nil {
			return "", err
		}
	}
	identity, err := st.EnsureInstallationIdentity(ctx, candidate, time.Now())
	if err != nil {
		return "", err
	}
	return identity.InstallID, nil
}

func applyEditionAttachers(ctx context.Context, cfg *config.Config, logger *slog.Logger, lic *license.Manager, deps *Deps, attachers ...EditionAttach) (err error) {
	owner := ensureNotificationChannelOwnership(deps)
	defer func() {
		if err != nil {
			// Adopt channels appended by an attacher before it failed, then close
			// both the original and newly attached credentials through one token.
			ensureNotificationChannelOwnership(deps).closeUntransferred()
		}
	}()
	for _, attach := range attachers {
		if attach == nil {
			continue
		}
		if err := attach(ctx, cfg, logger, lic, deps); err != nil {
			return err
		}
		deps.NotificationChannels = owner.adopt(deps.NotificationChannels)
	}
	return nil
}

func openMigratedStore(ctx context.Context, cfg *config.Config, logger *slog.Logger, extraMigrations []fs.FS, opts ...store.OpenOption) (*store.Store, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	stmtTimeout, err := cfg.Postgres.StatementTimeoutDuration()
	if err != nil {
		return nil, nil, fmt.Errorf("postgres statement timeout: %w", err)
	}
	acquireTimeout, err := cfg.Postgres.AcquireTimeoutDuration()
	if err != nil {
		return nil, nil, fmt.Errorf("postgres acquire timeout: %w", err)
	}
	dsn, stopPG, err := openDatastore(cfg, logger)
	if err != nil {
		return nil, nil, err
	}
	reqConns, probeConns, reservedConns, bookkeepingConns, lockConns, restoreConns, _ := cfg.Postgres.ConnectionBudget()
	st, err := store.Open(ctx, dsn, append([]store.OpenOption{store.WithStatementTimeout(stmtTimeout), store.WithAcquireTimeout(acquireTimeout),
		store.WithRewrapFleetCutover(store.RewrapFleetCutover{OldLoginRole: cfg.Postgres.RewrapOldLoginRole,
			NewLoginRole: cfg.Postgres.RewrapNewLoginRole, MaintenanceAttestation: cfg.Postgres.RewrapMaintenanceAttestation}),
		store.WithPoolSizes(store.PoolSizes{Request: int32(reqConns), Probe: int32(probeConns), Reserved: int32(reservedConns), Bookkeeping: int32(bookkeepingConns), Lock: int32(lockConns), Restore: int32(restoreConns)})}, opts...)...) // #nosec G115 -- bounded small ints from config (CWE-190)
	if err != nil {
		if stopPG != nil {
			_ = stopPG()
		}
		return nil, nil, fmt.Errorf("open store: %w", err)
	}
	registerExtraMigrations(st, extraMigrations)
	st.SetTenantApprovalPinnedProbe(tenantApprovalPinnedProbe(cfg.Signer.TenantApproversDir))
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		st.Close()
		if stopPG != nil {
			_ = stopPG()
		}
		return nil, nil, fmt.Errorf("bootstrap restore admission: %w", err)
	}
	err = st.WithRestoreActivity(ctx, store.RestoreControlTenantID, uuid.NewString(),
		"build", "startup-migrations", func(admitted context.Context) error {
			pending, err := st.PendingMigrations(admitted)
			if err != nil {
				return fmt.Errorf("inspect migrations: %w", err)
			}
			if len(pending) > 0 {
				if !cfg.Migrate.Auto {
					return fmt.Errorf("%d pending database migration(s) and automatic migration is disabled (TRSTCTL_MIGRATE_AUTO=false): check them with 'trstctl --upgrade-preflight', take a backup (trstctl --full-backup-dir), then apply them with 'trstctl --migrate'; pending: %v", len(pending), pending)
				}
				attrs := []any{"count", len(pending)}
				if plan, err := st.UpgradePlan(admitted); err == nil {
					attrs = startupUpgradeAttrs(plan, upgradeRecoveryMode(cfg))
				}
				logger.Info("applying pending database migrations", attrs...)
			}
			applied := 0
			lastUpdate := time.Now()
			if err := st.MigrateWithProgress(admitted, func(version int64) {
				applied++
				if time.Since(lastUpdate) >= 5*time.Second {
					logger.Info("database migration in progress", "applied", applied, "pending_at_start", len(pending), "last_committed_version", version)
					lastUpdate = time.Now()
				}
			}); err != nil {
				return fmt.Errorf("migrate: %w; %s", err, failedUpgradeHint)
			}
			if len(pending) > 0 {
				notices, err := pkiEngineNotices(admitted, st, time.Now())
				if err != nil {
					logger.Warn("could not read the PKI engine's recent use", "error", err.Error())
				}
				for _, notice := range notices {
					logger.Warn("PKI engine clients after this upgrade", "code", notice.Code, "detail", notice.Detail)
				}
			}
			if len(pending) > 0 || applied > 0 {
				// The count covers the files of every feature, so it is not the version.
				attrs := []any{"applied", applied}
				if plan, err := st.UpgradePlan(admitted); err == nil {
					attrs = append(attrs, "schema_version", plan.SchemaVersion)
				}
				logger.Info("database schema ready", attrs...)
			}
			return nil
		})
	if err != nil {
		st.Close()
		if stopPG != nil {
			_ = stopPG()
		}
		return nil, nil, err
	}
	return st, stopPG, nil
}

func registerExtraMigrations(st *store.Store, sources []fs.FS) {
	for _, src := range sources {
		if src != nil {
			st.WithExtraMigrations(src)
		}
	}
}

type runSecrets struct {
	kek        sealKeyWrapper
	authSecret []byte
	destroy    func()
}

func (s runSecrets) Close() {
	if s.destroy != nil {
		s.destroy()
	}
}

func loadRunSecrets(cfg *config.Config) (runSecrets, error) {
	kek, err := secrets.LoadOrCreateKEK(cfg.Secrets.KEKFile)
	if err != nil {
		return runSecrets{}, fmt.Errorf("provision credential KEK: %w", err)
	}
	out := runSecrets{kek: kek, destroy: kek.Destroy}
	if cfg.Secrets.EnableAPI && cfg.Secrets.AuthSecretFile != "" {
		out.authSecret, err = secrets.LoadOrCreateAuthSecret(cfg.Secrets.AuthSecretFile)
		if err != nil {
			out.Close()
			return runSecrets{}, fmt.Errorf("provision machine-login secret: %w", err)
		}
	}
	return out, nil
}

type runSigner struct {
	signer        SignerProvider
	tokenProvider signing.SignTokenProvider
	// tenantApproval reaches each tenant's own sign approver (zero-trust
	// operator mode); nil when no command is configured.
	tenantApproval signing.TenantApprovalProvider
	topology       string
	close          func()
}

func (r runSigner) Close() {
	if r.close != nil {
		r.close()
	}
	if destroyer, ok := r.tokenProvider.(interface{ Destroy() }); ok {
		destroyer.Destroy()
	}
}

// liveSignerProbe bounds the check for a signer already serving a socket.
const liveSignerProbe = 2 * time.Second

// liveSignerOnSocket reports whether a signer is already answering on the
// configured child-signer socket: the running control plane's own child. A
// socket file nobody listens on (left by a dead child) is not live.
func liveSignerOnSocket(ctx context.Context, socket string) bool {
	if socket == "" {
		return false
	}
	if info, err := os.Lstat(socket); err != nil || info.Mode()&os.ModeSocket == 0 {
		return false
	}
	client, err := signing.DialReady(ctx, socket, liveSignerProbe)
	if err != nil {
		return false
	}
	_ = client.Close()
	return true
}

// openRunSigner starts or connects to the isolated signer.
//
// attachLive is for the admin commands (token create, backup, restore), which
// an operator runs beside a live control plane. Starting a child signer
// replaces whatever is at signer.socket: with attachLive false such a command
// would unlink the running control plane's signer socket, bind its own, and
// take it away again on exit, leaving the control plane unable to reach its
// signer on the next connection. With attachLive true the command uses the
// signer that is already serving (same key store, same account) and starts a
// child only when none answers. The control plane itself passes false: it
// owns the socket, and a signer left behind by a crashed predecessor must not
// stop it from starting.
func openRunSigner(ctx context.Context, cfg *config.Config, attachLive bool) (runSigner, error) {
	out := runSigner{}
	var signerErr error
	switch cfg.Signer.Mode {
	case config.SignerExternal:
		out.topology = "external"
		out.signer, out.close, signerErr = connectExternalSigner(ctx, cfg.Signer)
	default:
		if attachLive && liveSignerOnSocket(ctx, cfg.Signer.Socket) {
			out.topology = "attached"
			out.signer, out.close, signerErr = connectExternalSigner(ctx, cfg.Signer)
			break
		}
		out.topology = "child"
		out.signer, out.close, signerErr = startChildSigner(ctx, cfg)
	}
	if signerErr != nil {
		out.Close()
		return runSigner{}, signerErr
	}
	tokenProvider, err := buildSignTokenProvider(cfg)
	if err != nil {
		out.Close()
		return runSigner{}, err
	}
	out.tokenProvider = tokenProvider
	if cfg.Signer.TenantApprovalCommand != "" {
		out.tenantApproval = newTenantApprovalCommand(cfg.Signer.TenantApprovalCommand)
	}
	return out, nil
}

// openAuditSigningRuntime starts or connects to the isolated signer and binds
// the stable, purpose-constrained audit-export handle. In external-signer mode a
// legacy PEM visible only to the control-plane host is a hard error: silently
// generating a different remote key would make historical evidence unverifiable.
// Operators must expose that file to trstctl-signer and use its
// --legacy-audit-key migration flag (AUD-63 / AN-4).
func openAuditSigningRuntime(ctx context.Context, cfg *config.Config) (runSigner, *jose.SigningKey, error) {
	return openAuditSigningRuntimeFor(ctx, cfg, false)
}

// openAdminAuditSigningRuntime is openAuditSigningRuntime for an admin command:
// it uses the running control plane's signer when one is serving (see
// openRunSigner).
func openAdminAuditSigningRuntime(ctx context.Context, cfg *config.Config) (runSigner, *jose.SigningKey, error) {
	return openAuditSigningRuntimeFor(ctx, cfg, true)
}

// errSignerCustodyUnavailable marks a signer that did not start or would not
// open its key store. It adds no words to the error.
var errSignerCustodyUnavailable = silentMark{}

type silentMark struct{}

func (silentMark) Error() string { return "" }

func openAuditSigningRuntimeFor(ctx context.Context, cfg *config.Config, attachLive bool) (runSigner, *jose.SigningKey, error) {
	if cfg.Signer.Mode == config.SignerExternal && cfg.Audit.SigningKeyFile != "" {
		if _, err := os.Lstat(cfg.Audit.SigningKeyFile); err == nil {
			return runSigner{}, nil, fmt.Errorf(
				"audit signing key: legacy PEM exists at %s; configure the external trstctl-signer with --legacy-audit-key and remove the control-plane copy before startup",
				cfg.Audit.SigningKeyFile,
			)
		} else if !errors.Is(err, os.ErrNotExist) {
			return runSigner{}, nil, fmt.Errorf("audit signing key: inspect legacy PEM path: %w", err)
		}
	}
	runtime, err := openRunSigner(ctx, cfg, attachLive)
	if err != nil {
		return runSigner{}, nil, fmt.Errorf("%w%w", errSignerCustodyUnavailable, err)
	}
	key, err := loadRunAuditSigningKey(ctx, runtime.signer, nil)
	if err != nil {
		runtime.Close()
		return runSigner{}, nil, fmt.Errorf("%w%w", errSignerCustodyUnavailable, err)
	}
	return runtime, key, nil
}

func buildSignTokenProvider(cfg *config.Config) (signing.SignTokenProvider, error) {
	if cfg.Signer.Authority.Configured() {
		return newApprovalAuthorityClient(cfg.Signer.Authority)
	}
	if cfg.Signer.AuthTokenCommand != "" {
		return newSignTokenCommand(cfg.Signer.AuthTokenCommand), nil
	}
	if cfg.Signer.AllowCoResidentAuthorizer {
		authz, err := signing.LoadOrCreateAuthorizer(cfg.Signer.AuthSecretFile)
		if err != nil {
			return nil, fmt.Errorf("eval signer content authorizer: %w", err)
		}
		return authz, nil
	}
	return nil, nil
}

func connectExternalSigner(ctx context.Context, cfg config.Signer) (SignerProvider, func(), error) {
	if err := applySignerCallTimeout(cfg); err != nil {
		return nil, nil, err
	}
	c, err := dialExternalSigner(ctx, cfg, 0)
	if err != nil {
		if cfg.MTLSEnabled() {
			return nil, nil, fmt.Errorf("connect external signer over mTLS at %s: %w", cfg.MTLSAddress, err)
		}
		return nil, nil, fmt.Errorf("connect external signer at %s: %w", cfg.Socket, err)
	}
	return signing.StaticProvider{C: c}, func() { _ = c.Close() }, nil
}

// dialExternalSigner waits up to wait for the external signer to report ready;
// zero waits as long as a starting control plane does.
func dialExternalSigner(ctx context.Context, cfg config.Signer, wait time.Duration) (*signing.Client, error) {
	if cfg.MTLSEnabled() {
		if wait == 0 {
			wait = 10 * time.Second
		}
		return signing.DialReadyMTLS(ctx, cfg.MTLSAddress, mtls.SignerPeerConfig{
			CertFile: cfg.MTLSCertFile, KeyFile: cfg.MTLSKeyFile,
			PeerCAFile: cfg.MTLSPeerCAFile, PeerPinHex: cfg.MTLSPeerPin,
		}, cfg.MTLSServerName, wait)
	}
	if wait == 0 {
		wait = 30 * time.Second
	}
	return signing.DialReady(ctx, cfg.Socket, wait)
}

// applySignerCallTimeout binds the validated per-call signer deadline before
// any signer RPC can hang an issuance (OPS-TIMEOUTS-001).
func applySignerCallTimeout(cfg config.Signer) error {
	if cfg.CallTimeout == "" {
		return nil
	}
	d, err := time.ParseDuration(cfg.CallTimeout)
	if err != nil {
		return fmt.Errorf("signer call timeout: %w", err)
	}
	if err := signing.SetSignerCallTimeout(d); err != nil {
		return fmt.Errorf("signer call timeout: %w", err)
	}
	return nil
}

func startChildSigner(ctx context.Context, cfg *config.Config) (SignerProvider, func(), error) {
	if err := applySignerCallTimeout(cfg.Signer); err != nil {
		return nil, nil, err
	}
	signerBin, err := siblingBinary("trstctl-signer")
	if err != nil {
		return nil, nil, err
	}
	socket, socketCleanup, err := childSignerSocket(cfg.Signer.Socket)
	if err != nil {
		return nil, nil, err
	}
	args := []string{
		"--keystore", cfg.Signer.KeyStoreDir,
		"--kek", cfg.Secrets.KEKFile,
		"--auth-secret", cfg.Signer.AuthSecretFile,
		"--legacy-audit-key", cfg.Audit.SigningKeyFile,
	}
	if cfg.Signer.TenantApproversDir != "" {
		args = append(args, "--tenant-approvers", cfg.Signer.TenantApproversDir)
	}
	managedKeysCleanup := func() {}
	if cfg.ManagedKeys.Enabled {
		managedKeysConfig, cleanup, err := prepareManagedKeySignerConfig(cfg.ManagedKeys)
		if err != nil {
			socketCleanup()
			return nil, nil, fmt.Errorf("prepare signer managed-key config: %w", err)
		}
		managedKeysCleanup = cleanup
		args = append(args, "--managed-keys-config", managedKeysConfig)
	}
	if cfg.Signer.TenantKEKConfig != "" {
		args = append(args, "--tenant-kek-config", cfg.Signer.TenantKEKConfig)
	}
	args = appendSignerLicenseArgs(args, cfg.License)
	if cfg.Signer.AllowInsecureDevNonLinux {
		args = append(args, "--allow-insecure-dev-nonlinux")
	}
	started := reportSlowStart(slog.Default(), 15*time.Second, "the signing process", 2*time.Minute)
	sup, err := signing.Supervise(ctx, signerBin, socket, args...)
	started()
	if err != nil {
		managedKeysCleanup()
		socketCleanup()
		return nil, nil, fmt.Errorf("start signer: %w", err)
	}
	return sup, func() {
		sup.Close()
		managedKeysCleanup()
		socketCleanup()
	}, nil
}

// childSignerSocket returns the socket the supervised signer listens on. An operator's
// signer.socket is used as given. With none, the socket goes in a private directory this
// process creates (0700, random name, owned by the control plane's account), never
// directly in the shared temp directory: the signer tightens its socket's parent to
// 0700, which as root would lock every other account out of /tmp, and a local user could
// squat a fixed name there and answer the readiness check in the signer's place (C0121).
func childSignerSocket(configured string) (string, func(), error) {
	if configured != "" {
		return configured, func() {}, nil
	}
	dir, err := privateSocketDirectory("trstctl-sg-", "signer.sock")
	if err != nil {
		return "", nil, fmt.Errorf("create private signer socket directory: %w", err)
	}
	return filepath.Join(dir, "signer.sock"), func() { _ = os.RemoveAll(dir) }, nil
}

func appendSignerLicenseArgs(args []string, lic config.License) []string {
	if lic.File == "" {
		return args
	}
	args = append(args, "--license", lic.File)
	if lic.InstallID != "" {
		args = append(args, "--license-install-id", lic.InstallID)
	}
	if lic.Environment != "" {
		args = append(args, "--license-environment", lic.Environment)
	}
	if !lic.ClockFloor.IsZero() {
		args = append(args, "--license-clock-floor", lic.ClockFloor.UTC().Format(time.RFC3339))
	}
	return args
}

// runRestoreDrill resolves the J2 restore drill from configuration: the closure
// that performs one, and how often the scheduler should.
//
// A named stage so the drill's settings and the rule for a bad one read in one
// place.
//
// An unparseable interval fails startup rather than falling back to the default.
// Silently defaulting would give an operator who typed "24hours" a daily drill
// they never asked to confirm, and give one who typed it meaning to DISABLE the
// drill a drill that runs anyway.
func runRestoreDrill(cfg *config.Config, extraMigrations []fs.FS) (func(context.Context) (backup.DrillAttestation, error), time.Duration, time.Duration, time.Duration, error) {
	interval, err := cfg.Backup.DrillIntervalDuration()
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("backup drill_interval: %w", err)
	}
	rpo, rto, err := cfg.Backup.DrillObjectiveDurations()
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("backup recovery objectives: %w", err)
	}
	return restoreDrillRunner(cfg, extraMigrations), interval, rpo, rto, nil
}

// runLeafPluginAndModelConfig resolves the four independent configuration
// blocks that have nothing to do with each other except that each one fails
// startup on its own terms: leaf validity, the plugin host, the AI model, and
// the secrets machine-auth methods.
//
// Grouped as one named stage. They are unrelated, and that is worth saying
// rather than implying a cohesion that does not exist — what they share is only
// that each must be resolved before Deps is assembled and each returns a wrapped
// error naming its own config section.
func runLeafPluginAndModelConfig(cfg *config.Config, egressGuard *egress.Guard) (
	time.Duration, PluginConfig, *aimodel.Adapter, api.AIModelStatus, func(string) []authmethod.Method, error,
) {
	leafValidity, err := cfg.Lifecycle.LeafValidityDuration()
	if err != nil {
		return 0, PluginConfig{}, nil, api.AIModelStatus{}, nil, fmt.Errorf("lifecycle leaf validity: %w", err)
	}
	pluginCfg, err := buildPluginConfig(cfg.Plugins)
	if err != nil {
		return 0, PluginConfig{}, nil, api.AIModelStatus{}, nil, fmt.Errorf("plugins: %w", err)
	}
	aiModel, aiModelStatus, err := aiModelFromConfig(cfg.AI.Model, egressGuard)
	if err != nil {
		return 0, PluginConfig{}, nil, api.AIModelStatus{}, nil, fmt.Errorf("ai model: %w", err)
	}
	machineAuthMethods, err := machineAuthMethodsFromConfig(cfg.Secrets.MachineAuth)
	if err != nil {
		return 0, PluginConfig{}, nil, api.AIModelStatus{}, nil, fmt.Errorf("secrets machine auth: %w", err)
	}
	return leafValidity, pluginCfg, aiModel, aiModelStatus, machineAuthMethods, nil
}

// runMaintenanceWindows parses the operator's renewal freezes during startup.
// A malformed window must stop the process rather than being ignored later by
// a sweep that the operator believed was protected.
func runMaintenanceWindows(cfg *config.Config) (lifecycle.WindowSet, error) {
	windows, err := parseMaintenanceWindows(cfg.Lifecycle.MaintenanceWindows)
	if err != nil {
		return lifecycle.WindowSet{}, err
	}
	return windows, nil
}

func runBreakglassConfig(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	log *events.Log,
	signer runSigner,
) ([]byte, []byte, *signing.OfflineBreakglassKit, *configuredBreakglassRuntime, error) {
	caCertDER, publicKeyDER, err := breakglassVerifierMaterialFromConfig(cfg.Breakglass)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("break-glass verifier material: %w", err)
	}
	var offlineKit *signing.OfflineBreakglassKit
	if cfg.Breakglass.OfflineKitFile != "" {
		raw, err := os.ReadFile(cfg.Breakglass.OfflineKitFile) // #nosec G304 -- operator-configured public recovery kit (CWE-22)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("break-glass offline kit: %w", err)
		}
		if !strings.EqualFold(crypto.SHA256Hex(raw), cfg.Breakglass.OfflineKitSHA256) {
			return nil, nil, nil, nil, errors.New("break-glass offline kit differs from independently pinned SHA-256")
		}
		var kit signing.OfflineBreakglassKit
		if err := json.Unmarshal(raw, &kit); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("break-glass offline kit: %w", err)
		}
		if err := signing.VerifyOfflineBreakglassKit(kit); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("break-glass offline kit: %w", err)
		}
		// The offline key stays with the recovery side: weak-key check only.
		if err := checkStartupKeyBinding("breakglass.offline_kit_file", crypto.PublicKey{DER: kit.PublicKeyDER}, nil); err != nil {
			return nil, nil, nil, nil, err
		}
		if cfg.Breakglass.DeploymentID == "" || kit.Policy.DeploymentID != cfg.Breakglass.DeploymentID ||
			cfg.Breakglass.TenantID == "" || kit.Policy.TenantID != cfg.Breakglass.TenantID ||
			// A kit that names an installation ID belongs to that installation alone.
			(license.ValidInstallID(kit.Policy.DeploymentID) && kit.Policy.DeploymentID != cfg.License.InstallID) {
			return nil, nil, nil, nil, errors.New("break-glass offline kit tenant or deployment differs from this control plane")
		}
		offlineKit = &kit
	}
	runtime, err := breakglassRotationFromConfig(
		ctx, cfg.Breakglass, st, log, signer.signer, signer.tokenProvider, caCertDER, publicKeyDER,
	)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("break-glass online lifecycle: %w", err)
	}
	if runtime != nil && offlineKit != nil {
		runtime.verifiers = append(runtime.verifiers, breakglassVerifier{
			caDER: offlineKit.CACertDER, publicDER: offlineKit.PublicKeyDER,
			offlinePolicy: &offlineKit.Policy,
		})
	}
	return caCertDER, publicKeyDER, offlineKit, runtime, nil
}

// managedKeyCustodyFromConfig deliberately copies only public runtime posture
// into the HTTP server. Provider credentials and file paths stay behind startup
// and signer boundaries and can never appear in the readiness response.
func managedKeyCustodyFromConfig(cfg config.ManagedKeys) api.ManagedKeyCustodyConfiguration {
	pins := make(map[string]string, len(cfg.TenantProviders))
	for _, pin := range cfg.TenantProviders {
		pins[pin.TenantID] = pin.Provider
	}
	return api.ManagedKeyCustodyConfiguration{
		Enabled: cfg.Enabled, Provider: cfg.DefaultProvider(),
		Providers: cfg.EnabledProviders(), TenantProviders: pins,
	}
}

func ownershipAttestationCadenceFromConfig(cfg config.Lifecycle) (time.Duration, error) {
	cadence, err := cfg.OwnershipAttestationCadenceDuration()
	if err != nil {
		return 0, fmt.Errorf("lifecycle ownership attestation cadence: %w", err)
	}
	return cadence, nil
}

type runSecurityGuardDeps struct {
	auditKey    *jose.SigningKey
	rateLimiter api.RateLimiter
}

func buildRunSecurityGuardDeps(ctx context.Context, cfg *config.Config, st *store.Store, signer runSigner, suppliedAuditKey []*jose.SigningKey) (runSecurityGuardDeps, error) {
	auditKey, err := loadRunAuditSigningKey(ctx, signer.signer, suppliedAuditKey)
	if err != nil {
		return runSecurityGuardDeps{}, err
	}
	rateLimiter, err := buildRateLimiter(cfg, st)
	if err != nil {
		return runSecurityGuardDeps{}, err
	}
	return runSecurityGuardDeps{auditKey: auditKey, rateLimiter: rateLimiter}, nil
}

// runLifecycleWindows is the retention, maintenance and lifecycle-window stage of
// buildRunDeps: static configuration, validated before any credential-owning
// constructor runs.
type runLifecycleWindows struct {
	auditRetention           time.Duration
	reportRetention          time.Duration
	privacyRetentionEnabled  bool
	privacyRetentionInterval time.Duration
	privacyRetentionPolicy   privacy.RetentionPolicy
	renewBefore, alertBefore time.Duration
	maintenanceWindows       lifecycle.WindowSet
}

func buildRunLifecycleWindows(cfg *config.Config) (runLifecycleWindows, error) {
	var w runLifecycleWindows
	var err error
	w.auditRetention, w.privacyRetentionEnabled, w.privacyRetentionInterval, w.privacyRetentionPolicy, w.renewBefore, w.alertBefore, err = runRetentionAndLifecycleWindows(cfg)
	maintenanceWindows, windowErr := runMaintenanceWindows(cfg)
	if windowErr != nil {
		return runLifecycleWindows{}, windowErr
	}
	if err != nil {
		return runLifecycleWindows{}, err
	}
	w.maintenanceWindows = maintenanceWindows
	if w.reportRetention, err = cfg.Audit.ReportRetentionDuration(); err != nil {
		return runLifecycleWindows{}, fmt.Errorf("audit report retention: %w", err)
	}
	return w, nil
}

func buildRunDeps(ctx context.Context, cfg *config.Config, st *store.Store, log *events.Log, signer runSigner, sec runSecrets, logger *slog.Logger, egressGuard *egress.Guard, suppliedAuditKey ...*jose.SigningKey) (_ Deps, err error) {
	return buildRunDepsWithCustody(ctx, cfg, st, log, signer, sec, logger, egressGuard, nil, suppliedAuditKey...)
}

func buildRunDepsWithCustody(ctx context.Context, cfg *config.Config, st *store.Store, log *events.Log, signer runSigner, sec runSecrets, logger *slog.Logger, egressGuard *egress.Guard, custodyCore *runTenantCustodyCore, suppliedAuditKey ...*jose.SigningKey) (_ Deps, err error) {
	securityGuards, err := buildRunSecurityGuardDeps(ctx, cfg, st, signer, suppliedAuditKey)
	if err != nil {
		return Deps{}, err
	}
	windows, err := buildRunLifecycleWindows(cfg)
	if err != nil {
		return Deps{}, err
	}
	leafValidity, pluginCfg, aiModel, aiModelStatus, machineAuthMethods, err := runLeafPluginAndModelConfig(cfg, egressGuard)
	if err != nil {
		return Deps{}, err
	}
	var responseWindow time.Duration
	if raw := cfg.Notifications.Email.CertificateResponseWindow; raw != "" {
		responseWindow, err = time.ParseDuration(raw)
		if err != nil || responseWindow < time.Minute || responseWindow > 7*24*time.Hour {
			return Deps{}, errors.New("invalid certificate response window")
		}
	}
	ownershipAttestationCadence, err := ownershipAttestationCadenceFromConfig(cfg.Lifecycle)
	if err != nil {
		return Deps{}, err
	}
	trustedProxies, err := netsec.ParseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil {
		return Deps{}, fmt.Errorf("server.trusted_proxies: %w", err)
	}
	metricsTokenDigest, err := readMetricsTokenDigest(cfg.Server.MetricsTokenFile)
	if err != nil {
		return Deps{}, fmt.Errorf("server.metrics_token_file: %w", err)
	}
	var autoTrust *signerTrustOneShot
	if signer.topology == "child" {
		if autoTrust, err = newChildSignerTrustOneShot(cfg); err != nil {
			return Deps{}, err
		}
	}
	if custodyCore == nil {
		custodyCore, err = newRunTenantCustodyCore(cfg, st, sec.kek, signer.signer)
		if err != nil {
			return Deps{}, err
		}
	}
	resultProtector, resultMigrator, tenantKeyDomains, tenantCrypto, deploymentKEK, err := runTenantCustodyFromCore(
		cfg, st, log, custodyCore, securityGuards.auditKey,
	)
	if err != nil {
		return Deps{}, err
	}
	sec.kek = deploymentKEK.keyring
	var tenantRecoveryAccessFactory func(string) (tenantseal.Access, error)
	if st != nil && deploymentKEK.registry != nil {
		tenantRecoveryAccessFactory = func(operationID string) (tenantseal.Access, error) {
			reader, err := st.NewTenantKeyRecoveryDomainStore(operationID)
			if err != nil {
				return nil, err
			}
			return tenantseal.NewAccess(reader, deploymentKEK.keyring, deploymentKEK.registry)
		}
	}
	breakglassCACertDER, breakglassPublicKeyDER, breakglassOfflineKit, breakglassRuntime, err := runBreakglassConfig(ctx, cfg, st, log, signer)
	if err != nil {
		return Deps{}, err
	}
	breakglassIssuer, breakglassCeremonies, breakglassRotation, breakglassReconciler := breakglassRuntimeDependencies(breakglassRuntime)
	notificationChannels, notificationOwner, err := runNotifications(cfg.Notifications, egressGuard)
	if err != nil {
		return Deps{}, err
	}
	// From this point until the returned Deps is successfully transferred to
	// Build, buildRunDeps owns every channel credential. Any later constructor
	// failure must wipe that authority rather than abandoning locked buffers.
	defer notificationOwner.closeOnError(&err)
	codeSigning, err := codeSigningConfigFromConfig(ctx, cfg.CodeSigning, signer.signer, signer.tokenProvider, egressGuard, st.GetManagedKey)
	if err != nil {
		return Deps{}, fmt.Errorf("code-signing: %w", err)
	}
	outbound, err := buildRunOutboundDeps(ctx, cfg, st, log, signer, sec, egressGuard, tenantCrypto)
	if err != nil {
		return Deps{}, err
	}
	defer closeCloudTokenMinterOnError(&err, outbound.cloudTokenMinter)
	protocols, err := evalProtocolProfileFromConfig(cfg)
	if err != nil {
		return Deps{}, err
	}
	// The drill's throwaway target gets the schema this store migrated,
	// attached families included.
	drill, drillInterval, drillRPO, drillRTO, err := runRestoreDrill(cfg, st.ExtraMigrations())
	if err != nil {
		return Deps{}, err
	}
	backupVerifier := newBackupVerificationCache(func() (backup.VerifyReport, error) {
		return verifyConfiguredFullBackup(cfg, cfg.Backup.Directory)
	})
	return Deps{
		FIPSRequired:                    cfg.RuntimeFIPSRequired,
		MetricsTokenDigest:              metricsTokenDigest,
		ManagedOfferingProviderTenantID: cfg.Server.ManagedOfferingProviderTenantID,
		// J2: empty when the operator configured no backup directory, which the
		// DR surface reports as "not configured" rather than as a failure.
		UpgradeRecoveryMode:          upgradeRecoveryMode(cfg),
		BackupDirectory:              cfg.Backup.Directory,
		BackupVerifier:               backupVerifier.Verify,
		CBOMTLSProbeOpenSSL:          cfg.CBOM.TLSProbeOpenSSL,
		CBOMPrivateEgressCIDRs:       append([]string(nil), cfg.CBOM.PrivateEgressCIDRs...),
		SecretRepoPrivateEgressCIDRs: append([]string(nil), cfg.Secrets.RepositoryClonePrivateCIDRs...),
		ACMEDNS01PrivateEgressCIDRs:  append([]string(nil), cfg.Protocols.ACMEDNS01PrivateEgressCIDRs...),
		TenantPrivateEgressCIDRs:     append([]string(nil), cfg.Server.TenantPrivateEgressCIDRs...),
		CBOMHostRoots:                append([]string(nil), cfg.CBOM.HostRoots...),
		// J2: keep the DSN inside the drill closure. Nil means no operator-chosen
		// backup directory exists, so a nightly drill would be meaningless.
		RestoreDrill:         drill,
		RestoreDrillInterval: drillInterval,
		RestoreDrillRPO:      drillRPO,
		RestoreDrillRTO:      drillRTO,
		Store:                st, Log: log, Signer: signer.signer, SignerMode: signer.topology, SignTokenProvider: signer.tokenProvider, TenantApprovalProvider: signer.tenantApproval,
		SignerKeyStoreDir:     cfg.Signer.KeyStoreDir,
		AutoSignerTrust:       autoTrust,
		FirstRun:              firstRunSettingsForRun(cfg),
		AuthSessionSecretFile: cfg.EffectiveAuthSessionSecretFile(), AuthLocal: cfg.Auth.Local, PublicOrigin: strings.TrimSpace(cfg.Server.PublicOrigin),
		ManagedKeyCustody:      managedKeyCustodyFromConfig(cfg.ManagedKeys),
		EgressGuard:            egressGuard,
		ServiceNowBindings:     serviceNowBindingsFromConfig(cfg.ITSM.ServiceNow),
		ApplicationTickets:     cfg.ITSM.ApplicationTickets,
		CMDBCertificateExports: cfg.ITSM.ServiceNow.CertificateExports,
		// AUD-10/12/13: none of these three was ever assigned in production, so
		// seven served routes were permanently unavailable with no operator
		// switch. One line because they are one decision — the surfaces that
		// mint or broker access, each opted into deliberately.
		AttestedIssuance:                attestedIssuanceFromConfig(cfg.AttestedIssuance),
		EphemeralIssuance:               ephemeralIssuanceFromConfig(cfg.EphemeralIssuance),
		AgentBroker:                     agentBrokerFromConfig(cfg.AgentBroker),
		PAM:                             pamWithRecordingGap(cfg),
		RecordingNotices:                cfg.RecordingNotices(),
		OutboundEnvCredentialBindings:   outboundEnvCredentialBindingsFromConfig(cfg.OutboundEnvCredentialBindings),
		LegacyOutboundEnvCredentialRefs: append([]string(nil), cfg.OutboundEnvCredentialRefs...),
		TelemetryReporter:               outbound.telemetryReporter,
		PublicationBaseURL:              cfg.CA.PublicationBaseURL,
		PublicationHTTPAddr:             cfg.CA.PublicationHTTPAddr,
		RevocationNotices:               cfg.RevocationNotices(),
		APIOptions:                      []api.Option{kubernetesCSRPostureFromConfig(st), kubernetesCertManagerPostureFromConfig(st), kubernetesNativeCertificatePostureFromConfig(st), kubernetesTrustBundlePostureFromConfig(st), kubernetesTrustRolloutsFromConfig(st)},
		CACertFile:                      cfg.CA.CertFile, CAPublicCertFile: cfg.CA.PublicCertFile, LeafProfile: leafProfileFromConfig(cfg), TenantDNSNamespaces: cfg.CA.TenantDNSNamespaces, HierarchyRevocationBaseURL: cfg.CA.HierarchyRevocationBaseURL, CAHierarchyRequireRevocationPointers: cfg.CA.GovernanceModeValue() == config.GovernanceRegulated, RegulatedGovernance: cfg.CA.GovernanceModeValue() == config.GovernanceRegulated, CACeremonyMinApprovals: cfg.CA.CeremonyApprovalFloor(), CARolloverDraftBandMonths: cfg.CA.RolloverDraftBandMonths, APITokenMaxLifetime: apiTokenMaxLifetimeFromConfig(cfg), DefaultProfile: cfg.CA.DefaultProfile,
		PolicyModule: cfg.CA.Policy.Module, EnablePolicyGate: cfg.CA.Policy.Enabled,
		ABACModule: cfg.Auth.ABAC.Module, EnableABAC: cfg.Auth.ABAC.Enabled, ABACEnvironment: cfg.Auth.ABAC.Environment,
		BreakglassCACertDER: breakglassCACertDER, BreakglassPublicKeyDER: breakglassPublicKeyDER, BreakglassOfflineKit: breakglassOfflineKit, BreakglassTenantID: cfg.Breakglass.TenantID,
		BreakglassIssuer: breakglassIssuer, BreakglassCeremonies: breakglassCeremonies,
		BreakglassRotation: breakglassRotation, BreakglassReconciler: breakglassReconciler,
		RequireApproval: cfg.CA.Policy.RequireApproval, RequiredApprovals: cfg.CA.EffectiveRequiredApprovals(),
		AuditSigningKey: securityGuards.auditKey, AuditRetention: windows.auditRetention, AuditArchiveDir: cfg.Audit.ArchiveDir,
		ComplianceReportRetention: windows.reportRetention, AuditAnchorInterval: auditAnchorIntervalFromConfig(cfg),
		PrivacyRetentionEnabled: windows.privacyRetentionEnabled, PrivacyRetentionInterval: windows.privacyRetentionInterval,
		PrivacyRetentionPolicy:       windows.privacyRetentionPolicy,
		LifecycleRenewBefore:         windows.renewBefore,
		MaintenanceWindows:           windows.maintenanceWindows,
		LifecycleAlertBefore:         windows.alertBefore,
		LifecycleLeafValidity:        leafValidity,
		OwnershipAttestationCadence:  ownershipAttestationCadence,
		OwnershipLapseStopsRenewal:   cfg.OwnershipLapseStopsRenewal(),
		NotificationChannels:         notificationChannels,
		CertificateOwnerNotices:      cfg.Notifications.Email.CertificateOwnerNotices,
		CertificateResponseWindow:    responseWindow,
		NotificationTenantEgress:     cfg.Notifications.TenantPrivateEgress,
		notificationChannelOwner:     notificationOwner,
		CodeSigning:                  codeSigning,
		ConnectorRegistry:            outbound.connectorRegistry,
		ConnectorRightSize:           outbound.connectorRightSize,
		ConnectorRightSizeBindings:   cfg.Connectors.RightSize,
		ExternalCAs:                  outbound.externalCAs,
		UpstreamDV:                   outbound.upstreamDV,
		TenantDynamicSecretProviders: outbound.dynamicSecretProviders,
		TenantAWSHoneyAccounts:       outbound.awsHoneyAccounts,
		SlackApp:                     cfg.SlackApp,
		TenantSecretSyncTargets:      outbound.secretSyncTargets,
		CloudTokenMinter:             outbound.cloudTokenMinter,
		Logger:                       logger, RateLimiter: securityGuards.rateLimiter,
		OTLPExporter:    outbound.otlpExporter,
		Bulkhead:        bulkhead.NewSet(cfg.Bulkheads.Configs()...),
		SecurityHeaders: SecurityHeaders{TLS: cfg.Server.TLS.Mode != config.TLSDisabled, AllowedOrigins: cfg.Server.CORSAllowedOrigins},
		TrustedProxies:  trustedProxies,
		Protocols:       protocols, Plugins: pluginCfg,
		OIDC: cfg.Auth.OIDC, SAML: cfg.Auth.SAML, LDAP: cfg.Auth.LDAP, Kerberos: cfg.Auth.Kerberos, NTLM: cfg.Auth.NTLM, SCIM: cfg.Auth.SCIM,
		EnableSecretsAPI: vaultCompatRuntimeFromConfig(cfg), KEK: sec.kek, DeploymentKEK: deploymentKEK.rotation, DeploymentKEKOperatorTenantID: cfg.Secrets.KEKOperatorTenantID, TenantKeyDomainTenants: cfg.Secrets.TenantKeyDomainTenants, TenantKeyDomainMinRotationInterval: tenantKeyDomainMinRotationInterval(cfg),
		// A1/V2: without this assignment the sealed keyring never ran in production.
		TransitKeyringDir:               cfg.Transit.KeyringDir,
		TenantCrypto:                    tenantCrypto,
		TenantRecoveryAccessFactory:     tenantRecoveryAccessFactory,
		IdempotencyResultProtector:      resultProtector,
		IdempotencyResultMigrator:       resultMigrator,
		IdempotencyResultFleetReady:     cfg.Secrets.IdempotencyResultFleetReady,
		TenantKeyDomains:                tenantKeyDomains,
		SecretsAuthSecret:               sec.authSecret,
		SecretsAuthTokenTenantID:        cfg.Secrets.AuthTokenTenantID,
		DeletedSecretRetention:          deletedSecretRetentionFromConfig(cfg),
		SecretRotationSchedulerOff:      !cfg.Secrets.RotationSchedulerOn(),
		SecretRotationSchedulerInterval: rotationSchedulerIntervalFromConfig(cfg),
		SecretsAuthTokenScopes:          append([]string(nil), cfg.Secrets.AuthTokenScopes...),
		MachineAuthMethods:              withMachineCredentialReplayGuardLimit(machineAuthMethods, st, cfg.Secrets.MachineAuthSingleUseLimit),
		MachineCredentialUseLimit:       cfg.Secrets.MachineAuthSingleUseLimit,
		UnboundedMachineAuth:            config.UnboundedMachineAuth(cfg.Secrets.MachineAuth),
		SecretScanWebhooks:              cfg.Secrets.ScanWebhooks,
		SecretValidity:                  secretValidityChecker(cfg.Secrets.ValidityChecks),
		SecretScanGitleaksBin:           cfg.Secrets.GitleaksBin,
		SecretScanRoots:                 append([]string(nil), cfg.Secrets.ScanRoots...),
		DriftRoots:                      append([]string(nil), cfg.Secrets.DriftRoots...),
		EnableAISurface:                 cfg.AI.EnableAPI, AIModel: aiModel, AIModelStatus: aiModelStatus,
		AIMCPIdentity: cfg.AI.MCPIdentity, EnableMCPWriteTools: cfg.AI.MCPWriteTools, AIRateMax: cfg.AI.RateMax, AIRateWindow: cfg.AI.RateWindow(),
		EnableAgentChannel: cfg.AgentChannel.Enabled, AgentChannelAddr: cfg.AgentChannel.Addr, AgentChannelPublicAddress: cfg.AgentChannel.PublicAddress, AgentHTTPRenewalAddr: cfg.AgentChannel.HTTPRenewalAddr, ESTMTLSAddr: cfg.Protocols.ESTMTLSAddr, ServerTLS: cfg.Server.TLS,
		SignerPeer:             signerPeerFiles(cfg.Signer),
		AgentClaimableJobKinds: cfg.AgentChannel.ClaimableJobKinds, AgentMaxLiveClaimsPerAgent: cfg.AgentChannel.MaxLiveClaimsPerAgent,
		AgentUpgradePublisherKeyFile: cfg.AgentChannel.UpgradePublisherKeyFile,
		AgentReleasesDir:             cfg.AgentChannel.ReleasesDir,
		AgentCACertFile:              AgentCACertFile(cfg), AgentHeartbeatInterval: agentHeartbeatInterval(cfg), AgentChannelServerName: cfg.AgentChannel.ServerName,
		AgentClockSkewWarning: agentClockSkewWarning(cfg), AgentRenewExpiredFor: agentRenewExpiredFor(cfg), ProbeScannedCertificates: cfg.AgentChannel.ProbeScannedCertificates,
	}, nil
}

// runOutboundDeps is everything the control plane builds that will eventually
// reach OUTSIDE this process: connectors that deploy to an estate, external CAs,
// dynamic secret providers, secret-sync targets, and the two telemetry exporters.
// They are grouped because they share a property that matters — each one takes the
// egress guard, and each is a place where a misconfiguration becomes an outbound
// call to somewhere it should not go (AN-6).
type runOutboundDeps struct {
	connectorRegistry      *connector.Registry
	connectorRightSize     RightSizeMutator
	externalCAs            []ExternalCA
	upstreamDV             *upstreamDVHolder
	dynamicSecretProviders DynamicSecretProviderRegistry
	awsHoneyAccounts       AWSHoneyAccountRegistry
	secretSyncTargets      SecretSyncTargetRegistry
	cloudTokenMinter       *cloudauth.Minter
	telemetryReporter      *telemetry.Reporter
	otlpExporter           *otlp.Exporter
}

// buildRunOutboundDeps constructs the outbound-integration stage: the one where
// every external effect originates, named and readable on its own.
//
// The caller owns closing cloudTokenMinter on a later failure: this returns it
// live, exactly as the inline code did.
func buildRunOutboundDeps(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	log *events.Log,
	signer runSigner,
	sec runSecrets,
	egressGuard *egress.Guard,
	tenantCrypto tenantseal.Access,
) (runOutboundDeps, error) {
	var out runOutboundDeps
	var err error
	if out.connectorRegistry, err = connectorRegistryFromConfig(cfg.Connectors, st, sec.kek, egressGuard, tenantCrypto); err != nil {
		return runOutboundDeps{}, fmt.Errorf("connectors: %w", err)
	}
	if out.connectorRightSize, err = connectorRightSizeHandler(cfg.Connectors, st, sec.kek, egressGuard, tenantCrypto); err != nil {
		return runOutboundDeps{}, fmt.Errorf("connector right-size: %w", err)
	}
	// Built here and filled by the Server once the DNS-01 automation exists;
	// the ACME factories below capture it now (epic B7).
	out.upstreamDV = &upstreamDVHolder{}
	if out.externalCAs, err = externalCAsFromConfig(ctx, cfg.ExternalCAs, signer.signer, signer.tokenProvider, egressGuard, out.upstreamDV); err != nil {
		return runOutboundDeps{}, fmt.Errorf("external CAs: %w", err)
	}
	if out.dynamicSecretProviders, err = dynamicSecretProvidersFromConfig(ctx, cfg.SecretIntegrations.DynamicProviders, st, sec.kek, egressGuard, tenantCrypto); err != nil {
		return runOutboundDeps{}, fmt.Errorf("dynamic-secret providers: %w", err)
	}
	if out.awsHoneyAccounts, err = awsHoneyAccountsFromConfig(cfg.SecretIntegrations.HoneyAWSAccounts, st, sec.kek, egressGuard, tenantCrypto); err != nil {
		return runOutboundDeps{}, fmt.Errorf("aws honeytoken accounts: %w", err)
	}
	for tenantID := range out.awsHoneyAccounts {
		out.dynamicSecretProviders[tenantID] = append(out.dynamicSecretProviders[tenantID], out.awsHoneyAccounts.ForTenant(tenantID)...)
	}
	if out.secretSyncTargets, out.cloudTokenMinter, err = secretSyncTargetsFromConfig(ctx, cfg.SecretIntegrations.SyncTargets, st, sec.kek, egressGuard, log, tenantCrypto); err != nil {
		return runOutboundDeps{}, fmt.Errorf("secret-sync targets: %w", err)
	}
	if out.telemetryReporter, err = telemetryReporterFromConfig(cfg.Telemetry, st, egressGuard); err != nil {
		// A minter built above must not leak when a later constructor in this
		// stage fails; the caller's deferred close only sees what is returned.
		closeCloudTokenMinter(out.cloudTokenMinter)
		return runOutboundDeps{}, fmt.Errorf("telemetry: %w", err)
	}
	if out.otlpExporter, err = otlpExporterFromConfig(cfg.OTLP, egressGuard); err != nil {
		closeCloudTokenMinter(out.cloudTokenMinter)
		return runOutboundDeps{}, err
	}
	return out, nil
}

func runNotifications(cfg config.Notifications, guard *egress.Guard) ([]notify.Notifier, *notificationChannelOwnership, error) {
	channels, err := notificationChannelsFromConfig(cfg, guard)
	if err != nil {
		return nil, nil, fmt.Errorf("notifications: %w", err)
	}
	channels, owner, err := completeRunNotificationChannels(channels, func() ([]notify.Notifier, error) {
		return incidentNotificationChannelsFromConfig(cfg, guard)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("incident notifications: %w", err)
	}
	return channels, owner, nil
}

// runTenantCustodyCore is the single read-only wrapper registry/keyring and
// resolver built before event-log Open. The log-dependent lifecycle attaches
// later without making a second resolver or reading a different key file.
type runTenantCustodyCore struct {
	protector *tenantseal.ResultProtector
	migrator  *tenantseal.ResultMigrator
	registry  tenantseal.DomainKEKManager
	access    tenantseal.Access
	keyring   sealKeyWrapper
}

func newRunTenantCustodyCore(
	cfg *config.Config, st *store.Store, deployment sealKeyWrapper, signer SignerProvider,
) (*runTenantCustodyCore, error) {
	if st == nil {
		return &runTenantCustodyCore{keyring: deployment}, nil
	}
	protector, migrator, registry, access, keyring, err := idempotencyResultProtectionFromConfig(cfg.Secrets, st, deployment, signer)
	if err != nil {
		return nil, fmt.Errorf("tenant result protection: %w", err)
	}
	// Every path that computes a subject reference (serving, bootstrap,
	// rebuild, restore) builds this core first, so the reference keys are
	// attached here (N0220).
	attachPrivacyRefKeys(st, keyring)
	if err := attachTenantViewKey(keyring); err != nil {
		return nil, err
	}
	attachAttestationChallengeKey(keyring)
	return &runTenantCustodyCore{protector: protector, migrator: migrator,
		registry: registry, access: access, keyring: keyring}, nil
}

// wrapperTenantsFromConfig is the per-wrapper tenant allow-list an operator
// configured (C0302). A wrapper with no list stays open to every tenant.
func wrapperTenantsFromConfig(cfg config.Secrets) tenantseal.WrapperTenants {
	policy := tenantseal.WrapperTenants{}
	add := func(kind, id string, tenants []string) {
		if len(tenants) > 0 {
			policy[tenantseal.WrapperRef{Kind: kind, ID: id}] = append([]string(nil), tenants...)
		}
	}
	for _, w := range cfg.TenantSealLocalWrappers {
		add(tenantseal.WrapperKindLocalFile, w.ID, w.AllowedTenants)
	}
	for _, w := range cfg.TenantSealPKCS11Wrappers {
		add(tenantseal.WrapperKindPKCS11, w.ID, w.AllowedTenants)
	}
	for _, w := range cfg.TenantSealKMSWrappers {
		add(tenantseal.WrapperKindKMS, w.ID, w.AllowedTenants)
	}
	return policy
}

func runTenantCustodyFromCore(
	cfg *config.Config, st *store.Store, log *events.Log, core *runTenantCustodyCore, auditKey *jose.SigningKey,
) (*tenantseal.ResultProtector, *tenantseal.ResultMigrator, *tenantseal.Lifecycle, tenantseal.Access, runDeploymentKEK, error) {
	if core == nil {
		return nil, nil, nil, nil, runDeploymentKEK{}, errors.New("tenant custody core is unavailable")
	}
	out := runDeploymentKEK{keyring: core.keyring, registry: core.registry}
	if log == nil {
		return core.protector, core.migrator, nil, core.access, out, nil
	}
	lifecycle, err := tenantseal.NewLifecycle(
		st, log, core.keyring, core.registry,
		historyRewriteProofOptions(st, auditKey)...,
	)
	if err != nil {
		return nil, nil, nil, nil, runDeploymentKEK{}, fmt.Errorf("tenant key-domain lifecycle: %w", err)
	}
	lifecycle.SetWrapperTenants(wrapperTenantsFromConfig(cfg.Secrets))
	// A198: the deployment KEK's served rotation runs over the same registry.
	if ring, ok := core.keyring.(*tenantseal.DeploymentKeyring); ok {
		settle, err := cfg.Secrets.KEKRotationSettleDuration()
		if err != nil {
			return nil, nil, nil, nil, runDeploymentKEK{}, err
		}
		out.rotation, err = tenantseal.NewDeploymentRotation(st, log, ring, core.registry,
			tenantseal.WithDeploymentSettle(settle),
			tenantseal.WithDeploymentSealedFiles(deploymentSealedFiles(cfg)...),
			tenantseal.WithDeploymentHistoryRewriteOptions(historyRewriteProofOptions(st, auditKey)...))
		if err != nil {
			return nil, nil, nil, nil, runDeploymentKEK{}, fmt.Errorf("deployment KEK rotation: %w", err)
		}
	}
	return core.protector, core.migrator, lifecycle, core.access, out, nil
}

// idempotencyResultProtectionFromConfig builds the one wrapper registry every
// tenant-crypto path shares: local_file wrappers from operator files, and
// pkcs11 wrappers held by the isolated signer under HSM keys (A123). The
// deployment key file becomes the deployment KEK keyring over that registry
// (A198), which it returns for every other path to use.
func idempotencyResultProtectionFromConfig(
	cfg config.Secrets,
	st *store.Store,
	deployment sealKeyWrapper,
	signer SignerProvider,
) (*tenantseal.ResultProtector, *tenantseal.ResultMigrator, tenantseal.DomainKEKManager, tenantseal.Access, sealKeyWrapper, error) {
	wrappers := make([]tenantseal.LocalWrapper, 0, len(cfg.TenantSealLocalWrappers))
	for _, wrapper := range cfg.TenantSealLocalWrappers {
		wrappers = append(wrappers, tenantseal.LocalWrapper{
			ID: wrapper.ID, Path: wrapper.File,
		})
	}
	local, err := tenantseal.NewLocalWrapperRegistry(wrappers)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	hsm, err := signerWrapperRegistryFromConfig(cfg.TenantSealPKCS11Wrappers, cfg.TenantSealKMSWrappers, signer)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	registry := tenantseal.NewRoutedWrapperRegistry(local, hsm)
	if deployment, err = deploymentKeyringFromFile(deployment, st, registry); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	access, err := tenantseal.NewAccess(st, deployment, registry)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	protector, err := tenantseal.NewResultProtector(access)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	migrator, err := tenantseal.NewResultMigrator(
		st, protector, 0, cfg.IdempotencyResultFleetReady,
	)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	return protector, migrator, registry, access, deployment, nil
}

func loadRunAuditSigningKey(
	ctx context.Context,
	provider SignerProvider,
	supplied []*jose.SigningKey,
) (*jose.SigningKey, error) {
	if len(supplied) > 1 {
		return nil, errors.New("audit signing key: multiple supplied keys")
	}
	if len(supplied) == 1 {
		if supplied[0] == nil {
			return nil, errors.New("audit signing key: supplied key is nil")
		}
		return supplied[0], nil
	}
	if provider == nil || provider.Client() == nil {
		return nil, errors.New("audit signing key: signer is unavailable")
	}
	client := provider.Client()
	remote, err := client.SignerForHandleWithPurpose(ctx, "audit-export", signing.PurposeAuditEvidence)
	if status.Code(err) == codes.NotFound {
		remote, err = client.GenerateConstrainedKeyHandle(
			ctx,
			crypto.RSA2048,
			"audit-export",
			[]signing.KeyPurpose{signing.PurposeAuditEvidence},
			signing.PurposeAuditEvidence,
		)
		if status.Code(err) == codes.AlreadyExists {
			remote, err = client.SignerForHandleWithPurpose(ctx, "audit-export", signing.PurposeAuditEvidence)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("audit signing key: bind signer handle: %w", err)
	}
	key, err := signing.AuditEvidenceSigningKey(client, remote)
	if err != nil {
		return nil, fmt.Errorf("audit signing key: wrap signer handle: %w", err)
	}
	return key, nil
}

// vaultCompatRuntimeFromConfig binds Vault/OpenBao compatibility to the same
// production switch as the native secrets API. The explicit assembly seam lets
// the DoD census prove that compatibility routes are reachable from the shipped
// binary instead of accepting a registry assembled only by a test.
func vaultCompatRuntimeFromConfig(cfg *config.Config) bool {
	return cfg != nil && cfg.Secrets.EnableAPI
}

// kubernetesCSRPostureFromConfig deliberately returns an API option instead of
// relying on API.New's generic store argument. The shipped binary therefore has
// an auditable production edge from buildRunDeps to the real projected
// CertificateSigningRequest controller state.
func kubernetesCSRPostureFromConfig(st *store.Store) api.Option {
	if st == nil {
		return api.WithKubernetesCSRPosture(nil)
	}
	return api.WithKubernetesCSRPosture(st)
}

func kubernetesNativeCertificatePostureFromConfig(st *store.Store) api.Option {
	return api.WithKubernetesNativeCertificatePosture(st)
}

func kubernetesCertManagerPostureFromConfig(st *store.Store) api.Option {
	return api.WithKubernetesCertManagerPosture(st)
}

// kubernetesTrustBundlePostureFromConfig is the equivalent explicit production
// edge for the TrustBundle controller-state route.
func kubernetesTrustBundlePostureFromConfig(st *store.Store) api.Option {
	if st == nil {
		return api.WithKubernetesTrustBundlePosture(nil)
	}
	return api.WithKubernetesTrustBundlePosture(st)
}

// kubernetesTrustRolloutsFromConfig attaches multi-cluster TrustBundle
// rollouts (A138) to the projected store, the same explicit edge.
func kubernetesTrustRolloutsFromConfig(st *store.Store) api.Option {
	if st == nil {
		return api.WithKubernetesTrustRollouts(nil)
	}
	return api.WithKubernetesTrustRollouts(st)
}

// evalProtocolProfileFromConfig resolves the explicit shipped eval preset at the
// production assembly boundary. Keeping the call in buildRunDeps makes the named
// profile part of cmd/trstctl's real dependency graph; tests cannot green the
// capability by constructing a protocol registry on their own. The config package
// keeps production default-off and binds the eval profile to one explicit tenant.
func evalProtocolProfileFromConfig(cfg *config.Config) (config.Protocols, error) {
	if cfg == nil {
		return config.Protocols{}, errors.New("protocols: nil config")
	}
	protocols, err := cfg.Protocols.Effective()
	if err != nil {
		return config.Protocols{}, fmt.Errorf("protocols: resolve profile: %w", err)
	}
	if err := errors.Join(protocols.ValidateTenantBindings("")...); err != nil {
		return config.Protocols{}, fmt.Errorf("protocols: validate profile: %w", err)
	}
	return protocols, nil
}

func outboundEnvCredentialBindingsFromConfig(bindings []config.OutboundEnvCredentialBinding) []outboundcred.Binding {
	out := make([]outboundcred.Binding, 0, len(bindings))
	for _, binding := range bindings {
		out = append(out, binding.Runtime())
	}
	return out
}

func serviceNowBindingsFromConfig(sn config.ServiceNowITSM) []api.ServiceNowBinding {
	if len(sn.Bindings) == 0 {
		return nil
	}
	out := make([]api.ServiceNowBinding, 0, len(sn.Bindings))
	for _, b := range sn.Bindings {
		out = append(out, api.ServiceNowBinding{
			TenantID:             strings.TrimSpace(b.TenantID),
			InstanceURL:          b.InstanceURL,
			TokenRef:             b.TokenRef,
			RelayOnly:            b.RelayOnly,
			AllowPrivateEndpoint: b.AllowPrivateEndpoint,
			PrivateEgressCIDRs:   append([]string(nil), b.PrivateEgressCIDRs...),
		})
	}
	return out
}

func buildRateLimiter(cfg *config.Config, st *store.Store) (api.RateLimiter, error) {
	if !cfg.RateLimit.Enabled {
		return nil, nil
	}
	window, err := cfg.RateLimit.WindowDuration()
	if err != nil {
		return nil, fmt.Errorf("rate limit window: %w", err)
	}
	return ratelimit.FromRate(st, cfg.RateLimit.Requests, window), nil
}

// installOperatorDistrust adds the operator's distrust entries (trust.distrust_file)
// to the shipped list every outbound TLS client checks. Configuration only adds.
// installWeakKeyBlocklists makes the operator's blocklists part of every
// weak-key check this process runs (Part 4).
func installWeakKeyBlocklists(cfg config.Trust, logger *slog.Logger) error {
	lists, err := config.LoadWeakKeyBlocklists(cfg)
	if err != nil {
		return err
	}
	if len(lists) == 0 {
		return nil
	}
	checker := weakkey.NewChecker(lists...)
	weakkey.SetDefault(checker)
	if logger != nil {
		logger.Info("operator weak-key blocklists installed", slog.Any("lists", checker.Blocklists()))
	}
	return nil
}

func installOperatorDistrust(cfg config.Trust, logger *slog.Logger) error {
	path := strings.TrimSpace(cfg.DistrustFile)
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path) // #nosec G304 G703 -- operator-configured local file path from deployment config (CWE-22)
	if err != nil {
		return fmt.Errorf("trust.distrust_file: %w", err)
	}
	extra, err := trust.Parse(data)
	if err != nil {
		return fmt.Errorf("trust.distrust_file: %w", err)
	}
	if err := trust.SetOperator(extra); err != nil {
		return fmt.Errorf("trust.distrust_file: %w", err)
	}
	if logger != nil {
		logger.Info("operator distrust entries installed", slog.Int("operator_entries", extra.Len()), slog.Int("active_entries", trust.Active().Len()))
	}
	return nil
}

func egressGuardFromConfig(cfg config.AirGap) (*egress.Guard, error) {
	return egress.NewGuard(egress.Config{
		Enabled:      cfg.Enabled,
		AllowPrivate: cfg.AllowPrivate,
		AllowHosts:   cfg.AllowHosts,
		AllowCIDRs:   cfg.AllowCIDRs,
	})
}

func telemetryReporterFromConfig(cfg config.Telemetry, st *store.Store, guard *egress.Guard) (*telemetry.Reporter, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	interval, err := cfg.IntervalDuration()
	if err != nil {
		return nil, fmt.Errorf("telemetry interval: %w", err)
	}
	instanceID, err := telemetry.LoadOrCreateInstanceID(cfg.InstanceIDFile)
	if err != nil {
		return nil, fmt.Errorf("telemetry instance id: %w", err)
	}
	var client *http.Client
	if guard != nil && guard.Enabled() {
		client = guard.Client(10 * time.Second)
	}
	return &telemetry.Reporter{
		Enabled:    true,
		Endpoint:   cfg.Endpoint,
		Interval:   interval,
		InstanceID: instanceID,
		Version:    buildinfo.Version(),
		Counter:    storeTelemetryCounter{store: st},
		Post:       telemetry.HTTPPoster(client),
	}, nil
}

func otlpExporterFromConfig(cfg config.OTLP, guard *egress.Guard) (*otlp.Exporter, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	timeout, err := cfg.TimeoutDuration()
	if err != nil {
		return nil, fmt.Errorf("otlp timeout: %w", err)
	}
	token := append([]byte(nil), cfg.Token...)
	if cfg.TokenFile != "" {
		data, err := os.ReadFile(cfg.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("read otlp bearer token file: %w", err)
		}
		defer zeroBytes(data)
		token = append(token[:0], bytes.TrimSpace(data)...)
	}
	defer zeroBytes(token)
	var client *http.Client
	if guard != nil && guard.Enabled() {
		client = guard.Client(timeout)
	}
	exp, err := otlp.NewHTTPExporter(otlp.Config{
		Endpoint:    cfg.Endpoint,
		Token:       token,
		Insecure:    cfg.Insecure,
		ServiceName: cfg.ServiceName,
		Timeout:     timeout,
		QueueSize:   cfg.QueueSize,
		Client:      client,
	})
	if err != nil {
		return nil, err
	}
	return exp, nil
}

// notificationChannelsFromConfig builds the operator-configured core channels.
// Slack, Teams, SMS and SIEM honour the operator's private-egress policy (A99):
// when a channel grants exact private CIDRs, loopback insecure HTTP, or the
// air-gap guard is armed, its transport is the same bounded SSRF-safe client
// the incident channels use, validated here so a bad policy fails startup.
func notificationChannelsFromConfig(cfg config.Notifications, guard *egress.Guard) ([]notify.Notifier, error) {
	var channels []notify.Notifier
	if cfg.Slack.Enabled {
		opts := []slack.Option{}
		client, err := operatorNotificationHTTPClient(cfg.Slack.WebhookURL, cfg.Slack.AllowPrivateCIDRs, cfg.Slack.AllowInsecureHTTP, guard)
		if err != nil {
			return nil, fmt.Errorf("slack: %w", err)
		}
		if client != nil {
			opts = append(opts, slack.WithHTTPClient(client))
		}
		channels = append(channels, slack.New(cfg.Slack.WebhookURL, opts...))
	}
	if cfg.Teams.Enabled {
		opts := []teams.Option{}
		client, err := operatorNotificationHTTPClient(cfg.Teams.WebhookURL, cfg.Teams.AllowPrivateCIDRs, cfg.Teams.AllowInsecureHTTP, guard)
		if err != nil {
			return nil, fmt.Errorf("teams: %w", err)
		}
		if client != nil {
			opts = append(opts, teams.WithHTTPClient(client))
		}
		channels = append(channels, teams.New(cfg.Teams.WebhookURL, opts...))
	}
	if cfg.Email.Enabled {
		opts := []notifyemail.Option{}
		if cfg.Email.Username != "" {
			password, err := notificationSecret(cfg.Email.Password, cfg.Email.PasswordFile, "email password")
			if err != nil {
				return nil, err
			}
			defer zeroBytes(password)
			opts = append(opts, notifyemail.WithAuth(cfg.Email.Username, secrettext.String(bytes.TrimSpace(password))))
		}
		if cfg.Email.NamedRecipients {
			opts = append(opts, notifyemail.WithNamedRecipients())
			if len(cfg.Email.NamedRecipientDomains) > 0 {
				opts = append(opts, notifyemail.WithNamedRecipientDomains(cfg.Email.NamedRecipientDomains))
			}
		}
		if cfg.Email.RequireTLS {
			opts = append(opts, notifyemail.WithRequireTLS())
		}
		channels = append(channels, notifyemail.New(cfg.Email.SMTPAddr, cfg.Email.From, cfg.Email.To, opts...))
	}
	if cfg.SMS.Enabled {
		token, err := notificationSecret(cfg.SMS.Token, cfg.SMS.TokenFile, "sms token")
		if err != nil {
			return nil, err
		}
		defer zeroBytes(token)
		opts := []sms.Option{}
		client, err := operatorNotificationHTTPClient(cfg.SMS.Endpoint, cfg.SMS.AllowPrivateCIDRs, cfg.SMS.AllowInsecureHTTP, guard)
		if err != nil {
			return nil, fmt.Errorf("sms: %w", err)
		}
		if client != nil {
			opts = append(opts, sms.WithHTTPClient(client))
		}
		channels = append(channels, sms.New(cfg.SMS.Endpoint, cfg.SMS.From, cfg.SMS.To, token, opts...))
	}
	if cfg.SIEM.Enabled {
		token, err := notificationSecret(cfg.SIEM.Token, cfg.SIEM.TokenFile, "siem token")
		if err != nil {
			return nil, err
		}
		defer zeroBytes(token)
		opts := []siem.Option{}
		if cfg.SIEM.Source != "" {
			opts = append(opts, siem.WithSource(cfg.SIEM.Source))
		}
		client, err := operatorNotificationHTTPClient(cfg.SIEM.Endpoint, cfg.SIEM.AllowPrivateCIDRs, cfg.SIEM.AllowInsecureHTTP, guard)
		if err != nil {
			return nil, fmt.Errorf("siem: %w", err)
		}
		if client != nil {
			opts = append(opts, siem.WithHTTPClient(client))
		}
		channels = append(channels, siem.New(cfg.SIEM.Endpoint, token, opts...))
	}
	return channels, nil
}

// operatorNotificationHTTPClient returns the bounded private-egress client for
// a core channel, or nil when the channel has no policy and no air-gap guard,
// in which case the channel keeps its own public-HTTPS-only SSRF-safe default.
func operatorNotificationHTTPClient(endpoint string, rawCIDRs []string, allowInsecureHTTP bool, guard *egress.Guard) (*http.Client, error) {
	if len(rawCIDRs) == 0 && !allowInsecureHTTP && (guard == nil || !guard.Enabled()) {
		return nil, nil
	}
	return incidentNotificationHTTPClient(endpoint, func() (time.Duration, error) { return 10 * time.Second, nil }, rawCIDRs, allowInsecureHTTP, guard)
}

func notificationSecret(inline []byte, file, label string) ([]byte, error) {
	out := append([]byte(nil), inline...)
	if file == "" {
		return bytes.TrimSpace(out), nil
	}
	data, err := os.ReadFile(file) // #nosec G304 -- operator-configured local file path from deployment config (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("read notification %s file: %w", label, err)
	}
	defer zeroBytes(data)
	out = append(out[:0], bytes.TrimSpace(data)...)
	return out, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// runRetentionAndLifecycleWindows is a named startup stage: it derives the
// audit-retention, privacy-retention, and lifecycle renew/alert windows from
// static configuration before any credential-owning constructor runs.
func runRetentionAndLifecycleWindows(cfg *config.Config) (retention time.Duration, privacyEnabled bool, privacyInterval time.Duration, privacyPolicy privacy.RetentionPolicy, renewBefore, alertBefore time.Duration, err error) {
	if retention, err = cfg.Audit.RetentionDuration(); err != nil {
		return 0, false, 0, privacyPolicy, 0, 0, fmt.Errorf("audit retention: %w", err)
	}
	if privacyEnabled, privacyInterval, privacyPolicy, err = privacyRetentionFromConfig(cfg.Privacy.Retention); err != nil {
		return 0, false, 0, privacyPolicy, 0, 0, err
	}
	if renewBefore, err = cfg.Lifecycle.RenewBeforeDuration(); err != nil {
		return 0, false, 0, privacyPolicy, 0, 0, fmt.Errorf("lifecycle renew before: %w", err)
	}
	if alertBefore, err = cfg.Lifecycle.AlertBeforeDuration(); err != nil {
		return 0, false, 0, privacyPolicy, 0, 0, fmt.Errorf("lifecycle alert before: %w", err)
	}
	notBeforeSkew, err := cfg.Lifecycle.NotBeforeSkewDuration()
	if err != nil {
		return 0, false, 0, privacyPolicy, 0, 0, fmt.Errorf("lifecycle not-before skew: %w", err)
	}
	if err := crypto.SetIssuanceBackdateSkew(notBeforeSkew); err != nil {
		return 0, false, 0, privacyPolicy, 0, 0, fmt.Errorf("lifecycle not-before skew: %w", err)
	}
	return retention, privacyEnabled, privacyInterval, privacyPolicy, renewBefore, alertBefore, nil
}

func privacyRetentionFromConfig(cfg config.PrivacyRetention) (bool, time.Duration, privacy.RetentionPolicy, error) {
	policy := privacy.DefaultRetentionPolicy()
	if !cfg.Enabled {
		return false, 0, policy, nil
	}
	interval, err := cfg.IntervalDuration()
	if err != nil {
		return false, 0, policy, fmt.Errorf("privacy retention interval: %w", err)
	}
	if interval <= 0 {
		interval = privacy.DefaultRetentionInterval
	}
	for _, f := range []struct {
		name  string
		value string
		set   func(time.Duration)
	}{
		{"owners", cfg.Owners, func(d time.Duration) { policy.OwnerInactiveAfter = d }},
		{"identities", cfg.Identities, func(d time.Duration) { policy.IdentityTerminalAfter = d }},
		{"certificates", cfg.Certificates, func(d time.Duration) { policy.CertificateTerminalAfter = d }},
		{"ssh_keys", cfg.SSHKeys, func(d time.Duration) { policy.SSHStaleAfter = d }},
		{"access", cfg.Access, func(d time.Duration) { policy.AccessTerminalAfter = d }},
		{"approvals", cfg.Approvals, func(d time.Duration) { policy.ApprovalActorAfter = d }},
		{"profiles", cfg.Profiles, func(d time.Duration) { policy.ProfileActorAfter = d }},
		{"attestations", cfg.Attestations, func(d time.Duration) { policy.AttestationEvidenceAfter = d }},
		{"agents", cfg.Agents, func(d time.Duration) { policy.AgentStaleAfter = d }},
		{"third_party_scans", cfg.ThirdPartyScans, func(d time.Duration) { policy.ThirdPartyScanFindingsAfter = d }},
	} {
		if f.value == "" {
			continue
		}
		d, err := time.ParseDuration(f.value)
		if err != nil {
			return false, 0, policy, fmt.Errorf("privacy retention %s: %w", f.name, err)
		}
		f.set(d)
	}
	return true, interval, policy.WithDefaults(), nil
}

func leafProfileFromConfig(cfg *config.Config) crypto.LeafProfile {
	return crypto.LeafProfile{
		EnforceBoundSubject:   true,
		CRLDistributionPoints: cfg.CA.CRLDistributionPoints,
		OCSPServers:           cfg.CA.OCSPServers,
		IssuingCertificateURL: cfg.CA.IssuerURLs,
		CertificatePolicyOIDs: cfg.CA.CertificatePolicyOIDs,
	}
}

func configureSnapshotCadence(srv *Server, cfg *config.Config) error {
	snapshotInterval, err := cfg.HA.SnapshotIntervalDuration()
	if err != nil {
		return fmt.Errorf("ha snapshot interval: %w", err)
	}
	srv.SetSnapshotInterval(snapshotInterval)
	return nil
}

type runtimeWorker struct {
	stop context.CancelFunc
	done chan struct{}
}

func startRuntimeWorker(parent context.Context, run func(context.Context)) runtimeWorker {
	ctx, stop := context.WithCancel(parent)
	done := make(chan struct{})
	go func() { defer close(done); run(ctx) }()
	return runtimeWorker{stop: stop, done: done}
}

func (w runtimeWorker) Stop() {
	w.stop()
	<-w.done
}

func leaderRuntimeWork(srv *Server) func(context.Context) {
	return func(workCtx context.Context) {
		srv.takeOverInterruptedWork(workCtx)
		srv.wakeWaitingNotices(workCtx)
		workers := []runtimeWorker{
			// First run: the default organization and the one-time setup link.
			startRuntimeWorker(workCtx, srv.RunFirstRun),
			startRuntimeWorker(workCtx, srv.RunDispatcher),
			startRuntimeWorker(workCtx, srv.RunRetention),
			startRuntimeWorker(workCtx, srv.RunAuditAnchoring),
			startRuntimeWorker(workCtx, srv.RunPrivacyRetention),
			startRuntimeWorker(workCtx, srv.RunComplianceReportScheduler),
			startRuntimeWorker(workCtx, srv.RunApplicationSecretMutationReconciler),
			startRuntimeWorker(workCtx, srv.RunIdempotencyGC),
			startRuntimeWorker(workCtx, srv.RunOutboxGC),
			startRuntimeWorker(workCtx, srv.RunActivityLedger),
			startRuntimeWorker(workCtx, srv.RunVaultScratchGC),
			startRuntimeWorker(workCtx, srv.RunOutboxReceiptReconciliation),
			// A236-L4: deleted secrets kept past secrets.deleted_retention go.
			startRuntimeWorker(workCtx, srv.RunDeletedSecretRetention),
			startRuntimeWorker(workCtx, srv.RunProjectionTail),
			startRuntimeWorker(workCtx, srv.RunCertificateReceiptUpkeep),
			startRuntimeWorker(workCtx, srv.RunFederation),
			startRuntimeWorker(workCtx, srv.RunOTLPAuditStream),
			// J1/AUD-52: standing Splunk HEC and Sentinel feeds. This producer
			// selects exact tenant audit ranges and records outbox intent only;
			// the bounded audit-feed family performs every collector call.
			startRuntimeWorker(workCtx, srv.RunAuditFeedScheduler),
			// Every replica: questions about the change history answer from memory.
			startRuntimeWorker(workCtx, srv.RunAuditHistoryWarmUp),
			startRuntimeWorker(workCtx, srv.RunSetupReminders),
			startRuntimeWorker(workCtx, srv.RunTelemetry),
			startRuntimeWorker(workCtx, srv.RunDynamicLeaseWorker),
			startRuntimeWorker(workCtx, srv.RunPAMSessionExpiry),
			// A277: the Slack app's Socket Mode connection, outbound only.
			startRuntimeWorker(workCtx, srv.RunSlackSocketMode),
			// A258: each brokered account's stored credential is signed in
			// with once per interval, read-only.
			startRuntimeWorker(workCtx, srv.RunPAMAccountHealth),
			startRuntimeWorker(workCtx, srv.RunPAMAccountDiscovery),
			// Q6: decoy database logins are checked for use on the leader.
			startRuntimeWorker(workCtx, srv.RunDecoyLoginWatch),
			// G2: what each dynamic-secret lease reaches is read from its target.
			startRuntimeWorker(workCtx, srv.RunDynamicSecretAccessWatch),
			// P6: moved leaked-secret findings close on rotation, read and scan evidence.
			startRuntimeWorker(workCtx, srv.RunSecretMoveClosure),
			// A237: auto scoped secret syncs apply when their sources change.
			startRuntimeWorker(workCtx, srv.RunScopedSyncReconciler),
			// Due secret rotation schedules run on the leader, the same way
			// POST /api/v1/secrets/rotation-schedules/run-due runs them.
			startRuntimeWorker(workCtx, srv.RunSecretRotationScheduler),
			// A265: a recorded switching import's certificates and owners are
			// applied in bounded batches; without this line an import would
			// stay recorded and never reach the inventory.
			startRuntimeWorker(workCtx, srv.RunSwitchingImports),
			// N4: AWS decoy keys are also looked for in the trails their
			// account attachments name: every account of an organization
			// trail, and data events.
			startRuntimeWorker(workCtx, srv.RunAWSHoneyTrails),
			// Q1: access review revoke decisions finish and close on evidence.
			startRuntimeWorker(workCtx, srv.RunNHIReviewReconcile),
			// The sources of open sign-ins are asked again when their time comes.
			startRuntimeWorker(workCtx, srv.RunSignInChecks),
			// X3: migration waves that require observed traffic advance on wire evidence or pause.
			startRuntimeWorker(workCtx, srv.RunMigrationTrafficGate),
			startRuntimeWorker(workCtx, srv.RunCRLScheduler),
			startRuntimeWorker(workCtx, srv.RunLifecycleScheduler),
			startRuntimeWorker(workCtx, srv.RunHostRotationRecovery),
			// Owner decision 2026-10-24: decide, once, the control-plane key
			// generation switch of every tenant that predates it.
			startRuntimeWorker(workCtx, srv.RunControlPlaneKeygenUpgrade),
			// A198: a recorded deployment KEK rotation advances on the leader.
			startRuntimeWorker(workCtx, srv.RunDeploymentKEKRotation),
			startRuntimeWorker(workCtx, srv.RunDiscoveryScheduler),
			// I2: the tenant CMDB reconcile ticker. Without this line a configured
			// schedule would sit in the table and never fire, and the epic's
			// "changes reconcile on a schedule" would be true of the code and
			// false of the running binary.
			startRuntimeWorker(workCtx, srv.RunCMDBScheduler),
			// I5: the MDM poll ticker — the correlation surface's only
			// producer. Without this line the parsers, the event, the routes
			// and the console panel all exist while the table they read is
			// written by nothing, which is precisely the audit's defect class.
			startRuntimeWorker(workCtx, srv.RunMDMPoller),
			// I3: the ITSM ticket intake — "ticket-driven" is the epic's own
			// wording, and without this line a configured intake would sit in
			// its table while requesters re-typed tickets into the console.
			startRuntimeWorker(workCtx, srv.RunTicketIntake),
			// I3: without this line a request that nobody decided would sit in
			// the queue forever, and the queue's size would stop meaning
			// anything — the exact reason the expired state exists.
			startRuntimeWorker(workCtx, srv.RunIssuanceRequestExpiry),
			// A5: without this line the halt logic would be decision code no
			// rollout ever reaches — the exact defect class this backlog keeps
			// finding.
			startRuntimeWorker(workCtx, srv.RunAgentUpgradeCampaigns),
			startRuntimeWorker(workCtx, srv.RunOrderedRollouts),
			startRuntimeWorker(workCtx, srv.RunSnapshotWorker),
			startRuntimeWorker(workCtx, srv.RunRestoreDrillScheduler),
			// D2/D3: periodic endpoint re-verification. This line was missing, and
			// endpoint_verification_scheduler.go is the ONLY producer of
			// endpoint.verify work — so no deployment ever re-probed an endpoint and
			// the acceptance criterion "a renewal that never lands is detected
			// within one interval" could not be met by any running binary.
			startRuntimeWorker(workCtx, srv.RunEndpointVerificationScheduler),
			startRuntimeWorker(workCtx, srv.RunInstallationCheckScheduler),
			// R1: CRL/OCSP endpoint freshness is an observation loop. Without
			// this registered producer, the relay executor and health view remain
			// library-only and no running binary ever asks an internal relay to look.
			startRuntimeWorker(workCtx, srv.RunRevocationHealthScheduler),
			// A213: the only producer of CT inclusion results; without it every
			// verified SCT would stay pending.
			startRuntimeWorker(workCtx, srv.RunCTInclusionScheduler),
			// eMudhra, Part 4: batch GCD over each tenant's RSA keys. Without this
			// line the shared-prime check would be library code no deployment runs.
			startRuntimeWorker(workCtx, srv.RunWeakKeyAudit),
			// A126: records the transit lifecycle facts a failed append or
			// a keyring saved before facts left out of the event log.
			startRuntimeWorker(workCtx, srv.RunTransitFactReconcile),
			startRuntimeWorker(workCtx, srv.RunLicensedBackgroundWorkers),
		}
		<-workCtx.Done()
		for _, worker := range workers {
			worker.Stop()
		}
	}
}

func (s *Server) RunLicensedBackgroundWorkers(ctx context.Context) {
	if len(s.licensedBackgroundWorkers) == 0 {
		<-ctx.Done()
		return
	}
	workers := make([]runtimeWorker, 0, len(s.licensedBackgroundWorkers))
	for _, worker := range s.licensedBackgroundWorkers {
		w := worker
		workers = append(workers, startRuntimeWorker(ctx, func(workerCtx context.Context) {
			for workerCtx.Err() == nil {
				start := time.Now()
				err := w.Run(workerCtx)
				if workerCtx.Err() != nil {
					return
				}
				s.observeLicensedBackgroundWorker(w.Name(), start, err)
				if err != nil && s.logger != nil {
					s.logger.Error("licensed background worker stopped; restarting",
						slog.String("worker", w.Name()), slog.String("error", err.Error()))
				}
				select {
				case <-workerCtx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}))
	}
	<-ctx.Done()
	for _, worker := range workers {
		worker.Stop()
	}
}

func (s *Server) observeLicensedBackgroundWorker(name string, start time.Time, err error) {
	feature, action, ok := licensedWorkerTelemetry(name)
	if !ok || s.featureMetrics == nil {
		return
	}
	outcome := observ.OutcomeSuccess
	if err != nil {
		outcome = observ.OutcomeError
	}
	s.featureMetrics.Observe(feature, action, outcome, time.Since(start).Seconds())
}

func licensedWorkerTelemetry(name string) (feature, action string, ok bool) {
	switch name {
	case "pcas.checkpoints":
		return "pcas_checkpoint", "worker", true
	case "pcas.misissuance":
		return "pcas_monitor", "worker", true
	case "pcas.retirement":
		return "pcas_retirement", "worker", true
	default:
		return "", "", false
	}
}

func startBackgroundRuntime(ctx context.Context, cfg *config.Config, srv *Server, st *store.Store, logger *slog.Logger) (func(), <-chan error, error) {
	var campaign time.Duration
	if cfg.HA.LeaderElectionEnabled() {
		var err error
		campaign, err = cfg.HA.LeaderCampaignIntervalDuration()
		if err != nil {
			return nil, nil, fmt.Errorf("ha leader campaign interval: %w", err)
		}
	}
	// Bind an active Workload API before the HTTP listener can advertise it.
	// A dormant eval profile keeps the socket absent until activation, but its
	// directory and any existing path are checked before startup proceeds.
	var spiffeListener net.Listener
	if srv.protocols != nil && srv.protocols.spiffe != nil {
		var err error
		path := srv.protocols.spiffe.socket
		if srv.protocols.activation == nil || srv.protocols.activation.Active() {
			spiffeListener, err = spiffe.ListenWorkloadAPI(path)
		} else {
			err = spiffe.PrepareWorkloadSocket(path)
			if srv.protocolProfile != nil {
				srv.protocolProfile.bindWorkloadAPI = func() (net.Listener, error) { return spiffe.ListenWorkloadAPI(path) }
				srv.protocolProfile.serveWorkloadAPI = func(ln net.Listener) { srv.protocols.spiffe.activated = ln }
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("start enabled SPIFFE Workload API: %w", err)
		}
	}
	if _, port, _ := net.SplitHostPort(cfg.Server.Addr); port == "0" && srv.firstRun != nil {
		srv.firstRun.listenerReady = make(chan struct{})
	}
	publicationListener, err := srv.listenPublicationHTTP()
	if err != nil {
		if spiffeListener != nil {
			_ = spiffeListener.Close()
		}
		return nil, nil, err
	}
	// A rehearsal copy starts no worker that sends, schedules, listens or writes:
	// every one of them would act on the original installation's behalf. Only the
	// watch on its own signer runs, so that readiness stays truthful.
	if cfg.RehearsalCopy.Enabled {
		signer := startRuntimeWorker(ctx, srv.RunSignerMonitor)
		return signer.Stop, make(chan error), nil
	}
	leaderCtx, stopLeader := context.WithCancel(ctx)
	leaderDone := make(chan struct{})
	if cfg.HA.LeaderElectionEnabled() {
		name := replicaName(cfg.Server.Addr)
		elector := leader.New(st, leaderRuntimeWork(srv), leader.WithLogger(logger), leader.WithInterval(campaign), leader.WithName(name))
		srv.replica.set(name, elector)
		go func() { defer close(leaderDone); elector.Run(leaderCtx) }()
		logger.Info("leader election enabled; continuous background workers run on the elected leader only (RESIL-004)")
	} else {
		srv.replica.set(replicaName(cfg.Server.Addr), nil)
		go func() { defer close(leaderDone); leaderRuntimeWork(srv)(leaderCtx) }()
		logger.Info("leader election disabled; running continuous background workers on this single replica")
	}
	signerW := startRuntimeWorker(ctx, srv.RunSignerMonitor)
	fleetW := startRuntimeWorker(ctx, srv.RunAgentFleetMonitor)
	renewalW := startRuntimeWorker(ctx, srv.RunRenewalHealthMonitor)
	runtimeFailure := make(chan error, 1)
	srv.spiffeBoundListener = spiffeListener
	srv.spiffeRuntimeFailure = runtimeFailure
	spiffeW := startRuntimeWorker(ctx, srv.RunSPIFFE)
	agentW := startRuntimeWorker(ctx, srv.RunAgentChannel)
	agentHTTPRenewalW := startRuntimeWorker(ctx, srv.RunAgentHTTPRenewal)
	publicationW := startRuntimeWorker(ctx, func(ctx context.Context) { srv.runPublicationHTTP(ctx, publicationListener) })
	estMTLSW := startRuntimeWorker(ctx, srv.RunESTMTLS)
	kmipW := startRuntimeWorker(ctx, srv.RunKMIP)
	acmeEmailW := startRuntimeWorker(ctx, srv.RunACMEEmailIntake) // P15: RFC 8823 replies over SMTP
	// M1: every replica records the API-token uses it served.
	usageW := startRuntimeWorker(ctx, srv.RunCredentialUsageRecorder)
	// C0153/C0156: every replica keeps the SCEP/CMP RA identity fresh: it
	// replaces certificates that are due or revoked, and picks up an identity
	// another replica issued, without a restart.
	protocolRAW := startRuntimeWorker(ctx, srv.RunProtocolRARotation)
	logMountedSurfaces(srv, logger)
	return func() {
		stopLeader()
		<-leaderDone
		signerW.Stop()
		fleetW.Stop()
		renewalW.Stop()
		spiffeW.Stop()
		agentW.Stop()
		agentHTTPRenewalW.Stop()
		publicationW.Stop()
		estMTLSW.Stop()
		kmipW.Stop()
		acmeEmailW.Stop()
		usageW.Stop()
		protocolRAW.Stop()
	}, runtimeFailure, nil
}

func logMountedSurfaces(srv *Server, logger *slog.Logger) {
	if served := srv.ServedProtocols(); len(served) > 0 {
		logger.Info("served issuance protocols mounted", slog.Any("protocols", served))
	}
	if addr := srv.AgentChannelAddr(); addr != "" {
		logger.Info("served agent steady-state mTLS gRPC channel mounted",
			slog.String("addr", addr), slog.Bool("agent_ca_in_signer", srv.OutOfProcessAgentCA()))
	}
	if addr := srv.AgentHTTPRenewalAddr(); addr != "" {
		logger.Info("served embedded-agent HTTP renewal mTLS listener mounted",
			slog.String("addr", addr), slog.Bool("agent_ca_in_signer", srv.OutOfProcessAgentCA()))
	}
	if addr := srv.PublicationHTTPAddr(); addr != "" {
		logger.Info("publishing CRL, OCSP and CA certificates over plain HTTP", slog.String("addr", addr))
	}
	if addr := srv.KMIPAddr(); addr != "" {
		logger.Info("served KMIP mTLS listener mounted", slog.String("addr", addr))
	}
	if addr := srv.ACMEEmailIntakeAddr(); addr != "" {
		logger.Info("served ACME email reply intake (SMTP, RFC 8823) mounted", slog.String("addr", addr))
	}
	if srv.apiAISurfaceServed() {
		logger.Info(aiSurfaceMountedMessage(srv.apiAIWriteToolsServed()))
	}
	for _, worker := range srv.licensedBackgroundWorkers {
		logger.Info("licensed background worker mounted", slog.String("worker", worker.Name()))
	}
}

func serveRuntime(ctx context.Context, cfg *config.Config, srv *Server, logger *slog.Logger, stopBackground func(), runtimeFailure <-chan error, agent LocalAgent) error {
	httpSrv := mainHTTPServer(srv.Handler())
	ln, err := net.Listen("tcp", cfg.Server.Addr)
	if err != nil {
		stopBackground()
		_ = srv.shutdownForRun(ctx)
		return fmt.Errorf("listen %s: %w", cfg.Server.Addr, err)
	}
	if f := srv.firstRun; f != nil && f.listenerReady != nil {
		host, _, _ := net.SplitHostPort(cfg.Server.Addr)
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		f.settings.BindAddr = net.JoinHostPort(host, port)
		close(f.listenerReady)
	}
	logger.Info("control plane listener bound", slog.String("addr", ln.Addr().String()))
	// With an address of its own the published port, not this one, is what a browser opens.
	if cfg.RehearsalCopy.Enabled && cfg.RehearsalCopy.Addr == "" {
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		logger.Warn("open the rehearsal copy in a browser on this computer", slog.String("url", "https://localhost:"+port))
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- serveControlPlane(httpSrv, ln, cfg.Server.TLS, os.Stderr, srv.servingWith) }()
	var agentDone chan error
	var stopAgent context.CancelFunc
	if agent != nil {
		var agentCtx context.Context
		agentCtx, stopAgent = context.WithCancel(ctx)
		agentDone = make(chan error, 1)
		go func() {
			agentDone <- agent(agentCtx, ln.Addr().String(), func(ctx context.Context) ([]byte, error) {
				return srv.demoAgentToken(ctx, cfg)
			})
		}()
	}

	var failure error
	select {
	case <-ctx.Done():
	case failure = <-runtimeFailure:
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			failure = fmt.Errorf("serve: %w", err)
		}
	case err := <-agentDone:
		agentDone = nil // the companion has already exited
		if ctx.Err() == nil {
			if err == nil {
				err = errors.New("agent exited before the server stopped")
			}
			failure = fmt.Errorf("demo: %w", err)
		}
	}
	if stopAgent != nil {
		stopAgent()
		if agentDone != nil {
			<-agentDone
		}
	}
	if failure != nil {
		_ = httpSrv.Close()
	}
	logger.Info("control plane shutting down")
	stopBackground()
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	httpSrv.RegisterOnShutdown(srv.endLongReads)
	_ = httpSrv.Shutdown(shutCtx)
	return errors.Join(failure, srv.shutdownForRun(shutCtx))
}

// mainHTTPServer caps the time a peer may take to send a body or receive a
// response. ReadHeaderTimeout alone clears the deadline after headers and lets
// a slow POST hold an API worker indefinitely.
func mainHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: time.Minute, WriteTimeout: 2 * time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
	}
}

// AgentCACertFile resolves where the agent CA certificate is persisted (WIRE-004), so
// the agent CA (key in the signer) is stable across restarts. An unset config value
// defaults under the data directory, alongside the issuing CA cert.
func AgentCACertFile(cfg *config.Config) string {
	if cfg.AgentChannel.CACertFile != "" {
		return cfg.AgentChannel.CACertFile
	}
	return "data/ca/agent-ca.crt"
}

// agentHeartbeatInterval resolves the agent channel's next-beat hint (already
// validated to parse), defaulting to zero (the server applies its own default) when
// unset.
func agentHeartbeatInterval(cfg *config.Config) time.Duration {
	d, _ := cfg.AgentChannel.HeartbeatIntervalDuration()
	return d
}

// agentRenewExpiredFor resolves agent_channel.renew_expired_for (already validated).
func agentRenewExpiredFor(cfg *config.Config) time.Duration {
	d, _ := cfg.AgentChannel.RenewExpiredForDuration()
	return d
}

// agentClockSkewWarning resolves agent_channel.clock_skew_warning (already
// validated), defaulting to config.DefaultAgentClockSkewWarning.
func agentClockSkewWarning(cfg *config.Config) time.Duration {
	d, err := cfg.AgentChannel.ClockSkewWarningDuration()
	if err != nil {
		return config.DefaultAgentClockSkewWarning
	}
	return d
}

func siblingBinary(name string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}
	return filepath.Join(filepath.Dir(exe), name), nil
}

// explainBundledPostgresFailure says what to do when the bundled database cannot run.
// "initdb: no such file or directory" means the system lacks a library the bundled
// binary needs, which is how the container image is built: it carries the control
// plane alone.
func explainBundledPostgresFailure(err error) error {
	text := err.Error()
	if !strings.Contains(text, "initdb") || !strings.Contains(text, "no such file or directory") {
		return err
	}
	return fmt.Errorf("the bundled PostgreSQL cannot run on this system, which usually means this container image: it carries no database. "+
		"Point trstctl at an external PostgreSQL with TRSTCTL_POSTGRES_MODE=external and TRSTCTL_POSTGRES_DSN, "+
		"or start the Compose evaluation (docker compose -f deploy/docker/docker-compose.yml up -d --wait), which brings its own database: %w", err)
}

// openDatastore resolves the PostgreSQL datastore per config (R4.5). External mode
// connects to a deployed cluster by DSN. Bundled mode starts the embedded
// single-node Postgres for evaluation and returns a stop function (nil for
// external). An invalid mode fails fast — there is no default that silently cannot
// serve.
func openDatastore(cfg *config.Config, logger *slog.Logger) (dsn string, stop func() error, err error) {
	pg := cfg.Postgres
	switch pg.Mode {
	case config.PostgresExternal:
		if pg.DSN == "" {
			return "", nil, errors.New("server: external Postgres requires a DSN (set TRSTCTL_POSTGRES_DSN), or use TRSTCTL_POSTGRES_MODE=bundled for single-node evaluation")
		}
		return pg.DSN, nil, nil
	case config.PostgresBundled:
		if err := checkBundledPostgresUser(os.Geteuid()); err != nil {
			return "", nil, err
		}
		if err := refuseBesideRunningServer(cfg.NATS); err != nil {
			return "", nil, err
		}
		logger.Info("starting bundled single-node PostgreSQL for evaluation",
			slog.String("data_dir", pg.DataDir),
			slog.String("note", "production should run TRSTCTL_POSTGRES_MODE=external against a managed cluster"))
		done := reportSlowStart(logger, 15*time.Second, "bundled PostgreSQL", bundledPGStartTimeout)
		dsn, stop, err := startBundledPostgres(pg)
		done()
		if err != nil {
			return "", nil, explainBundledPostgresFailure(err)
		}
		logger.Info("bundled PostgreSQL ready", slog.Int("port", bundledPort(pg)))
		return dsn, stop, nil
	default:
		return "", nil, fmt.Errorf("server: invalid postgres.mode %q (want %q or %q)", pg.Mode, config.PostgresExternal, config.PostgresBundled)
	}
}

// reportSlowStart says every so often that what is still starting, so nobody takes a slow first
// start for one that hangs. The returned function ends the reports.
func reportSlowStart(logger *slog.Logger, every time.Duration, what string, limit time.Duration) func() {
	started, stop, ended := time.Now(), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				logger.Info(what+" is still starting",
					slog.String("elapsed", time.Since(started).Round(time.Second).String()), slog.String("limit", limit.String()))
			}
		}
	}()
	return func() {
		close(stop)
		<-ended
	}
}

// buildPluginConfig turns the operator's config.Plugins block into a server
// PluginConfig (EXC-WIRE-05; ARCH-007/SUPPLY-004): it reads each trusted Ed25519
// public-key PEM file and assembles the capability grant the loaded connector
// plugins run under. Disabled config yields the zero PluginConfig, leaving the
// served plugin surface off. It fails closed on an unreadable key file, so a
// misconfigured trust set is a startup error rather than a silently-unverified
// plugin path; the per-key PEM parse itself happens inside the plugin host when
// the trust policy is built.
func buildPluginConfig(p config.Plugins) (PluginConfig, error) {
	if !p.Enabled {
		return PluginConfig{}, nil
	}
	var keys [][]byte
	for _, f := range p.TrustedKeyFiles {
		pem, err := os.ReadFile(f) // #nosec G304 -- operator-configured local file path from deployment config (CWE-22)
		if err != nil {
			return PluginConfig{}, fmt.Errorf("read trusted plugin key %q: %w", f, err)
		}
		keys = append(keys, pem)
	}
	grant := pluginhost.NewGrant(toCapabilities(p.Capabilities)...)
	for _, prefix := range p.PathPrefixes {
		// Constrain both filesystem capabilities to the configured prefixes
		// (defense-in-depth; ignored for a capability that is not granted).
		grant = grant.WithPathPrefix(pluginhost.CapFSRead, prefix).WithPathPrefix(pluginhost.CapFSWrite, prefix)
	}
	return PluginConfig{
		Dir:              p.Dir,
		CADir:            p.CADir,
		CABindings:       p.CABindings,
		DNSDir:           p.DNSDir,
		ConnectorDir:     p.ConnectorDir,
		TrustedKeyPEMs:   keys,
		PinnedDigestsHex: p.PinnedDigests,
		HighWaterPath:    p.HighWaterFile,
		Grant:            grant,
		CAGrant:          grant,
		DNSGrant:         grant,
		ConnectorGrant:   grant,
	}, nil
}

// toCapabilities maps configured capability names to the plugin host's typed
// capabilities. Unknown names are dropped here (config.Validate already rejects
// them, so this never silently widens a grant).
func toCapabilities(names []string) []pluginhost.Capability {
	out := make([]pluginhost.Capability, 0, len(names))
	for _, n := range names {
		switch n {
		case "fs.read":
			out = append(out, pluginhost.CapFSRead)
		case "fs.write":
			out = append(out, pluginhost.CapFSWrite)
		case "net.dial":
			out = append(out, pluginhost.CapNetDial)
		case "process.exec":
			out = append(out, "process.exec") // connector.CapExec value
		}
	}
	return out
}

// parseMaintenanceWindows turns the configured specs into a window set.
//
// An empty configuration yields an empty set, which ALLOWS everything: an
// operator who configured no windows has not asked for a freeze, and defaulting
// to closed would turn an upgrade into a fleet-wide expiry event.
func parseMaintenanceWindows(specs []string) (lifecycle.WindowSet, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make(lifecycle.WindowSet, 0, len(specs))
	for _, spec := range specs {
		w, err := lifecycle.ParseWindow(spec)
		if err != nil {
			return nil, fmt.Errorf("lifecycle.maintenance_windows %q: %w", spec, err)
		}
		out = append(out, w)
	}
	return out, nil
}

// apiTokenMaxLifetimeFromConfig reads auth.api_tokens.max_lifetime (validated at
// startup) for the served API token mint (F267).
func apiTokenMaxLifetimeFromConfig(cfg *config.Config) *time.Duration {
	d, err := cfg.Auth.APITokens.MaxLifetimeValue()
	if err != nil {
		d = config.DefaultAPITokenMaxLifetime
	}
	return &d
}

// secretValidityChecker builds the leaked-secret validity checker (P14) when
// it is enabled; its client is the egress-safe one, so a check reaches only
// public provider endpoints.
func secretValidityChecker(cfg config.SecretValidityChecks) *validity.Checker {
	if !cfg.Enabled {
		return nil
	}
	return validity.New(validity.Config{Providers: cfg.Providers, Endpoints: cfg.Endpoints, Allowlist: cfg.Allowlist, Rates: cfg.Rates,
		Client: netsec.SafeClient(10 * time.Second)})
}

// tenantKeyDomainMinRotationInterval reads the validated setting.
func tenantKeyDomainMinRotationInterval(cfg *config.Config) time.Duration {
	interval, err := cfg.Secrets.TenantKeyDomainMinRotationIntervalDuration()
	if err != nil {
		return time.Hour
	}
	return interval
}

// warnOfRestore says once, at the first start after a restore, that the
// deployment went back in time: in the log of this process and in the audit log
// of every organization. The notice stays open for administrators until one of
// them confirms it.
func warnOfRestore(ctx context.Context, st *store.Store, log *events.Log, logger *slog.Logger) {
	// The audit records come first: a start that cannot write them leaves the
	// notice unlogged, and the next start writes them under the same event IDs.
	if err := recordRestoreInAudit(ctx, st, log); err != nil {
		logger.Warn("could not record the restore in the audit log; the next start tries again", slog.String("error", err.Error()))
		return
	}
	notice, err := st.RestoreNoticeToLog(ctx)
	if err != nil {
		logger.Warn("could not read the restore notice", slog.String("error", err.Error()))
		return
	}
	if notice == nil {
		return
	}
	logger.Warn("this deployment was restored from a backup: whatever was revoked, removed or changed after the backup is undone; check it with the checklist in docs/disaster-recovery.md, section \"After a restore\"",
		slog.Time("restored_to", notice.CutAt), slog.Time("restored_at", notice.RestoredAt))
}

func recordRestoreInAudit(ctx context.Context, st *store.Store, log *events.Log) error {
	restored, err := st.UnloggedRestores(ctx)
	if err != nil {
		return err
	}
	for _, organization := range restored {
		data, err := json.Marshal(projections.RestoreCompleted{CutAt: organization.CutAt.UTC(), RestoredAt: organization.RestoredAt.UTC()})
		if err != nil {
			return err
		}
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("restore-completed\x00"+organization.TenantID+"\x00"+
			organization.RestoredAt.UTC().Format(time.RFC3339Nano))).String()
		if _, err := log.Append(ctx, events.Event{ID: id, Type: projections.EventRestoreCompleted,
			TenantID: organization.TenantID, Data: data}); err != nil {
			return err
		}
	}
	return nil
}
