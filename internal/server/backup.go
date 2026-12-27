// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/historycontinuity"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// backupIntegrityLabel domain-separates the derived backup HMAC key from any other
// use of the deployment KEK material.
const backupIntegrityLabel = "trstctl/backup-integrity/v1"

// EditionProjectionOptionsFactory is the feature-neutral one-shot recovery
// seam. Tagged edition composition may return projection options after the
// recovery datastore and event log exist; core never imports edition code.
type EditionProjectionOptionsFactory func(
	context.Context,
	*config.Config,
	*license.Manager,
	*store.Store,
	*events.Log,
) ([]projections.Option, error)

func recoveryProjectionOptions(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	log *events.Log,
	auditKey *jose.SigningKey,
	factories []EditionProjectionOptionsFactory,
	extra ...projections.Option,
) ([]projections.Option, error) {
	return recoveryProjectionOptionsWithCustody(ctx, cfg, st, log, auditKey, nil, factories, extra...)
}

func recoveryProjectionOptionsWithCustody(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	log *events.Log,
	auditKey *jose.SigningKey,
	core *runTenantCustodyCore,
	factories []EditionProjectionOptionsFactory,
	extra ...projections.Option,
) ([]projections.Option, error) {
	if auditKey == nil {
		return nil, errors.New("recovery requires the restored audit signing key to verify restore-drill history")
	}
	cadence, err := ownershipAttestationCadenceFromConfig(cfg.Lifecycle)
	if err != nil {
		return nil, err
	}
	// Recovery validates the same ownership authority as the running server.
	// Core options must not depend on the presence of an edition factory.
	options := ownershipProjectionOptions(cadence)
	options = append(options, projections.WithRestoreDrillVerificationKeys(auditKey.JWKS()))
	options = append(options, projections.WithCanonicalEventSource(log))
	if core != nil {
		if st == nil || core.access == nil || core.keyring == nil || core.registry == nil {
			return nil, errors.New("recovery requires complete configured tenant custody")
		}
		access := core.access
		recoveryAccess := func(operationID string) (tenantseal.Access, error) {
			reader, err := st.NewTenantKeyRecoveryDomainStore(operationID)
			if err != nil {
				return nil, err
			}
			return tenantseal.NewAccess(reader, core.keyring, core.registry)
		}
		options = append(options,
			projections.WithApplicationSecretReceiptVerifier(func(verifyCtx context.Context, tenantID string, mutation projections.ApplicationSecretMutation) error {
				return tenantseal.AuthenticateApplicationSecretMutationContainers(verifyCtx, access, tenantID, mutation)
			}),
			projections.WithRewrapPairVerifier(func(verifyCtx context.Context, tenantID string, before, after, aad []byte) (bool, error) {
				return tenantseal.VerifyRewrapPair(verifyCtx, access, tenantID, before, after, aad)
			}),
			projections.WithApplicationSecretRecoveryVerifierFactory(func(operationID string) (func(context.Context, string, projections.ApplicationSecretMutation) error, error) {
				staged, err := recoveryAccess(operationID)
				if err != nil {
					return nil, err
				}
				return func(verifyCtx context.Context, tenantID string, mutation projections.ApplicationSecretMutation) error {
					return tenantseal.AuthenticateApplicationSecretMutationContainers(verifyCtx, staged, tenantID, mutation)
				}, nil
			}),
			projections.WithRewrapRecoveryPairVerifierFactory(func(operationID string) (func(context.Context, string, []byte, []byte, []byte) (bool, error), error) {
				staged, err := recoveryAccess(operationID)
				if err != nil {
					return nil, err
				}
				return func(verifyCtx context.Context, tenantID string, before, after, aad []byte) (bool, error) {
					return tenantseal.VerifyRewrapPair(verifyCtx, staged, tenantID, before, after, aad)
				}, nil
			}),
		)
	}
	options = append(options, extra...)
	if len(factories) == 0 {
		return options, nil
	}
	licenseCfg := cfg
	if strings.TrimSpace(cfg.License.File) != "" && strings.TrimSpace(cfg.License.InstallID) == "" {
		// A full restore runs before the startup step that resolves this
		// installation's ID, so a license-bearing environment failed with
		// "installation id is required". Use the identity the restored
		// database carries, which the license names; without one there is no
		// licensed state to rebuild, so recovery goes on unlicensed and the
		// next start loads the license as usual.
		copied := *cfg
		if identity, err := st.InstallationIdentity(ctx); err == nil && identity.InstallID != "" {
			copied.License.InstallID = identity.InstallID
		} else {
			copied.License.File = ""
		}
		licenseCfg = &copied
	}
	lic, err := loadConfiguredLicense(licenseCfg, license.TrustedKeys())
	if err != nil {
		return nil, fmt.Errorf("load license for recovery projections: %w", err)
	}
	for _, factory := range factories {
		if factory == nil {
			continue
		}
		added, err := factory(ctx, cfg, lic, st, log)
		if err != nil {
			return nil, err
		}
		options = append(options, added...)
	}
	return options, nil
}

// backupIntegrityKey derives the HMAC integrity key for the event-log backup
// (OPS-006) from the deployment KEK, so a valid keyed backup is bound to THIS
// deployment without reading or deriving from a signing private key. It returns
// nil when no KEK exists yet; full-backup paths reject that missing key.
// Derivation routes through the crypto boundary and the transient KEK bytes are
// wiped immediately (AUD-63 / AN-3 / AN-8).
func backupIntegrityKey(cfg *config.Config) ([]byte, error) {
	path := cfg.Secrets.KEKFile
	if path == "" {
		return nil, nil
	}
	raw, err := secretfile.Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// No deployment KEK yet (e.g. a never-started fresh deployment):
			// Event-only backup can still use its legacy checksum-only format.
			return nil, nil
		}
		return nil, fmt.Errorf("read deployment KEK for backup integrity: %w", err)
	}
	defer secret.Wipe(raw)
	return crypto.HMACSHA256(raw, []byte(backupIntegrityLabel)), nil
}

// verifyConfiguredFullBackup checks the manifest against the deployment key
// before its artifact hashes can support a recovery readiness verdict.
func verifyConfiguredFullBackup(cfg *config.Config, dir string) (backup.VerifyReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	key, err := backupIntegrityKey(cfg)
	if err != nil {
		return backup.VerifyReport{}, err
	}
	defer secret.Wipe(key)
	report, err := backup.VerifyAuthenticatedFullBackupContext(ctx, dir, key)
	if err != nil {
		return report, err
	}
	if manifest, err := backup.ReadFullManifest(filepath.Join(dir, backup.FullManifestName)); err == nil {
		noteMissingControlPlaneKeys(cfg, manifest, &report)
	}
	return report, nil
}

// noteMissingControlPlaneKeys fails the verification of a backup that lacks the
// replicas' sealed verdict key when this layout keeps it outside the signer's
// store. Without it, a restored control plane cannot start.
func noteMissingControlPlaneKeys(cfg *config.Config, manifest backup.FullManifest, report *backup.VerifyReport) {
	if _, split := controlPlaneKeysDir(cfg); !split {
		return
	}
	if _, ok := manifestArtifact(manifest, controlPlaneKeysArtifact); ok {
		return
	}
	report.Verified = false
	report.Checks = append(report.Checks, backup.ArtifactCheck{
		Name: controlPlaneKeysArtifact, Required: true,
		Detail: "the backup does not hold the control plane's sealed verdict key; take a new full backup",
	})
}

// configureBackupManifestIdentity installs the deployment key that signs backup
// manifests and the anchors whose artifacts this deployment will restore.
//
// Both are operator-supplied rather than derived from the KEK. That is the whole
// point of H5b: the HMAC already binds an artifact to whoever holds the same
// integrity key, which a disaster-recovery target never does — it has a different
// KEK by construction. A signature checked against a trust anchor is the only
// form of authenticity that survives the move to a fresh deployment.
func configureBackupManifestIdentity(cfg *config.Config) (backup.PostgresStateIdentity, error) {
	var id backup.PostgresStateIdentity
	if path := strings.TrimSpace(cfg.Backup.ManifestSigningKeyFile); path != "" {
		pem, err := secretfile.Load(path)
		if err != nil {
			return backup.PostgresStateIdentity{}, fmt.Errorf("read backup manifest signing key: %w", err)
		}
		defer secret.Wipe(pem)
		ls, err := crypto.LockedKeyFromPKCS8PEM(pem)
		if err != nil {
			return backup.PostgresStateIdentity{}, fmt.Errorf("parse backup manifest signing key: %w", err)
		}
		// The key stays in locked, zeroable memory (AN-8); only the message-signing
		// adapter is handed to the backup writer. The identity travels as an
		// EXPLICIT value (K1/V32): a signer-less configuration yields a
		// signer-less identity, never an inherited stale one, and the nightly
		// drill re-deriving it cannot mutate shared process state.
		id.Signer = crypto.SignerFromDigestSigner(ls)
	}
	anchors := make([][]byte, 0, len(cfg.Backup.TrustedManifestKeyFiles))
	for _, path := range cfg.Backup.TrustedManifestKeyFiles {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		pemBytes, err := os.ReadFile(path) // #nosec G304 -- operator-configured public trust anchor path (CWE-22)
		if err != nil {
			return backup.PostgresStateIdentity{}, fmt.Errorf("read trusted backup manifest key %q: %w", path, err)
		}
		pub, err := crypto.ParsePublicKeyPEM(pemBytes)
		if err != nil {
			return backup.PostgresStateIdentity{}, fmt.Errorf("parse trusted backup manifest key %q: %w", path, err)
		}
		anchors = append(anchors, pub.DER)
	}
	id.TrustAnchors = anchors
	return id, nil
}

// RunBackup writes a portable backup of the event log (the AN-2 source of truth)
// to path and returns the number of events backed up. It requires an external
// event store — the datastore an operator actually backs up — and fails fast
// otherwise (a bundled/embedded store is per-process and not a backup target).
func RunBackup(ctx context.Context, cfg *config.Config, path string) (int, error) {
	if cfg.NATS.Mode != config.NATSExternal || cfg.NATS.URL == "" {
		return 0, errors.New("backup requires an external event store (set TRSTCTL_NATS_MODE=external and TRSTCTL_NATS_URL)")
	}
	if cfg.Postgres.Mode != config.PostgresExternal || cfg.Postgres.DSN == "" {
		return 0, errors.New("backup requires external Postgres coordination (set TRSTCTL_POSTGRES_MODE=external and TRSTCTL_POSTGRES_DSN); an event-only backup must hold the deployment history read barrier")
	}
	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return 0, fmt.Errorf("open store for event backup coordination: %w", err)
	}
	defer st.Close()
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		return 0, fmt.Errorf("bootstrap event backup admission: %w", err)
	}
	var count int
	err = st.WithRestoreActivity(ctx, store.RestoreControlTenantID, uuid.NewString(),
		"backup", "event-backup", func(admitted context.Context) error {
			var runErr error
			count, runErr = runBackupAdmitted(admitted, cfg, path, st)
			return runErr
		})
	return count, err
}

func runBackupAdmitted(ctx context.Context, cfg *config.Config, path string, st *store.Store) (int, error) {
	signerRuntime, auditKey, err := openAdminAuditSigningRuntime(ctx, signerLicenseConfig(ctx, cfg, st))
	if err != nil {
		return 0, err
	}
	defer signerRuntime.Close()
	log, _, _, closeSource, err := openConfiguredEventSourceWithExistingCustody(ctx, cfg, st, auditKey, signerRuntime.signer, true, []string{path})
	if err != nil {
		return 0, fmt.Errorf("open event log: %w", err)
	}
	defer closeSource()

	// Event-only backup writes no postgres artifact, so the identity itself is
	// unused here; deriving it still fail-fasts on a broken manifest-key config.
	// Release the locked signer immediately — retaining it would leak mlock'd key
	// material for a validation-only derive (AUD-201 follow-up).
	if validateID, err := configureBackupManifestIdentity(cfg); err != nil {
		return 0, err
	} else {
		validateID.Close()
	}
	key, err := backupIntegrityKey(cfg)
	if err != nil {
		return 0, err
	}
	defer secret.Wipe(key)

	var n int
	opened := false
	err = withRecoveredBackupHistoryRead(ctx, log, st, func(readCtx context.Context) error {
		cut, err := log.LastSequence(readCtx)
		if err != nil {
			return fmt.Errorf("capture event backup cut: %w", err)
		}
		f, err := createOwnerOnlyFile(path)
		if err != nil {
			return fmt.Errorf("create backup file: %w", err)
		}
		opened = true
		defer func() { _ = f.Close() }()

		// The outer shared history view stays held for the complete export. A
		// generation cutover therefore cannot move authority between the first
		// and last exported record.
		n, err = backup.WriteLogWithKeyThrough(readCtx, log, f, key, cut)
		if err != nil {
			return err
		}
		if uint64(n) != cut { // #nosec G115 -- record counts bounded by the event log (CWE-190)
			return fmt.Errorf(
				"event backup contains %d live records through cut %d; logical audit retention creates no source gaps, so refusing legacy or externally damaged history",
				n, cut,
			)
		}
		if err := f.Close(); err != nil { // flush before releasing the read view
			return fmt.Errorf("close backup file: %w", err)
		}
		return nil
	})
	if err != nil && opened {
		// Half a history must not be taken for a backup.
		err = errors.Join(err, os.Remove(path)) // #nosec G703 -- the backup file that this run opened for the operator (CWE-22)
	}
	return n, err
}

type auditCheckpointInventory interface {
	audit.CheckpointSource
	ListAuditCheckpointTenants(context.Context) ([]string, error)
}

// withRecoveredBackupHistoryRead proves every logical audit checkpoint still has
// its complete AN-2 source prefix before a backup pins history. Older builds
// physically pruned that shared source; silently finishing such a prune would
// make projection rebuild lossy. The outer history-operation lock stays held
// through validation and export so retention/rewrite cannot move the boundary.
func withRecoveredBackupHistoryRead(
	ctx context.Context,
	log *events.Log,
	checkpoints auditCheckpointInventory,
	fn func(context.Context) error,
) error {
	if log == nil {
		return errors.New("backup history recovery requires an event log")
	}
	if checkpoints == nil {
		return errors.New("backup history recovery requires an audit checkpoint source")
	}
	if fn == nil {
		return errors.New("backup history recovery requires an export callback")
	}
	return log.WithHistoryOperation(ctx, func(operationCtx context.Context) error {
		if err := verifyRetainedAuditCheckpointSources(operationCtx, log, checkpoints); err != nil {
			return err
		}
		return log.WithHistoryRead(operationCtx, fn)
	})
}

func verifyRetainedAuditCheckpointSources(
	ctx context.Context,
	log *events.Log,
	checkpoints auditCheckpointInventory,
) error {
	ordered, err := checkpoints.ListAuditCheckpointTenants(ctx)
	if err != nil {
		return fmt.Errorf("list audit checkpoint tenants before backup: %w", err)
	}
	sort.Strings(ordered)
	for _, tenantID := range ordered {
		checkpoint, ok, err := checkpoints.LatestAuditCheckpoint(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("read audit checkpoint for tenant %s: %w", tenantID, err)
		}
		if !ok {
			return fmt.Errorf("audit checkpoint inventory named tenant %s without a checkpoint", tenantID)
		}
		if checkpoint.TenantID != tenantID {
			return fmt.Errorf(
				"audit checkpoint tenant mismatch: requested %s, got %s",
				tenantID, checkpoint.TenantID,
			)
		}
		if err := audit.VerifyCheckpointSourceRetained(ctx, log, checkpoint); err != nil {
			return fmt.Errorf("verify audit checkpoint source before backup: %w", err)
		}
	}
	return nil
}

// RunFullBackup writes a complete trstctl disaster-recovery artifact directory:
// event log, independent PostgreSQL state, required key/certificate files, and a
// manifest with hashes and recovery classes.
func RunFullBackup(ctx context.Context, cfg *config.Config, dir string) (backup.FullManifest, error) {
	if cfg.Postgres.Mode != config.PostgresExternal || cfg.Postgres.DSN == "" {
		return backup.FullManifest{}, errors.New("full backup requires an external Postgres (set TRSTCTL_POSTGRES_MODE=external and TRSTCTL_POSTGRES_DSN)")
	}
	if cfg.NATS.Mode != config.NATSExternal || cfg.NATS.URL == "" {
		return backup.FullManifest{}, errors.New("full backup requires an external event store (set TRSTCTL_NATS_MODE=external and TRSTCTL_NATS_URL)")
	}
	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return backup.FullManifest{}, fmt.Errorf("open store for full backup: %w", err)
	}
	defer st.Close()
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		return backup.FullManifest{}, fmt.Errorf("bootstrap full backup admission: %w", err)
	}
	removePartial, err := partialBackupRemover(dir)
	if err != nil {
		return backup.FullManifest{}, err
	}
	var manifest backup.FullManifest
	err = st.WithRestoreActivity(ctx, store.RestoreControlTenantID, uuid.NewString(),
		"backup", "full-backup", func(admitted context.Context) error {
			var runErr error
			manifest, runErr = runFullBackupAdmitted(admitted, cfg, dir, st)
			return runErr
		})
	if err != nil {
		if removeErr := removePartial(); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("full backup: remove the unfinished set in %s: %w", dir, removeErr))
		}
	}
	return manifest, err
}

// backupSchema reads which schema version the database is at. A database that a
// newer release migrated is refused: this program does not know what it holds.
func backupSchema(ctx context.Context, st *store.Store) (int64, error) {
	plan, err := st.UpgradePlan(ctx)
	if err != nil {
		return 0, fmt.Errorf("full backup: read the schema version of the database: %w", err)
	}
	if plan.SchemaVersion > plan.BinaryVersion {
		return 0, fmt.Errorf("full backup: the database is at schema version %d and this program knows up to %d, so it cannot tell what a backup would leave out. "+
			"Take the backup with the release that runs on this database, or with a newer one", plan.SchemaVersion, plan.BinaryVersion)
	}
	return plan.SchemaVersion, nil
}

func runFullBackupAdmitted(ctx context.Context, cfg *config.Config, dir string, st *store.Store) (backup.FullManifest, error) {
	// Refuse a control-plane-only volume view before creating any artifact bytes
	// or asking the signer to create an audit handle.
	if err := requireFullBackupSignerCustody(signerCustodyDir(cfg), issuingCAHandle); err != nil {
		return backup.FullManifest{}, err
	}
	schema, err := backupSchema(ctx, st)
	if err != nil {
		return backup.FullManifest{}, err
	}
	// See backup.LastPlainStreamSchema: the release that runs on such a database
	// must be able to restore the set.
	olderForm := schema > 0 && schema <= backup.LastPlainStreamSchema
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return backup.FullManifest{}, fmt.Errorf("create full backup dir: %w", err)
	}
	if err := tightenBackupDir(dir); err != nil {
		return backup.FullManifest{}, err
	}
	enc, err := fullBackupEncryptionForNewBackup(cfg)
	if err != nil {
		return backup.FullManifest{}, err
	}
	defer enc.wipe()
	if !enc.enabled() && !enc.allowUnencrypted {
		return backup.FullManifest{}, errors.New("full backup requires TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE because the artifact captures signer/audit secrets; set TRSTCTL_BACKUP_ALLOW_UNENCRYPTED=true only for an explicit lab override")
	}

	signerRuntime, auditKey, err := openAdminAuditSigningRuntime(ctx, signerLicenseConfig(ctx, cfg, st))
	if err != nil {
		return backup.FullManifest{}, err
	}
	defer signerRuntime.Close()
	if err := requireFullBackupSignerCustody(signerCustodyDir(cfg), issuingCAHandle, "audit-export"); err != nil {
		return backup.FullManifest{}, err
	}
	log, protection, _, closeSource, err := openConfiguredEventSourceWithExistingCustody(ctx, cfg, st, auditKey, signerRuntime.signer, true, []string{dir})
	if err != nil {
		return backup.FullManifest{}, fmt.Errorf("open event log for full backup: %w", err)
	}
	defer closeSource()

	var (
		tx            *backup.PostgresStateSnapshot
		eventCut      uint64
		cutAt         time.Time
		eventArtifact backup.Artifact
	)
	manifestIdentity, err := configureBackupManifestIdentity(cfg)
	if err != nil {
		return backup.FullManifest{}, err
	}
	defer manifestIdentity.Close()
	key, err := backupIntegrityKey(cfg)
	if err != nil {
		return backup.FullManifest{}, err
	}
	defer secret.Wipe(key)
	if err := withRecoveredBackupHistoryRead(ctx, log, st, func(readCtx context.Context) error {
		if err := st.WithBackupWriteFence(readCtx, func(fenceCtx context.Context) error {
			var err error
			eventCut, err = log.LastSequence(fenceCtx)
			if err != nil {
				return fmt.Errorf("capture full backup event cut: %w", err)
			}
			cutAt = time.Now().UTC()
			tx, err = backup.BeginPostgresStateSnapshot(fenceCtx, st)
			if err != nil {
				return fmt.Errorf("begin full backup postgres snapshot: %w", err)
			}
			return nil
		}); err != nil {
			return err
		}

		eventsFile, err := createBackupStream(dir, eventLogArtifact, eventLogFile, enc, olderForm)
		if err != nil {
			return fmt.Errorf("create event log backup: %w", err)
		}
		eventRecords, err := backup.WriteLogWithKeyThrough(readCtx, log, eventsFile, key, eventCut)
		if err != nil {
			_ = eventsFile.Close()
			return err
		}
		if uint64(eventRecords) != eventCut { // #nosec G115 -- record counts bounded by the event log (CWE-190)
			_ = eventsFile.Close()
			return fmt.Errorf(
				"full backup event history contains %d live records through cut %d; refusing legacy or externally damaged source gaps",
				eventRecords, eventCut,
			)
		}
		eventArtifact, err = eventsFile.finish(dir)
		if err != nil {
			return err
		}
		return nil
	}); err != nil {
		if tx != nil {
			_ = tx.Rollback(ctx)
		}
		return backup.FullManifest{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	artifacts := []backup.Artifact{eventArtifact}
	// A database in the older form lacks the columns, and its backup is restored
	// by the release that wrote it.
	var held *backup.HeldWork
	if !olderForm {
		counted, err := backup.CountHeldWork(ctx, tx)
		if err != nil {
			return backup.FullManifest{}, err
		}
		held = &counted
	}
	a, err := captureFullBackupPostgresState(ctx, tx, eventCut, key, manifestIdentity, protection, dir, enc, olderForm)
	if err != nil {
		return backup.FullManifest{}, err
	}
	artifacts = append(artifacts, a)

	staticArtifacts, err := captureFullBackupFiles(cfg, dir, enc)
	if err != nil {
		return backup.FullManifest{}, err
	}
	artifacts = append(artifacts, staticArtifacts...)
	archive, closeArchive, err := reportArchiveFromConfig(cfg)
	if err != nil {
		return backup.FullManifest{}, err
	}
	defer closeArchive()
	reports, err := captureFullBackupReports(ctx, st, archive, dir, enc)
	if err != nil {
		return backup.FullManifest{}, err
	}
	artifacts = append(artifacts, reports)

	manifest := backup.NewFullManifest(append(artifacts, backup.DatabaseSchemaArtifact(schema)))
	if !olderForm {
		manifest.CutAt = &cutAt
		manifest.HeldWork = held
	}
	manifest.Encryption = enc.manifestEncryption()
	if err := backup.WriteAuthenticatedFullManifest(filepath.Join(dir, backup.FullManifestName), manifest, key); err != nil {
		return backup.FullManifest{}, err
	}
	return manifest, nil
}

// captureFullBackupPostgresState writes and commits the database snapshot only
// after its keyed integrity trailer is complete. The caller retains the rollback
// defer for every error path before this stage commits.
func captureFullBackupPostgresState(
	ctx context.Context, tx *backup.PostgresStateSnapshot, eventCut uint64,
	key []byte, identity backup.PostgresStateIdentity, protection *eventProtectionRuntime, dir string, enc *fullBackupEncryption, olderForm bool,
) (backup.Artifact, error) {
	if protection.custody != nil {
		identity.Protection = eventprivacy.SourcePostgresProtection{Policy: protection.policy, Custody: protection.custody, Cut: eventCut}
	}
	pgFile, err := createBackupStream(dir, postgresStateArtifact, postgresStateFile, enc, olderForm)
	if err != nil {
		return backup.Artifact{}, fmt.Errorf("create postgres state backup: %w", err)
	}
	// Key the artifact's integrity trailer so a forged postgres-state file
	// cannot verify on restore (it was an unkeyed SHA-256 anyone could recompute).
	if _, err := backup.WritePostgresStateTxWithKey(ctx, tx, pgFile, eventCut, key, identity); err != nil {
		_ = pgFile.Close()
		return backup.Artifact{}, err
	}
	artifact, err := pgFile.finish(dir)
	if err != nil {
		return backup.Artifact{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return backup.Artifact{}, fmt.Errorf("finish full backup postgres snapshot: %w", err)
	}
	return artifact, nil
}

func captureFullBackupFiles(
	cfg *config.Config,
	dir string,
	enc *fullBackupEncryption,
) ([]backup.Artifact, error) {
	if err := requireFullBackupSignerCustody(signerCustodyDir(cfg), issuingCAHandle, "audit-export"); err != nil {
		return nil, err
	}
	var artifacts []backup.Artifact
	for _, spec := range []struct {
		name      string
		role      string
		src       string
		dst       string
		capture   bool
		sensitive bool
		required  bool
	}{
		{"signer-auth-secret", "signer-auth-secret", cfg.Signer.AuthSecretFile, filepath.Join(dir, "files", "signer-auth-secret.bin"), true, true, true},
		{"ca-certificate", "ca-certificate", cfg.CA.CertFile, filepath.Join(dir, "files", "issuing-ca.crt"), true, false, true},
		{"kek-reference", "kek-reference", cfg.Secrets.KEKFile, "", false, true, true},
		{serverTLSIdentityArtifact, serverTLSIdentityArtifact, serverTLSIdentityFile(cfg), filepath.Join(dir, "files", serverTLSIdentityArtifact+".pem"), true, true, false},
	} {
		a, err := fileArtifact(spec.name, spec.role, spec.src, spec.dst, spec.capture, false, spec.sensitive, spec.required, dir, enc)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, a)
	}
	keyStoreArtifact, err := dirArtifact("signer-keystore", "signer-keystore", signerCustodyDir(cfg), filepath.Join(dir, "files", "signer-keystore"), true, true, true, dir, enc)
	if err != nil {
		return nil, err
	}
	artifacts = append(artifacts, keyStoreArtifact)
	if keysDir, split := controlPlaneKeysDir(cfg); split {
		// The sealed verdict key lives with the replicas, not in the signer's
		// store. It is copied as it is, sealed under the deployment KEK, and never
		// opened.
		a, err := dirArtifact(controlPlaneKeysArtifact, controlPlaneKeysArtifact, keysDir, filepath.Join(dir, "files", controlPlaneKeysArtifact), true, true, true, dir, enc)
		if err != nil {
			return nil, fmt.Errorf("%w; start a replica once so that it creates its sealed AGID verdict key, then back up again", err)
		}
		artifacts = append(artifacts, a)
	}
	return artifacts, nil
}

// signerCustodyAdvice says what an operator sets when the backup process does
// not see the signer's own key store.
const signerCustodyAdvice = "set TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR (backup.signer_key_store_dir) to the directory that the signer runs with as --keystore, and give this process read access to it; with a signer that this control plane starts, TRSTCTL_SIGNER_KEY_STORE_DIR is that directory"

// serverTLSIdentityArtifact names the backup artifact that holds the control plane's own HTTPS
// identity (certificate and key) when it uses the built-in one. A restore that puts it back
// keeps every client that trusts that certificate working.
const serverTLSIdentityArtifact = "server-tls-identity"

// serverTLSIdentityFile is where the built-in HTTPS identity lives, or empty when the server
// serves an operator's certificate or none.
func serverTLSIdentityFile(cfg *config.Config) string {
	if cfg.Server.TLS.Mode != config.TLSInternal {
		return ""
	}
	return internalTLSStateFile(cfg.Server.TLS)
}

// controlPlaneKeysArtifact names the backup artifact that holds the sealed key
// the control plane keeps in its own key directory when an external signer has
// another one.
const controlPlaneKeysArtifact = "control-plane-keys"

// signerCustodyDir is the signer's own key store: the one directory a backup
// and a restore read and write for the signer, wherever the replicas keep theirs.
func signerCustodyDir(cfg *config.Config) string {
	if dir := strings.TrimSpace(cfg.Backup.SignerKeyStoreDir); dir != "" {
		return dir
	}
	return cfg.Signer.KeyStoreDir
}

// controlPlaneKeysDir is the replicas' sealed AGID verdict key directory, and
// whether it lies outside the signer's key store. Inside it, the signer-keystore
// artifact already carries it.
func controlPlaneKeysDir(cfg *config.Config) (string, bool) {
	replica := strings.TrimSpace(cfg.Signer.KeyStoreDir)
	if replica == "" || filepath.Clean(replica) == filepath.Clean(signerCustodyDir(cfg)) {
		return "", false
	}
	return filepath.Join(replica, filepath.Dir(agidReachabilityKeyFile)), true
}

// A directory at the configured path is not proof that the backup worker sees
// the live signer's custody volume. A control-plane-only mount can contain an
// unrelated journal and otherwise produce a self-consistent, unrestorable full
// manifest. Both handles are minted by every initialized local signer; the
// issuing CA certificate and audit-export key must be recoverable together.
func requireFullBackupSignerCustody(dir string, handles ...string) error {
	for _, handle := range handles {
		path := filepath.Join(dir, handle+".key")
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("full backup: signer custody at %s is missing %s: %w; %s", dir, handle+".key", err, signerCustodyAdvice)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("full backup: signer custody at %s has an empty or non-regular %s; %s", dir, handle+".key", signerCustodyAdvice)
		}
	}
	return nil
}

// RunRestore refuses an event-only artifact: it lacks independent PostgreSQL
// tenant epochs and receiver authority needed to safely rebuild sealed state.
// Use RunFullRestore with a verified paired artifact for recovery.
var ErrEventOnlyRestoreRequiresPairedState = errors.New("event-only restore requires paired PostgreSQL epoch and receiver authority; use full restore")

func RunRestore(ctx context.Context, cfg *config.Config, path string, factories ...EditionProjectionOptionsFactory) (int, error) {
	return restoreEventLog(ctx, cfg, path, false, false, nil, nil, factories...)
}

// RunRestoreWithMigrations is RunRestore for a binary whose attached families
// keep their own schemas: their migrations apply with the core schema's, so a
// fresh target has every table the rebuild resets and the restore fills.
func RunRestoreWithMigrations(ctx context.Context, cfg *config.Config, path string, extraMigrations []fs.FS, factories ...EditionProjectionOptionsFactory) (int, error) {
	return restoreEventLog(ctx, cfg, path, false, false, extraMigrations, nil, factories...)
}

func restoreEventLog(
	ctx context.Context,
	cfg *config.Config,
	path string,
	resumeIfMatching, isolatedTarget bool,
	extraMigrations []fs.FS,
	fullMarker *store.RestoreMarker,
	factories ...EditionProjectionOptionsFactory,
) (int, error) {
	if err := validateRestoreTargets(cfg, isolatedTarget); err != nil {
		return 0, err
	}
	if fullMarker == nil {
		st, err := store.Open(ctx, cfg.Postgres.DSN)
		if err != nil {
			return 0, fmt.Errorf("open target for event-only restore admission: %w", err)
		}
		defer st.Close()
		if err := st.BootstrapRestoreAdmission(ctx); err != nil {
			return 0, err
		}
		return 0, st.WithRestoreActivity(ctx, store.RestoreControlTenantID, uuid.NewString(),
			"maintenance", "event-only-restore", func(context.Context) error {
				return store.RestoreActivityNoEffect(ErrEventOnlyRestoreRequiresPairedState)
			})
	}
	f, err := os.Open(path) // #nosec G304 G703 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return 0, fmt.Errorf("open backup file: %w", err)
	}
	defer func() { _ = f.Close() }()
	key, err := backupIntegrityKey(cfg)
	if err != nil {
		return 0, err
	}
	defer secret.Wipe(key)
	if len(key) == 0 {
		return 0, errors.New("restore requires the deployment KEK so the HMAC-verified artifact can authorize the restore-only event ingress")
	}
	preflight, err := backup.VerifyEventLogBackupWithKey(f, key)
	if err != nil {
		return 0, fmt.Errorf("restore event-log preflight: %w", err)
	}
	if err := requireVerifiedEventArtifactIdentity(preflight, fullMarker); err != nil {
		return 0, err
	}
	if preflight.HasGaps {
		return 0, errors.New(
			"restore event history contains unexplained deleted positions; " +
				"logical audit retention retains AN-2 source envelopes, so refusing before datastore mutation",
		)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("rewind verified event backup: %w", err)
	}

	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return 0, fmt.Errorf("open store: %w", err)
	}
	defer st.Close()
	var restored int
	err = st.WithFullRestoreOwner(ctx, *fullMarker, func(ownerCtx context.Context) error {
		var runErr error
		restored, runErr = restoreEventLogAdmitted(ownerCtx, cfg, path, f, key, st,
			resumeIfMatching, extraMigrations, fullMarker, factories)
		return runErr
	})
	return restored, err
}

func requireVerifiedEventArtifactIdentity(summary backup.EventLogBackupSummary,
	marker *store.RestoreMarker,
) error {
	if marker != nil && (summary.ArtifactSHA256 != marker.EventHistorySHA256 ||
		summary.EventCutSequence != marker.EventCut) {
		return store.ErrRestoreInProgress
	}
	return nil
}

func restoreEventLogAdmitted(ctx context.Context, cfg *config.Config, path string,
	f *os.File, key []byte, st *store.Store, resumeIfMatching bool,
	extraMigrations []fs.FS, fullMarker *store.RestoreMarker,
	factories []EditionProjectionOptionsFactory,
) (int, error) {
	registerExtraMigrations(st, extraMigrations)
	if err := st.Migrate(ctx); err != nil {
		return 0, fmt.Errorf("migrate: %w", err)
	}
	if fullMarker != nil {
		// Derive the tenant-key history from the HMAC-verified artifact before
		// events.Open can create or bind target JetStream state. A failed stage
		// leaves the already-committed restore marker armed for exact resume.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, fmt.Errorf("rewind event artifact for recovery key staging: %w", err)
		}
		err := backup.WithVerifiedHistoryReader(ctx, f, key,
			func(source *backup.VerifiedHistoryReader) error {
				return projections.StageTenantKeyRecoveryArtifactHistory(ctx, st, source, fullMarker.OperationID)
			})
		if err != nil {
			return 0, fmt.Errorf("stage tenant-key recovery from verified artifact: %w", err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, fmt.Errorf("rewind event artifact after recovery key staging: %w", err)
		}
	}

	signerRuntime, auditKey, err := openAdminAuditSigningRuntime(ctx, signerLicenseConfig(ctx, cfg, st))
	if err != nil {
		return 0, err
	}
	defer signerRuntime.Close()
	restoreAuthorizer, err := crypto.NewBackupRestoreAuthorizer(key)
	if err != nil {
		return 0, fmt.Errorf("configure authenticated backup restore authority: %w", err)
	}
	defer restoreAuthorizer.Destroy()
	var log *events.Log
	var protection *eventProtectionRuntime
	var core *runTenantCustodyCore
	var closeSource func()
	err = st.WithRestoreRawHistoryAdmission(ctx, func(openCtx context.Context) error {
		var beforeOpen func(*eventProtectionRuntime, *runTenantCustodyCore) error
		if fullMarker != nil {
			beforeOpen = func(protection *eventProtectionRuntime, core *runTenantCustodyCore) error {
				if core == nil || core.keyring == nil || core.registry == nil || protection == nil || protection.reader == nil {
					return errors.New("full restore raw-history preflight requires configured custody")
				}
				reader, err := st.NewTenantKeyRecoveryDomainStore(fullMarker.OperationID)
				if err != nil {
					return err
				}
				access, err := tenantseal.NewAccess(reader, core.keyring, core.registry)
				if err != nil {
					return err
				}
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return fmt.Errorf("rewind raw-history artifact for preflight: %w", err)
				}
				err = backup.WithVerifiedHistoryReader(openCtx, f, key,
					func(source *backup.VerifiedHistoryReader) error {
						sourceKeys := *protection.reader
						sourceKeys.Policy.Reader, sourceKeys.Policy.Log = source, nil
						planner := &eventprivacy.ErasurePlanner{Policy: sourceKeys.Policy,
							Custody: protection.custody}
						return validateVerifiedRawHistory(openCtx, source, sourceKeys, planner, access)
					})
				if err != nil {
					return fmt.Errorf("authenticate raw-history artifact before target broker open: %w", err)
				}
				_, err = f.Seek(0, io.SeekStart)
				return err
			}
		}
		var openErr error
		log, protection, core, closeSource, openErr = openConfiguredEventSourceWithExistingCustodyBeforeOpen(
			openCtx, cfg, st, auditKey, signerRuntime.signer, false, []string{path}, beforeOpen,
			events.WithBackupRestoreAuthorizer(restoreAuthorizer))
		return openErr
	})
	if err != nil {
		return 0, fmt.Errorf("open event log: %w", err)
	}
	defer closeSource()
	// Restore is the only production ingress allowed to see an artifact-bound
	// raw prefix. Install the live floor immediately, but do not sanitize that
	// prefix: its exact bytes are the durable resume proof for the HMAC-bound
	// artifact. Successful exact restore clears the binding before sanitation.
	log.EnforceLegacySchedulerWriteFloor()
	if head, err := log.LastSequence(ctx); err != nil {
		return 0, fmt.Errorf("inspect restore event target: %w", err)
	} else if head != 0 && !resumeIfMatching {
		return 0, backup.ErrRestoreTargetNotEmpty
	}
	// Event history rebuilds the command, but not the exact PostgreSQL fact that
	// says how many worker generations may already have reached its receiver.
	// Turn the deployment-wide receiver light red before the first append. A
	// successful full restore clears it only after importing PostgreSQL authority
	// and completing the final bounded replay; event-only restore leaves it red.
	if err := st.FenceSecretSyncReceiverRecovery(ctx, "event_log_restore_requires_paired_postgres_receiver_authority"); err != nil {
		return 0, fmt.Errorf("fence secret-sync receiver I/O before event restore: %w", err)
	}

	rebuildLabel := "rebuild read model from restored log"
	n, err := backup.RestoreLogWithKey(ctx, log, f, key)
	if err != nil {
		if resumeIfMatching && errors.Is(err, backup.ErrRestoreTargetNotEmpty) {
			if _, seekErr := f.Seek(0, 0); seekErr != nil {
				return n, fmt.Errorf("rewind backup file for resume verification: %w", seekErr)
			}
			n, err = backup.VerifyLogMatchesWithKey(ctx, log, f, key)
			if err != nil {
				if !cfg.Secrets.SecretRotationHistoryFleetReady {
					return n, fmt.Errorf("resume full restore event log: %w", err)
				}
				if _, seekErr := f.Seek(0, 0); seekErr != nil {
					return n, fmt.Errorf("rewind backup file for scheduler sanitation resume verification: %w", seekErr)
				}
				n, err = backup.VerifyLogMatchesSanitizedSchedulerHistoryWithKey(
					ctx, log, f, key,
					func(_ context.Context, receipt events.Event) (events.TenantDataRewriteReport, error) {
						return historycontinuity.VerifyReceipt(auditKey, receipt)
					},
				)
				if err != nil {
					return n, fmt.Errorf("resume full restore sanitized event log: %w", err)
				}
			}
			rebuildLabel = "rebuild read model from resumed log"
		} else {
			return n, err
		}
	}
	if err := log.RequireNoPendingBackupRestore(ctx); err != nil {
		return n, fmt.Errorf("complete authenticated event restore before sanitation: %w", err)
	}
	if err := ensureLegacySchedulerHistorySanitized(
		ctx, log, st, auditKey, cfg.Secrets.SecretRotationHistoryFleetReady,
	); err != nil {
		return n, fmt.Errorf("sanitize restored scheduler history before rebuild: %w", err)
	}
	if fullMarker != nil {
		options, err := recoveryProjectionOptionsWithCustody(ctx, cfg, st, log, auditKey, core, factories, protection.projectionOptions()...)
		if err != nil {
			return n, err
		}
		if err := projections.New(st, options...).RebuildFullRestorePartial(ctx, log, *fullMarker); err != nil {
			return n, fmt.Errorf("partial full restore read-model rebuild: %w", err)
		}
	} else if err := rebuildRestoredReadModelWithCustody(ctx, cfg, st, log, auditKey, core, rebuildLabel, factories, protection.projectionOptions()...); err != nil {
		return n, err
	}
	return n, nil
}

// rebuildRestoredReadModel reconstructs derived state only after authenticated
// event ingress and scheduler-history sanitation finish. Secret-sync recovery is
// bootstrapped while paired PostgreSQL receiver authority remains fenced.
func rebuildRestoredReadModel(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	log *events.Log,
	auditKey *jose.SigningKey,
	label string,
	factories []EditionProjectionOptionsFactory,
	extra ...projections.Option,
) error {
	return rebuildRestoredReadModelWithCustody(ctx, cfg, st, log, auditKey, nil, label, factories, extra...)
}

func rebuildRestoredReadModelWithCustody(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	log *events.Log,
	auditKey *jose.SigningKey,
	core *runTenantCustodyCore,
	label string,
	factories []EditionProjectionOptionsFactory,
	extra ...projections.Option,
) error {
	options, err := recoveryProjectionOptionsWithCustody(ctx, cfg, st, log, auditKey, core, factories, extra...)
	if err != nil {
		return err
	}
	restoreOptions := append([]projections.Option(nil), options...)
	restoreOptions = append(restoreOptions, projections.WithSecretSyncRecoveryBootstrap())
	if err := projections.New(st, restoreOptions...).Rebuild(ctx, log); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}

// validateRestoreTargets refuses unsafe deployment shapes before any artifact
// file is opened or datastore can be mutated. Full isolated drills may use an
// embedded event target; operator event-only restores still require external
// NATS, and every restore requires external PostgreSQL.
func validateRestoreTargets(cfg *config.Config, isolatedTarget bool) error {
	if !isolatedTarget && (cfg.NATS.Mode != config.NATSExternal || cfg.NATS.URL == "") {
		return errors.New("restore requires an external event store (set TRSTCTL_NATS_MODE=external and TRSTCTL_NATS_URL)")
	}
	if isolatedTarget && cfg.NATS.Mode != config.NATSExternal && cfg.NATS.Mode != config.NATSEmbedded {
		return errors.New("isolated restore requires an embedded or external event store")
	}
	if cfg.Postgres.Mode != config.PostgresExternal || cfg.Postgres.DSN == "" {
		return errors.New("restore requires an external Postgres (set TRSTCTL_POSTGRES_MODE=external and TRSTCTL_POSTGRES_DSN)")
	}
	return nil
}

// RunFullRestore restores a full DR artifact directory created by RunFullBackup.
// The deployment KEK is deliberately not copied into the artifact; operators must
// restore it separately at cfg.Secrets.KEKFile before invoking this function.
func RunFullRestore(ctx context.Context, cfg *config.Config, dir string, factories ...EditionProjectionOptionsFactory) (backup.PostgresStateSummary, error) {
	result, err := runFullRestore(ctx, cfg, dir, false, false, nil, factories...)
	return result.Postgres, err
}

// RunFullRestoreWithMigrations is RunFullRestore with the attached families'
// migration sources, applied with the core schema's before anything is
// rebuilt or imported (see RunRestoreWithMigrations).
func RunFullRestoreWithMigrations(ctx context.Context, cfg *config.Config, dir string, extraMigrations []fs.FS, factories ...EditionProjectionOptionsFactory) (backup.PostgresStateSummary, error) {
	result, err := runFullRestore(ctx, cfg, dir, false, false, extraMigrations, factories...)
	return result.Postgres, err
}

// FullRestoreReceipt is what a finished full restore tells the operator.
type FullRestoreReceipt struct {
	Postgres backup.PostgresStateSummary
	// CutAt is the moment the backup was cut. Whatever happened after it is not
	// in the restored deployment.
	CutAt time.Time
	// Notes are things that the operator should know before the first start.
	Notes []string
}

// RunFullRestoreReceipt is RunFullRestoreWithMigrations that also returns the
// time to which the deployment was put back.
func RunFullRestoreReceipt(ctx context.Context, cfg *config.Config, dir string, extraMigrations []fs.FS, factories ...EditionProjectionOptionsFactory) (FullRestoreReceipt, error) {
	result, err := runFullRestore(ctx, cfg, dir, false, false, extraMigrations, factories...)
	return FullRestoreReceipt{Postgres: result.Postgres, CutAt: result.CutAt, Notes: result.Notes}, err
}

// fullRestoreResult is the internal receipt from the one production restore
// implementation. The CLI keeps its historical PostgreSQL summary return type;
// the scheduled drill consumes the stronger receipt so it can prove the whole
// delivered set and recovered runtime rather than one replayed file.
type fullRestoreResult struct {
	Postgres          backup.PostgresStateSummary
	EventsRestored    int
	ArtifactsRestored []string
	// ReportsRestored and ReportsMissingAtBackup count the compliance reports
	// the backup carried (A206).
	ReportsRestored        int
	ReportsMissingAtBackup int
	// CutAt is the time of the backup's consistent cut; a backup from before
	// manifests carried it is dated by the end of its capture.
	CutAt time.Time
	// Notes are things that the operator should know before the first start.
	Notes           []string
	StoreHealthy    bool
	EventLogHealthy bool
	SignerHealthy   bool
	ServerHealthy   bool
	// What the restored target read back consistently with the backup (A246).
	EventsVerified         int
	KeysVerified           int
	SecretsVerified        int
	SealedTenantsNotOpened int
}

func runFullRestore(
	ctx context.Context,
	cfg *config.Config,
	dir string,
	isolatedEventTarget, proveRecoveredRuntime bool,
	extraMigrations []fs.FS,
	factories ...EditionProjectionOptionsFactory,
) (fullRestoreResult, error) {
	result := fullRestoreResult{}
	// The signed-manifest identity is derived HERE and passed explicitly
	// (K1/V32): the anchors that used to reach this path transitively through
	// process globals installed by restoreEventLog now travel as a value.
	manifestIdentity, err := configureBackupManifestIdentity(cfg)
	if err != nil {
		return result, err
	}
	defer manifestIdentity.Close()
	if err := requireExistingFile(cfg.Secrets.KEKFile, "deployment KEK"); err != nil {
		return result, err
	}
	key, err := backupIntegrityKey(cfg)
	if err != nil {
		return result, err
	}
	defer secret.Wipe(key)
	if len(key) == 0 {
		return result, errors.New("full restore requires the deployment KEK for authenticated backup verification")
	}
	// C0118: the digest that names this restore comes from the same bytes that
	// were authenticated here; the file is not read again for it.
	manifest, manifestDigest, err := backup.ReadAuthenticatedFullManifestDigestContext(ctx, filepath.Join(dir, backup.FullManifestName), key)
	if err != nil {
		return result, err
	}
	result.CutAt = manifest.CreatedAt
	if manifest.CutAt != nil {
		result.CutAt = *manifest.CutAt
	}
	enc, err := fullBackupEncryptionFromConfig(cfg)
	if err != nil {
		return result, err
	}
	defer enc.wipe()
	if err := requireFullBackupEncryptionForRestore(manifest, enc); err != nil {
		return result, err
	}
	artifactReport, err := backup.VerifyAuthenticatedFullBackupContext(ctx, dir, key)
	if err != nil {
		return result, fmt.Errorf("verify full restore artifact set: %w", err)
	}
	if !artifactReport.Verified {
		return result, errors.New("full restore artifact set did not verify")
	}
	if err := verifyFullRestoreManifestArtifacts(manifest, dir); err != nil {
		return result, err
	}
	// Event restore already requires the original deployment KEK and verifies
	// its HMAC with this key. Authenticate the paired PostgreSQL artifact before
	// any restore mutation, then use the same key at import after reopening it.
	eventCut, eventHistoryDigest, err := verifyFullRestoreArtifactFiles(manifest, dir, enc.key, key, manifestIdentity)
	if err != nil {
		return result, err
	}
	if !cfg.Backup.RestoreCarryUncertain && manifest.HeldWork != nil && manifest.HeldWork.Total() > 0 {
		return result, fmt.Errorf("this backup holds %s, and this restore was told not to carry them. Nothing was written. "+
			"Run the same command without --full-restore-carry-uncertain=false (and without TRSTCTL_BACKUP_RESTORE_CARRY_UNCERTAIN=false): "+
			"the restore finishes, and a tenant administrator releases them after the first start", *manifest.HeldWork)
	}
	stagedFiles, err := stageFullRestoreArtifacts(ctx, manifest, dir, enc.key)
	if err != nil {
		return result, err
	}
	defer func() { _ = os.RemoveAll(stagedFiles) }() // #nosec G703 -- the private folder that this restore has just made for itself (CWE-22)
	result.Notes = append(olderBackupNote(manifest, cfg), httpsIdentityNote(manifest, cfg)...)
	toWrite, alreadyThere := restoreFilesToWrite(manifest, restoreFileTargets(manifest, cfg))
	// An isolated target writes into folders of its own, which no signer reads.
	if !isolatedEventTarget {
		if err := refuseRestoreOverRunningSigner(ctx, cfg, toWrite); err != nil {
			return result, err
		}
	}
	// The marker lives in the destination database and is committed before any
	// signer file, event stream or imported PostgreSQL row can change. Its
	// identity is stable across a retry of this artifact on this exact target.
	targetID := crypto.SHA256Hex([]byte(cfg.Postgres.DSN + "\x00" + cfg.NATS.URL + "\x00" +
		signerCustodyDir(cfg) + "\x00" + cfg.Secrets.KEKFile))
	marker := store.RestoreMarker{
		OperationID:        uuid.NewSHA1(uuid.NameSpaceOID, []byte(manifestDigest+"\x00"+targetID)).String(),
		ArtifactSHA256:     manifestDigest,
		EventHistorySHA256: eventHistoryDigest,
		EventCut:           eventCut,
		DeploymentID:       targetID,
	}
	admissionStore, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return result, fmt.Errorf("open target for full restore admission: %w", err)
	}
	defer admissionStore.Close()
	if err := admissionStore.BootstrapRestoreAdmission(ctx); err != nil {
		return result, err
	}
	if err := admissionStore.BeginFullRestore(ctx, marker); err != nil {
		return result, fmt.Errorf("begin full restore admission: %w", err)
	}
	if err := restoreFullBackupFileArtifacts(manifest, stagedFiles, cfg, enc.key); err != nil {
		return result, err
	}
	if err := admissionStore.AdvanceFullRestore(ctx, marker, "artifacts_restored"); err != nil {
		return result, err
	}
	if cfg.Signer.Mode == config.SignerExternal && !externalSignerAnswers(ctx, cfg.Signer) {
		return result, &RestoreNeedsSignerError{
			Signer: externalSignerTarget(cfg.Signer), Written: restoreFileLabels(toWrite), AlreadyThere: restoreFileLabels(alreadyThere),
			Facts: append(restoredFileFacts(cfg), result.Notes...), KeyStoreDir: signerCustodyDir(cfg), AuthFile: cfg.Signer.AuthSecretFile,
		}
	}
	reports, err := restoreFullBackupReportsFor(ctx, cfg, manifest, stagedFiles, enc.key, isolatedEventTarget)
	if err != nil {
		return result, err
	}
	result.ReportsRestored, result.ReportsMissingAtBackup = reports.Restored, reports.MissingAtBackup

	eventsRestored, err := restoreEventLog(ctx, cfg, filepath.Join(stagedFiles, eventLogFile), true, isolatedEventTarget, extraMigrations, &marker, factories...)
	if err != nil {
		return result, err
	}
	result.EventsRestored = eventsRestored
	if err := admissionStore.AdvanceFullRestore(ctx, marker, "event_partial"); err != nil {
		return result, err
	}
	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return result, fmt.Errorf("open store for postgres state restore: %w", err)
	}
	defer st.Close()
	f, err := os.Open(filepath.Join(stagedFiles, postgresStateFile)) // #nosec G304 G703 -- a fixed name inside the private restore stage that this call made (CWE-22)
	if err != nil {
		return result, fmt.Errorf("open postgres state backup: %w", err)
	}
	defer func() { _ = f.Close() }()
	if cfg.Privacy.EventProtection.KeyDirectory != "" {
		manifestIdentity.ProtectionFactory = func(openCtx context.Context, summary backup.PostgresStateSummary) (backup.PostgresStateProtection, func(), error) {
			signer, key, err := openAdminAuditSigningRuntime(openCtx, signerLicenseConfig(openCtx, cfg, st))
			if err != nil {
				return nil, nil, err
			}
			_, current, _, closeSource, err := openConfiguredEventSourceWithExistingCustody(openCtx, cfg, st, key, signer.signer, true, []string{stagedFiles})
			if err != nil {
				signer.Close()
				return nil, nil, err
			}
			closeCurrent := func() { closeSource(); signer.Close() }
			return eventprivacy.SourcePostgresProtection{Policy: current.policy, Custody: current.custody, Cut: summary.EventCutSequence}, closeCurrent, nil
		}
	}
	var summary backup.PostgresStateSummary
	manifestIdentity.RestoreMarker = &marker
	err = st.WithFullRestoreOwner(ctx, marker, func(ownerCtx context.Context) error {
		var importErr error
		summary, importErr = backup.RestorePostgresStateWithKey(ownerCtx, st, f, key, manifestIdentity)
		return importErr
	})
	if err != nil {
		result.Postgres = summary
		return result, err
	}
	result.Postgres = summary
	if summary.EventCutSequence != marker.EventCut {
		return result, fmt.Errorf("full restore imported PostgreSQL cut %d differs from admitted event cut %d", summary.EventCutSequence, marker.EventCut)
	}
	if err := admissionStore.AdvanceFullRestore(ctx, marker, "postgres_imported"); err != nil {
		return result, err
	}

	// restoreEventLog rebuilds once before PostgreSQL state is imported because
	// independent rows may reference the rebuilt model. Importing that state can
	// deliberately replace an event-populated durable receiver with the backup
	// cut's older contents. Rebuild once more after the import so a source event
	// that survived an append-ACK/projection-failure crash heals the receiver
	// AFTER the PostgreSQL artifact has finished replacing independent state.
	//
	// Rebuild preserves independent tables, so rows present in the PostgreSQL
	// artifact remain intact while any missing event-derived receiver is restored.
	signerRuntime, auditKey, err := openAdminAuditSigningRuntime(ctx, signerLicenseConfig(ctx, cfg, st))
	if err != nil {
		return result, fmt.Errorf("audit signing key for final full-restore rebuild: %w", err)
	}
	defer signerRuntime.Close()
	log, protection, core, closeSource, err := openConfiguredEventSourceWithExistingCustody(ctx, cfg, st, auditKey, signerRuntime.signer, true, []string{stagedFiles})
	if err != nil {
		return result, fmt.Errorf("open event log for final full-restore rebuild: %w", err)
	}
	defer closeSource()
	if err := st.WithFullRestoreOwner(ctx, marker, func(ownerCtx context.Context) error {
		return verifyImportedRestoreOutboxPairs(ownerCtx, st, log, core.access, marker)
	}); err != nil {
		return result, fmt.Errorf("authenticate imported secret-sync restore pairs: %w", err)
	}
	if err := admissionStore.AdvanceFullRestore(ctx, marker, "pair_verified"); err != nil {
		return result, fmt.Errorf("record authenticated restore pair proof: %w", err)
	}
	options, err := recoveryProjectionOptionsWithCustody(ctx, cfg, st, log, auditKey, core, factories, protection.projectionOptions()...)
	if err != nil {
		return result, err
	}
	restoreOptions := append([]projections.Option(nil), options...)
	restoreOptions = append(restoreOptions, projections.WithSecretSyncRecoveryBootstrap())
	if err := st.WithFullRestoreOwner(ctx, marker, func(ownerCtx context.Context) error {
		return projections.New(st, restoreOptions...).Rebuild(ownerCtx, log)
	}); err != nil {
		return result, fmt.Errorf("final read-model rebuild after postgres state restore: %w", err)
	}
	if err := admissionStore.AdvanceFullRestore(ctx, marker, "final_rebuild"); err != nil {
		return result, fmt.Errorf("record final full-restore rebuild: %w", err)
	}
	if err := admissionStore.FinishFullRestoreAt(ctx, marker, cfg.Backup.RestoreCarryUncertain, result.CutAt); err != nil {
		if errors.Is(err, store.ErrRestoreActivityUnresolved) && !cfg.Backup.RestoreCarryUncertain {
			// A backup of an older release does not say beforehand what it holds.
			return result, fmt.Errorf("clear verified full-restore marker: %w. Run the same restore again without "+
				"--full-restore-carry-uncertain=false: it goes on in this database and finishes", err)
		}
		return result, fmt.Errorf("clear verified full-restore marker: %w", err)
	}
	if err := st.AuthorizeSecretSyncReceiverRecovery(ctx); err != nil {
		return result, fmt.Errorf("authorize secret-sync receiver I/O after full restore: %w", err)
	}
	for _, artifact := range manifest.Artifacts {
		if artifact.Required && artifact.Captured {
			result.ArtifactsRestored = append(result.ArtifactsRestored, artifact.Name)
		}
	}
	sort.Strings(result.ArtifactsRestored)
	if proveRecoveredRuntime {
		if err := proveFullRestoreRuntime(ctx, cfg, stagedFiles, st, log, signerRuntime, auditKey, options, &result); err != nil {
			return result, err
		}
	}
	return result, nil
}

// restoreFullBackupFileArtifacts restores the signer-owned static files before
// event or PostgreSQL state can be replayed. Keeping this as one named stage makes
// the key/CA migration boundary reviewable independently from read-model recovery.
func restoreFullBackupFileArtifacts(manifest backup.FullManifest, dir string, cfg *config.Config, encryptionKey []byte) error {
	for _, f := range restoreFileTargets(manifest, cfg) {
		var err error
		if f.tree {
			err = restoreDirArtifact(manifest, f.name, dir, f.dst, encryptionKey)
		} else {
			err = restoreFileArtifact(manifest, f.name, dir, f.dst, encryptionKey)
		}
		if err != nil {
			if f.tree {
				return fmt.Errorf("restore %s: %w", f.name, err)
			}
			return err
		}
	}
	return nil
}

// verifyFullRestoreArtifactFiles proves the event and PostgreSQL artifacts name
// the same backup cut, then observes both close errors before restoration starts.
// Keeping this preflight separate makes its no-mutation boundary explicit.
// verifyFullRestoreManifestArtifacts checks the two restore inputs against the
// manifest before any preflight opens them (a named stage of runFullRestore).
func verifyFullRestoreManifestArtifacts(manifest backup.FullManifest, dir string) error {
	for _, name := range []string{eventLogArtifact, postgresStateArtifact} {
		if err := verifyFileArtifact(manifest, name, dir); err != nil {
			return err
		}
	}
	return nil
}

func verifyFullRestoreArtifactFiles(manifest backup.FullManifest, dir string, encryptionKey, key []byte, id backup.PostgresStateIdentity) (uint64, string, error) {
	eventFile, err := openBackupStream(manifest, eventLogArtifact, dir, encryptionKey)
	if err != nil {
		return 0, "", fmt.Errorf("open event log for full-restore preflight: %w", err)
	}
	postgresFile, err := openBackupStream(manifest, postgresStateArtifact, dir, encryptionKey)
	if err != nil {
		_ = eventFile.Close()
		return 0, "", fmt.Errorf("open postgres state for full-restore preflight: %w", err)
	}
	cut, digest, preflightErr := verifyFullRestoreArtifactPairCut(eventFile, postgresFile, key, id)
	eventCloseErr := eventFile.Close()
	postgresCloseErr := postgresFile.Close()
	if preflightErr != nil {
		return 0, "", preflightErr
	}
	if eventCloseErr != nil {
		return 0, "", fmt.Errorf("close event log after full-restore preflight: %w", eventCloseErr)
	}
	if postgresCloseErr != nil {
		return 0, "", fmt.Errorf("close postgres state after full-restore preflight: %w", postgresCloseErr)
	}
	return cut, digest, nil
}

// proveFullRestoreRuntime starts the recovered assembly over the isolated
// artifacts and asks its real readiness handler for a verdict. This is
// intentionally after the final projection rebuild: a signer socket that is
// reachable while the restored read model cannot boot is not a recovery.
// Before the assembly starts (it may append events of its own), the restored
// events, keys and secrets are read back against the backup in dir (A246).
func proveFullRestoreRuntime(
	ctx context.Context,
	cfg *config.Config,
	dir string,
	st *store.Store,
	log *events.Log,
	signerRuntime runSigner,
	auditKey *jose.SigningKey,
	projectionOptions []projections.Option,
	result *fullRestoreResult,
) error {
	// A successful full state export is the health probe: it exercises the
	// production tenant-aware backup path and every independent table instead of
	// bypassing RLS with a privileged pool ping.
	observed, err := backup.WritePostgresState(ctx, st, io.Discard)
	if err != nil {
		return fmt.Errorf("re-export recovered independent PostgreSQL state: %w", err)
	}
	expectedTables, expectedRecords := result.Postgres.Tables, result.Postgres.Records
	if result.Postgres.AppliedTables != nil {
		expectedTables, expectedRecords = result.Postgres.AppliedTables, result.Postgres.AppliedRecords
	}
	for _, table := range backup.RecoveredFromPostgresBackup {
		if observed.Tables[table] != expectedTables[table] {
			return fmt.Errorf("recovered PostgreSQL table %s rows = %d, backup restored %d", table, observed.Tables[table], expectedTables[table])
		}
	}
	if observed.Records != expectedRecords {
		return fmt.Errorf("recovered PostgreSQL record count = %d, backup restored %d", observed.Records, expectedRecords)
	}
	result.StoreHealthy = true
	if err := log.Ping(ctx); err != nil {
		return fmt.Errorf("recovered event-log health: %w", err)
	}
	result.EventLogHealthy = true
	client := signerRuntime.signer.Client()
	if client == nil || !client.Healthy(ctx) {
		return errors.New("recovered signer health: signer is unreachable")
	}
	result.SignerHealthy = true
	if err := verifyRestoredConsistency(ctx, cfg, dir, st, log, signerRuntime.signer, auditKey, result); err != nil {
		return err
	}

	recovered, err := Build(ctx, Deps{
		Store:                     st,
		Log:                       log,
		Signer:                    signerRuntime.signer,
		SignTokenProvider:         signerRuntime.tokenProvider,
		TenantApprovalProvider:    signerRuntime.tenantApproval,
		SignerKeyStoreDir:         cfg.Signer.KeyStoreDir,
		AuditSigningKey:           auditKey,
		CACertFile:                cfg.CA.CertFile,
		CACommonName:              "trstctl recovered drill CA",
		LicensedProjectionOptions: projectionOptions,
	})
	if err != nil {
		return fmt.Errorf("start recovered server assembly: %w", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	recovered.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = recovered.Shutdown(shutdownCtx)
		return fmt.Errorf("recovered server readiness returned HTTP %d: %s", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	result.ServerHealthy = true
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := recovered.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("stop recovered server assembly: %w", err)
	}
	return nil
}

// verifyFullRestoreArtifactPair is the mutation-free wall before full restore.
// Each artifact must be independently integrity/structure valid, and both must
// name the exact same event cut. Otherwise sequence-bound PostgreSQL evidence
// could be attached to a different event history even though each file is valid
// in isolation.
func verifyFullRestoreArtifactPair(
	eventArtifact io.Reader,
	postgresArtifact io.Reader,
	key []byte,
	id backup.PostgresStateIdentity,
) error {
	_, _, err := verifyFullRestoreArtifactPairCut(eventArtifact, postgresArtifact, key, id)
	return err
}

func verifyFullRestoreArtifactPairCut(
	eventArtifact io.Reader,
	postgresArtifact io.Reader,
	key []byte,
	id backup.PostgresStateIdentity,
) (uint64, string, error) {
	postgresSummary, err := backup.VerifyPostgresStateWithKey(postgresArtifact, key, id)
	if err != nil {
		return 0, "", fmt.Errorf("full restore postgres-state preflight: %w", err)
	}
	eventSummary, err := backup.VerifyEventLogBackupWithAuditCheckpoints(
		eventArtifact,
		key,
		postgresSummary.AuditCheckpoints,
	)
	if err != nil {
		return 0, "", fmt.Errorf("full restore event-log preflight: %w", err)
	}
	if eventSummary.EventCutSequence != postgresSummary.EventCutSequence {
		return 0, "", fmt.Errorf(
			"full restore artifact cut mismatch: event log names cut %d but postgres state names cut %d; refusing before any restore mutation",
			eventSummary.EventCutSequence,
			postgresSummary.EventCutSequence,
		)
	}
	if eventSummary.HasGaps {
		return 0, "", errors.New(
			"full restore event history contains unexplained deleted positions; " +
				"logical audit retention retains AN-2 source envelopes, so this is a legacy or externally damaged artifact; refusing before any restore mutation",
		)
	}
	return eventSummary.EventCutSequence, eventSummary.ArtifactSHA256, nil
}

// RunRebuild atomically re-derives the read model from the event log already
// present (RESIL-003) and returns the number of events replayed. Unlike RunRestore
// it does NOT require an empty event store: it is the recovery path when the read
// model has diverged or a prior restore was interrupted, re-projecting from the
// intact log without re-appending anything. The rebuild is atomic (truncate +
// replay in one transaction), so an interrupted rebuild rolls back to the prior read
// model rather than leaving a partial inventory. It requires external Postgres and
// NATS (the operational datastores), like restore.
func RunRebuild(ctx context.Context, cfg *config.Config, factories ...EditionProjectionOptionsFactory) (int, error) {
	return RunRebuildWithMigrations(ctx, cfg, nil, factories...)
}

// RunRebuildWithMigrations is RunRebuild with the attached families'
// migration sources (see RunRestoreWithMigrations).
func RunRebuildWithMigrations(ctx context.Context, cfg *config.Config, extraMigrations []fs.FS, factories ...EditionProjectionOptionsFactory) (int, error) {
	if cfg.NATS.Mode != config.NATSExternal || cfg.NATS.URL == "" {
		return 0, errors.New("rebuild requires an external event store (set TRSTCTL_NATS_MODE=external and TRSTCTL_NATS_URL)")
	}
	if cfg.Postgres.Mode != config.PostgresExternal || cfg.Postgres.DSN == "" {
		return 0, errors.New("rebuild requires an external Postgres (set TRSTCTL_POSTGRES_MODE=external and TRSTCTL_POSTGRES_DSN)")
	}
	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return 0, fmt.Errorf("open store: %w", err)
	}
	defer st.Close()
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		return 0, fmt.Errorf("bootstrap rebuild admission: %w", err)
	}
	var rebuilt int
	err = st.WithRestoreActivity(ctx, store.RestoreControlTenantID, uuid.NewString(),
		"maintenance", "standalone-rebuild", func(admitted context.Context) error {
			var runErr error
			rebuilt, runErr = runRebuildAdmitted(admitted, cfg, st, extraMigrations, factories, nil)
			return runErr
		})
	return rebuilt, err
}

// QuarantineResolution is the coordinate an operator resolved.
type QuarantineResolution struct {
	TenantID       string
	FailedSequence uint64
	ReasonCode     string
	EventID        string
}

// ErrTenantNotQuarantined reports that the tenant has no projection quarantine
// to resolve.
var ErrTenantNotQuarantined = errors.New("tenant has no projection quarantine")

// RunResolveProjectionQuarantine is the audited recovery for a tenant whose
// read model replay quarantined (C0117). Under the same maintenance admission
// as RunRebuild it appends one resolution event naming the tenant's current
// failed event, then rebuilds the read model atomically: the rebuild skips that
// one event, projects the tenant's other history, and clears the marker in the
// rebuild transaction. reference is the operator's change-record identifier and
// is required, because a host command has no authenticated principal. If the
// rebuild fails after the append, the resolution stays in the log and a plain
// --rebuild completes the recovery.
func RunResolveProjectionQuarantine(ctx context.Context, cfg *config.Config, tenantID, reference string,
	extraMigrations []fs.FS, factories ...EditionProjectionOptionsFactory,
) (QuarantineResolution, int, error) {
	var resolved QuarantineResolution
	if _, err := uuid.Parse(tenantID); err != nil {
		return resolved, 0, errors.New("resolve quarantine requires a tenant UUID")
	}
	if reference == "" {
		return resolved, 0, errors.New("resolve quarantine requires a change-record reference")
	}
	if _, err := projections.NewProjectionTenantQuarantineResolved(tenantID, 1, "check", reference); err != nil {
		return resolved, 0, errors.New("resolve quarantine reference must be at most 64 letters, digits, '.', '_' or '-'")
	}
	if cfg.NATS.Mode != config.NATSExternal || cfg.NATS.URL == "" {
		return resolved, 0, errors.New("resolve quarantine requires an external event store (set TRSTCTL_NATS_MODE=external and TRSTCTL_NATS_URL)")
	}
	if cfg.Postgres.Mode != config.PostgresExternal || cfg.Postgres.DSN == "" {
		return resolved, 0, errors.New("resolve quarantine requires an external Postgres (set TRSTCTL_POSTGRES_MODE=external and TRSTCTL_POSTGRES_DSN)")
	}
	st, err := store.Open(ctx, cfg.Postgres.DSN)
	if err != nil {
		return resolved, 0, fmt.Errorf("open store: %w", err)
	}
	defer st.Close()
	if err := st.BootstrapRestoreAdmission(ctx); err != nil {
		return resolved, 0, fmt.Errorf("bootstrap rebuild admission: %w", err)
	}
	var rebuilt int
	err = st.WithRestoreActivity(ctx, store.RestoreControlTenantID, uuid.NewString(),
		"maintenance", "standalone-rebuild", func(admitted context.Context) error {
			var runErr error
			rebuilt, runErr = runRebuildAdmitted(admitted, cfg, st, extraMigrations, factories,
				func(ctx context.Context, log *events.Log) error {
					seq, reason, found, err := st.ProjectionTenantQuarantineMarker(ctx, tenantID)
					if err != nil {
						return store.RestoreActivityNoEffect(err)
					}
					if !found {
						return store.RestoreActivityNoEffect(ErrTenantNotQuarantined)
					}
					event, err := projections.NewProjectionTenantQuarantineResolved(tenantID, seq, reason, reference)
					if err != nil {
						return store.RestoreActivityNoEffect(err)
					}
					appended, err := log.Append(events.ContextWithActor(ctx,
						events.Actor{Subject: eventspec.LocalQuarantineResolveActor}), event)
					if err != nil {
						return fmt.Errorf("append quarantine resolution: %w", err)
					}
					resolved = QuarantineResolution{TenantID: tenantID, FailedSequence: seq,
						ReasonCode: reason, EventID: appended.ID}
					return nil
				})
			return runErr
		})
	return resolved, rebuilt, err
}

func runRebuildAdmitted(ctx context.Context, cfg *config.Config, st *store.Store,
	extraMigrations []fs.FS, factories []EditionProjectionOptionsFactory,
	beforeRebuild func(context.Context, *events.Log) error,
) (int, error) {
	deployment, err := kek.Load(cfg.Secrets.KEKFile)
	if err != nil {
		// The command has not migrated, opened history, or touched the read
		// model. A missing existing root is a proven no-effect refusal.
		return 0, store.RestoreActivityNoEffect(fmt.Errorf("load existing deployment KEK for rebuild: %w", err))
	}
	defer deployment.Destroy()
	registerExtraMigrations(st, extraMigrations)
	if err := st.Migrate(ctx); err != nil {
		return 0, fmt.Errorf("migrate: %w", err)
	}

	signerRuntime, auditKey, err := openAdminAuditSigningRuntime(ctx, signerLicenseConfig(ctx, cfg, st))
	if err != nil {
		return 0, err
	}
	defer signerRuntime.Close()
	core, err := newRunTenantCustodyCore(cfg, st, deployment, signerRuntime.signer)
	if err != nil {
		return 0, err
	}
	log, protection, err := openConfiguredEventSourceWithCustody(ctx, cfg, st, auditKey, true, nil, core)
	if err != nil {
		return 0, fmt.Errorf("open event log: %w", err)
	}
	defer func() { _ = protection.Close() }()
	defer func() { _ = log.Close() }()

	if beforeRebuild != nil {
		if err := beforeRebuild(ctx, log); err != nil {
			return 0, err
		}
	}
	// Count what we replay so the operator gets a concrete confirmation.
	n := 0
	if err := log.Replay(ctx, 0, func(events.Event) error { n++; return nil }); err != nil {
		return 0, fmt.Errorf("count event log: %w", err)
	}
	options, err := recoveryProjectionOptionsWithCustody(ctx, cfg, st, log, auditKey, core, factories, protection.projectionOptions()...)
	if err != nil {
		return 0, err
	}
	if err := projections.New(st, options...).Rebuild(ctx, log); err != nil {
		return 0, fmt.Errorf("rebuild read model: %w", err)
	}
	return n, nil
}

type fullBackupEncryption struct {
	key              []byte
	keyID            string
	allowUnencrypted bool
}

func fullBackupEncryptionFromConfig(cfg *config.Config) (*fullBackupEncryption, error) {
	enc := &fullBackupEncryption{allowUnencrypted: cfg.Backup.AllowUnencrypted}
	if cfg.Backup.EncryptionKeyFile == "" {
		return enc, nil
	}
	key, err := os.ReadFile(cfg.Backup.EncryptionKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read full-backup encryption key: %w", err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("read full-backup encryption key: key file is empty")
	}
	keyID, err := backup.BackupArtifactKeyID(key)
	if err != nil {
		secret.Wipe(key)
		return nil, err
	}
	enc.key = key
	enc.keyID = keyID
	return enc, nil
}

// minFullBackupKeyBytes is the shortest encryption key file a new full backup
// accepts. The key is hashed once into the AES key and its 64-bit identifier is
// published in the manifest, so a passphrase-grade file could be guessed offline
// from a stolen backup (C0459).
const minFullBackupKeyBytes = 32

// fullBackupEncryptionForNewBackup reads the configured key like
// fullBackupEncryptionFromConfig and refuses a file shorter than 32 bytes before a
// new backup is written. Restores keep accepting any non-empty key, so a backup an
// older version made under a shorter key can still be restored and then replaced.
func fullBackupEncryptionForNewBackup(cfg *config.Config) (*fullBackupEncryption, error) {
	enc, err := fullBackupEncryptionFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	if enc.enabled() && len(enc.key) < minFullBackupKeyBytes {
		n := len(enc.key)
		enc.wipe()
		return nil, fmt.Errorf("full-backup encryption key file %q holds %d bytes; a new backup needs at least %d random bytes (for example `head -c 32 /dev/urandom > key`)", cfg.Backup.EncryptionKeyFile, n, minFullBackupKeyBytes)
	}
	return enc, nil
}

func (e *fullBackupEncryption) enabled() bool {
	return e != nil && len(e.key) > 0
}

func (e *fullBackupEncryption) wipe() {
	if e != nil {
		secret.Wipe(e.key)
	}
}

func (e *fullBackupEncryption) manifestEncryption() backup.FullBackupEncryption {
	if e.enabled() {
		return backup.FullBackupEncryption{
			Mode:                        "operator-key-file",
			Algorithm:                   backup.FullBackupArtifactEncryptionAlgorithm,
			KeyID:                       e.keyID,
			SensitiveArtifactsEncrypted: true,
		}
	}
	return backup.FullBackupEncryption{
		Mode:                        "explicit-plaintext-override",
		SensitiveArtifactsEncrypted: false,
		AllowUnencryptedSensitiveArtifactsOverride: true,
	}
}

func fileArtifact(name, role, src, dst string, capture, requireCaptured, sensitive, required bool, backupDir string, enc *fullBackupEncryption) (backup.Artifact, error) {
	a := backup.Artifact{Name: name, Role: role, SourcePath: src, Sensitive: sensitive, Required: required}
	if src == "" {
		if required {
			return a, fmt.Errorf("backup: required artifact %s has no configured source path", name)
		}
		return a, nil
	}
	sum, n, err := backup.HashFile(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !required {
			return a, nil
		}
		return a, fmt.Errorf("backup: hash %s: %w", name, err)
	}
	a.Exists = true
	a.SHA256 = sum
	a.Bytes = n
	if capture {
		if sensitive && enc != nil && enc.enabled() {
			target := dst + ".enc"
			plainSHA, plainBytes, storedSHA, storedBytes, err := backup.WriteEncryptedFile(src, target, enc.key, backup.FullBackupArtifactAAD(name), 0o600)
			if err != nil {
				return a, fmt.Errorf("backup: encrypt %s: %w", name, err)
			}
			a.PlaintextSHA256 = plainSHA
			a.PlaintextBytes = plainBytes
			a.SHA256 = storedSHA
			a.Bytes = storedBytes
			a.Encryption = &backup.ArtifactEncryption{
				Algorithm: backup.FullBackupArtifactEncryptionAlgorithm,
				KeyID:     enc.keyID,
				AAD:       backup.FullBackupArtifactAAD(name),
			}
			a.Captured = true
			a.Path = backupManifestPath(backupDir, target)
			return a, nil
		}
		if src != dst {
			if err := backup.CopyFile(src, dst, 0o600); err != nil {
				return a, fmt.Errorf("backup: copy %s: %w", name, err)
			}
		}
		a.Captured = true
		a.Path = backupManifestPath(backupDir, dst)
	} else {
		if requireCaptured {
			return a, fmt.Errorf("backup: required artifact %s was not captured", name)
		}
		a.Path = src
	}
	return a, nil
}

func dirArtifact(name, role, src, dst string, capture, sensitive, required bool, backupDir string, enc *fullBackupEncryption) (backup.Artifact, error) {
	a := backup.Artifact{Name: name, Role: role, SourcePath: src, Sensitive: sensitive, Required: required}
	if src == "" {
		if required {
			return a, fmt.Errorf("backup: required artifact %s has no configured source path", name)
		}
		return a, nil
	}
	sum, n, err := backup.HashTree(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !required {
			return a, nil
		}
		return a, fmt.Errorf("backup: hash %s: %w", name, err)
	}
	a.Exists = true
	a.SHA256 = sum
	a.Bytes = n
	if capture {
		if sensitive && enc != nil && enc.enabled() {
			target := dst + ".enc"
			plainSHA, plainBytes, storedSHA, storedBytes, err := backup.WriteEncryptedTree(src, target, enc.key, backup.FullBackupArtifactAAD(name))
			if err != nil {
				return a, fmt.Errorf("backup: encrypt %s: %w", name, err)
			}
			a.PlaintextSHA256 = plainSHA
			a.PlaintextBytes = plainBytes
			a.SHA256 = storedSHA
			a.Bytes = storedBytes
			a.Encryption = &backup.ArtifactEncryption{
				Algorithm: backup.FullBackupArtifactEncryptionAlgorithm,
				KeyID:     enc.keyID,
				AAD:       backup.FullBackupArtifactAAD(name),
			}
			a.Captured = true
			a.Path = backupManifestPath(backupDir, target)
			return a, nil
		}
		if err := backup.CopyTree(src, dst); err != nil {
			return a, fmt.Errorf("backup: copy %s: %w", name, err)
		}
		a.Captured = true
		a.Path = backupManifestPath(backupDir, dst)
	}
	return a, nil
}

func backupManifestPath(baseDir, path string) string {
	if baseDir != "" {
		if rel, err := filepath.Rel(baseDir, path); err == nil && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".." {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(path)
}

func requireExistingFile(path, name string) error {
	if path == "" {
		return fmt.Errorf("restore requires %s path to be configured", name)
	}
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("restore requires %s at %s: %w", name, path, err)
	}
	if st.IsDir() {
		return fmt.Errorf("restore requires %s at %s to be a file", name, path)
	}
	return nil
}

func verifyFileArtifact(m backup.FullManifest, name, dir string) error {
	a, ok := manifestArtifact(m, name)
	if !ok {
		return fmt.Errorf("restore: manifest missing artifact %s", name)
	}
	path, err := artifactPath(dir, a)
	if err != nil {
		return err
	}
	sum, n, err := backup.HashFile(path)
	if err != nil {
		return fmt.Errorf("restore: hash artifact %s: %w", name, err)
	}
	if sum != a.SHA256 || n != a.Bytes {
		return fmt.Errorf("restore: artifact %s hash/size mismatch", name)
	}
	return nil
}

func restoreFileArtifact(m backup.FullManifest, name, backupDir, dst string, encryptionKey []byte) error {
	a, ok := manifestArtifact(m, name)
	if !ok {
		return fmt.Errorf("restore: manifest missing artifact %s", name)
	}
	src, err := artifactPath(backupDir, a)
	if err != nil {
		return err
	}
	if err := backup.VerifyStagedArtifact(context.Background(), backupDir, a); err != nil {
		return fmt.Errorf("restore: artifact %s: %w", name, err)
	}
	if artifactInPlace(a, dst, false) {
		return nil
	}
	if a.Encryption != nil {
		if len(encryptionKey) == 0 {
			return fmt.Errorf("restore: artifact %s is encrypted but no full-backup encryption key is configured", name)
		}
		if err := validateArtifactEncryption(a, name); err != nil {
			return err
		}
		sum, n, err := backup.RestoreEncryptedFile(src, dst, encryptionKey, a.Encryption.AAD, 0o600)
		if err != nil {
			return fmt.Errorf("restore %s: %w", dst, err)
		}
		if sum != a.PlaintextSHA256 || n != a.PlaintextBytes {
			return fmt.Errorf("restore: artifact %s plaintext hash/size mismatch", name)
		}
		return nil
	}
	if err := backup.CopyFile(src, dst, 0o600); err != nil {
		return fmt.Errorf("restore %s: %w", dst, err)
	}
	return nil
}

func restoreDirArtifact(m backup.FullManifest, name, backupDir, dst string, encryptionKey []byte) error {
	a, ok := manifestArtifact(m, name)
	if !ok {
		return fmt.Errorf("restore: manifest missing artifact %s", name)
	}
	src, err := artifactPath(backupDir, a)
	if err != nil {
		return err
	}
	if err := backup.VerifyStagedArtifact(context.Background(), backupDir, a); err != nil {
		return fmt.Errorf("restore: artifact %s: %w", name, err)
	}
	if artifactInPlace(a, dst, true) {
		return nil
	}
	if a.Encryption != nil {
		if len(encryptionKey) == 0 {
			return fmt.Errorf("restore: artifact %s is encrypted but no full-backup encryption key is configured", name)
		}
		if err := validateArtifactEncryption(a, name); err != nil {
			return err
		}
		sum, n, err := backup.RestoreEncryptedTree(src, dst, encryptionKey, a.Encryption.AAD)
		if err != nil {
			return err
		}
		if sum != a.PlaintextSHA256 || n != a.PlaintextBytes {
			return fmt.Errorf("restore: artifact %s plaintext hash/size mismatch", name)
		}
		return nil
	}
	if err := backup.CopyRegularTree(src, dst); err != nil {
		return err
	}
	return nil
}

func artifactPath(backupDir string, a backup.Artifact) (string, error) {
	path := filepath.FromSlash(a.Path)
	if path == "" || path == "." || !filepath.IsLocal(path) || filepath.Clean(path) != path {
		return "", errors.New("restore: artifact path is not local and canonical")
	}
	root, err := os.OpenRoot(backupDir)
	if err != nil {
		return "", errors.New("restore: artifact directory is unavailable")
	}
	defer func() { _ = root.Close() }()
	current := ""
	parts := strings.Split(path, string(filepath.Separator))
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := root.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 ||
			i < len(parts)-1 && !info.IsDir() ||
			i == len(parts)-1 && !info.IsDir() && !info.Mode().IsRegular() {
			return "", errors.New("restore: artifact path is not a regular staged file or directory")
		}
	}
	return filepath.Join(backupDir, path), nil
}

func validateArtifactEncryption(a backup.Artifact, name string) error {
	if a.Encryption.Algorithm != backup.FullBackupArtifactEncryptionAlgorithm {
		return fmt.Errorf("restore: artifact %s uses unsupported encryption algorithm %q", name, a.Encryption.Algorithm)
	}
	if a.Encryption.AAD == "" || a.Encryption.KeyID == "" {
		return fmt.Errorf("restore: artifact %s encryption metadata is incomplete", name)
	}
	if a.PlaintextSHA256 == "" || a.PlaintextBytes < 0 {
		return fmt.Errorf("restore: artifact %s missing plaintext digest metadata", name)
	}
	return nil
}

func requireFullBackupEncryptionForRestore(m backup.FullManifest, enc *fullBackupEncryption) error {
	for _, a := range m.Artifacts {
		fixedSensitive := a.Name == "signer-auth-secret" || a.Name == controlPlaneKeysArtifact ||
			a.Name == "signer-keystore" || a.Name == "audit-signing-key"
		if fixedSensitive && (a.Role != a.Name || !a.Captured || !a.Required) {
			return fmt.Errorf("restore: required artifact %s has inconsistent role or capture metadata", a.Name)
		}
		if (!fixedSensitive && !a.Sensitive) || !a.Captured {
			continue
		}
		if a.Encryption != nil {
			if !enc.enabled() {
				return fmt.Errorf("restore: sensitive artifact %s is encrypted; set TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE", a.Name)
			}
			if a.Encryption.KeyID != enc.keyID {
				return fmt.Errorf("restore: full-backup encryption key does not match artifact %s", a.Name)
			}
			continue
		}
		if enc == nil || !enc.allowUnencrypted {
			return fmt.Errorf("restore: sensitive artifact %s is unencrypted; set TRSTCTL_BACKUP_ALLOW_UNENCRYPTED=true for an explicit legacy/lab restore", a.Name)
		}
	}
	return nil
}

func manifestArtifact(m backup.FullManifest, name string) (backup.Artifact, bool) {
	for _, a := range m.Artifacts {
		if a.Name == name {
			return a, true
		}
	}
	return backup.Artifact{}, false
}

// createOwnerOnlyFile creates or truncates a backup artifact readable by its
// owner alone, whatever the umask, and tightens a looser file already there:
// an event-log backup holds every tenant's history (C0466).
// tightenBackupDir makes an existing full-backup directory owner-only, or
// refuses it when that cannot be done, so other local users cannot enter a
// directory the product did not create (C0466).
func tightenBackupDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat full backup dir: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("full backup dir %s is not a directory", dir)
	}
	if runtime.GOOS == "windows" || info.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the owner execute bit; group and world bits are removed (CWE-276)
		return fmt.Errorf("full backup dir %s is open to other users and could not be made owner-only: %w", dir, err)
	}
	return nil
}

func createOwnerOnlyFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- operator-invoked backup/restore over its own configured directory (CWE-22)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
