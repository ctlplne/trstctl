// SPDX-License-Identifier: BUSL-1.1

package tenantseal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var (
	ErrLifecycleNotConfigured = errors.New("tenantseal: lifecycle is not configured")
	ErrMigrationAlreadyDone   = errors.New("tenantseal: tenant key-domain migration is already complete")
	ErrLifecycleConflict      = errors.New("tenantseal: tenant key-domain lifecycle state conflicts with this operation")
)

const tenantKeyDomainHistoryStage = "jetstream_hot_history"

type tenantRewrapOperationContextKey struct{}

type tenantRewrapOperation struct {
	tenantID, operationID, kind string
}

func tenantRewrapSnapshotAllowed(kind, eventType string) bool {
	switch kind {
	case store.TenantKeyOperationMigrate:
		switch eventType {
		case projections.EventTenantKeyDomainMigrationStarted,
			projections.EventTenantKeyDomainMigrationProgressed,
			projections.EventTenantKeyDomainMigrationCompleted,
			projections.EventTenantKeyDomainMigrationFailed,
			projections.EventPAMRecordingChunkRewrapped:
			return true
		}
	case store.TenantKeyOperationRotate:
		switch eventType {
		case projections.EventTenantKeyDomainRotationStarted,
			projections.EventTenantKeyDomainRotationProgressed,
			projections.EventTenantKeyDomainRotationCompleted,
			projections.EventTenantKeyDomainRotationFailed,
			projections.EventPAMRecordingChunkRewrapped:
			return true
		}
	}
	return false
}

var tenantKeyDomainSealOperationNamespace = uuid.MustParse("ebffb468-4321-4d13-8f5f-3b56515744ec")

// DomainKEKManager combines the exact wrapper operations needed by the served
// lifecycle. LocalWrapperRegistry performs zero egress; SignerWrapperRegistry
// reaches only the deployment's isolated signer, which holds the HSM session.
// A remote implementation (a cloud KMS) must live behind a bounded outbox
// worker rather than implementing this request-path interface.
type DomainKEKManager interface {
	DomainKEKRegistry
	DomainKEKCreator
	ConfiguredWrapper(WrapperRef) bool
}

// keyRequiringManager turns a registry answer of "no error, no key" into a
// custody failure, so no lifecycle path dereferences a nil key (M0090).
type keyRequiringManager struct{ DomainKEKManager }

func (m keyRequiringManager) OpenDomainKEK(ctx context.Context, ref WrapperRef, wrapped, binding []byte) (TransientDomainKEK, error) {
	key, err := m.DomainKEKManager.OpenDomainKEK(ctx, ref, wrapped, binding)
	if err == nil && key == nil {
		return nil, statusError(StatusCustodyUnavailable, errors.New("tenantseal: wrapper registry returned no domain key"))
	}
	return key, err
}

func (m keyRequiringManager) CreateDomainKEK(ctx context.Context, ref WrapperRef, binding []byte) (TransientDomainKEK, []byte, error) {
	key, wrapped, err := m.DomainKEKManager.CreateDomainKEK(ctx, ref, binding)
	if err == nil && key == nil {
		return nil, nil, statusError(StatusCustodyUnavailable, errors.New("tenantseal: wrapper registry created no domain key"))
	}
	return key, wrapped, err
}

// Lifecycle coordinates one tenant's independently wrapped key domain across
// PostgreSQL hot state and the canonical JetStream event generation.
type Lifecycle struct {
	store            *store.Store
	log              *events.Log
	projector        *projections.Projector
	deployment       seal.KeyWrapper
	manager          DomainKEKManager
	recordingObjects objectstore.Store
	rewriteOptions   []events.TenantDataRewriteOption
	wrapperTenants   WrapperTenants
}

// SetWrapperTenants restricts which tenants may place their key domain under a
// wrapper (C0302). Call it during assembly. A wrapper absent from the policy
// stays usable by every tenant.
func (l *Lifecycle) SetWrapperTenants(policy WrapperTenants) {
	if l != nil {
		l.wrapperTenants = policy.clone()
	}
}

// BindRecordingObjects supplies the same store used by PAM playback. Call it
// during assembly, before serving or running a key-domain operation.
func (l *Lifecycle) BindRecordingObjects(objects objectstore.Store) {
	if l != nil {
		l.recordingObjects = objects
	}
}

// NewLifecycle builds the CORE local-custody lifecycle. It does not open any
// wrapper or mutate state. Migrate preflights every history proof wall before it
// emits the first lifecycle event.
func NewLifecycle(
	st *store.Store,
	log *events.Log,
	deployment seal.KeyWrapper,
	manager DomainKEKManager,
	rewriteOptions ...events.TenantDataRewriteOption,
) (*Lifecycle, error) {
	if st == nil || log == nil || deployment == nil || manager == nil {
		return nil, ErrLifecycleNotConfigured
	}
	return &Lifecycle{
		store: st, log: log, projector: projections.New(st, projections.WithCanonicalEventSource(log)),
		deployment: deployment, manager: keyRequiringManager{manager},
		rewriteOptions: append([]events.TenantDataRewriteOption(nil), rewriteOptions...),
	}, nil
}

// Status returns the persisted tenant-domain projection. A missing row remains
// an explicit ErrTenantKeyDomainNotFound so the API can report
// legacy_deployment_kek without inventing a migrated record.
func (l *Lifecycle) Status(ctx context.Context, tenantID string) (store.TenantKeyDomain, error) {
	if l == nil || l.store == nil {
		return store.TenantKeyDomain{}, ErrLifecycleNotConfigured
	}
	return l.store.GetTenantKeyDomain(ctx, tenantID)
}

// Migrate creates or resumes one tenant domain, rewraps every known hot-state
// CSL container without payload plaintext, switches the canonical event-log
// generation with signed continuity, and leaves an honest partial state because
// external archives/exports/backups may retain deployment-domain bytes.
func (l *Lifecycle) Migrate(
	ctx context.Context,
	tenantID string,
	ref WrapperRef,
) (store.TenantKeyDomain, error) {
	if l == nil || l.store == nil {
		return store.TenantKeyDomain{}, ErrLifecycleNotConfigured
	}
	if err := l.validateMigrationPreconditions(tenantID, ref); err != nil {
		return store.TenantKeyDomain{}, err
	}
	var out store.TenantKeyDomain
	err := l.store.WithRestoreActivity(ctx, tenantID, uuid.NewString(), "maintenance", "tenant-domain-migrate",
		func(restoreCtx context.Context) error {
			return l.store.WithGlobalKeyStateAdmission(restoreCtx, store.KeyStateExclusive, func(admitted context.Context) error {
				var inner error
				out, inner = l.migrateAdmitted(admitted, tenantID, ref)
				return inner
			})
		})
	return out, err
}

func (l *Lifecycle) migrateAdmitted(
	ctx context.Context, tenantID string, ref WrapperRef,
) (store.TenantKeyDomain, error) {
	if err := l.validateMigrationPreconditions(tenantID, ref); err != nil {
		return store.TenantKeyDomain{}, err
	}
	var out store.TenantKeyDomain
	err := l.log.WithHistoryOperation(ctx, func(operationCtx context.Context) error {
		if current, err := l.store.GetTenantKeyDomain(operationCtx, tenantID); err == nil &&
			current.OperationKind == store.TenantKeyOperationMigrate &&
			current.OperationStatus == store.TenantKeyOperationCompleted {
			gate, found, gateErr := l.store.GetTenantApplicationSecretRewrapGate(operationCtx, tenantID)
			if gateErr != nil {
				return gateErr
			}
			if found && gate.InProgress && gate.Kind == store.TenantKeyOperationMigrate {
				if err := l.store.CompleteTenantApplicationSecretRewrap(operationCtx, tenantID, gate.OperationID); err != nil {
					return err
				}
				out = current
				return nil
			}
			return store.RestoreActivityNoEffect(ErrMigrationAlreadyDone)
		} else if err != nil && !errors.Is(err, store.ErrTenantKeyDomainNotFound) {
			return err
		}
		access, err := NewAccess(l.store, l.deployment, l.manager)
		if err != nil {
			return err
		}
		if err := CheckRecordingUploadsSettled(operationCtx, l.store, l.recordingObjects, tenantID); err != nil {
			return store.RestoreActivityNoEffect(err)
		}
		// A refusal here precedes receipt backfill, gate activation and event
		// publication. Settle only this attempt; every other start stays fenced.
		if err := l.store.CheckTenantRewrapReadiness(operationCtx, tenantID); err != nil {
			return store.RestoreActivityNoEffect(err)
		}
		if err := backfillMutationReceipts(operationCtx, l.store, l.log, access, tenantID); err != nil {
			return err
		}
		rewrapOperationID, err := l.store.BeginTenantApplicationSecretRewrap(operationCtx, tenantID, store.TenantKeyOperationMigrate)
		if err != nil {
			return err
		}
		operationCtx = context.WithValue(operationCtx, tenantRewrapOperationContextKey{},
			tenantRewrapOperation{tenantID: tenantID, operationID: rewrapOperationID, kind: store.TenantKeyOperationMigrate})
		domain, key, err := l.beginOrResumeMigration(operationCtx, tenantID, ref)
		if err != nil {
			return err
		}
		defer key.Destroy()
		binding, err := DomainBinding(domain.TenantID, domain.DomainID, domain.Generation)
		if err != nil {
			return l.failMigration(operationCtx, domain, "domain_binding_invalid", "tenant domain binding is invalid", err)
		}
		rewriter, err := NewHistoryRewrapper(l.deployment, key, binding)
		if err != nil {
			return l.failMigration(operationCtx, domain, "rewrapper_unavailable", "tenant ciphertext rewrapper is unavailable", err)
		}
		if domain.OperationID == nil {
			return l.failMigration(operationCtx, domain, "recording_rewrap_operation_missing", "tenant key operation ID is missing", ErrLifecycleConflict)
		}
		applyRecording := func(eventCtx context.Context, c store.PAMRecordingChunk, header []byte) error {
			return appendRecordingRewrap(eventCtx, l.store, l.log, l.projector, *domain.OperationID, rewrapOperationID, c, header)
		}

		stages := store.TenantKeyDomainCiphertextMigrationStages()
		// A migration a previous release started resumes over this release's
		// inventory, which may have grown.
		domain.ProgressTotal = int64(len(stages) + 2)
		for index, stage := range stages {
			if _, err := l.store.RewriteTenantKeyDomainCiphertextStage(
				operationCtx, tenantID, stage,
				func(before []byte) ([]byte, bool, error) {
					return rewriter.Transform("postgres."+stage, 1, before)
				},
			); err != nil {
				return l.failMigration(operationCtx, domain, "hot_state_rewrap_failed", "tenant hot-state rewrap failed", err)
			}
			domain.ProgressCompleted = int64(index + 1)
			domain.ProgressCursor = stage
			domain.MigrationStage = stage
			domain.State = store.TenantKeyDomainStateMigrating
			domain.OperationStatus = store.TenantKeyOperationRunning
			domain.Retryable = true
			domain.LastErrorCode, domain.LastError = "", ""
			if err := l.appendSnapshot(operationCtx, tenantID, projections.EventTenantKeyDomainMigrationProgressed, domain); err != nil {
				return err
			}
		}
		if _, _, err := RewrapRecordingObjects(operationCtx, l.store, l.recordingObjects, tenantID, rewriter.Transform, applyRecording); err != nil {
			return l.failMigration(operationCtx, domain, "recording_objects_rewrap_failed", "recording object rewrap failed", err)
		}
		domain.ProgressCompleted = int64(len(stages) + 1)
		domain.ProgressCursor, domain.MigrationStage = "recording_objects", "recording_objects"
		if err := l.appendSnapshot(operationCtx, tenantID, projections.EventTenantKeyDomainMigrationProgressed, domain); err != nil {
			return err
		}

		historyOptions := append(
			[]events.TenantDataRewriteOption{
				events.WithTenantDataPairValidator(rewriter.ValidatePair),
			},
			l.rewriteOptions...,
		)
		changedHistory, err := l.log.RewriteTenantData(
			operationCtx, tenantID, rewriter.Transform, historyOptions...,
		)
		if err != nil {
			return l.failMigration(operationCtx, domain, "hot_history_rewrite_failed", "tenant hot-history rewrite failed", err)
		}
		if stragglers, _, err := RewrapRecordingObjects(operationCtx, l.store, l.recordingObjects, tenantID, rewriter.Transform, applyRecording); err != nil || stragglers != 0 {
			if err == nil {
				err = fmt.Errorf("%d recording objects changed during verification", stragglers)
			}
			return l.failMigration(operationCtx, domain, "recording_objects_verify_failed", "recording objects did not verify under the new domain", err)
		}
		domain.ProgressCompleted = domain.ProgressTotal
		domain.ProgressCursor = tenantKeyDomainHistoryStage
		domain.MigrationStage = tenantKeyDomainHistoryStage
		domain.State = store.TenantKeyDomainStatePartial
		domain.OperationStatus = store.TenantKeyOperationCompleted
		domain.Retryable = false
		domain.LegacyHistoryExposure = store.TenantKeyLegacyExternalArchivesPossible
		domain.LastErrorCode, domain.LastError = "", ""
		now := time.Now().UTC()
		domain.MigrationCompletedAt = &now
		domain.LastTransitionEvidenceRefs = []string{
			fmt.Sprintf("tenant-history://generation-rewrite?changed_events=%d", changedHistory),
			"tenant-history://external-archives-exports-and-backups-may-retain-source-bytes",
		}
		if err := l.appendSnapshot(operationCtx, tenantID, projections.EventTenantKeyDomainMigrationCompleted, domain); err != nil {
			return err
		}
		if err := l.store.CompleteTenantApplicationSecretRewrap(operationCtx, tenantID, rewrapOperationID); err != nil {
			return err
		}
		out, err = l.store.GetTenantKeyDomain(operationCtx, tenantID)
		return err
	})
	return out, err
}

// SealOperationID is the stable receiver identity for one authenticated seal
// request. A retry on another replica derives the same UUID; a reused raw key
// with another route/caller binding derives a different UUID and fails closed.
func SealOperationID(tenantID, idempotencyKey, requestBinding string) (string, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(idempotencyKey) == "" ||
		strings.TrimSpace(requestBinding) == "" {
		return "", errors.New("tenantseal: seal request requires tenant, idempotency key, and request binding")
	}
	return uuid.NewSHA1(
		tenantKeyDomainSealOperationNamespace,
		[]byte(tenantID+"\x00"+idempotencyKey+"\x00"+requestBinding),
	).String(), nil
}

// RequestSeal appends the immutable seal request and projects its derived
// bounded-worker command atomically. The honest seal_queued state still permits
// tenant crypto: the worker must first prove the accepted idempotency result is
// complete. Exact retries repair a missing derived outbox row.
func (l *Lifecycle) RequestSeal(
	ctx context.Context,
	tenantID, idempotencyKey, requestBinding string,
) (store.TenantKeyDomain, error) {
	return l.withExclusiveKeyStateTransition(ctx, tenantID, "tenant-domain-seal-request", func(admitted context.Context) (store.TenantKeyDomain, error) {
		return l.requestSealAdmitted(admitted, tenantID, idempotencyKey, requestBinding)
	})
}

func (l *Lifecycle) requestSealAdmitted(
	ctx context.Context,
	tenantID, idempotencyKey, requestBinding string,
) (store.TenantKeyDomain, error) {
	if l == nil || l.store == nil || l.log == nil || l.projector == nil {
		return store.TenantKeyDomain{}, ErrLifecycleNotConfigured
	}
	operationID, err := SealOperationID(tenantID, idempotencyKey, requestBinding)
	if err != nil {
		return store.TenantKeyDomain{}, err
	}
	var out store.TenantKeyDomain
	err = l.store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		owned, err := l.store.BindKeyStateOwnerTx(ctx, tx, tenantID, store.KeyStateExclusive)
		if err != nil {
			return err
		}
		ctx = owned
		if err := l.store.LockTenantKeyDomainExclusiveTx(ctx, tx, tenantID); err != nil {
			return err
		}
		domain, err := l.store.GetTenantKeyDomainTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		matches := domain.OperationID != nil && *domain.OperationID == operationID &&
			domain.OperationKind == store.TenantKeyOperationSeal
		switch {
		case domain.State == store.TenantKeyDomainStateSealed && matches:
			out = domain
			return nil
		case domain.State == store.TenantKeyDomainStateSealQueued && matches &&
			domain.OperationStatus == store.TenantKeyOperationPending:
			if err := l.store.EnsureTenantKeyDomainSealOutboxTx(
				ctx, tx, tenantID, operationID, idempotencyKey, requestBinding,
			); err != nil {
				return err
			}
			out = domain
			return nil
		case !tenantKeyDomainCanQueueSeal(tenantID, domain):
			// This branch has only read and locked the domain. No event,
			// outbox row or state change was attempted.
			return store.RestoreActivityNoEffect(ErrLifecycleConflict)
		}

		domain.OperationID = &operationID
		domain.OperationKind = store.TenantKeyOperationSeal
		domain.OperationStatus = store.TenantKeyOperationPending
		domain.State = store.TenantKeyDomainStateSealQueued
		domain.Retryable = true
		domain.LastErrorCode, domain.LastError = "", ""
		domain.LastTransitionEvidenceRefs = []string{
			"tenant-domain://seal-request-durable",
			"tenant-domain://awaiting-idempotency-result-wall",
		}
		snapshot := snapshotFromDomain(domain)
		snapshot.SealIdempotencyKey = idempotencyKey
		snapshot.SealRequestBinding = requestBinding
		payload, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		if err := l.store.WithKeyStateSnapshotEvent(ctx, tx, tenantID,
			projections.EventTenantKeyDomainSealRequested, func(eventCtx context.Context) error {
				event, err := l.log.Append(eventCtx, events.Event{
					Type:     projections.EventTenantKeyDomainSealRequested,
					TenantID: tenantID, SchemaVersion: 1, Data: payload,
				})
				if err != nil {
					return err
				}
				return l.projector.ApplyTx(eventCtx, tx, event)
			}); err != nil {
			return err
		}
		out = domain
		return nil
	})
	if err != nil {
		return store.TenantKeyDomain{}, err
	}
	return out, nil
}

func tenantKeyDomainCanQueueSeal(tenantID string, domain store.TenantKeyDomain) bool {
	mode, _ := resolveDomainAccessMode(tenantID, domain)
	return mode == domainAccessTenantOnly
}

// CompleteSeal is the bounded worker's idempotent receiver. Its caller has
// already proven the idempotency result is completed. The exclusive fence waits
// for every shared crypto callback on every replica; new callbacks block until
// commit and then observe sealed. Resolver keeps no long-lived key cache, so all
// transient domain keys are destroyed before this transaction can proceed.
func (l *Lifecycle) CompleteSeal(
	ctx context.Context,
	tenantID, operationID string,
) (store.TenantKeyDomain, error) {
	return l.withExclusiveKeyStateTransition(ctx, tenantID, "tenant-domain-seal-complete", func(admitted context.Context) (store.TenantKeyDomain, error) {
		return l.completeSealAdmitted(admitted, tenantID, operationID)
	})
}

func (l *Lifecycle) completeSealAdmitted(
	ctx context.Context,
	tenantID, operationID string,
) (store.TenantKeyDomain, error) {
	if l == nil || l.store == nil || l.log == nil || l.projector == nil ||
		strings.TrimSpace(tenantID) == "" || strings.TrimSpace(operationID) == "" {
		return store.TenantKeyDomain{}, ErrLifecycleNotConfigured
	}
	var out store.TenantKeyDomain
	err := l.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		owned, err := l.store.BindKeyStateOwnerTx(ctx, tx, tenantID, store.KeyStateExclusive)
		if err != nil {
			return err
		}
		ctx := owned
		if err := l.store.LockTenantKeyDomainExclusiveTx(ctx, tx, tenantID); err != nil {
			return err
		}
		domain, err := l.store.GetTenantKeyDomainTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		matches := domain.OperationID != nil && *domain.OperationID == operationID &&
			domain.OperationKind == store.TenantKeyOperationSeal
		if domain.State == store.TenantKeyDomainStateSealed && matches &&
			domain.OperationStatus == store.TenantKeyOperationCompleted {
			out = domain
			return nil
		}
		if !matches || domain.State != store.TenantKeyDomainStateSealQueued ||
			domain.OperationStatus != store.TenantKeyOperationPending {
			return ErrLifecycleConflict
		}

		now := time.Now().UTC()
		domain.State = store.TenantKeyDomainStateSealed
		domain.OperationStatus = store.TenantKeyOperationCompleted
		domain.Retryable = false
		domain.SealedAt = &now
		domain.LastErrorCode, domain.LastError = "", ""
		domain.LastTransitionEvidenceRefs = []string{
			"tenant-domain://idempotency-result-completed",
			"tenant-domain://exclusive-fence-drained",
		}
		if err := l.appendSnapshotTx(
			ctx, tx, tenantID, projections.EventTenantKeyDomainSealed, domain,
		); err != nil {
			return err
		}
		out = domain
		return nil
	})
	if err != nil {
		return store.TenantKeyDomain{}, err
	}
	return out, nil
}

// FailSeal is the terminal bounded-worker receiver. The seal never committed,
// so crypto remains available in the exact tenant-only posture that existed
// before queueing. The failure is an immutable, public-safe fact; a new
// Idempotency-Key creates a new operation while the exhausted key keeps replaying
// its original accepted receipt.
func (l *Lifecycle) FailSeal(
	ctx context.Context,
	tenantID, operationID string,
) (store.TenantKeyDomain, error) {
	return l.withExclusiveKeyStateTransition(ctx, tenantID, "tenant-domain-seal-fail", func(admitted context.Context) (store.TenantKeyDomain, error) {
		return l.failSealAdmitted(admitted, tenantID, operationID)
	})
}

func (l *Lifecycle) failSealAdmitted(
	ctx context.Context,
	tenantID, operationID string,
) (store.TenantKeyDomain, error) {
	if l == nil || l.store == nil || l.log == nil || l.projector == nil ||
		strings.TrimSpace(tenantID) == "" || strings.TrimSpace(operationID) == "" {
		return store.TenantKeyDomain{}, ErrLifecycleNotConfigured
	}
	var out store.TenantKeyDomain
	err := l.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		owned, err := l.store.BindKeyStateOwnerTx(ctx, tx, tenantID, store.KeyStateExclusive)
		if err != nil {
			return err
		}
		ctx := owned
		if err := l.store.LockTenantKeyDomainExclusiveTx(ctx, tx, tenantID); err != nil {
			return err
		}
		domain, err := l.store.GetTenantKeyDomainTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		matches := domain.OperationID != nil && *domain.OperationID == operationID &&
			domain.OperationKind == store.TenantKeyOperationSeal
		if matches && domain.OperationStatus == store.TenantKeyOperationCompleted &&
			domain.State == store.TenantKeyDomainStateSealed {
			out = domain
			return nil
		}
		if matches && domain.OperationStatus == store.TenantKeyOperationFailed &&
			tenantKeyDomainCanQueueSeal(tenantID, domain) {
			out = domain
			return nil
		}
		if !matches || domain.State != store.TenantKeyDomainStateSealQueued ||
			domain.OperationStatus != store.TenantKeyOperationPending {
			return ErrLifecycleConflict
		}
		switch domain.LegacyHistoryExposure {
		case store.TenantKeyLegacyNone:
			domain.State = store.TenantKeyDomainStateUnsealed
		case store.TenantKeyLegacyExternalArchivesPossible:
			domain.State = store.TenantKeyDomainStatePartial
		default:
			return ErrLifecycleConflict
		}
		domain.OperationStatus = store.TenantKeyOperationFailed
		domain.Retryable = true
		domain.LastErrorCode = "seal_delivery_exhausted"
		domain.LastError = "tenant seal worker exhausted its retry budget before the seal committed"
		domain.LastTransitionEvidenceRefs = []string{
			"tenant-domain://seal-worker-retry-budget-exhausted",
			"tenant-domain://crypto-remains-available",
		}
		if err := l.appendSnapshotTx(
			ctx, tx, tenantID, projections.EventTenantKeyDomainSealFailed, domain,
		); err != nil {
			return err
		}
		out = domain
		return nil
	})
	if err != nil {
		return store.TenantKeyDomain{}, err
	}
	return out, nil
}

// Unseal proves the configured wrapper can authenticate and open the exact
// persisted tenant-domain KEK before making the domain available again.
func (l *Lifecycle) Unseal(ctx context.Context, tenantID string) (store.TenantKeyDomain, error) {
	return l.withExclusiveKeyStateTransition(ctx, tenantID, "tenant-domain-unseal", func(admitted context.Context) (store.TenantKeyDomain, error) {
		return l.transition(admitted, tenantID, store.TenantKeyOperationUnseal)
	})
}

func (l *Lifecycle) withExclusiveKeyStateTransition(
	ctx context.Context, tenantID, lane string, fn func(context.Context) (store.TenantKeyDomain, error),
) (store.TenantKeyDomain, error) {
	if l == nil || l.store == nil || l.log == nil {
		return store.TenantKeyDomain{}, ErrLifecycleNotConfigured
	}
	var out store.TenantKeyDomain
	err := l.store.WithRestoreActivity(ctx, tenantID, uuid.NewString(), "maintenance", lane,
		func(restoreCtx context.Context) error {
			return l.store.WithGlobalKeyStateAdmission(restoreCtx, store.KeyStateExclusive, func(admitted context.Context) error {
				return l.log.WithHistoryRead(admitted, func(history context.Context) error {
					var inner error
					out, inner = fn(history)
					return inner
				})
			})
		})
	return out, err
}

func (l *Lifecycle) validateMigrationPreconditions(tenantID string, ref WrapperRef) error {
	if l == nil || l.store == nil || l.log == nil || l.projector == nil || l.deployment == nil || l.manager == nil {
		return ErrLifecycleNotConfigured
	}
	if strings.TrimSpace(tenantID) == "" {
		return errors.New("tenantseal: migration requires tenant_id (AN-1)")
	}
	if !knownWrapperKind(ref.Kind) || strings.TrimSpace(ref.ID) == "" ||
		strings.TrimSpace(ref.ID) != ref.ID || !l.manager.ConfiguredWrapper(ref) ||
		!l.wrapperTenants.Permits(tenantID, ref) {
		return ErrWrapperNotConfigured
	}
	if err := l.log.HistoryRewriteReady(); err != nil {
		return err
	}
	return events.ValidateTenantDataRewriteOptions(l.rewriteOptions...)
}

func (l *Lifecycle) beginOrResumeMigration(
	ctx context.Context,
	tenantID string,
	ref WrapperRef,
) (store.TenantKeyDomain, TransientDomainKEK, error) {
	var domain store.TenantKeyDomain
	var key TransientDomainKEK
	err := l.log.WithHistoryRead(ctx, func(history context.Context) error {
		ctx := history
		return l.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			owned, err := l.store.BindKeyStateOwnerTx(ctx, tx, tenantID, store.KeyStateExclusive)
			if err != nil {
				return err
			}
			ctx := owned
			if err := l.store.LockTenantKeyDomainExclusiveTx(ctx, tx, tenantID); err != nil {
				return err
			}
			current, err := l.store.GetTenantKeyDomainTx(ctx, tx, tenantID)
			switch {
			case errors.Is(err, store.ErrTenantKeyDomainNotFound):
				domainID := uuid.NewString()
				operationID := uuid.NewString()
				binding, err := DomainBinding(tenantID, domainID, 1)
				if err != nil {
					return err
				}
				created, wrapped, err := l.manager.CreateDomainKEK(ctx, ref, binding)
				if err != nil {
					return classifyDomainOpenError(err)
				}
				key = created
				domain = store.TenantKeyDomain{
					TenantID: tenantID, DomainID: domainID, Generation: 1,
					ProtectionMode: store.TenantKeyProtectionTenantDomain,
					State:          store.TenantKeyDomainStateMigrating,
					WrapperKind:    ref.Kind, WrapperID: ref.ID, WrappedDomainKEK: wrapped,
					OperationID: &operationID, OperationKind: store.TenantKeyOperationMigrate,
					OperationStatus: store.TenantKeyOperationRunning,
					MigrationStage:  "created", ProgressCompleted: 0,
					ProgressTotal:         int64(len(store.TenantKeyDomainCiphertextMigrationStages()) + 2),
					Retryable:             true,
					LegacyHistoryExposure: store.TenantKeyLegacyHotHistoryPending,
					CreatedAt:             time.Now().UTC(),
				}
				domain.MigrationStartedAt = &domain.CreatedAt
				return l.appendSnapshotTx(ctx, tx, tenantID, projections.EventTenantKeyDomainMigrationStarted, domain)
			case err != nil:
				return err
			case current.WrapperKind != ref.Kind || current.WrapperID != ref.ID:
				return ErrLifecycleConflict
			case current.OperationKind != store.TenantKeyOperationMigrate:
				return ErrLifecycleConflict
			case current.OperationStatus == store.TenantKeyOperationCompleted:
				return ErrMigrationAlreadyDone
			case current.OperationStatus != store.TenantKeyOperationRunning && current.OperationStatus != store.TenantKeyOperationFailed:
				return ErrLifecycleConflict
			default:
				binding, err := DomainBinding(current.TenantID, current.DomainID, current.Generation)
				if err != nil {
					return err
				}
				opened, err := l.manager.OpenDomainKEK(
					ctx, WrapperRef{Kind: current.WrapperKind, ID: current.WrapperID},
					current.WrappedDomainKEK, binding,
				)
				if err != nil {
					return classifyDomainOpenError(err)
				}
				key, domain = opened, current
				domain.State = store.TenantKeyDomainStateMigrating
				domain.OperationStatus = store.TenantKeyOperationRunning
				domain.Retryable = true
				domain.LastErrorCode, domain.LastError = "", ""
				return l.appendSnapshotTx(ctx, tx, tenantID, projections.EventTenantKeyDomainMigrationProgressed, domain)
			}
		})
	})
	if err != nil && key != nil {
		key.Destroy()
		key = nil
	}
	return domain, key, err
}

func (l *Lifecycle) failMigration(
	ctx context.Context,
	domain store.TenantKeyDomain,
	code, publicMessage string,
	cause error,
) error {
	domain.State = store.TenantKeyDomainStatePartial
	if status, ok := StatusOf(cause); ok {
		switch status {
		case StatusWrapperUnavailable:
			domain.State = store.TenantKeyDomainStateWrapperUnavailable
		case StatusUnwrapFailed:
			domain.State = store.TenantKeyDomainStateWrongWrapper
		case StatusCorrupt:
			domain.State = store.TenantKeyDomainStateCorrupt
		}
	}
	domain.OperationStatus = store.TenantKeyOperationFailed
	domain.Retryable = domain.State != store.TenantKeyDomainStateCorrupt
	domain.LastErrorCode = code
	domain.LastError = publicMessage
	if err := l.appendSnapshot(ctx, domain.TenantID, projections.EventTenantKeyDomainMigrationFailed, domain); err != nil {
		return errors.Join(cause, err)
	}
	return store.RestoreActivityTerminal(cause)
}

func (l *Lifecycle) transition(
	ctx context.Context,
	tenantID, operation string,
) (store.TenantKeyDomain, error) {
	if l == nil || l.store == nil || l.manager == nil {
		return store.TenantKeyDomain{}, ErrLifecycleNotConfigured
	}
	if strings.TrimSpace(tenantID) == "" {
		return store.TenantKeyDomain{}, errors.New("tenantseal: lifecycle requires tenant_id (AN-1)")
	}
	err := l.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		owned, err := l.store.BindKeyStateOwnerTx(ctx, tx, tenantID, store.KeyStateExclusive)
		if err != nil {
			return err
		}
		ctx := owned
		if err := l.store.LockTenantKeyDomainExclusiveTx(ctx, tx, tenantID); err != nil {
			return err
		}
		domain, err := l.store.GetTenantKeyDomainTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		switch operation {
		case store.TenantKeyOperationUnseal:
			if domain.State == store.TenantKeyDomainStateUnsealed {
				return nil
			}
			resuming := domain.State == store.TenantKeyDomainStateUnsealing &&
				domain.OperationKind == operation &&
				domain.OperationStatus == store.TenantKeyOperationRunning
			if !resuming && domain.State != store.TenantKeyDomainStateSealed {
				return ErrLifecycleConflict
			}
			binding, err := DomainBinding(domain.TenantID, domain.DomainID, domain.Generation)
			if err != nil {
				return err
			}
			key, err := l.manager.OpenDomainKEK(
				ctx, WrapperRef{Kind: domain.WrapperKind, ID: domain.WrapperID},
				domain.WrappedDomainKEK, binding,
			)
			if err != nil {
				return classifyDomainOpenError(err)
			}
			key.Destroy()
			if !resuming {
				operationID := uuid.NewString()
				domain.OperationID = &operationID
				domain.OperationKind = operation
				domain.OperationStatus = store.TenantKeyOperationRunning
				domain.State = store.TenantKeyDomainStateUnsealing
				domain.Retryable = true
				if err := l.appendSnapshotTx(ctx, tx, tenantID, projections.EventTenantKeyDomainUnsealRequested, domain); err != nil {
					return err
				}
			}
			now := time.Now().UTC()
			domain.State = store.TenantKeyDomainStateUnsealed
			domain.OperationStatus = store.TenantKeyOperationCompleted
			domain.Retryable = false
			domain.UnsealedAt = &now
			domain.LastTransitionEvidenceRefs = []string{"tenant-domain://wrapper-authenticated"}
			if err := l.appendSnapshotTx(ctx, tx, tenantID, projections.EventTenantKeyDomainUnsealed, domain); err != nil {
				return err
			}
		default:
			return ErrLifecycleConflict
		}
		return nil
	})
	if err != nil {
		return store.TenantKeyDomain{}, err
	}
	return l.store.GetTenantKeyDomain(ctx, tenantID)
}

func (l *Lifecycle) appendSnapshot(
	ctx context.Context,
	tenantID, eventType string,
	domain store.TenantKeyDomain,
) error {
	return l.store.WithGlobalKeyStateAdmission(ctx, store.KeyStateExclusive, func(admitted context.Context) error {
		return l.log.WithHistoryRead(admitted, func(history context.Context) error {
			return l.store.WithTenant(history, tenantID, func(tx pgx.Tx) error {
				owned, err := l.store.BindKeyStateOwnerTx(history, tx, tenantID, store.KeyStateExclusive)
				if err != nil {
					return err
				}
				if err := l.store.LockTenantKeyDomainExclusiveTx(owned, tx, tenantID); err != nil {
					return err
				}
				return l.appendSnapshotTx(owned, tx, tenantID, eventType, domain)
			})
		})
	})
}

func (l *Lifecycle) appendSnapshotTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, eventType string,
	domain store.TenantKeyDomain,
) error {
	if err := l.store.RequireKeyStateOwnerTx(ctx, tx, tenantID, store.KeyStateExclusive); err != nil {
		return err
	}
	payload, err := json.Marshal(snapshotFromDomain(domain))
	if err != nil {
		return err
	}
	appendAndProject := func(eventCtx context.Context) error {
		event, err := l.log.Append(eventCtx, events.Event{
			Type: eventType, TenantID: tenantID, SchemaVersion: 1, Data: payload,
		})
		if err != nil {
			return err
		}
		return l.projector.ApplyTx(eventCtx, tx, event)
	}
	if operation, ok := ctx.Value(tenantRewrapOperationContextKey{}).(tenantRewrapOperation); ok {
		if operation.tenantID != tenantID || operation.kind != domain.OperationKind ||
			!tenantRewrapSnapshotAllowed(operation.kind, eventType) {
			return store.ErrApplicationSecretRewrapInProgress
		}
		return l.store.WithRewrapCoordinatorEvent(ctx, tx, tenantID, operation.operationID,
			eventType, appendAndProject)
	}
	return l.store.WithKeyStateSnapshotEvent(ctx, tx, tenantID, eventType, appendAndProject)
}

func snapshotFromDomain(domain store.TenantKeyDomain) projections.TenantKeyDomainSnapshot {
	return projections.TenantKeyDomainSnapshot{
		DomainID: domain.DomainID, Generation: domain.Generation,
		ProtectionMode: domain.ProtectionMode, State: domain.State,
		WrapperKind: domain.WrapperKind, WrapperID: domain.WrapperID,
		WrappedDomainKEK: append([]byte(nil), domain.WrappedDomainKEK...),
		NextGeneration:   domain.NextGeneration,
		NextWrapperKind:  domain.NextWrapperKind,
		NextWrapperID:    domain.NextWrapperID,
		// append to a nil slice keeps an absent next KEK nil, so it is omitted.
		NextWrappedDomainKEK: append([]byte(nil), domain.NextWrappedDomainKEK...),
		RotatedAt:            domain.RotatedAt,
		OperationID:          domain.OperationID, OperationKind: domain.OperationKind,
		OperationStatus: domain.OperationStatus, MigrationStage: domain.MigrationStage,
		ProgressCompleted: domain.ProgressCompleted, ProgressTotal: domain.ProgressTotal,
		ProgressCursor: domain.ProgressCursor, Retryable: domain.Retryable,
		LastErrorCode: domain.LastErrorCode, LastError: domain.LastError,
		LegacyHistoryExposure: domain.LegacyHistoryExposure,
		MigrationStartedAt:    domain.MigrationStartedAt,
		MigrationCompletedAt:  domain.MigrationCompletedAt,
		SealedAt:              domain.SealedAt, UnsealedAt: domain.UnsealedAt,
		TransitionEvidenceRefs: append([]string(nil), domain.LastTransitionEvidenceRefs...),
		CreatedAt:              domain.CreatedAt, UpdatedAt: time.Now().UTC(),
	}
}
