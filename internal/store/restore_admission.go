// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"trstctl.com/trstctl/internal/events"
)

//go:embed restore_admission_bootstrap.sql
var restoreAdmissionBootstrapSQL string

// BootstrapRestoreAdmission creates only the target-local restore fence. It is
// safe before the application schema exists, so a full restore can commit its
// marker before ordinary migrations or signer/file writes.
func (s *Store) BootstrapRestoreAdmission(ctx context.Context) error {
	if s == nil {
		return ErrRestoreAdmissionLost
	}
	var markers, activities, ingressJournal, markerPolicy, activityPolicy, ingressPolicy bool
	var markerRLS, activityRLS, ingressRLS bool
	// Target-local schema bootstrap precedes tenant selection. The system pool
	// inspects only pg_catalog existence and RLS metadata, never tenant rows.
	//trstctl:system-query — system pg_catalog schema and RLS lookup before any tenant is known; reads no tenant row or payload.
	err := s.SystemPool().QueryRow(ctx, `SELECT
		to_regclass('trstctl_recovery.restore_markers') IS NOT NULL,
		to_regclass('trstctl_recovery.restore_activity_tokens') IS NOT NULL,
		to_regclass('trstctl_recovery.event_ingress_journal') IS NOT NULL,
		EXISTS (SELECT 1 FROM pg_policy WHERE polrelid=to_regclass('trstctl_recovery.restore_markers')
			AND polname='restore_markers_control_isolation'),
		EXISTS (SELECT 1 FROM pg_policy WHERE polrelid=to_regclass('trstctl_recovery.restore_activity_tokens')
			AND polname='restore_activity_tenant_isolation'),
		EXISTS (SELECT 1 FROM pg_policy WHERE polrelid=to_regclass('trstctl_recovery.event_ingress_journal')
			AND polname='event_ingress_journal_tenant_isolation'),
		EXISTS (SELECT 1 FROM pg_class WHERE oid=to_regclass('trstctl_recovery.restore_markers')
			AND relrowsecurity AND relforcerowsecurity),
		EXISTS (SELECT 1 FROM pg_class WHERE oid=to_regclass('trstctl_recovery.restore_activity_tokens')
			AND relrowsecurity AND relforcerowsecurity),
		EXISTS (SELECT 1 FROM pg_class WHERE oid=to_regclass('trstctl_recovery.event_ingress_journal')
			AND relrowsecurity AND relforcerowsecurity)`).
		Scan(&markers, &activities, &ingressJournal, &markerPolicy, &activityPolicy, &ingressPolicy,
			&markerRLS, &activityRLS, &ingressRLS)
	if err != nil {
		return fmt.Errorf("store: inspect restore admission schema: %w", err)
	}
	if markers && activities && ingressJournal && markerPolicy && activityPolicy && ingressPolicy &&
		markerRLS && activityRLS && ingressRLS {
		return nil
	}
	if markers || activities || ingressJournal || markerPolicy || activityPolicy || ingressPolicy {
		return errors.New("store: restore admission schema is incomplete; refusing startup")
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, restoreAdmissionBootstrapSQL); err != nil {
		return fmt.Errorf("store: bootstrap restore admission: %w", err)
	}
	return tx.Commit(ctx)
}

const RestoreControlTenantID = "00000000-0000-0000-0000-000000000004"

const (
	restoreAdmissionSessionKey int64 = 0x726573746f726541
	restoreAdmissionCommitKey  int64 = 0x726573746f726542
)

var (
	ErrRestoreInProgress         = errors.New("store: full restore is in progress: run the same full restore command again to finish it, or start over with an empty database and event store")
	ErrRestoreActivityUnresolved = errors.New("store: unresolved activity blocks full restore")
	ErrRestoreAdmissionLost      = errors.New("store: restore admission session was lost")
	ErrRestoreIncomplete         = errors.New("store: full restore has not reached its verified final phase")
	restoreArtifactDigest        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// errActivityClosed is what an operation gets whose record was closed before the operation
// ended: by recovery, which found it without an owner, or by the catch-up of the read model,
// which applied its event first. It counts as unresolved for a restore, but whoever ran the
// operation asked for no restore.
var errActivityClosed error = activityClosedError{}

type activityClosedError struct{}

func (activityClosedError) Error() string {
	return "store: the record of this operation was closed before the operation ended, by recovery or by the catch-up of the read model, as on an overloaded or paused server; read its result before you repeat it"
}

func (activityClosedError) Is(target error) bool { return target == ErrRestoreActivityUnresolved }

// ErrCommandProjectionReplayed is that error for a command's start of a projection which the
// catch-up of the read model closed. It does so only after it has applied the event in full.
var ErrCommandProjectionReplayed = fmt.Errorf("%w (its event is applied)", errActivityClosed)

type RestoreMarker struct {
	OperationID        string
	ArtifactSHA256     string
	EventHistorySHA256 string
	EventCut           uint64
	DeploymentID       string
}

type restoreOwnerContextKey struct{}
type restoreOwnerLease struct {
	marker RestoreMarker
	origin *Store
	active atomic.Bool
}

type restoreRebuildContextKey struct{}
type restoreRebuildLease struct {
	origin *Store
	active atomic.Bool
}

type restoreRawHistoryContextKey struct{}
type restoreRawHistoryLease struct {
	origin *Store
	active atomic.Bool
}

type restoreActivityContextKey struct{}
type restoreActivityLease struct {
	origin *Store
	conn   *pgxpool.Conn
	active atomic.Bool
	mu     sync.Mutex // pgx connections cannot run two token statements at once
	// admission is what conn holds of the shared restore admission. Guarded by mu.
	// A lease opened for one activity starts without it: the activity's start takes it
	// and its settlement gives it back, each in the round trip it makes anyway.
	admission restoreSessionAdmission
	// single says that the session was opened for one activity, until that activity begins.
	// trailing is then its settlement, which runs beside its caller when the session ends.
	single   bool
	trailing func()
}

type restoreSessionAdmission uint8

const (
	restoreAdmissionNone restoreSessionAdmission = iota
	restoreAdmissionHeld
	// restoreAdmissionUnknown is a session whose answer was lost: only closing it
	// proves that it holds nothing.
	restoreAdmissionUnknown
)

type restoreActivityTokenContextKey struct{}

// projectionPrestartContextKey carries one ingress start's companion: the
// command-apply projection token of the same event, committed in the same
// transaction as the ingress start instead of in a second one after it.
type projectionPrestartContextKey struct{}
type projectionPrestart struct {
	eventID, operationID string
	started, consumed    bool
}
type restoreIngressEventTypeContextKey struct{}
type restoreIngressTenantScopeContextKey struct{}
type restoreActivityToken struct {
	origin                                     *Store
	lease                                      *restoreActivityLease
	tenantID, operationID, kind, lane, eventID string
	active                                     atomic.Bool
}

type restoreActivityNoEffectError struct{ cause error }
type restoreActivityTerminalError struct{ cause error }

func (e *restoreActivityNoEffectError) Error() string { return e.cause.Error() }
func (e *restoreActivityNoEffectError) Unwrap() error { return e.cause }
func (e *restoreActivityTerminalError) Error() string { return e.cause.Error() }
func (e *restoreActivityTerminalError) Unwrap() error { return e.cause }

// RestoreActivityNoEffect marks an error only when the callback has proved no
// event, SQL mutation, file write or external effect could have occurred. The
// durable start is then terminal evidence, while callers still see the cause.
func RestoreActivityNoEffect(err error) error {
	if err == nil {
		return nil
	}
	return &restoreActivityNoEffectError{cause: err}
}

// RestoreActivityTerminal is for a callback that changed state but proved its
// entire attempt has a durable terminal outcome (for example, a projected key
// transition failure snapshot). It must never be used for an unacknowledged
// broker write, external call, or uncertain transaction outcome.
func RestoreActivityTerminal(err error) error {
	if err == nil {
		return nil
	}
	return &restoreActivityTerminalError{cause: err}
}

func validateRestoreMarker(marker RestoreMarker) error {
	if _, err := uuid.Parse(marker.OperationID); err != nil ||
		!restoreArtifactDigest.MatchString(marker.ArtifactSHA256) ||
		(marker.EventHistorySHA256 != "" && !restoreArtifactDigest.MatchString(marker.EventHistorySHA256)) ||
		marker.DeploymentID == "" || marker.EventCut > uint64(^uint64(0)>>1) {
		return errors.New("store: restore marker identity is incomplete")
	}
	return nil
}

// withRestoreAdmission holds the session half across an entire activity. The
// distinct transaction key serializes a token or marker commit with another
// replica even if the session connection disappears before the commit outcome.
func (s *Store) withRestoreAdmission(ctx context.Context, exclusive bool, fn func(context.Context, pgx.Tx) error) (retErr error) {
	if s == nil || fn == nil {
		return ErrRestoreAdmissionLost
	}
	conn, err := s.lockSessionPool(ctx).Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire restore admission session: %w", err)
	}
	locked := false
	uncertain := false
	defer func() {
		if uncertain {
			retErr = errors.Join(retErr, discardHistoryRewriteSession(conn))
			return
		}
		if !locked {
			conn.Release()
			return
		}
		if err := releaseHistoryRewriteLock(conn, restoreAdmissionSessionKey, !exclusive); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("store: release restore admission: %w", err), discardHistoryRewriteSession(conn))
			return
		}
		conn.Release()
	}()
	if err := acquireHistoryRewriteLock(ctx, conn, restoreAdmissionSessionKey, !exclusive); err != nil {
		uncertain = true
		return fmt.Errorf("store: acquire restore admission: %w", err)
	}
	locked = true
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	lockQuery := `SELECT pg_advisory_xact_lock_shared($1)`
	if exclusive {
		lockQuery = `SELECT pg_advisory_xact_lock($1)`
	}
	if _, err := tx.Exec(ctx, lockQuery, restoreAdmissionCommitKey); err != nil {
		return fmt.Errorf("store: acquire restore admission commit lock: %w", err)
	}
	if _, err := conn.Exec(ctx, `SELECT 1`); err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreAdmissionLost, err)
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `SELECT 1`); err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreAdmissionLost, err)
	}
	return tx.Commit(ctx)
}

// RunTxBatch sends queued statements in the caller's transaction as one round
// trip. The statements keep their order and their transaction, so every
// tenant-GUC setting and lock still runs before the statement that follows it.
func RunTxBatch(ctx context.Context, tx pgx.Tx, batch *pgx.Batch, read func(pgx.BatchResults) error) error {
	return runTxBatch(ctx, tx, batch, read)
}

func runTxBatch(ctx context.Context, tx pgx.Tx, batch *pgx.Batch, read func(pgx.BatchResults) error) error {
	results := tx.SendBatch(ctx, batch)
	err := read(results)
	if closeErr := results.Close(); err == nil {
		err = closeErr
	}
	return err
}

const restoreMarkerPresentSQL = `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.restore_markers
		WHERE tenant_id=$1)`

// TenantEffectAdmission is the first batch of the transaction that retains a receiver
// attempt (receiver_pending_ids): it serializes the restore-marker decision with that
// insert, then does what TryTenantServiceAdmissionTx does. Once the transaction
// commits, BeginFullRestore sees the attempt even if the worker connection dies while
// the external receiver is still executing.
func (s *Store) TenantEffectAdmission(tenantID string) (queue func(*pgx.Batch), read func(pgx.BatchResults) error, err error) {
	canonical, err := uuid.Parse(tenantID)
	if s == nil || err != nil {
		return nil, nil, ErrRestoreAdmissionLost
	}
	locks := []string{"tenant-service\x1f" + canonical.String(), "tenant-service-commit\x1f" + canonical.String()}
	queue = func(batch *pgx.Batch) {
		queueRestoreProjectionCheck(batch, tenantID)
		for _, name := range locks {
			batch.Queue(`SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1,0))`, name)
		}
	}
	read = func(results pgx.BatchResults) error {
		if err := readRestoreProjectionCheck(results); err != nil {
			return err
		}
		for range locks {
			var admitted bool
			if err := results.QueryRow().Scan(&admitted); err != nil {
				return fmt.Errorf("store: protect remote delivery admission: %w", err)
			}
			if !admitted {
				return ErrTenantServiceBusy
			}
		}
		return nil
	}
	return queue, read, nil
}

// The target-local journal cannot replace independent receiver evidence:
// an accepted remote attempt may finish after the worker session disappears.
// A fresh target has no application schema yet; an existing one must have the
// complete outbox/agent receipt schema or fail closed.
func (s *Store) requireRestoreRemoteQuiescentTx(ctx context.Context, tx pgx.Tx, carryUncertain bool) error {
	var tenantsPresent, outboxPresent bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.tenants') IS NOT NULL,
		to_regclass('public.outbox') IS NOT NULL`).Scan(&tenantsPresent, &outboxPresent); err != nil {
		return err
	}
	if !tenantsPresent && !outboxPresent {
		return nil
	}
	if !tenantsPresent || !outboxPresent {
		return fmt.Errorf("%w: target remote-work schema is incomplete", ErrRestoreActivityUnresolved)
	}
	//trstctl:system-query — cross-tenant system restore reads tenant_id only from the target outbox to find affected tenants; each tenant's unresolved remote work is then checked under its own RLS context before mutation.
	rows, err := tx.Query(ctx, `SELECT DISTINCT tenant_id::text FROM outbox ORDER BY tenant_id::text`)
	if err != nil {
		return fmt.Errorf("%w: enumerate target remote work: %v", ErrRestoreActivityUnresolved, err)
	}
	var tenantIDs []string
	for rows.Next() {
		var tenantID string
		if err := rows.Scan(&tenantID); err != nil {
			rows.Close()
			return err
		}
		tenantIDs = append(tenantIDs, tenantID)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, tenantID := range tenantIDs {
		if err := s.SetTenantGUCTx(ctx, tx, tenantID); err != nil {
			return err
		}
		// A disaster-recovery restore may carry deliveries whose outcome was
		// unknown at backup time: they stay held after the restore, as after a
		// crash, for a tenant administrator to review and release.
		if err := s.RequireTenantAgentWorkQuiescentTx(ctx, tx, tenantID); err != nil && !carryUncertain {
			return fmt.Errorf("%w: tenant %s: %v", ErrRestoreActivityUnresolved, tenantID, err)
		}
		var effectPossible bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM outbox
			WHERE tenant_id=$1 AND destination LIKE 'secret.sync.%'
			AND secret_sync_receiver_effect_state='effect_possible')`, tenantID).Scan(&effectPossible); err != nil {
			return fmt.Errorf("%w: inspect tenant %s secret-sync receiver state: %v", ErrRestoreActivityUnresolved, tenantID, err)
		}
		// The same holds for a secret sync whose receiver may have been reached: the
		// restored row keeps effect_possible, as after a crash.
		if effectPossible && !carryUncertain {
			return fmt.Errorf("%w: tenant %s has a secret-sync effect without terminal receiver evidence", ErrRestoreActivityUnresolved, tenantID)
		}
	}
	return nil
}

// A multi-step rewrap can have no live worker between steps while its durable
// gate still protects ciphertext. Full restore must refuse that whole interval.
// A fresh target may not have installed the application schema yet.
func (s *Store) requireNoArmedRewrapGatesTx(ctx context.Context, tx pgx.Tx) error {
	var present bool
	if err := tx.QueryRow(ctx,
		`SELECT to_regclass('public.application_secret_rewrap_gates') IS NOT NULL`).Scan(&present); err != nil {
		return err
	}
	if !present {
		return nil
	}
	var armed bool
	//trstctl:system-query — cross-tenant system restore holds exclusive admission and checks the rewrap gate for every tenant_id before changing target artifacts; this query returns only whether any gate is armed.
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM application_secret_rewrap_gates
		WHERE rewrap_in_progress=true)`).Scan(&armed); err != nil {
		return err
	}
	if armed {
		return fmt.Errorf("%w: credential key rewrap remains in progress", ErrRestoreActivityUnresolved)
	}
	return nil
}

// WithRestoreActivity commits the exact start before invoking a mutation or
// external effect. A callback error leaves the start unresolved; a nil or
// explicitly terminal result clears it under a bounded deadline even if the
// caller is canceled just after commit. A failed session is never no-effect
// evidence.
func (s *Store) WithRestoreActivity(ctx context.Context, tenantID, operationID, kind, lane string,
	fn func(context.Context) error,
) error {
	return s.withRestoreActivity(ctx, tenantID, operationID, kind, lane, "", fn)
}

// WithRestoreEventIngress commits a durable start tied to the normalized event
// ID after key-state preadmission and before broker publication. A full-restore
// owner uses the separate raw-artifact path while its marker remains armed.
func (s *Store) WithRestoreEventIngress(ctx context.Context, tenantID, eventID, eventType string,
	fn func(context.Context) error,
) error {
	if s == nil || eventID == "" || eventType == "" || fn == nil {
		return ErrRestoreAdmissionLost
	}
	if lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		// The raw-history capability authorizes exact artifact bytes only.
		// Ordinary Append/Import under that owner could publish unrelated
		// events while the target is still fenced and partially restored.
		return ErrRestoreInProgress
	}
	activityTenant := tenantID
	if _, err := uuid.Parse(activityTenant); err != nil {
		activityTenant = RestoreControlTenantID
	}
	if s.HasKeyStateSnapshotEvent(ctx) {
		return s.withRestoreActivity(ctx, activityTenant, uuid.NewString(), "ingress", "event-append", eventID,
			func(admitted context.Context) error {
				admitted = context.WithValue(admitted, restoreIngressEventTypeContextKey{}, eventType)
				admitted = context.WithValue(admitted, restoreIngressTenantScopeContextKey{}, tenantID)
				if err := s.requireKeyStateSnapshotEvent(admitted, tenantID, eventType); err != nil {
					return RestoreActivityNoEffect(err)
				}
				return fn(admitted)
			})
	}
	// Preserve the restore session -> key-state A -> key-state B order, but
	// create the durable ingress start only after A/B are held. A queued
	// exclusive rewrap must not wait on a token whose writer is waiting on it.
	// An owner arrives with A and B held, so its session has no order left to keep:
	// the start takes the session's admission itself.
	return s.withRestoreActivitySession(ctx, s.HasKeyStateOwnerContext(ctx), func(session context.Context, lease *restoreActivityLease) error {
		return s.withRewrapEventIngress(session, tenantID, eventType, func(locked context.Context) error {
			// Both starts must be durable before the publication callback runs.
			// When this append runs under a bound key-state owner and its event
			// has no projection token yet, that token is committed together
			// with the ingress start: one transaction, one liveness probe, one
			// COMMIT, both rows or neither. Anything else (no owner, a token
			// already open for this event, an owner this store cannot use)
			// keeps the separate start the projection wrapper performs.
			locked = context.WithValue(locked, projectionPrestartContextKey{},
				s.projectionPrestartFor(locked, lease, activityTenant, eventID))
			return s.withRestoreActivityOnLease(locked, lease, activityTenant, uuid.NewString(),
				"ingress", "event-append", eventID, func(ingress context.Context) error {
					ingress = context.WithValue(ingress, restoreIngressEventTypeContextKey{}, eventType)
					ingress = context.WithValue(ingress, restoreIngressTenantScopeContextKey{}, tenantID)
					return s.withOwnerCommandProjectionActivity(ingress, lease, activityTenant, eventID, fn)
				})
		})
	})
}

// The second token spans a nested command's broker ACK and its SQL projection
// commit. The ingress token itself can finish at ACK; an owner rollback must
// leave this separate evidence started until canonical replay reconciles it.
func (s *Store) withOwnerCommandProjectionActivity(ctx context.Context, lease *restoreActivityLease,
	tenantID, eventID string, fn func(context.Context) error,
) error {
	owner, ok := ctx.Value(keyStateOwnerContextKey{}).(*keyStateOwner)
	if !ok {
		return fn(ctx)
	}
	if owner == nil || owner.store != s || owner.tenantID != tenantID || lease == nil || lease.origin != s {
		return ErrKeyStateOwnerUnavailable
	}
	owner.mu.Lock()
	if owner.projectionActivities == nil {
		owner.projectionActivities = make(map[string]string)
	}
	operationID, exists := owner.projectionActivities[eventID]
	if pre, ok := ctx.Value(projectionPrestartContextKey{}).(*projectionPrestart); ok && pre != nil &&
		pre.started && !pre.consumed && pre.eventID == eventID && !exists {
		// The ingress start already committed this event's projection token.
		// It is this call's own token, so a proven no-effect still settles it.
		pre.consumed = true
		operationID = pre.operationID
		owner.projectionActivities[eventID] = operationID
	} else if !exists {
		operationID = uuid.NewString()
		err := lease.writeProjectionToken(ctx, tenantID, operationID, eventID, false)
		if err != nil {
			owner.mu.Unlock()
			return RestoreActivityNoEffect(err) // the publication callback has not run
		}
		owner.projectionActivities[eventID] = operationID
	}
	owner.mu.Unlock()
	callbackErr := fn(ctx)
	var noEffect *restoreActivityNoEffectError
	if !exists && errors.As(callbackErr, &noEffect) {
		settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		settleErr := lease.writeProjectionToken(settleCtx, tenantID, operationID, eventID, true)
		if settleErr != nil {
			// The callback proved no effect, and that proof belongs to the ingress
			// start too, so keep the classification; only this projection settle
			// is outstanding. Retry that exact settle in the background.
			s.retryTokenSettle(tenantID, operationID, "projection", "command-apply", eventID)
			return RestoreActivityNoEffect(fmt.Errorf("store: settle proven no-publication command projection: %w: %w",
				settleErr, noEffect.cause))
		}
		owner.mu.Lock()
		delete(owner.projectionActivities, eventID)
		owner.mu.Unlock()
	}
	return callbackErr
}

// The shared A session and distinct B transaction remain held across the
// broker ACK. Gate activation takes both exclusively before it changes a
// tenant's wrapper state, so an append is wholly before or after that change.
func (s *Store) withRewrapEventIngress(ctx context.Context, tenantID, eventType string,
	fn func(context.Context) error,
) error {
	mode := KeyStateShared
	if events.RequiresExclusiveKeyStateAdmission(eventType) {
		mode = KeyStateExclusive
	}
	if owner, ok := ctx.Value(keyStateOwnerContextKey{}).(*keyStateOwner); ok {
		if owner == nil || owner.store != s || owner.tenantID != tenantID {
			return ErrKeyStateOwnerUnavailable
		}
		if err := s.requireOwnerWithOpenGateTx(ctx, owner.tx, tenantID, mode); err != nil {
			return err
		}
		if err := fn(ctx); err != nil {
			return err
		}
		if owner.provenAtCommit {
			return nil // COMMIT carries the proof that the admission still stands
		}
		return s.RequireKeyStateOwnerTx(ctx, owner.tx, tenantID, mode)
	}
	return s.WithGlobalKeyStateAdmission(ctx, mode, func(admitted context.Context) error {
		tx, err := s.beginTx(admitted, pgx.TxOptions{CommitQuery: s.admittedCommit(admitted)})
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if err := s.lockKeyStateCommitThenTx(admitted, tx, mode, func(batch *pgx.Batch) func(pgx.BatchResults) error {
			if _, err := uuid.Parse(tenantID); err != nil {
				return nil // Non-UUID fixture identities cannot own a tenant gate row.
			}
			queueEventGateCheck(batch, tenantID)
			return readEventGateCheck
		}); err != nil {
			return err
		}
		if err := fn(admitted); err != nil {
			return err
		}
		return s.commitAdmitted(admitted, tx)
	})
}

// queueEventGateCheck queues the tenant partition and the gate read, in that
// order.
func queueEventGateCheck(batch *pgx.Batch, tenantID string) {
	batch.Queue(`SELECT set_config('trstctl.tenant_id', $1, true)`, tenantID)
	batch.Queue(`SELECT rewrap_in_progress FROM application_secret_rewrap_gates
		WHERE tenant_id=$1`, tenantID)
}

func readEventGateCheck(r pgx.BatchResults) error {
	if _, err := r.Exec(); err != nil {
		return err
	}
	var armed bool
	if err := r.QueryRow().Scan(&armed); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if armed {
		return ErrApplicationSecretRewrapInProgress
	}
	return nil
}

// requireOwnerWithOpenGateTx is RequireKeyStateOwnerTx followed by the tenant's
// gate check on the same transaction, sent together. A TenantQuarantineCheck in ctx
// follows them, before the caller's event is started.
func (s *Store) requireOwnerWithOpenGateTx(ctx context.Context, tx pgx.Tx, tenantID string, mode KeyStateAdmissionMode) error {
	if _, err := uuid.Parse(tenantID); err != nil {
		return s.RequireKeyStateOwnerTx(ctx, tx, tenantID, mode)
	}
	check, _ := ctx.Value(tenantQuarantineCheckKey{}).(*TenantQuarantineCheck)
	if check != nil && check.Done {
		check = nil
	}
	_, err := s.keyStateOwnerThenTx(ctx, tx, tenantID, mode, func(batch *pgx.Batch) {
		queueEventGateCheck(batch, tenantID)
		if check != nil {
			queueTenantQuarantineCheck(batch, tenantID)
		}
	}, func(r pgx.BatchResults) error {
		if err := readEventGateCheck(r); err != nil || check == nil {
			return err
		}
		quarantined, err := readTenantQuarantineCheck(r)
		if err == nil {
			check.Done, check.Quarantined = true, quarantined
		}
		return err
	})
	return err
}

// WithRestoreProjectionAdmission covers a direct projector's complete apply,
// including attached projections that run after the core tenant transaction.
func (s *Store) WithRestoreProjectionAdmission(ctx context.Context, tenantID, eventID string,
	fn func(context.Context) error,
) error {
	if s == nil || fn == nil {
		return ErrRestoreAdmissionLost
	}
	if lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		if err := s.requireRestoreOwnerRebuildScope(ctx); err != nil {
			return err
		}
		return fn(ctx)
	}
	if lease, ok := ctx.Value(restoreRebuildContextKey{}).(*restoreRebuildLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		return fn(ctx)
	}
	return s.withRestoreActivity(ctx, tenantID, uuid.NewString(), "projection", "direct-apply", eventID, fn)
}

// RequireRestoreProjectionTx is the transaction half for callers that own an
// ApplyTx transaction themselves. The shared commit lock survives until their
// commit, so a restore marker cannot slip between this check and the write.
func (s *Store) RequireRestoreProjectionTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if s == nil || tx == nil {
		return ErrRestoreAdmissionLost
	}
	if lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		return s.requireRestoreOwnerRebuildScope(ctx)
	}
	if lease, ok := ctx.Value(restoreRebuildContextKey{}).(*restoreRebuildLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		return nil
	}
	// One round trip: the shared commit lock, the marker probe under the
	// restore-control partition, then the caller's tenant partition again.
	batch := &pgx.Batch{}
	queueRestoreProjectionCheck(batch, tenantID)
	return runTxBatch(ctx, tx, batch, readRestoreProjectionCheck)
}

func queueRestoreProjectionCheck(batch *pgx.Batch, tenantID string) {
	batch.Queue(`SELECT pg_advisory_xact_lock_shared($1)`, restoreAdmissionCommitKey)
	batch.Queue(`SELECT set_config('trstctl.tenant_id', $1, true)`, RestoreControlTenantID)
	batch.Queue(restoreMarkerPresentSQL, RestoreControlTenantID)
	batch.Queue(`SELECT set_config('trstctl.tenant_id', $1, true)`, tenantID)
}

func readRestoreProjectionCheck(r pgx.BatchResults) error {
	var present bool
	for i := 0; i < 2; i++ {
		if _, err := r.Exec(); err != nil {
			return err
		}
	}
	if err := r.QueryRow().Scan(&present); err != nil {
		return err
	}
	if _, err := r.Exec(); err != nil {
		return err
	}
	if present {
		return ErrRestoreInProgress
	}
	return nil
}

// ProjectionAdmission is what a projector learns, in the caller's transaction,
// before it applies one event.
type ProjectionAdmission struct {
	// CommandPending says another command started this event's projection and has
	// not settled it (LockAndCheckCommandProjectionTx).
	CommandPending bool
	Gate           ApplicationSecretRewrapGate
	GateFound      bool
	// StagedDigest is the projection already staged for this exact event
	// (StagedProjectionEventReceiptTx), or nil.
	StagedDigest []byte
}

// TenantQuarantineCheck asks WithRestoreEventIngress to run ProjectionTenantQuarantinedTx
// on the owner's transaction before it starts the event, in a round trip it makes anyway.
// Done says that it did. The lock this takes is the queue of the tenant's writers: an
// event's identity and the log's position have to be read behind it, or a writer reads
// them before the one ahead of it has published.
type TenantQuarantineCheck struct {
	Done, Quarantined bool
}

type tenantQuarantineCheckKey struct{}

// WithTenantQuarantineCheck returns the context that carries check.
func WithTenantQuarantineCheck(ctx context.Context, check *TenantQuarantineCheck) context.Context {
	return context.WithValue(ctx, tenantQuarantineCheckKey{}, check)
}

// AdmitProjectionTx runs RequireRestoreProjectionTx, LockAndCheckCommandProjectionTx,
// GetTenantApplicationSecretRewrapGateTx and StagedProjectionEventReceiptTx in
// one round trip. PostgreSQL runs the statements in that order, each with its own
// snapshot, so every read still sees what committed before the lock ahead of it.
//
// batched is false, and nothing has run, for an event the combined form does not
// cover: one replayed under a restore or rebuild lease, one of a textual tenant,
// or one without an identity or position. The caller then checks step by step.
//
// While staging, the event's certificate order opens behind the checks
// (WithStagedCertificateOrder).
func (s *Store) AdmitProjectionTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, sequence uint64) (admission ProjectionAdmission, batched bool, err error) {
	if s == nil || tx == nil {
		return admission, false, ErrRestoreAdmissionLost
	}
	if _, parseErr := uuid.Parse(tenantID); parseErr != nil || eventID == "" || sequence == 0 || sequence > math.MaxInt64 ||
		ctx.Value(restoreOwnerContextKey{}) != nil || ctx.Value(restoreRebuildContextKey{}) != nil {
		return admission, false, nil
	}
	batch := &pgx.Batch{}
	queueRestoreProjectionCheck(batch, tenantID)
	batch.Queue(lockProjectionEventSQL, projectionEventLockName(tenantID, eventID))
	batch.Queue(commandProjectionPendingSQL, tenantID, eventID, s.ownProjectionActivity(ctx, tx, tenantID, eventID))
	batch.Queue(rewrapGateSQL, tenantID)
	batch.Queue(stagedProjectionEventReceiptSQL, tenantID, eventID)
	order := stagedCertificateOrder(ctx)
	if order != nil {
		batch.Queue(enterCertificateProjectionOrderSQL, tenantID, strconv.FormatUint(sequence, 10))
	}
	err = runTxBatch(ctx, tx, batch, func(r pgx.BatchResults) error {
		if err := readRestoreProjectionCheck(r); err != nil {
			return err
		}
		if _, err := r.Exec(); err != nil {
			return err
		}
		if err := r.QueryRow().Scan(&admission.CommandPending); err != nil {
			return err
		}
		var err error
		if admission.Gate, admission.GateFound, err = scanRewrapGate(r.QueryRow()); err != nil {
			return err
		}
		if admission.StagedDigest, err = scanStagedProjectionReceipt(r.QueryRow(), sequence); err != nil || order == nil {
			return err
		}
		return order.scanEnter(r.QueryRow(), tenantID, sequence)
	})
	return admission, true, err
}

// SettleCommandProjectionTx records a nested command's exact event projection
// in the caller's transaction. A later rollback also rolls back this terminal
// phase, leaving the independently committed pre-ACK token for reconciliation.
// ErrCommandProjectionReplayed says that the catch-up of the read model was first.
func (s *Store) SettleCommandProjectionTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string) error {
	owner, ok := ctx.Value(keyStateOwnerContextKey{}).(*keyStateOwner)
	if !ok || owner == nil || owner.store != s || owner.tx != tx || owner.tenantID != tenantID {
		return nil // no nested command projection token belongs to this transaction
	}
	owner.mu.Lock()
	operationID := owner.projectionActivities[eventID]
	owner.mu.Unlock()
	if operationID == "" {
		return nil
	}
	// Recovery tokens are owner-write only. Behind the proof that this is the
	// owner's own transaction, briefly switch it to its session owner, then restore
	// its exact original role. The statements keep their order and travel as one
	// round trip; the update matches nothing unless the owner's marker is this
	// transaction's, and a failure aborts the transaction, which skips the rest, so
	// it can never go on running as the session owner.
	var rows int64
	if _, err := s.keyStateOwnerThenTx(ctx, tx, tenantID, KeyStateShared, func(batch *pgx.Batch) {
		batch.Queue(`SELECT set_config('trstctl.settling_role', current_setting('role'), true)`)
		batch.Queue(`RESET ROLE`)
		batch.Queue(`UPDATE trstctl_recovery.restore_activity_tokens
			SET phase='terminal',terminal_at=now()
			WHERE tenant_id=$1 AND operation_id=$2 AND activity_kind='projection'
			AND lane='command-apply' AND event_id=$3 AND phase='started'
			AND current_setting('trstctl.key_state_owner', true)=$4`, tenantID, operationID, eventID, owner.marker)
		batch.Queue(`SELECT set_config('role', current_setting('trstctl.settling_role'), true)`)
	}, func(r pgx.BatchResults) error {
		for range 2 {
			if _, err := r.Exec(); err != nil {
				return err
			}
		}
		tag, err := r.Exec()
		if err != nil {
			return err
		}
		rows = tag.RowsAffected()
		if _, err := r.Exec(); err != nil {
			return fmt.Errorf("store: restore caller role after command projection settlement: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	replayed := false
	if rows != 1 {
		// The caller's event is in the log, so nobody but the catch-up of the read model closes
		// the start of its projection (SettleReplayedCommandProjection).
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.restore_activity_tokens
			WHERE tenant_id=$1 AND operation_id=$2 AND activity_kind='projection'
			AND lane='command-apply' AND event_id=$3 AND phase='terminal')`,
			tenantID, operationID, eventID).Scan(&replayed); err != nil {
			return err
		}
		if !replayed {
			return errActivityClosed
		}
	}
	owner.mu.Lock()
	if owner.projectionActivities[eventID] == operationID {
		delete(owner.projectionActivities, eventID)
	}
	owner.mu.Unlock()
	if replayed {
		return ErrCommandProjectionReplayed
	}
	return nil
}

// LockAndCheckCommandProjectionTx fences a staged write against replay, then
// checks for a command token this transaction did not create. PostgreSQL runs
// the statements in order, so the probe sees the preceding writer's commit.
// Historical textual scopes have no event lock and use the restore partition.
func (s *Store) LockAndCheckCommandProjectionTx(ctx context.Context, tx pgx.Tx, eventTenant, eventID string) (bool, error) {
	if s == nil || tx == nil {
		return false, ErrRestoreAdmissionLost
	}
	if eventID == "" {
		return false, nil // ingress refuses an empty ID, so no matching start can exist
	}
	batch := &pgx.Batch{}
	tenantID := eventTenant
	if _, err := uuid.Parse(eventTenant); err == nil {
		batch.Queue(lockProjectionEventSQL, projectionEventLockName(eventTenant, eventID))
	} else {
		tenantID = RestoreControlTenantID
	}
	var pending bool
	batch.Queue(`SELECT set_config('trstctl.tenant_id', $1, true)`, tenantID)
	batch.Queue(commandProjectionPendingSQL, tenantID, eventID, s.ownProjectionActivity(ctx, tx, tenantID, eventID))
	err := runTxBatch(ctx, tx, batch, func(r pgx.BatchResults) error {
		for i := 0; i < batch.Len()-1; i++ {
			if _, err := r.Exec(); err != nil {
				return err
			}
		}
		return r.QueryRow().Scan(&pending)
	})
	return pending, err
}

const lockProjectionEventSQL = `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`

func projectionEventLockName(tenantID, eventID string) string {
	return "projection-event\x1f" + tenantID + "\x1f" + eventID
}

// commandProjectionPendingSQL finds a command's projection of this event that
// started and never settled, other than the caller's own ($3).
const commandProjectionPendingSQL = `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.restore_activity_tokens
		WHERE tenant_id=$1 AND event_id=$2 AND activity_kind='projection'
		AND lane='command-apply' AND phase='started' AND operation_id<>$3)`

// ownProjectionActivity is the token this very transaction started for the
// event, or the nil UUID.
func (s *Store) ownProjectionActivity(ctx context.Context, tx pgx.Tx, tenantID, eventID string) string {
	if owner, ok := ctx.Value(keyStateOwnerContextKey{}).(*keyStateOwner); ok && owner != nil &&
		owner.store == s && owner.tx == tx && owner.tenantID == tenantID {
		owner.mu.Lock()
		defer owner.mu.Unlock()
		if operationID := owner.projectionActivities[eventID]; operationID != "" {
			return operationID
		}
	}
	return uuid.Nil.String()
}

func (s *Store) requireRestoreOwnerRebuildScope(ctx context.Context) error {
	lease, ok := ctx.Value(restoreRebuildContextKey{}).(*restoreRebuildLease)
	if !ok || lease == nil || !lease.active.Load() || lease.origin != s {
		return ErrRestoreInProgress
	}
	return nil
}

// WithRestoreActivityAfterDrain is for the serving process after it has
// stopped its listener and joined every worker. That verified callback result
// may settle its lifetime token even though cancellation was how Run stopped;
// a callback error or lost PostgreSQL session still leaves the token unresolved.
func (s *Store) WithRestoreActivityAfterDrain(ctx context.Context, tenantID, operationID, kind, lane string,
	fn func(context.Context) error,
) error {
	// A worker cancelled during a PostgreSQL batch can lose its connection.
	// Hold the lifetime session privately until drain. Pass cancellation and
	// caller values on, so each worker obtains its own admission. Operations
	// nested inside one worker still share that worker's session.
	if s == nil || fn == nil || ctx.Value(restoreActivityContextKey{}) != nil {
		return ErrRestoreAdmissionLost
	}
	if s.sizes.Restore < 2 {
		return errors.New("store: server requires at least two postgres.restore_conns for its lifetime and worker admissions")
	}
	return s.withRestoreActivity(ctx, tenantID, operationID, kind, lane, "", func(context.Context) error {
		return fn(ctx)
	})
}

func (s *Store) withRestoreActivity(ctx context.Context, tenantID, operationID, kind, lane string,
	eventID string, fn func(context.Context) error,
) (retErr error) {
	if s == nil {
		return ErrRestoreAdmissionLost
	}
	if _, err := uuid.Parse(tenantID); err != nil ||
		operationID == "" || lane == "" || fn == nil {
		return errors.New("store: restore activity identity is incomplete")
	}
	if _, err := uuid.Parse(operationID); err != nil {
		return errors.New("store: restore activity operation is invalid")
	}
	switch kind {
	case "request", "build", "worker", "maintenance", "backup", "effect", "ingress", "projection":
	default:
		return errors.New("store: restore activity kind is unclassified")
	}
	return s.withRestoreActivitySession(ctx, true, func(session context.Context, lease *restoreActivityLease) error {
		return s.withRestoreActivityOnLease(session, lease, tenantID, operationID,
			kind, lane, eventID, fn)
	})
}

// WithRestoreIngressSession holds the restore admission session while a caller
// acquires key-state A and the event history read wall. Nested ingress borrows
// the same session before it commits its exact activity start and opens B.
func (s *Store) WithRestoreIngressSession(ctx context.Context, fn func(context.Context) error) error {
	if fn == nil {
		return ErrRestoreAdmissionLost
	}
	return s.withRestoreActivitySession(ctx, false, func(session context.Context, _ *restoreActivityLease) error {
		return fn(session)
	})
}

// withRestoreActivitySession lends fn a session of the restore pool that holds the
// shared restore admission. startTakesAdmission says that all fn does with it is run
// one activity (withRestoreActivityOnLease), whose start then takes the admission.
func (s *Store) withRestoreActivitySession(ctx context.Context, startTakesAdmission bool,
	fn func(context.Context, *restoreActivityLease) error,
) (retErr error) {
	if s == nil || fn == nil {
		return ErrRestoreAdmissionLost
	}
	if parent, ok := ctx.Value(restoreActivityContextKey{}).(*restoreActivityLease); ok {
		if parent == nil || parent.origin != s || !parent.active.Load() {
			return ErrRestoreAdmissionLost
		}
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		return fn(ctx, parent)
	}
	// The session grant spans both short token transactions and the caller's
	// action. A marker cannot commit while the action still holds this session.
	// The callback can acquire both a key-state lock session and a request or
	// reserved transaction. A separate bounded pool prevents concurrent outer
	// restore sessions from consuming either of those nested resources.
	sessionPool := s.restorePool
	if sessionPool == nil {
		return ErrRestoreAdmissionLost
	}
	conn, err := sessionPool.Acquire(ctx)
	if err != nil {
		return err
	}
	lease := &restoreActivityLease{origin: s, conn: conn, single: startTakesAdmission}
	if !startTakesAdmission {
		if err := lease.admit(ctx); err != nil {
			_ = discardHistoryRewriteSession(conn)
			return err
		}
	}
	lease.active.Store(true)
	defer func() {
		lease.mu.Lock()
		lease.active.Store(false)
		if lease.trailing != nil {
			s.trailing.Add(1)
			go func() {
				defer s.trailing.Done()
				defer lease.mu.Unlock()
				lease.trailing()
				_ = lease.giveBack()
			}()
			return
		}
		defer lease.mu.Unlock()
		// The callback's error comes back as it is: whoever retries a lost log position
		// asks for exactly that error (events.IsOnlyAppendPositionChanged).
		if released := lease.giveBack(); released != nil {
			retErr = errors.Join(retErr, released)
		}
	}()
	return fn(context.WithValue(ctx, restoreActivityContextKey{}, lease), lease)
}

// giveBack ends what the session holds and returns it to its pool. Called with mu held.
func (lease *restoreActivityLease) giveBack() error {
	var released error
	if lease.admission == restoreAdmissionHeld {
		if err := releaseHistoryRewriteLock(lease.conn, restoreAdmissionSessionKey, true); err != nil {
			lease.admission = restoreAdmissionUnknown
			released = fmt.Errorf("store: release restore activity admission: %w", err)
		}
	}
	if lease.admission == restoreAdmissionUnknown {
		return errors.Join(released, discardHistoryRewriteSession(lease.conn))
	}
	lease.conn.Release()
	return nil
}

// disown ends this session's ownership of an operation it could not settle. If that
// cannot be said on the session, the session is closed when the lease ends, which says it.
func (lease *restoreActivityLease) disown(ctx context.Context, operationID string) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	lease.disownLocked(ctx, operationID)
}

func (lease *restoreActivityLease) disownLocked(ctx context.Context, operationID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := lease.conn.Exec(ctx, releaseActivityOwnerSQL, operationID); err != nil {
		lease.admission = restoreAdmissionUnknown
	}
}

// admit waits for the shared restore admission on the lease's session.
func (lease *restoreActivityLease) admit(ctx context.Context) error {
	lease.admission = restoreAdmissionUnknown
	if err := acquireHistoryRewriteLock(ctx, lease.conn, restoreAdmissionSessionKey, true); err != nil {
		return err
	}
	lease.admission = restoreAdmissionHeld
	return nil
}

// start commits write's start, taking the session's admission in the same round trip
// when the lease does not hold it yet. Called with mu held.
func (lease *restoreActivityLease) start(ctx context.Context, write restoreTokenWrite) error {
	write.owned = true
	run := func() error {
		_, err := write.run(ctx, lease.conn)
		if err != nil {
			lease.disownLocked(ctx, write.operationID)
		}
		return err
	}
	if lease.admission == restoreAdmissionHeld {
		return run()
	}
	write.admit = true
	lease.admission = restoreAdmissionUnknown
	admitted, err := write.run(ctx, lease.conn)
	if admitted != nil && *admitted {
		lease.admission = restoreAdmissionHeld
		if err != nil {
			lease.disownLocked(ctx, write.operationID)
		}
		return err
	}
	if err != nil {
		return err // the session is closed when the lease ends
	}
	// A restore holds the other side right now; nothing was started.
	if err := lease.admit(ctx); err != nil {
		return err
	}
	write.admit = false
	return run()
}

// settle commits write's settlement. The activity whose start took the session's
// admission also gives it back, in the same round trip: every activity nested in it
// has ended. Called with mu held.
func (lease *restoreActivityLease) settle(ctx context.Context, write restoreTokenWrite, tookAdmission bool) error {
	write.terminal, write.owned = true, true
	write.release = tookAdmission && lease.admission == restoreAdmissionHeld
	if !write.release {
		_, err := write.run(ctx, lease.conn)
		return err
	}
	lease.admission = restoreAdmissionUnknown
	released, err := write.run(ctx, lease.conn)
	if released != nil && *released {
		lease.admission = restoreAdmissionNone
	} else if err == nil {
		err = fmt.Errorf("%w: the session did not hold it at settlement", ErrRestoreAdmissionLost)
	}
	return err
}

// projectionPrestartFor decides whether this ingress start also starts the
// event's command-apply projection token. It never starts anything itself.
func (s *Store) projectionPrestartFor(ctx context.Context, lease *restoreActivityLease,
	tenantID, eventID string,
) *projectionPrestart {
	owner, ok := ctx.Value(keyStateOwnerContextKey{}).(*keyStateOwner)
	if !ok || owner == nil || owner.store != s || owner.tenantID != tenantID ||
		lease == nil || lease.origin != s || eventID == "" {
		return nil
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if _, exists := owner.projectionActivities[eventID]; exists {
		return nil
	}
	return &projectionPrestart{eventID: eventID, operationID: uuid.NewString()}
}

func (s *Store) withRestoreActivityOnLease(ctx context.Context, lease *restoreActivityLease,
	tenantID, operationID, kind, lane, eventID string,
	fn func(context.Context) error,
) error {
	if lease == nil || lease.origin != s || !lease.active.Load() {
		return ErrRestoreAdmissionLost
	}
	lease.mu.Lock()
	if !lease.active.Load() {
		lease.mu.Unlock()
		return ErrRestoreAdmissionLost
	}
	// Whatever runs inside this activity on the same session is not the only one.
	single := lease.single
	lease.single = false
	var companions []restoreTokenRow
	pre, _ := ctx.Value(projectionPrestartContextKey{}).(*projectionPrestart)
	if pre != nil && kind == "ingress" && lane == "event-append" && pre.eventID == eventID && !pre.started {
		companions = append(companions, restoreTokenRow{operationID: pre.operationID,
			kind: "projection", lane: "command-apply"})
	}
	write := restoreTokenWrite{tenantID: tenantID, operationID: operationID, kind: kind, lane: lane, eventID: eventID}
	starting := write
	starting.companions = companions
	tookAdmission := lease.admission != restoreAdmissionHeld
	var pending *ingressStart
	if single && kind == "ingress" && ctx.Value(ingressStartBesideKey{}) != nil {
		pending = &ingressStart{done: make(chan struct{})}
		go func(ctx context.Context) {
			defer close(pending.done)
			defer lease.mu.Unlock()
			pending.err = lease.startAtOnce(ctx, starting)
		}(ctx)
		ctx = context.WithValue(ctx, ingressStartContextKey{}, pending)
	} else {
		err := lease.start(ctx, starting)
		lease.mu.Unlock()
		if err != nil {
			return err
		}
	}
	if len(companions) > 0 {
		pre.started = true
	}
	token := &restoreActivityToken{origin: s, lease: lease, tenantID: tenantID,
		operationID: operationID, kind: kind, lane: lane, eventID: eventID}
	token.active.Store(true)
	defer token.active.Store(false)
	callbackErr := fn(context.WithValue(ctx, restoreActivityTokenContextKey{}, token))
	if pending != nil {
		<-pending.done
		if pending.err != nil {
			return pending.err // the callback learned it before it could publish
		}
		if callbackErr == nil && !pending.awaited.Load() {
			callbackErr = errIngressStartNotAwaited
		}
	}
	var noEffect *restoreActivityNoEffectError
	var terminal *restoreActivityTerminalError
	if callbackErr != nil && !errors.As(callbackErr, &noEffect) && !errors.As(callbackErr, &terminal) {
		// The outcome is unknown here. Without an owner the leader finds it out
		// (restore_activity_ledger.go).
		lease.disown(ctx, operationID)
		return callbackErr
	}
	// A nil callback means its effect committed. Cancellation between that
	// commit and token settlement cannot undo it, so finish the exact token
	// under a short independent deadline. Errors without terminal/no-effect
	// proof returned above still leave the durable start unresolved.
	settle := func() error {
		settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err := lease.settle(settleCtx, write, tookAdmission)
		if err != nil {
			// The outcome is proven; only recording it failed. Retry the exact
			// settle so the start cannot block a restore or key rotation forever.
			s.retryTokenSettle(tenantID, operationID, kind, lane, eventID)
			lease.disownLocked(settleCtx, operationID)
		}
		return err
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.active.Load() {
		return ErrRestoreAdmissionLost
	}
	if single && kind == "ingress" && callbackErr == nil {
		// The event is in the log. That its start is over is bookkeeping, which the session
		// finishes on its own while the caller goes on; until then a restore sees the
		// start, and the session holds the admission that a restore waits for.
		lease.trailing = func() { _ = settle() }
		return nil
	}
	if err := settle(); err != nil {
		return errors.Join(callbackErr, err)
	}
	if noEffect != nil {
		return noEffect.cause
	}
	if terminal != nil {
		return terminal.cause
	}
	return nil
}

// ingressStart is the durable start of an event append that commits while the append is
// being staged. A flush of PostgreSQL's log to the disk is most of what a start takes.
type ingressStart struct {
	done    chan struct{}
	err     error // set before done closes
	awaited atomic.Bool
}

type ingressStartContextKey struct{}
type ingressStartBesideKey struct{}

var errIngressStartNotAwaited = errors.New("store: an event append published without waiting for its durable start")

// WithIngressStartBeside lets WithRestoreEventIngress run its callback while the start of the
// append is still on its way to the disk. The callback may then prepare in PostgreSQL what a
// rollback undoes, and has to call IngressStarted before it publishes.
func WithIngressStartBeside(ctx context.Context) context.Context {
	return context.WithValue(ctx, ingressStartBesideKey{}, true)
}

// IngressStarted waits until the start of the append that ctx belongs to is durable. After an
// error nothing may be published.
func (s *Store) IngressStarted(ctx context.Context) error {
	start, _ := ctx.Value(ingressStartContextKey{}).(*ingressStart)
	if start == nil {
		return nil
	}
	<-start.done
	if start.err == nil {
		start.awaited.Store(true)
	}
	return start.err
}

// startAtOnce is start for an append whose transaction goes on meanwhile. That transaction
// shares the commit lock which a restore takes exclusively for its marker, so waiting for the
// restore here would leave the two waiting for each other. Called with mu held.
func (lease *restoreActivityLease) startAtOnce(ctx context.Context, write restoreTokenWrite) error {
	write.owned, write.admit, write.noWait = true, true, true
	lease.admission = restoreAdmissionUnknown
	admitted, err := write.run(ctx, lease.conn)
	if admitted != nil && *admitted {
		lease.admission = restoreAdmissionHeld
		if err != nil {
			lease.disownLocked(ctx, write.operationID)
		}
		return err
	}
	if err != nil {
		return err // the session is closed when the lease ends
	}
	lease.admission = restoreAdmissionNone
	return ErrRestoreInProgress
}

// settleRetrySlots bounds the background settle retries a process runs at once.
var settleRetrySlots = make(chan struct{}, 32)

const (
	settleRetryWindow  = time.Minute
	settleRetryMaxWait = 4 * time.Second
)

// retryTokenSettle keeps retrying one exact token's terminal settle after the
// outcome was proven but recording it failed (a deadline on a busy datastore, a
// lost pooled connection). Only the operation that owns the token calls it, so
// it is safe on every replica: the update names the exact operation and only
// moves 'started' to 'terminal', which never admits anything new. A zero-row
// answer means an earlier attempt committed after its deadline. If the window
// ends the token stays started and a restore keeps refusing, as designed.
func (s *Store) retryTokenSettle(tenantID, operationID, kind, lane, eventID string) {
	if s == nil || s.restorePool == nil {
		return
	}
	select {
	case settleRetrySlots <- struct{}{}:
	default:
		return // at the bound: the token stays started and fails closed
	}
	go func() {
		defer func() { <-settleRetrySlots }()
		deadline := time.Now().Add(settleRetryWindow)
		for wait := 100 * time.Millisecond; time.Now().Before(deadline); wait = min(wait*2, settleRetryMaxWait) {
			time.Sleep(wait)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conn, err := s.restorePool.Acquire(ctx)
			if err == nil {
				_, err = restoreTokenWrite{tenantID: tenantID, operationID: operationID, kind: kind, lane: lane,
					eventID: eventID, terminal: true}.run(ctx, conn)
				conn.Release()
			}
			cancel()
			if err == nil || errors.Is(err, ErrRestoreActivityUnresolved) {
				return
			}
		}
	}()
}

// restoreTokenRow is a further start committed in the same transaction as a
// token start: same tenant and event, its own operation, kind and lane.
type restoreTokenRow struct{ operationID, kind, lane string }

func (lease *restoreActivityLease) writeProjectionToken(ctx context.Context, tenantID, operationID, eventID string, terminal bool) error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.active.Load() {
		return ErrRestoreAdmissionLost
	}
	write := restoreTokenWrite{tenantID: tenantID, operationID: operationID, kind: "projection", lane: "command-apply", eventID: eventID, terminal: terminal}
	_, err := write.run(ctx, lease.conn)
	return err
}

// restoreTokenWrite is one start or settlement of an activity token, a transaction of
// its own on a restore session.
type restoreTokenWrite struct {
	tenantID, operationID, kind, lane, eventID string
	companions                                 []restoreTokenRow
	terminal                                   bool // a settlement, not a start
	owned                                      bool // the session owns the operation from its start to its settlement
	admit                                      bool // a start that first takes the session's shared admission
	noWait                                     bool // a start that gives up while a restore writes its marker
	release                                    bool // a settlement that then gives it back
}

// leavesFlush says that the write's commit need not wait for the disk (commit_flush.go).
// The leader settles again, from evidence, whatever settlement a crash of PostgreSQL
// takes back (restore_activity_ledger.go). And the projection of an event changes
// nothing outside PostgreSQL: its start is on the disk before anything it covers is.
func (w restoreTokenWrite) leavesFlush() bool {
	switch w.kind {
	case "ingress":
		return w.terminal
	case "projection":
		return w.terminal || w.lane == "direct-apply"
	case "worker":
		return true
	}
	return false
}

// run commits the write. An event producer may already hold the last request
// connection. The restore session is the caller's, so it can own this independent
// transaction as well as the session lock, and a COMMIT it answers proves that lock
// was still held.
//
// The whole transaction is one round trip. Nothing in it can commit that a caller
// would have rolled back: a start is inserted only where the admission is held and no
// restore marker was read ahead of it, and a settlement that matches no open start
// changes nothing. The results then say which of these happened. admission is what
// PostgreSQL answered to admit or release, or nil when it gave no answer.
func (w restoreTokenWrite) run(ctx context.Context, conn *pgxpool.Conn) (admission *bool, err error) {
	defer func() { err = restoreSessionError(conn, err) }()
	defer rollbackSession(conn)
	admission, err = w.send(ctx, conn, false)
	if !errors.Is(err, errRestoreCommitLockBusy) {
		return admission, err
	}
	if w.noWait {
		return admission, ErrRestoreInProgress
	}
	// A restore is writing its marker. Wait for it before the start itself is sent:
	// PostgreSQL carries out every statement it has received, so a start behind the
	// lock would be recorded even after its caller had given up.
	if _, err := conn.Exec(ctx, `begin`); err != nil {
		return admission, err
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, restoreAdmissionCommitKey); err != nil {
		return admission, err
	}
	w.admit = false // the first try has taken it
	_, err = w.send(ctx, conn, true)
	return admission, err
}

// errRestoreCommitLockBusy says that a start changed nothing because the lock it shares
// with a restore's marker was taken.
var errRestoreCommitLockBusy = errors.New("store: the restore commit lock is busy")

// send is one round trip of run. With locked, the caller has opened the transaction and
// taken the commit lock.
func (w restoreTokenWrite) send(ctx context.Context, conn *pgxpool.Conn, locked bool) (admission *bool, err error) {
	batch := &pgx.Batch{}
	if !locked {
		batch.Queue(`begin`)
	}
	if w.leavesFlush() {
		batch.Queue(leaveFlushSQL)
	}
	if w.admit {
		// Try, as every waiter for this lock does: a restore keeps the other side for
		// its whole run. Without the admission the statements below change nothing.
		batch.Queue(`SELECT set_config('trstctl.restore_admitted', pg_try_advisory_lock_shared($1)::text, true)::boolean`, restoreAdmissionSessionKey)
	}
	switch {
	case w.terminal && w.admit:
		return nil, errors.New("store: a settlement does not take the restore admission")
	case w.terminal:
		batch.Queue(`SELECT pg_advisory_xact_lock_shared($1)`, restoreAdmissionCommitKey)
	case locked:
		batch.Queue(`SELECT set_config('trstctl.restore_start', 'true', true)::boolean`)
	case w.admit:
		batch.Queue(`SELECT set_config('trstctl.restore_start', CASE WHEN current_setting('trstctl.restore_admitted')='true'
			THEN pg_try_advisory_xact_lock_shared($1)::text ELSE 'false' END, true)::boolean`, restoreAdmissionCommitKey)
	default:
		batch.Queue(`SELECT set_config('trstctl.restore_start', pg_try_advisory_xact_lock_shared($1)::text, true)::boolean`, restoreAdmissionCommitKey)
	}
	if w.terminal {
		batch.Queue(`SELECT set_config('trstctl.tenant_id', $1, true)`, w.tenantID)
		batch.Queue(`UPDATE trstctl_recovery.restore_activity_tokens
			SET phase='terminal',terminal_at=now()
			WHERE tenant_id=$1 AND operation_id=$2 AND activity_kind=$3 AND lane=$4 AND event_id=$5 AND phase='started'`,
			w.tenantID, w.operationID, w.kind, w.lane, w.eventID)
	} else {
		// The marker is read under the restore-control partition and the start
		// is written under the tenant's, so the answer crosses in a setting of
		// this transaction.
		batch.Queue(`SELECT set_config('trstctl.tenant_id', $1, true)`, RestoreControlTenantID)
		batch.Queue(`SELECT set_config('trstctl.restore_marker', (EXISTS(SELECT 1 FROM trstctl_recovery.restore_markers
			WHERE tenant_id=$1))::text, true)`, RestoreControlTenantID)
		batch.Queue(`SELECT set_config('trstctl.tenant_id', $1, true)`, w.tenantID)
		insert := `INSERT INTO trstctl_recovery.restore_activity_tokens
				(tenant_id,operation_id,activity_kind,lane,event_id)
				SELECT $1::uuid,$2::uuid,$3::text,$4::text,$5::text
				WHERE current_setting('trstctl.restore_marker')='false' AND current_setting('trstctl.restore_start')='true'`
		starts := append([]restoreTokenRow{{operationID: w.operationID, kind: w.kind, lane: w.lane}}, w.companions...)
		for _, start := range starts {
			batch.Queue(insert, w.tenantID, start.operationID, start.kind, start.lane, w.eventID)
		}
		if w.owned {
			// Before the start can be seen, it has an owner.
			batch.Queue(lockActivityOwnerSQL+` WHERE current_setting('trstctl.restore_start')='true'`, w.operationID)
		}
	}
	batch.Queue(`commit`)
	if w.owned && w.terminal {
		batch.Queue(releaseActivityOwnerSQL, w.operationID)
	}
	if w.release {
		batch.Queue(`SELECT pg_advisory_unlock_shared($1)`, restoreAdmissionSessionKey)
	}
	results := conn.SendBatch(ctx, batch)
	admission, err = w.read(results, locked)
	if closeErr := results.Close(); err == nil {
		err = closeErr
	}
	return admission, err
}

func (w restoreTokenWrite) read(results pgx.BatchResults, locked bool) (admission *bool, err error) {
	if !locked {
		if _, err := results.Exec(); err != nil { // BEGIN
			return nil, err
		}
	}
	if w.leavesFlush() {
		if _, err := results.Exec(); err != nil {
			return nil, err
		}
	}
	if w.admit {
		var admitted bool
		if err := results.QueryRow().Scan(&admitted); err != nil {
			return nil, err
		}
		if !admitted {
			return &admitted, nil
		}
		admission = &admitted
	}
	if w.terminal { // the shared commit lock
		if _, err := results.Exec(); err != nil {
			return admission, err
		}
	} else {
		var starts bool
		if err := results.QueryRow().Scan(&starts); err != nil {
			return admission, err
		}
		if !starts {
			return admission, errRestoreCommitLockBusy
		}
	}
	if _, err := results.Exec(); err != nil { // the first tenant partition
		return admission, err
	}
	// What the write found, decided before COMMIT is read: the answer to a release
	// follows it whatever that was.
	var outcome error
	if w.terminal {
		tag, err := results.Exec()
		if err != nil {
			return admission, err
		}
		if tag.RowsAffected() != 1 {
			outcome = errActivityClosed
		}
	} else {
		var marker string
		if err := results.QueryRow().Scan(&marker); err != nil {
			return admission, err
		}
		if marker != "false" {
			return admission, ErrRestoreInProgress
		}
		// The tenant partition, then this start and any companion projection
		// start for the same event.
		if _, err := results.Exec(); err != nil {
			return admission, err
		}
		for range 1 + len(w.companions) {
			tag, err := results.Exec()
			if err != nil {
				return admission, fmt.Errorf("%w: %v", ErrRestoreActivityUnresolved, err)
			}
			if tag.RowsAffected() != 1 {
				return admission, ErrRestoreActivityUnresolved
			}
		}
		if w.owned {
			if _, err := results.Exec(); err != nil {
				return admission, err
			}
		}
	}
	committed, err := results.Exec()
	if err != nil {
		return admission, errors.Join(outcome, fmt.Errorf("%w: %v", ErrRestoreAdmissionLost, err))
	}
	if committed.String() != "COMMIT" {
		outcome = errors.Join(outcome, pgx.ErrTxCommitRollback)
	}
	if w.owned && w.terminal {
		if _, err := results.Exec(); err != nil {
			return admission, errors.Join(outcome, fmt.Errorf("store: end restore activity ownership: %w", err))
		}
	}
	if w.release {
		var released bool
		if err := results.QueryRow().Scan(&released); err != nil {
			return nil, errors.Join(outcome, fmt.Errorf("store: release restore activity admission: %w", err))
		}
		admission = &released
	}
	return admission, outcome
}

// Losing the lease during any statement invalidates admission, including when
// the backend disappears before the final liveness probe.
func restoreSessionError(conn *pgxpool.Conn, err error) error {
	if err != nil && conn.Conn().IsClosed() {
		return errors.Join(ErrRestoreAdmissionLost, err)
	}
	return err
}

// BeginFullRestore commits a destination-local marker only after every active
// session has drained and no ambiguous durable activity start remains. A same
// artifact/target may resume; a different artifact cannot replace its marker.
func (s *Store) BeginFullRestore(ctx context.Context, marker RestoreMarker) error {
	if err := validateRestoreMarker(marker); err != nil {
		return err
	}
	return s.withRestoreAdmission(ctx, true, func(ctx context.Context, tx pgx.Tx) error {
		// A system role must see all tenant partitions. On a role without RLS
		// bypass PostgreSQL refuses this query rather than silently omitting rows.
		if _, err := tx.Exec(ctx, `SET LOCAL row_security = off`); err != nil {
			return err
		}
		var unresolved bool
		//trstctl:system-query — owner-only restore fence checks one cross-tenant pending-activity boolean after disabling incomplete RLS reads.
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.restore_activity_tokens
			WHERE phase='started')`).Scan(&unresolved); err != nil {
			return err
		}
		if unresolved {
			return ErrRestoreActivityUnresolved
		}
		if err := s.requireNoPendingEventIngressTx(ctx, tx); err != nil {
			return err
		}
		if err := s.SetTenantGUCTx(ctx, tx, RestoreControlTenantID); err != nil {
			return err
		}
		var existing RestoreMarker
		err := tx.QueryRow(ctx, `SELECT operation_id::text,artifact_sha256,
			COALESCE(event_history_sha256,''),event_cut,deployment_id
			FROM trstctl_recovery.restore_markers WHERE tenant_id=$1 FOR UPDATE`, RestoreControlTenantID).
			Scan(&existing.OperationID, &existing.ArtifactSHA256, &existing.EventHistorySHA256,
				&existing.EventCut, &existing.DeploymentID)
		if err == nil {
			if existing != marker {
				return ErrRestoreInProgress
			}
			// An earlier attempt of this same restore stopped part way. What the
			// database holds since then came out of this backup, and the fence has
			// kept every server off it, so there is no live work to protect.
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := s.requireNoArmedRewrapGatesTx(ctx, tx); err != nil {
			return err
		}
		if err := s.requireRestoreRemoteQuiescentTx(ctx, tx, false); err != nil {
			return err
		}
		if err := s.SetTenantGUCTx(ctx, tx, RestoreControlTenantID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO trstctl_recovery.restore_markers
			(tenant_id,operation_id,artifact_sha256,event_history_sha256,event_cut,deployment_id,phase)
			VALUES ($1,$2,$3,NULLIF($4,''),$5,$6,'prepared')`, RestoreControlTenantID,
			marker.OperationID, marker.ArtifactSHA256, marker.EventHistorySHA256,
			marker.EventCut, marker.DeploymentID)
		return err
	})
}

// WithFullRestoreOwner holds exclusive deployment admission through one exact
// restore phase. It prevents another same-artifact resume from running a phase
// concurrently and refuses an absent or different committed marker.
func (s *Store) WithFullRestoreOwner(ctx context.Context, marker RestoreMarker,
	fn func(context.Context) error,
) (retErr error) {
	if err := validateRestoreMarker(marker); err != nil {
		return err
	}
	if fn == nil {
		return ErrRestoreAdmissionLost
	}
	if lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease); ok {
		if !lease.active.Load() || lease.marker != marker || lease.origin != s {
			return ErrRestoreInProgress
		}
		return fn(ctx)
	}
	conn, err := s.lockSessionPool(ctx).Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire full restore owner session: %w", err)
	}
	if err := acquireHistoryRewriteLock(ctx, conn, restoreAdmissionSessionKey, false); err != nil {
		_ = discardHistoryRewriteSession(conn)
		return fmt.Errorf("store: acquire full restore owner admission: %w", err)
	}
	defer func() {
		if err := releaseHistoryRewriteLock(conn, restoreAdmissionSessionKey, false); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("store: release full restore owner: %w", err), discardHistoryRewriteSession(conn))
			return
		}
		conn.Release()
	}()
	// The distinct B lock and row check are short. Keeping this transaction
	// open across ordinary migrations would block their schema locks; the
	// exclusive session A continues to serialize the whole restore phase.
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, restoreAdmissionCommitKey); err != nil {
		return err
	}
	if _, err := s.lockedRestoreMarkerTx(ctx, tx, marker); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `SELECT 1`); err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreAdmissionLost, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	lease := &restoreOwnerLease{marker: marker, origin: s}
	lease.active.Store(true)
	defer lease.active.Store(false)
	if err := fn(context.WithValue(ctx, restoreOwnerContextKey{}, lease)); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `SELECT 1`); err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreAdmissionLost, err)
	}
	return nil
}

// RequireFullRestoreHistoryOwner refuses direct raw event-history writes. The
// active lease was checked against the committed target marker when it was
// created; a different event cut or raw event artifact cannot borrow it.
func (s *Store) RequireFullRestoreHistoryOwner(ctx context.Context, eventCut uint64, eventHistorySHA256 string) error {
	if s == nil {
		return ErrRestoreAdmissionLost
	}
	lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease)
	if !ok || lease == nil || lease.origin != s || !lease.active.Load() ||
		lease.marker.EventCut != eventCut || lease.marker.EventHistorySHA256 == "" ||
		lease.marker.EventHistorySHA256 != eventHistorySHA256 {
		return ErrRestoreInProgress
	}
	return nil
}

// RequireFullRestoreImportOwner permits deferred sealed-pair proof only for the
// exact live, artifact-bound full restore. The generic PostgreSQL importer has
// no such lease and must keep its original exact-byte comparison.
func (s *Store) RequireFullRestoreImportOwner(ctx context.Context, marker RestoreMarker) error {
	if s == nil || validateRestoreMarker(marker) != nil || ctx.Err() != nil {
		return ErrRestoreInProgress
	}
	lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease)
	if !ok || lease == nil || lease.origin != s || !lease.active.Load() || lease.marker != marker {
		return ErrRestoreInProgress
	}
	return nil
}

// WithRestoreRebuildAdmission is the only restore-owner bypass for an atomic
// read-model rebuild. A normal direct rebuild commits a durable maintenance
// start before its history read or TRUNCATE; a full restore borrows its live
// exact-artifact owner session instead of admitting an ordinary writer.
func (s *Store) WithRestoreRebuildAdmission(ctx context.Context, fn func(context.Context) error) error {
	return s.withRestoreProjectionMaintenance(ctx, "read-model-rebuild", fn)
}

// WithRestoreCatchUpAdmission covers a direct catch-up from history preflight
// through its final projection checkpoint and attached projection commit.
func (s *Store) WithRestoreCatchUpAdmission(ctx context.Context, fn func(context.Context) error) error {
	return s.withRestoreProjectionMaintenance(ctx, "read-model-catch-up", fn)
}

// WithRestoreSnapshotAdmission covers both snapshot replay and its fallback
// rebuild before any snapshot/history preflight starts.
func (s *Store) WithRestoreSnapshotAdmission(ctx context.Context, fn func(context.Context) error) error {
	return s.withRestoreProjectionMaintenance(ctx, "snapshot-restore", fn)
}

func (s *Store) withRestoreProjectionMaintenance(ctx context.Context, lane string, fn func(context.Context) error) error {
	if s == nil || fn == nil {
		return ErrRestoreAdmissionLost
	}
	if lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		rebuild := &restoreRebuildLease{origin: s}
		rebuild.active.Store(true)
		defer rebuild.active.Store(false)
		return fn(context.WithValue(ctx, restoreRebuildContextKey{}, rebuild))
	}
	if lease, ok := ctx.Value(restoreRebuildContextKey{}).(*restoreRebuildLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		return fn(ctx)
	}
	return s.WithRestoreActivity(ctx, RestoreControlTenantID, uuid.NewString(),
		"projection", lane, func(admitted context.Context) error {
			lease := &restoreRebuildLease{origin: s}
			lease.active.Store(true)
			defer lease.active.Store(false)
			return fn(context.WithValue(admitted, restoreRebuildContextKey{}, lease))
		})
}

// WithRestoreImportAdmission prevents a direct PostgreSQL-state import from
// bypassing a committed full-restore marker. Only the exact live restore owner
// may import under that marker; other callers hold a durable maintenance token
// across artifact verification and the final database commit.
func (s *Store) WithRestoreImportAdmission(ctx context.Context, fn func(context.Context) error) error {
	return s.withRestoreMaintenanceAdmission(ctx, "postgres-state-import", fn)
}

// WithRestoreRawHistoryAdmission protects the event-log library's direct raw
// history restore path, including its stream binding and gap writes.
func (s *Store) WithRestoreRawHistoryAdmission(ctx context.Context, fn func(context.Context) error) error {
	if s == nil || fn == nil {
		return ErrRestoreAdmissionLost
	}
	if lease, ok := ctx.Value(restoreRawHistoryContextKey{}).(*restoreRawHistoryLease); ok {
		if lease == nil || lease.origin != s || !lease.active.Load() || ctx.Err() != nil {
			return ErrRestoreAdmissionLost
		}
		if err := s.AssertGlobalKeyStateAdmissionAlive(ctx); err != nil {
			return err
		}
		if err := fn(ctx); err != nil {
			return err
		}
		return s.AssertGlobalKeyStateAdmissionAlive(ctx)
	}
	return s.withRestoreMaintenanceAdmission(ctx, "raw-history-restore", func(restored context.Context) error {
		return s.WithGlobalKeyStateAdmission(restored, KeyStateShared, func(admitted context.Context) error {
			tx, err := s.begin(admitted)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			if err := s.LockGlobalKeyStateCommitTx(admitted, tx, KeyStateShared); err != nil {
				return err
			}
			lease := &restoreRawHistoryLease{origin: s}
			lease.active.Store(true)
			defer lease.active.Store(false)
			if err := fn(context.WithValue(admitted, restoreRawHistoryContextKey{}, lease)); err != nil {
				return err
			}
			if err := s.AssertGlobalKeyStateAdmissionAlive(admitted); err != nil {
				return err
			}
			return tx.Commit(admitted)
		})
	})
}

func (s *Store) withRestoreMaintenanceAdmission(ctx context.Context, lane string, fn func(context.Context) error) error {
	if s == nil || fn == nil {
		return ErrRestoreAdmissionLost
	}
	if lease, ok := ctx.Value(restoreOwnerContextKey{}).(*restoreOwnerLease); ok {
		if !lease.active.Load() || lease.origin != s {
			return ErrRestoreAdmissionLost
		}
		return fn(ctx)
	}
	if err := s.BootstrapRestoreAdmission(ctx); err != nil {
		return err
	}
	return s.WithRestoreActivity(ctx, RestoreControlTenantID, uuid.NewString(),
		"maintenance", lane, fn)
}

var restorePhaseOrder = []string{
	"prepared", "artifacts_restored", "event_partial", "postgres_imported", "pair_verified", "final_rebuild",
}

func restorePhaseIndex(phase string) int {
	for index, candidate := range restorePhaseOrder {
		if phase == candidate {
			return index
		}
	}
	return -1
}

func (s *Store) lockedRestoreMarkerTx(ctx context.Context, tx pgx.Tx, marker RestoreMarker) (string, error) {
	if err := s.SetTenantGUCTx(ctx, tx, RestoreControlTenantID); err != nil {
		return "", err
	}
	var existing RestoreMarker
	var phase string
	err := tx.QueryRow(ctx, `SELECT operation_id::text,artifact_sha256,
		COALESCE(event_history_sha256,''),event_cut,deployment_id,phase
		FROM trstctl_recovery.restore_markers WHERE tenant_id=$1 FOR UPDATE`, RestoreControlTenantID).
		Scan(&existing.OperationID, &existing.ArtifactSHA256, &existing.EventHistorySHA256,
			&existing.EventCut, &existing.DeploymentID, &phase)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrRestoreInProgress
	}
	if err != nil {
		return "", err
	}
	if existing != marker {
		return "", ErrRestoreInProgress
	}
	return phase, nil
}

// AdvanceFullRestore records only the next verified phase of the same exact
// artifact and target. A caller cannot skip directly to final clearance.
func (s *Store) AdvanceFullRestore(ctx context.Context, marker RestoreMarker, next string) error {
	if err := validateRestoreMarker(marker); err != nil {
		return err
	}
	nextIndex := restorePhaseIndex(next)
	if nextIndex <= 0 {
		return ErrRestoreIncomplete
	}
	return s.withRestoreAdmission(ctx, true, func(ctx context.Context, tx pgx.Tx) error {
		current, err := s.lockedRestoreMarkerTx(ctx, tx, marker)
		if err != nil {
			return err
		}
		if next == "pair_verified" {
			if _, err := tx.Exec(ctx, `SET LOCAL row_security = off`); err != nil {
				return err
			}
			var unresolved bool
			//trstctl:system-query — system restore checks cross-tenant unresolved pairs for this exact operation before advancing its target-local marker; it returns only a Boolean.
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.restore_outbox_pairs
				WHERE operation_id=$1)`, marker.OperationID).Scan(&unresolved); err != nil {
				return err
			}
			if unresolved {
				return ErrRecoveryPairProofMismatch
			}
		}
		currentIndex := restorePhaseIndex(current)
		if currentIndex >= nextIndex {
			// A second attempt runs every stage again after its checks. The marker
			// keeps the furthest stage that was reached.
			return nil
		}
		if currentIndex+1 != nextIndex {
			return ErrRestoreIncomplete
		}
		_, err = tx.Exec(ctx, `UPDATE trstctl_recovery.restore_markers
			SET phase=$1,updated_at=now() WHERE tenant_id=$2 AND operation_id=$3 AND phase=$4`,
			next, RestoreControlTenantID, marker.OperationID, current)
		return err
	})
}

// FinishFullRestore removes the target fence only after the final verified
// phase and after all independent activity starts have terminal evidence.
func (s *Store) FinishFullRestore(ctx context.Context, marker RestoreMarker) error {
	return s.FinishFullRestoreCarrying(ctx, marker, false)
}

// FinishFullRestoreCarrying is FinishFullRestore that, with carryUncertain,
// finishes even though restored deliveries have unknown outcomes; they stay
// held (see config.Backup.RestoreCarryUncertain).
func (s *Store) FinishFullRestoreCarrying(ctx context.Context, marker RestoreMarker, carryUncertain bool) error {
	return s.FinishFullRestoreAt(ctx, marker, carryUncertain, time.Time{})
}

// FinishFullRestoreAt is FinishFullRestoreCarrying that also leaves a notice,
// for every organization, that the deployment went back to cutAt. A zero cutAt
// leaves none.
func (s *Store) FinishFullRestoreAt(ctx context.Context, marker RestoreMarker, carryUncertain bool, cutAt time.Time) error {
	if err := validateRestoreMarker(marker); err != nil {
		return err
	}
	return s.withRestoreAdmission(ctx, true, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL row_security = off`); err != nil {
			return err
		}
		var unresolved bool
		//trstctl:system-query — owner-only restore fence checks one cross-tenant pending-activity boolean after disabling incomplete RLS reads.
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.restore_activity_tokens
			WHERE phase='started')`).Scan(&unresolved); err != nil {
			return err
		}
		if unresolved {
			return ErrRestoreActivityUnresolved
		}
		if err := s.requireNoPendingEventIngressTx(ctx, tx); err != nil {
			return err
		}
		// A key rewrap that was in progress at the cut stays armed after the
		// restore, and running it again finishes it.
		if !carryUncertain {
			if err := s.requireNoArmedRewrapGatesTx(ctx, tx); err != nil {
				return err
			}
		}
		if err := s.requireRestoreRemoteQuiescentTx(ctx, tx, carryUncertain); err != nil {
			return err
		}
		phase, err := s.lockedRestoreMarkerTx(ctx, tx, marker)
		if err != nil {
			return err
		}
		if phase != "final_rebuild" {
			return ErrRestoreIncomplete
		}
		//trstctl:system-query — system restore checks cross-tenant raw broker starts for this exact artifact-bound operation before unfencing; it returns only a Boolean.
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.raw_history_journal
			WHERE operation_id=$1 AND phase='started')`, marker.OperationID).Scan(&unresolved); err != nil {
			return err
		}
		if unresolved {
			return ErrRestoreIncomplete
		}
		//trstctl:system-query — system restore checks cross-tenant pair starts for this exact artifact-bound operation before unfencing; it returns only a Boolean.
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.restore_outbox_pairs
			WHERE operation_id=$1)`, marker.OperationID).Scan(&unresolved); err != nil {
			return err
		}
		if unresolved {
			return ErrRecoveryPairProofMismatch
		}
		if err := holdOpenIssuanceTx(ctx, tx); err != nil {
			return err
		}
		if err := expireRestoredCRLsTx(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM trstctl_recovery.restore_markers
			WHERE tenant_id=$1 AND operation_id=$2 AND artifact_sha256=$3 AND event_cut=$4
			AND deployment_id=$5 AND phase='final_rebuild'`,
			RestoreControlTenantID, marker.OperationID, marker.ArtifactSHA256, marker.EventCut, marker.DeploymentID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrRestoreInProgress
		}
		if cutAt.IsZero() {
			return nil
		}
		return s.OpenRestoreNoticesTx(ctx, tx, marker.OperationID, cutAt)
	})
}

// The ingress activity may already be terminal while its separate broker
// evidence is still ambiguous. Only a verified publication, duplicate or
// proven no-publication outcome lets the target proceed toward restore.
func (s *Store) requireNoPendingEventIngressTx(ctx context.Context, tx pgx.Tx) error {
	var unresolved bool
	//trstctl:system-query — cross-tenant system restore under exclusive admission checks only a Boolean for unfinished ingress; no tenant payload is returned.
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM trstctl_recovery.event_ingress_journal
		WHERE phase IN ('started','candidate_staged'))`).Scan(&unresolved); err != nil {
		return err
	}
	if unresolved {
		return ErrRestoreActivityUnresolved
	}
	return nil
}
