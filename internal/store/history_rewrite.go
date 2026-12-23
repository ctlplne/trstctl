// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"trstctl.com/trstctl/internal/events"
)

// HistoryRewriteOperationAdvisoryLockKey elects exactly one history rewriter
// across every control-plane replica connected to this PostgreSQL deployment.
// The value spells ASCII "ctlhro". It is deliberately different from the
// migration, projection, leader, CA-provision, backup, and history-barrier keys:
// those jobs protect different resources and must not accidentally block one
// another.
const HistoryRewriteOperationAdvisoryLockKey int64 = 0x63746C68726F // "ctlhro"

// HistoryRewriteBarrierAdvisoryLockKey is the deployment-wide reader/writer
// barrier for event-history generations. Replay and backup views take its shared
// side. The short freeze/activation cutover takes its exclusive side. The value
// spells ASCII "ctlhrb".
const HistoryRewriteBarrierAdvisoryLockKey int64 = 0x63746C687262 // "ctlhrb"

const historyRewriteLockPollInterval = 25 * time.Millisecond

// historyRewriteYield is how long a finished rewrite keeps this process's next
// rewrite waiting. Commands that share the operation lock poll for it; without
// the pause a queued rewrite takes the lock back the instant it is released,
// and one tenant's stream of erasures holds every other tenant's commands off.
var historyRewriteYield = 10 * historyRewriteLockPollInterval

type historyOperationWaitLimitContextKey struct{}

// WithHistoryOperationWaitLimit bounds how long a command under ctx waits for
// a running history rewrite (a subject erasure copies the whole event log)
// before it gives up with ErrPrivacyHistoryOperationActive. A request handler
// sets it so a rewrite another tenant started cannot hold the request's worker
// and connection for the caller's lifetime; background work, which sets
// nothing, keeps waiting.
func WithHistoryOperationWaitLimit(ctx context.Context, limit time.Duration) context.Context {
	if limit <= 0 {
		return ctx
	}
	return context.WithValue(ctx, historyOperationWaitLimitContextKey{}, limit)
}

var errHistoryRewriteLockWaitExceeded = errors.New("store: history rewrite lock wait limit reached")

// PostgresHistoryRewriteCoordinator implements events.HistoryRewriteCoordinator
// with PostgreSQL session advisory locks. Each lock owns one dedicated pooled
// connection for the full callback. That makes the grant deployment-wide and
// keeps a long replay/read callback independent from SQL transaction and
// statement timeouts.
type PostgresHistoryRewriteCoordinator struct {
	store *Store
}

type historyReadGrantContextKey struct{}
type historyCutoverGrantContextKey struct{}
type historyTransactionReadGrantContextKey struct{}

type historyReadLease struct {
	coordinator *PostgresHistoryRewriteCoordinator
	mu          sync.Mutex
	condition   *sync.Cond
	active      bool
	users       int
}

type historyReadGrant struct {
	lease *historyReadLease
	depth uint
}

var _ events.HistoryRewriteCoordinator = (*PostgresHistoryRewriteCoordinator)(nil)
var _ events.HistoryRewritePreparationResolver = (*PostgresHistoryRewriteCoordinator)(nil)

func newHistoryReadLease(c *PostgresHistoryRewriteCoordinator) *historyReadLease {
	lease := &historyReadLease{coordinator: c, active: true}
	lease.condition = sync.NewCond(&lease.mu)
	return lease
}

func (l *historyReadLease) acquire() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.active {
		return false
	}
	l.users++
	return true
}

func (l *historyReadLease) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.users--
	if l.users == 0 {
		l.condition.Broadcast()
	}
}

func (l *historyReadLease) revokeAndWait() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.active = false
	for l.users > 0 {
		l.condition.Wait()
	}
}

// NewHistoryRewriteCoordinator returns the production cross-replica coordinator
// for event-history rewrites. The returned value is safe to share between
// goroutines; PostgreSQL, rather than process memory, owns the locks.
func NewHistoryRewriteCoordinator(s *Store) *PostgresHistoryRewriteCoordinator {
	return &PostgresHistoryRewriteCoordinator{store: s}
}

// WithRewriteOperation elects one rewriter for the entire PostgreSQL deployment.
// It does not exclude readers; staging a replacement generation is safe while
// the old generation remains authoritative.
func (c *PostgresHistoryRewriteCoordinator) WithRewriteOperation(
	ctx context.Context,
	fn func(context.Context) error,
) error {
	if c == nil || c.store == nil || c.store.historyRewriteOperationGate == nil {
		return c.withLock(ctx, HistoryRewriteOperationAdvisoryLockKey, false, "history rewrite operation", fn)
	}
	// Queue before acquiring a pooled PostgreSQL session. The database advisory
	// lock still elects across replicas, while this local gate prevents one
	// process from filling its entire pool with waiters and starving the elected
	// callback when it needs a second session for cutover/projection.
	select {
	case c.store.historyRewriteOperationGate <- struct{}{}:
		// Leave the gate only after shared waiters have had a turn at the
		// lock this operation just released.
		defer func() {
			timer := time.NewTimer(historyRewriteYield)
			<-timer.C
			<-c.store.historyRewriteOperationGate
		}()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	return c.withLock(ctx, HistoryRewriteOperationAdvisoryLockKey, false, "history rewrite operation", fn)
}

// WithCutover excludes every WithRead view while the source is frozen, the
// replacement generation is activated, and the old generation becomes
// non-authoritative.
func (c *PostgresHistoryRewriteCoordinator) WithCutover(
	ctx context.Context,
	fn func(context.Context) error,
) error {
	if fn == nil {
		return errors.New("store: history rewrite cutover callback is nil")
	}
	return c.withLock(
		ctx,
		HistoryRewriteBarrierAdvisoryLockKey,
		false,
		"history rewrite cutover",
		func(lockedCtx context.Context) error {
			lease := newHistoryReadLease(c)
			defer lease.revokeAndWait()
			cutoverCtx := context.WithValue(lockedCtx, historyCutoverGrantContextKey{}, historyReadGrant{
				lease: lease,
				depth: 1,
			})
			return fn(cutoverCtx)
		},
	)
}

// WithRead holds the shared history-generation barrier for the complete read
// view. Multiple replays/backups may run together, but a cutover cannot change
// the authoritative generation underneath any of them.
func (c *PostgresHistoryRewriteCoordinator) WithRead(
	ctx context.Context,
	fn func(context.Context) error,
) error {
	if fn == nil {
		return errors.New("store: history read view callback is nil")
	}
	if lease, ok := ctx.Value(historyTransactionReadGrantContextKey{}).(*historyReadLease); ok &&
		lease.coordinator.store == c.store && lease.acquire() {
		defer lease.release()
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		return fn(ctx)
	}
	cutoverGrant, nestedUnderCutover := ctx.Value(historyCutoverGrantContextKey{}).(historyReadGrant)
	if nestedUnderCutover &&
		cutoverGrant.lease != nil &&
		cutoverGrant.lease.coordinator == c &&
		cutoverGrant.lease.acquire() {
		defer cutoverGrant.lease.release()
		// The callback already owns this coordinator's stronger exclusive barrier.
		// A nested replay/read needs no second pooled session or shared advisory
		// lock. The private lease is revoked before the exclusive session is
		// released, so a context escaping the cutover cannot reuse this authority.
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		nestedCtx := context.WithValue(ctx, historyCutoverGrantContextKey{}, historyReadGrant{
			lease: cutoverGrant.lease,
			depth: cutoverGrant.depth + 1,
		})
		return fn(nestedCtx)
	}
	grant, nested := ctx.Value(historyReadGrantContextKey{}).(historyReadGrant)
	if nested &&
		grant.lease != nil &&
		grant.lease.coordinator == c &&
		grant.lease.acquire() {
		defer grant.lease.release()
		// Replay and full-backup helpers can layer read-view APIs. The outer
		// callback already owns this exact coordinator's shared session grant, so
		// acquiring a second pooled connection could deadlock a one-connection
		// pool. The grant carries a private, coordinator-bound, revocable lease:
		// a context that escapes its outer callback becomes inert as soon as the
		// real PostgreSQL grant is released. Only WithRead recognizes this token;
		// cutover and operation locks always take their real PostgreSQL grants.
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		nestedCtx := context.WithValue(ctx, historyReadGrantContextKey{}, historyReadGrant{
			lease: grant.lease,
			depth: grant.depth + 1,
		})
		return fn(nestedCtx)
	}
	if scope, ok := ctx.Value(tenantEventTxContextKey{}).(*tenantEventTxScope); ok &&
		scope != nil && scope.store == c.store {
		if handled, err := c.withReadInTenantEventTx(ctx, scope, fn); handled {
			return err
		}
	}
	return c.withLock(
		ctx,
		HistoryRewriteBarrierAdvisoryLockKey,
		true,
		"history read view",
		func(lockedCtx context.Context) error {
			lease := newHistoryReadLease(c)
			defer lease.revokeAndWait()
			readCtx := context.WithValue(lockedCtx, historyReadGrantContextKey{}, historyReadGrant{
				lease: lease,
				depth: 1,
			})
			return fn(readCtx)
		},
	)
}

// HistoryRewritePreparationActive binds event-generation recovery to the exact
// PostgreSQL preparation that sanitized recoverable authority for this tenant.
// It deliberately does not acquire another history-operation advisory lock: the
// events layer already owns that lock while calling the resolver.
func (c *PostgresHistoryRewriteCoordinator) HistoryRewritePreparationActive(
	ctx context.Context,
	tenantID, targetGeneration string,
) (bool, error) {
	if c == nil || c.store == nil {
		return false, errors.New("store: history preparation resolver is not configured")
	}
	return c.store.PrivacySubjectErasurePreparationActiveForGeneration(
		ctx, tenantID, targetGeneration,
	)
}

func (c *PostgresHistoryRewriteCoordinator) withLock(
	ctx context.Context,
	key int64,
	shared bool,
	label string,
	fn func(context.Context) error,
) error {
	if c == nil || c.store == nil || c.store.pool == nil {
		return fmt.Errorf("store: %s coordinator is not configured", label)
	}
	if fn == nil {
		return fmt.Errorf("store: %s callback is nil", label)
	}
	// The issuing worker already owns a session for its entire sequential
	// callback. Certificate recording and first-use CRL recovery both take
	// shared history locks and then need a request connection to read state.
	// Exclusive rewrites always acquire an independent session.
	if fence, _ := ctx.Value(identityIssuanceFenceKey{}).(*identityIssuanceFence); shared && fence != nil {
		return fence.withSession(ctx, c.store, func(conn *pgxpool.Conn) error {
			return withHistoryLockOnSession(ctx, conn, key, true, label, fn)
		})
	}

	conn, err := c.store.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire %s connection: %w", label, err)
	}
	defer conn.Release()
	return withHistoryLockOnSession(ctx, conn, key, shared, label, fn)
}

// The caller owns the session and releases it after this lock has been removed.
// Closing a poisoned session also releases any locks held by its outer owner.
func withHistoryLockOnSession(ctx context.Context, conn *pgxpool.Conn, key int64, shared bool, label string, fn func(context.Context) error) (retErr error) {
	var waitLimit time.Duration
	if shared && key == HistoryRewriteOperationAdvisoryLockKey {
		waitLimit, _ = ctx.Value(historyOperationWaitLimitContextKey{}).(time.Duration)
	}
	if err := acquireHistoryRewriteLockWithin(ctx, conn, key, shared, waitLimit); err != nil {
		if errors.Is(err, errHistoryRewriteLockWaitExceeded) {
			// The last try answered false: this session holds nothing.
			return fmt.Errorf("store: %s: %w", label, ErrPrivacyHistoryOperationActive)
		}
		// The server may have granted the lock before the response was lost.
		// Close the raw session so its owner cannot reuse an uncertain grant.
		return errors.Join(fmt.Errorf("store: acquire %s: %w", label, err), closeAdvisoryLockSession(conn))
	}
	defer func() {
		if err := releaseHistoryRewriteLock(conn, key, shared); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("store: release %s: %w", label, err), closeAdvisoryLockSession(conn))
		}
	}()
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	return fn(ctx)
}

func discardHistoryRewriteSession(conn *pgxpool.Conn) error {
	raw := conn.Hijack()
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return raw.Close(closeCtx)
}

func acquireHistoryRewriteLock(
	ctx context.Context,
	conn *pgxpool.Conn,
	key int64,
	shared bool,
) error {
	return acquireHistoryRewriteLockWithin(ctx, conn, key, shared, 0)
}

// acquireHistoryRewriteLockWithin polls for the lock. With a positive limit it
// stops after a try that was refused once the limit has passed, so the session
// is known to hold nothing.
func acquireHistoryRewriteLockWithin(
	ctx context.Context,
	conn *pgxpool.Conn,
	key int64,
	shared bool,
	limit time.Duration,
) error {
	started := time.Now()
	query := "SELECT pg_try_advisory_lock($1)"
	if shared {
		query = "SELECT pg_try_advisory_lock_shared($1)"
	}

	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-timer.C:
		}

		var acquired bool
		if err := conn.QueryRow(ctx, query, key).Scan(&acquired); err != nil {
			return err
		}
		if acquired {
			return nil
		}
		if limit > 0 && time.Since(started) >= limit {
			return errHistoryRewriteLockWaitExceeded
		}
		timer.Reset(historyRewriteLockPollInterval)
	}
}

func releaseHistoryRewriteLock(conn *pgxpool.Conn, key int64, shared bool) error {
	query := "SELECT pg_advisory_unlock($1)"
	if shared {
		query = "SELECT pg_advisory_unlock_shared($1)"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var released bool
	if err := conn.QueryRow(ctx, query, key).Scan(&released); err != nil {
		return err
	}
	if !released {
		return errors.New("PostgreSQL session did not own the expected advisory lock")
	}
	return nil
}

// PrepareTenantDataCutover is the production snapshot/backup wall passed to
// events.WithTenantDataCutoverPreparation. The event layer calls it only while
// holding the exclusive history barrier. This method then takes the independent
// backup write fence and invokes activation exactly once before releasing it.
//
// Generic rewrites invalidate every snapshot before activation, preserving their
// original contract. Privacy erasure is stricter: its independently durable SQL
// preparation must delete the target tenant's physical snapshot in the SAME
// transaction that records the crash marker and exact count evidence. The private
// event-layer context signal defers invalidation only for that path; the external
// preparation runs inside proceed and before activation.
func (s *Store) PrepareTenantDataCutover(
	ctx context.Context,
	report events.TenantDataRewriteReport,
	proceed func(context.Context) error,
) error {
	if s == nil || s.pool == nil {
		return errors.New("store: tenant-data cutover store is not configured")
	}
	if proceed == nil {
		return errors.New("store: tenant-data cutover proceed callback is nil")
	}
	return s.WithBackupWriteFence(ctx, func(fenceCtx context.Context) error {
		privacyPreparationOwnsSnapshot := events.TenantDataCutoverDefersSnapshotInvalidation(fenceCtx)
		if !privacyPreparationOwnsSnapshot {
			if err := s.DeleteAllSnapshots(fenceCtx); err != nil {
				return fmt.Errorf("store: invalidate snapshots before tenant-data cutover: %w", err)
			}
			remaining, err := s.SnapshotCount(fenceCtx)
			if err != nil {
				return fmt.Errorf("store: verify snapshot invalidation before tenant-data cutover: %w", err)
			}
			if remaining != 0 {
				return fmt.Errorf("store: tenant-data cutover refused: %d read-model snapshots remain", remaining)
			}
		}
		if err := proceed(fenceCtx); err != nil {
			return fmt.Errorf("store: activate tenant-data history generation: %w", err)
		}
		if privacyPreparationOwnsSnapshot {
			remaining, err := s.tenantSnapshotCount(fenceCtx, report.TenantID)
			if err != nil {
				return fmt.Errorf("store: verify privacy preparation snapshot deletion: %w", err)
			}
			if remaining != 0 {
				return fmt.Errorf(
					"store: privacy cutover completed with %d target snapshots remaining",
					remaining,
				)
			}
		}
		return nil
	})
}

// historyReadInTenantEventTxWait bounds how long an event producer that already
// owns a tenant transaction keeps trying for the shared history barrier.
const historyReadInTenantEventTxWait = 200 * time.Millisecond

// withReadInTenantEventTx takes the shared history barrier for an event producer
// that already owns a tenant transaction, and so the shared backup write fence.
// A cutover holds the exclusive history barrier and then waits for the exclusive
// backup fence. Waiting for the barrier here on a second session would close
// that cycle where PostgreSQL cannot see it, so the producer tries the lock on
// its own transaction and gives up with ErrPrivacyHistoryOperationActive. Its
// rollback then releases the backup fence and the cutover proceeds.
//
// handled is false when the transaction is in use by this call chain; the caller
// then takes the ordinary session grant.
func (c *PostgresHistoryRewriteCoordinator) withReadInTenantEventTx(
	ctx context.Context,
	scope *tenantEventTxScope,
	fn func(context.Context) error,
) (handled bool, err error) {
	deadline := time.Now().Add(historyReadInTenantEventTxWait)
	for {
		if !scope.mu.TryLock() {
			return false, nil
		}
		if !scope.active || scope.tx == nil {
			scope.mu.Unlock()
			return true, ErrTenantEventTxUnavailable
		}
		if pooled, ok := scope.tx.(*pooledConnTx); ok && pooled.opened.history {
			scope.mu.Unlock()
			break // since the transaction's BEGIN
		}
		var locked bool
		queryErr := scope.tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock_shared($1)",
			HistoryRewriteBarrierAdvisoryLockKey).Scan(&locked)
		scope.mu.Unlock()
		if queryErr != nil {
			return true, fmt.Errorf("store: try history read view in tenant transaction: %w", queryErr)
		}
		if locked {
			break
		}
		if !time.Now().Before(deadline) {
			return true, fmt.Errorf("store: history read view: %w", ErrPrivacyHistoryOperationActive)
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return true, context.Cause(ctx)
		case <-timer.C:
		}
	}
	// PostgreSQL holds the shared barrier until the tenant transaction ends. The
	// lease lets nested read views reuse it and expires with this callback.
	lease := newHistoryReadLease(c)
	defer lease.revokeAndWait()
	return true, fn(context.WithValue(ctx, historyReadGrantContextKey{}, historyReadGrant{lease: lease, depth: 1}))
}
