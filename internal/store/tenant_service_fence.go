// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrTenantServiceBusy is a retryable refusal, not a completed lifecycle change.
var ErrTenantServiceBusy = errors.New("customer work is in progress; retry the same request after it finishes")

type tenantServiceFenceKey struct{}

// TryTenantServiceAdmissionTx protects the short handoff from a session fence
// to durable remote-work evidence. A lost outer session must not allow a
// lifecycle mutation between checking authority and retaining that evidence.
// Try, rather than wait: WithTenant already holds the backup transaction fence.
func (s *Store) TryTenantServiceAdmissionTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	canonical, err := uuid.Parse(tenantID)
	if err != nil {
		return errors.New("store: tenant service admission requires a tenant UUID")
	}
	var admitted bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1,0))`,
		"tenant-service\x1f"+canonical.String()).Scan(&admitted); err != nil {
		return fmt.Errorf("store: protect remote delivery admission: %w", err)
	}
	if !admitted {
		return ErrTenantServiceBusy
	}
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1,0))`,
		"tenant-service-commit\x1f"+canonical.String()).Scan(&admitted); err != nil {
		return fmt.Errorf("store: protect remote delivery handoff: %w", err)
	}
	if !admitted {
		return ErrTenantServiceBusy
	}
	return nil
}

// TryTenantLifecycleCommitTx excludes admitted work until this exact SQL
// transaction commits or rolls back. The outer exclusive service session stops
// admission early, but its loss must not let a different connection commit a
// lifecycle change over work admitted in the gap. A separate key avoids waiting
// on the caller's own outer session. Live service sessions hold its shared side.
func (s *Store) TryTenantLifecycleCommitTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	canonical, err := uuid.Parse(tenantID)
	if err != nil {
		return errors.New("store: tenant lifecycle commit requires a tenant UUID")
	}
	var admitted bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`,
		"tenant-service-commit\x1f"+canonical.String()).Scan(&admitted); err != nil {
		return fmt.Errorf("store: protect tenant lifecycle commit: %w", err)
	}
	if !admitted {
		return ErrTenantServiceBusy
	}
	return nil
}

type tenantServiceFence struct {
	store     *Store
	tenantID  string
	exclusive bool
	conn      *pgxpool.Conn
	active    atomic.Bool
	use       sync.Mutex
	// live is the tenant's service state as read right after the shared fence was
	// acquired, or nil (answersLive).
	live   *tenantServiceState
	liveAt time.Time
	// stacked counts session locks other fences hold on this session for the
	// request (holdOnTenantServiceSession). Guarded by use.
	stacked int
	// domain is the tenant's key domain when the fence took its shared lock along
	// (WithKeyDomainAhead); the lock is then the fence's own until its release.
	domain *fencedKeyDomain
}

// fencedKeyDomain is what WithTenantKeyDomainSharedDeployment reads under the tenant's
// shared key-domain lock. The first call of the operation takes it.
type fencedKeyDomain struct {
	taken      atomic.Bool
	domain     *TenantKeyDomain
	deployment *DeploymentKEKDomain
}

type keyDomainAheadKey struct{}

// WithKeyDomainAhead says that the operation about to begin (BeginTenantService) holds its
// tenant's shared key domain from its first step to its last. The fence then takes that lock
// and reads the domain in the round trip that it makes anyway, and gives the lock back with
// its own. An operation that changes the key domain must not say so: it would wait for itself.
func WithKeyDomainAhead(ctx context.Context) context.Context {
	return context.WithValue(ctx, keyDomainAheadKey{}, true)
}

// keyDomainAhead gives the domain that the operation's fence holds, once.
func (s *Store) keyDomainAhead(ctx context.Context, tenantID string) *fencedKeyDomain {
	fence, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence)
	if fence == nil || fence.store != s || fence.domain == nil || fence.tenantID != tenantID ||
		!fence.active.Load() || !fence.domain.taken.CompareAndSwap(false, true) {
		return nil
	}
	return fence.domain
}

// liveTenantServiceReuse bounds how long one answer serves an operation. Nothing can
// end a tenant's service while the operation holds the shared side of the fence, but a
// suspension or erasure that is waiting for it should stop a long one at its next step.
const liveTenantServiceReuse = time.Second

// answersLive reports that the fence has just seen the tenant's service live. A
// refusal is never remembered: it is always read again.
func (f *tenantServiceFence) answersLive(s *Store, tenantID string) bool {
	return f != nil && f.store == s && f.live != nil && f.active.Load() &&
		strings.EqualFold(f.tenantID, tenantID) && f.live.refusal() == nil &&
		time.Since(f.liveAt) < liveTenantServiceReuse
}

// BeginTenantService keeps an admitted operation on the shared side of the
// tenant's service fence until release. Take it before checking current service
// authority, and release only after the operation and its result writes finish.
// Session locks coordinate replicas without holding a SQL transaction across IO.
func (s *Store) BeginTenantService(ctx context.Context, tenantID string) (context.Context, func(), error) {
	return s.beginTenantServiceFence(ctx, tenantID, false)
}

// WithTenantServiceBarrier refuses promptly if admitted work is still active.
// The callback must check authority and persist the lifecycle decision before
// releasing this exclusive fence. It precedes history/projection/lifecycle locks;
// acquiring it inside a shared operation is an invalid lock upgrade.
func (s *Store) WithTenantServiceBarrier(ctx context.Context, tenantID string, fn func(context.Context) error) error {
	if fn == nil {
		return errors.New("store: tenant service barrier callback is nil")
	}
	ctx, release, err := s.beginTenantServiceFence(ctx, tenantID, true)
	if err != nil {
		return err
	}
	defer release()
	return fn(ctx)
}

func (s *Store) beginTenantServiceFence(ctx context.Context, tenantID string, exclusive bool) (context.Context, func(), error) {
	if s == nil || tenantID == "" {
		return ctx, nil, errors.New("store: tenant service fence is incomplete")
	}
	canonical, err := uuid.Parse(tenantID)
	if err != nil {
		return ctx, nil, errors.New("store: tenant service fence requires a tenant UUID")
	}
	tenantID = canonical.String()
	if held, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence); held != nil {
		if held.store != s || held.tenantID != tenantID || !held.active.Load() || (exclusive && !held.exclusive) {
			return ctx, nil, errors.New("store: invalid nested tenant service fence")
		}
		return ctx, func() {}, nil
	}
	if ctx.Value(identityIssuanceFenceKey{}) != nil {
		return ctx, nil, errors.New("store: tenant service fence must precede identity issuance")
	}
	bounded, cancel := context.WithTimeout(ctx, s.acquireTimeout)
	if s.acquireTimeout <= 0 {
		cancel()
		bounded = ctx
		cancel = func() {}
	}
	conn, err := s.lockSessionPool(ctx).Acquire(bounded)
	cancel()
	if err != nil {
		return ctx, nil, fmt.Errorf("%w: acquire tenant service session: %v", ErrDatastoreBusy, err)
	}
	name := "tenant-service\x1f" + tenantID
	commitName := "tenant-service-commit\x1f" + tenantID
	var serviceHeld, commitHeld bool
	var live *tenantServiceState
	var domain *fencedKeyDomain
	if exclusive {
		err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1,0))`, name).Scan(&serviceHeld)
	} else {
		serviceHeld, commitHeld, live, domain, err = s.shareTenantService(ctx, conn, tenantID, name, commitName)
	}
	if err != nil || serviceHeld && !exclusive && !commitHeld {
		// A failed or partially answered acquire can leave a lock behind.
		// Closing this connection releases every lock it acquired.
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		_ = conn.Conn().Close(cleanup)
		stop()
		conn.Release()
		if err != nil {
			return ctx, nil, fmt.Errorf("store: acquire tenant service fence: %w", err)
		}
		return ctx, nil, ErrTenantServiceBusy
	}
	if !serviceHeld {
		conn.Release()
		return ctx, nil, ErrTenantServiceBusy
	}
	fence := &tenantServiceFence{store: s, tenantID: tenantID, exclusive: exclusive, conn: conn, live: live, liveAt: time.Now(), domain: domain}
	fence.active.Store(true)
	var once sync.Once
	release := func() {
		once.Do(func() {
			fence.active.Store(false)
			fence.use.Lock()
			defer fence.use.Unlock()
			fence.giveBack()
		})
	}
	return context.WithValue(ctx, tenantServiceFenceKey{}, fence), release, nil
}

// giveBack releases the fence's locks and returns its session. The caller holds
// use. A fence that has yielded holds neither.
func (f *tenantServiceFence) giveBack() {
	conn := f.conn
	if conn == nil {
		return
	}
	f.conn = nil
	name := "tenant-service\x1f" + f.tenantID
	commitName := "tenant-service-commit\x1f" + f.tenantID
	cleanup, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	defer conn.Release()
	if f.stacked > 0 {
		// A lock stacked on this session was not released. Never hand
		// a session that still holds it back to the pool.
		_ = conn.Conn().Close(cleanup)
		return
	}
	var released bool
	var row pgx.Row
	if f.exclusive {
		row = conn.QueryRow(cleanup, `SELECT pg_advisory_unlock(hashtextextended($1,0))`, name)
	} else if f.domain != nil {
		row = conn.QueryRow(cleanup, `SELECT CASE WHEN pg_advisory_unlock_shared(hashtextextended($1,0))
			THEN CASE WHEN pg_advisory_unlock_shared(hashtextextended($2,0))
			THEN pg_advisory_unlock_shared(hashtextextended($3,0)) ELSE false END ELSE false END`,
			tenantKeyDomainLockNamespace+f.tenantID, commitName, name)
	} else {
		// Release in reverse order, on the same physical session.
		row = conn.QueryRow(cleanup, `SELECT CASE WHEN pg_advisory_unlock_shared(hashtextextended($1,0))
			THEN pg_advisory_unlock_shared(hashtextextended($2,0)) ELSE false END`, commitName, name)
	}
	if err := row.Scan(&released); err != nil || !released {
		_ = conn.Conn().Close(cleanup)
	}
}

// YieldTenantService steps out of the shared service fence in ctx for a wait
// that needs no database: its locks and its session go back. The caller must
// hold durable evidence that keeps the tenant's lifecycle from changing
// meanwhile, such as an outbox row's receiver token. outside carries no fence;
// resume takes the fence again and must succeed before ctx is used. Without a
// fence in ctx there is nothing to give back.
func (s *Store) YieldTenantService(ctx context.Context) (outside context.Context, resume func(context.Context) error, err error) {
	fence, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence)
	if fence == nil {
		return ctx, func(context.Context) error { return nil }, nil
	}
	if fence.store != s || fence.exclusive || fence.domain != nil || !fence.active.Load() {
		return ctx, nil, errors.New("store: this tenant service fence cannot be given back for a wait")
	}
	fence.use.Lock()
	defer fence.use.Unlock()
	if fence.stacked > 0 {
		return ctx, nil, errors.New("store: the tenant service session still holds another lock")
	}
	fence.active.Store(false)
	fence.giveBack()
	outside = context.WithValue(ctx, tenantServiceFenceKey{}, (*tenantServiceFence)(nil))
	return outside, fence.resume, nil
}

// BesideTenantService is the context for the one part of an admitted operation that works for
// another tenant, such as a provider that registers its customer. Under event protection an
// operation with a service fence writes the history of its own tenant only. The fence stays
// held, so the operation's tenant cannot end meanwhile; what the part does for the other
// tenant is admitted by the rules for that tenant.
func BesideTenantService(ctx context.Context) context.Context {
	if fence, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence); fence == nil {
		return ctx
	}
	// The other tenant's key domain may change here, so it is not held ahead either.
	return context.WithValue(context.WithValue(ctx, tenantServiceFenceKey{}, (*tenantServiceFence)(nil)), keyDomainAheadKey{}, nil)
}

// resumeRetryDelay spaces the attempts to take a fence again while somebody
// else changes the tenant.
const resumeRetryDelay = 100 * time.Millisecond

func (f *tenantServiceFence) resume(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	for {
		// A second fence in a context of its own, whose session then becomes
		// this one's: ctx's holders keep the fence they already have.
		taken, _, err := f.store.BeginTenantService(context.WithValue(ctx, tenantServiceFenceKey{}, (*tenantServiceFence)(nil)), f.tenantID)
		if err == nil {
			fresh := taken.Value(tenantServiceFenceKey{}).(*tenantServiceFence)
			f.use.Lock()
			defer f.use.Unlock()
			f.conn, f.live, f.liveAt = fresh.conn, fresh.live, fresh.liveAt
			f.active.Store(true)
			return nil
		}
		if !errors.Is(err, ErrTenantServiceBusy) && !errors.Is(err, ErrDatastoreBusy) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(resumeRetryDelay):
		}
	}
}

// shareTenantService tries the shared side of the service fence on conn and, in the
// same round trip, reads the tenant's service state behind it: the check every admitted
// operation starts with. live is nil when that read has to be a transaction of its own.
//
// domain is set when the operation asked for its key domain (WithKeyDomainAhead) and the
// lock could be had at once. It is only tried: somebody who changes the domain holds it for
// a while, and the operation then waits for it where it needs it.
func (s *Store) shareTenantService(ctx context.Context, conn *pgxpool.Conn, tenantID, name, commitName string) (
	service, commit bool, live *tenantServiceState, domain *fencedKeyDomain, err error,
) {
	reads, err := s.pipelinesTenant(ctx, tenantID)
	if err != nil {
		return false, false, nil, nil, err
	}
	ahead := reads && ctx.Value(keyDomainAheadKey{}) != nil
	batch := &pgx.Batch{}
	// Only try the commit lock after acquiring the service lock. A
	// materialized row evaluates the session lock exactly once.
	batch.Queue(`WITH first_lock AS MATERIALIZED (
			SELECT pg_try_advisory_lock_shared(hashtextextended($1,0)) AS held)
			SELECT held, CASE WHEN held THEN pg_try_advisory_lock_shared(hashtextextended($2,0))
				ELSE false END, CASE WHEN held AND $4 THEN pg_try_advisory_lock_shared(hashtextextended($3,0))
				ELSE false END FROM first_lock`, name, commitName, tenantKeyDomainLockNamespace+tenantID, ahead)
	if reads {
		queueTenantSetup(batch, "begin read only", tenantID)
		batch.Queue(liveTenantServiceSQL, tenantID)
		if ahead {
			queueFencedKeyDomains(batch, tenantID)
		}
		batch.Queue("commit")
	}
	results := conn.SendBatch(ctx, batch)
	err = func() error {
		var domainHeld bool
		if err := results.QueryRow().Scan(&service, &commit, &domainHeld); err != nil || !reads {
			return err
		}
		for range tenantSetupStatements {
			if _, err := results.Exec(); err != nil {
				return err
			}
		}
		live = &tenantServiceState{}
		if err := live.scan(results.QueryRow()); err != nil {
			return err
		}
		if ahead {
			tenant, deployment, err := scanFencedKeyDomains(results)
			if err != nil {
				return err
			}
			if domainHeld {
				domain = &fencedKeyDomain{domain: tenant, deployment: deployment}
			}
		}
		_, err := results.Exec()
		return err
	}()
	if closeErr := results.Close(); err == nil {
		err = closeErr
	}
	return service, commit, live, domain, err
}

// borrowTenantServiceSession lets sequential identity/projection operations reuse
// the lease's session instead of requiring a second slot in the bounded lock pool.
// Concurrent users fail promptly; they must never issue concurrent pgx commands.
func (s *Store) borrowTenantServiceSession(ctx context.Context) (*pgxpool.Conn, func(), error) {
	fence, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence)
	if fence == nil {
		return nil, func() {}, nil
	}
	if fence.store != s || !fence.active.Load() {
		return nil, nil, errors.New("store: tenant service fence has ended or belongs to another store")
	}
	if !fence.use.TryLock() {
		return nil, nil, ErrTenantServiceBusy
	}
	if !fence.active.Load() {
		fence.use.Unlock()
		return nil, nil, errors.New("store: tenant service fence has ended")
	}
	return fence.conn, fence.use.Unlock, nil
}

// holdOnTenantServiceSession takes a session-level advisory lock on the
// request's tenant service session, so a fence held for a whole request costs
// no connection of its own: a transaction held open for the request would pin
// a request-pool connection while its nested work needs a second one, and a
// burst of such requests starves the pool. ok is false when the context holds
// no usable fence for tenantID, or its session is in use right now; the caller
// then takes its own fence. The session's other users run between lock and
// unlock, never during them.
//
// queue and read, if set, add statements that run on the session behind the lock, in
// the same round trip: a read that must not start before the lock is held.
func (s *Store) holdOnTenantServiceSession(ctx context.Context, tenantID, lockSQL, unlockSQL, key string,
	queue func(*pgx.Batch), read func(pgx.BatchResults) error,
) (release func(), ok bool, err error) {
	fence, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence)
	canonical, parseErr := uuid.Parse(tenantID)
	if fence == nil || parseErr != nil || fence.store != s || fence.tenantID != canonical.String() || !fence.active.Load() {
		return nil, false, nil
	}
	if !fence.use.TryLock() {
		return nil, false, nil
	}
	if !fence.active.Load() {
		fence.use.Unlock()
		return nil, false, nil
	}
	batch := &pgx.Batch{}
	batch.Queue(lockSQL, key)
	if queue != nil {
		queue(batch)
	}
	results := fence.conn.SendBatch(ctx, batch)
	_, err = results.Exec()
	if err == nil && read != nil {
		err = read(results)
	}
	if closeErr := results.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		rollbackSession(fence.conn)
		// A canceled wait may have taken the lock before losing its result.
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		var released bool
		if unlockErr := fence.conn.QueryRow(cleanup, unlockSQL, key).Scan(&released); unlockErr != nil {
			fence.active.Store(false)
			_ = fence.conn.Conn().Close(cleanup)
		}
		stop()
		fence.use.Unlock()
		return nil, false, err
	}
	fence.stacked++
	fence.use.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			fence.use.Lock()
			defer fence.use.Unlock()
			cleanup, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			var released bool
			if err := fence.conn.QueryRow(cleanup, unlockSQL, key).Scan(&released); err != nil || !released {
				// The lock's state is unknown; end the fence so its release
				// closes the session instead of pooling it.
				fence.active.Store(false)
				return
			}
			fence.stacked--
		})
	}, true, nil
}
