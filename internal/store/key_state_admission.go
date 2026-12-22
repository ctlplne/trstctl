// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These are deliberately different PostgreSQL advisory resources. Session
// admission protects authentication before the projection transaction begins;
// the transaction lock keeps key retirement blocked through commit even if
// that outer session disappears.
const (
	keyStateAdmissionLockKey int64 = 0x6b737461746541
	keyStateCommitLockKey    int64 = 0x6b737461746542
)

type KeyStateAdmissionMode uint8

const (
	KeyStateShared KeyStateAdmissionMode = iota + 1
	KeyStateExclusive
)

type keyStateAdmissionContextKey struct{}
type keyStateOwnerContextKey struct{}
type keyStateReplayContextKey struct{}

type keyStateOwner struct {
	store                *Store
	tx                   pgx.Tx
	tenantID             string
	mode                 KeyStateAdmissionMode
	marker               string
	mu                   sync.Mutex
	projectionActivities map[string]string // event ID -> durable operation ID
}

type keyStateReplayGrant struct {
	store  *Store
	tx     pgx.Tx
	marker string
}

type keyStateAdmissionGrant struct {
	store  *Store
	mode   KeyStateAdmissionMode
	active atomic.Bool
	check  func(context.Context) error
	// conn and use are set when the grant holds its own lock-pool session. A
	// projection lock taken under the grant runs on that session instead of
	// waiting for a second one; use serializes the statements of both.
	conn *pgxpool.Conn
	use  *sync.Mutex
	// session is the connection check asks, whether the grant owns it or stacks
	// on another holder's.
	session *pgx.Conn
}

// HasKeyStateOwnerContext identifies a caller that arrived with an already
// opened key-state transaction. Ingress adapters must not acquire a history
// session after this marker unless the caller preheld that history read wall.
func (s *Store) HasKeyStateOwnerContext(ctx context.Context) bool {
	owner, _ := ctx.Value(keyStateOwnerContextKey{}).(*keyStateOwner)
	return s != nil && owner != nil
}

var ErrKeyStateAdmissionUnavailable = errors.New("store: key-state admission is unavailable")
var ErrKeyStateOwnerUnavailable = errors.New("store: key-state transaction owner is unavailable")

// WithGlobalKeyStateAdmission is the outermost key-state operation fence. A
// nested shared user may borrow an exclusive grant; a shared holder may never
// upgrade, since it could deadlock a queued key-state transition.
func (s *Store) WithGlobalKeyStateAdmission(
	ctx context.Context,
	mode KeyStateAdmissionMode,
	fn func(context.Context) error,
) (retErr error) {
	if s == nil || fn == nil || mode != KeyStateShared && mode != KeyStateExclusive {
		return ErrKeyStateAdmissionUnavailable
	}
	if parent, ok := ctx.Value(keyStateAdmissionContextKey{}).(*keyStateAdmissionGrant); ok {
		if parent.store != s || !parent.active.Load() || mode == KeyStateExclusive && parent.mode != KeyStateExclusive {
			return ErrKeyStateAdmissionUnavailable
		}
		if err := ctx.Err(); err != nil {
			return context.Cause(ctx)
		}
		return fn(ctx)
	}
	// The projection-lock holder must not wait for a second lock-pool session:
	// callers parked on the projection lock can hold every lock-pool connection,
	// so that wait never ends. A shared admission stacks on the holder's own
	// session instead; the projection lock is still taken first, as before.
	if mode == KeyStateShared {
		if projection, _ := ctx.Value(projectionSessionKey{}).(*projectionSession); projection != nil {
			if projection.store != s || !projection.active.Load() {
				return ErrKeyStateAdmissionUnavailable
			}
			return s.withSharedKeyStateAdmissionOnProjectionSession(ctx, projection, fn)
		}
		// A tenant request already parks one lock-pool session in its service
		// fence. Waiting for a second one convoys the same way once every
		// lock-pool connection is parked in a fence, so the shared admission
		// stacks on the fence's session, as the shared key-domain fence does.
		if fence, _ := ctx.Value(tenantServiceFenceKey{}).(*tenantServiceFence); fence != nil {
			if handled, err := s.withSharedKeyStateAdmissionOnTenantService(ctx, fence, fn); handled {
				return err
			}
		}
	}
	// A tail may use the two-connection reserved pool for its history view and
	// projection transaction. Keep the outer key-state session on the lock pool
	// so it cannot consume either reserved transaction connection.
	lockPool := s.lockPool
	if lockPool == nil {
		lockPool = s.poolFor(ctx)
	}
	conn, err := lockPool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire key-state admission session: %w", err)
	}
	shared := mode == KeyStateShared
	locked := false
	acquireUncertain := false
	defer func() {
		if acquireUncertain {
			retErr = errors.Join(retErr, discardHistoryRewriteSession(conn))
			return
		}
		if !locked {
			conn.Release()
			return
		}
		if err := releaseHistoryRewriteLock(conn, keyStateAdmissionLockKey, shared); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("store: release key-state admission: %w", err), discardHistoryRewriteSession(conn))
			return
		}
		conn.Release()
	}()
	if err := acquireHistoryRewriteLock(ctx, conn, keyStateAdmissionLockKey, shared); err != nil {
		acquireUncertain = true
		return fmt.Errorf("store: acquire key-state admission: %w", err)
	}
	locked = true
	use := new(sync.Mutex)
	grant := &keyStateAdmissionGrant{store: s, mode: mode, conn: conn, use: use, session: conn.Conn(),
		check: func(checkCtx context.Context) error {
			return checkStackedSession(checkCtx, use, conn)
		}}
	grant.active.Store(true)
	defer grant.active.Store(false)
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	return fn(context.WithValue(ctx, keyStateAdmissionContextKey{}, grant))
}

// withSharedKeyStateAdmissionOnProjectionSession takes the shared admission on
// the projection session that ctx already holds. Session advisory locks are
// re-entrant, so only the shared mode may stack: two exclusive holders on one
// session would both succeed. The session's use mutex is held only while a
// statement runs, so nested users of the same session keep working.
func (s *Store) withSharedKeyStateAdmissionOnProjectionSession(
	ctx context.Context,
	projection *projectionSession,
	fn func(context.Context) error,
) (retErr error) {
	conn := projection.conn
	if !projection.use.TryLock() {
		return ErrDatastoreBusy
	}
	if err := acquireHistoryRewriteLock(ctx, conn, keyStateAdmissionLockKey, true); err != nil {
		// The lock may or may not be held. Close the session so nothing it
		// might hold outlives this call; the projection holder then fails closed.
		closeProjectionSessionConn(conn)
		projection.use.Unlock()
		return fmt.Errorf("store: acquire key-state admission: %w", err)
	}
	projection.use.Unlock()
	grant := &keyStateAdmissionGrant{store: s, mode: KeyStateShared, session: conn.Conn(),
		check: func(checkCtx context.Context) error {
			if !projection.active.Load() {
				return errors.New("projection session has ended")
			}
			return checkStackedSession(checkCtx, projection.use, conn)
		}}
	grant.active.Store(true)
	defer func() {
		grant.active.Store(false)
		projection.use.Lock()
		defer projection.use.Unlock()
		if err := releaseHistoryRewriteLock(conn, keyStateAdmissionLockKey, true); err != nil {
			closeProjectionSessionConn(conn)
			retErr = errors.Join(retErr, fmt.Errorf("store: release key-state admission: %w", err))
		}
	}()
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	return fn(context.WithValue(ctx, keyStateAdmissionContextKey{}, grant))
}

// withSharedKeyStateAdmissionOnTenantService takes the shared admission as a
// session lock on the request's tenant service session. handled is false when
// the session is in use right now or the fence has ended; the caller then
// takes the admission on a session of its own.
func (s *Store) withSharedKeyStateAdmissionOnTenantService(
	ctx context.Context,
	fence *tenantServiceFence,
	fn func(context.Context) error,
) (handled bool, retErr error) {
	if fence.store != s || !fence.use.TryLock() {
		return false, nil
	}
	if !fence.active.Load() {
		fence.use.Unlock()
		return false, nil
	}
	conn := fence.conn
	if err := acquireHistoryRewriteLock(ctx, conn, keyStateAdmissionLockKey, true); err != nil {
		// The lock may or may not be held: end the fence so its release
		// closes the session instead of pooling it.
		fence.active.Store(false)
		closeProjectionSessionConn(conn)
		fence.use.Unlock()
		return true, fmt.Errorf("store: acquire key-state admission: %w", err)
	}
	fence.stacked++
	fence.use.Unlock()
	grant := &keyStateAdmissionGrant{store: s, mode: KeyStateShared, session: conn.Conn(),
		check: func(checkCtx context.Context) error {
			if !fence.active.Load() {
				return errors.New("tenant service session has ended")
			}
			return checkStackedSession(checkCtx, &fence.use, conn)
		}}
	grant.active.Store(true)
	defer func() {
		grant.active.Store(false)
		fence.use.Lock()
		defer fence.use.Unlock()
		if err := releaseHistoryRewriteLock(conn, keyStateAdmissionLockKey, true); err != nil {
			fence.active.Store(false)
			retErr = errors.Join(retErr, fmt.Errorf("store: release key-state admission: %w", err))
			return
		}
		fence.stacked--
	}()
	if err := ctx.Err(); err != nil {
		return true, context.Cause(ctx)
	}
	return true, fn(context.WithValue(ctx, keyStateAdmissionContextKey{}, grant))
}

// checkStackedSession proves a session that carries a key-state admission is
// still alive. The statement takes the session's use mutex; when a caller in
// this call tree already holds the session across its callback (a projection
// session or an event-protection grant on the same connection), that caller is
// suspended in the callback and the statement runs on its turn. Anyone else
// holding the session gets a retryable busy, never a wait.
func checkStackedSession(ctx context.Context, use *sync.Mutex, conn *pgxpool.Conn) error {
	if use.TryLock() {
		defer use.Unlock()
	} else if !sessionHeldByCallTree(ctx, conn) {
		return ErrDatastoreBusy
	}
	_, err := conn.Exec(ctx, `SELECT 1`)
	return err
}

func sessionHeldByCallTree(ctx context.Context, conn *pgxpool.Conn) bool {
	if p, _ := ctx.Value(projectionSessionKey{}).(*projectionSession); p != nil && p.conn == conn && p.active.Load() {
		return true
	}
	if g, _ := ctx.Value(eventProtectionGuardKey{}).(*eventProtectionGuard); g != nil && g.conn == conn && g.active.Load() {
		return true
	}
	return false
}

// closeProjectionSessionConn closes a borrowed session whose advisory-lock
// state is uncertain. The pool drops a closed connection on release, and the
// projection lock's own release then fails closed.
func closeProjectionSessionConn(conn *pgxpool.Conn) {
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Conn().Close(closeCtx)
}

// LockGlobalKeyStateCommitTx takes the transaction half of the same admission.
// The caller owns tx and must keep it open through its final apply/commit. The
// distinct advisory key makes it safe to hold A and B on separate connections.
func (s *Store) LockGlobalKeyStateCommitTx(ctx context.Context, tx pgx.Tx, mode KeyStateAdmissionMode) error {
	return s.lockGlobalKeyStateCommitTx(ctx, tx, mode, "")
}

// lockGlobalKeyStateCommitTx takes the commit lock and, when marker is set,
// writes the transaction-local owner marker in the same round trip. The outer
// session is then proven alive once, after both statements.
func (s *Store) lockGlobalKeyStateCommitTx(ctx context.Context, tx pgx.Tx, mode KeyStateAdmissionMode, marker string) error {
	if s == nil || tx == nil || mode != KeyStateShared && mode != KeyStateExclusive {
		return ErrKeyStateAdmissionUnavailable
	}
	grant, ok := ctx.Value(keyStateAdmissionContextKey{}).(*keyStateAdmissionGrant)
	if !ok || grant.store != s || !grant.active.Load() || mode == KeyStateExclusive && grant.mode != KeyStateExclusive {
		return ErrKeyStateAdmissionUnavailable
	}
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	query := `SELECT pg_advisory_xact_lock_shared($1)`
	if mode == KeyStateExclusive {
		query = `SELECT pg_advisory_xact_lock($1)`
	}
	if marker == "" {
		if _, err := tx.Exec(ctx, query, keyStateCommitLockKey); err != nil {
			return fmt.Errorf("store: acquire key-state commit lock: %w", err)
		}
	} else {
		batch := &pgx.Batch{}
		batch.Queue(query, keyStateCommitLockKey)
		batch.Queue(`SELECT set_config('trstctl.key_state_owner', $1, true)`, marker)
		if err := runTxBatch(ctx, tx, batch, func(r pgx.BatchResults) error {
			if _, err := r.Exec(); err != nil {
				return fmt.Errorf("store: acquire key-state commit lock: %w", err)
			}
			if _, err := r.Exec(); err != nil {
				return fmt.Errorf("%w: set transaction marker: %v", ErrKeyStateOwnerUnavailable, err)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if err := grant.check(ctx); err != nil {
		return fmt.Errorf("%w: outer session ended before transaction admission: %v", ErrKeyStateAdmissionUnavailable, err)
	}
	return nil
}

// AssertGlobalKeyStateAdmissionAlive is called immediately before committing
// a transaction admitted under A. B remains held by PostgreSQL through its
// commit, so a lost outer session cannot silently authorize later work.
func (s *Store) AssertGlobalKeyStateAdmissionAlive(ctx context.Context) error {
	grant, ok := ctx.Value(keyStateAdmissionContextKey{}).(*keyStateAdmissionGrant)
	if !ok {
		return nil
	}
	if grant.store != s || !grant.active.Load() {
		return ErrKeyStateAdmissionUnavailable
	}
	if err := grant.check(ctx); err != nil {
		return fmt.Errorf("%w: outer session ended before commit: %v", ErrKeyStateAdmissionUnavailable, err)
	}
	return nil
}

// BindKeyStateOwnerTx joins the outer session grant to this exact transaction.
// The random, transaction-local marker prevents a copied Go context from
// authorizing a different or already-completed database transaction.
func (s *Store) BindKeyStateOwnerTx(
	ctx context.Context, tx pgx.Tx, tenantID string, mode KeyStateAdmissionMode,
) (context.Context, error) {
	if s == nil || tx == nil || tenantID == "" {
		return nil, ErrKeyStateOwnerUnavailable
	}
	marker := uuid.NewString()
	if err := s.lockGlobalKeyStateCommitTx(ctx, tx, mode, marker); err != nil {
		return nil, err
	}
	owner := &keyStateOwner{store: s, tx: tx, tenantID: tenantID, mode: mode, marker: marker}
	return context.WithValue(ctx, keyStateOwnerContextKey{}, owner), nil
}

// RequireKeyStateOwnerTx is the store sink's final check before it changes key
// state. A bare transaction, another tenant, a stale marker or a copied token
// on another transaction cannot pass.
func (s *Store) RequireKeyStateOwnerTx(
	ctx context.Context, tx pgx.Tx, tenantID string, required KeyStateAdmissionMode,
) error {
	_, err := s.keyStateOwnerRoleTx(ctx, tx, tenantID, required)
	return err
}

// keyStateOwnerRoleTx returns the SQL role observed by the same statement
// that proves transaction ownership. A nested projection restores that role
// after updating its recovery token.
func (s *Store) keyStateOwnerRoleTx(
	ctx context.Context, tx pgx.Tx, tenantID string, required KeyStateAdmissionMode,
) (string, error) {
	return s.keyStateOwnerThenTx(ctx, tx, tenantID, required, nil, nil)
}

// keyStateOwnerThenTx proves the owner as keyStateOwnerRoleTx does. What queue
// adds, if it is set, travels in the same round trip and runs after the proof;
// read sees those results only when the proof holds.
func (s *Store) keyStateOwnerThenTx(
	ctx context.Context, tx pgx.Tx, tenantID string, required KeyStateAdmissionMode,
	queue func(*pgx.Batch), read func(pgx.BatchResults) error,
) (string, error) {
	proof, want := `SELECT current_setting('trstctl.key_state_owner', true), current_role`, ""
	if replay, ok := ctx.Value(keyStateReplayContextKey{}).(*keyStateReplayGrant); ok {
		if replay == nil || replay.store != s || replay.tx != tx || tenantID == "" {
			return "", ErrKeyStateOwnerUnavailable
		}
		proof, want = `SELECT current_setting('trstctl.key_state_replay_owner', true), current_role`, replay.marker
	} else {
		owner, ok := ctx.Value(keyStateOwnerContextKey{}).(*keyStateOwner)
		if !ok || owner == nil || owner.store != s || owner.tx != tx ||
			owner.tenantID != tenantID || required == KeyStateExclusive && owner.mode != KeyStateExclusive ||
			owner.mode != KeyStateShared && owner.mode != KeyStateExclusive {
			return "", ErrKeyStateOwnerUnavailable
		}
		want = owner.marker
	}
	var role string
	check := func(row pgx.Row) error {
		var marker string
		if err := row.Scan(&marker, &role); err != nil {
			return fmt.Errorf("%w: transaction marker unavailable: %v", ErrKeyStateOwnerUnavailable, err)
		}
		if want == "" || marker != want {
			return ErrKeyStateOwnerUnavailable
		}
		return nil
	}
	if err := s.withAliveKeyStateAdmission(ctx, tx, func() error {
		if queue == nil {
			return check(tx.QueryRow(ctx, proof))
		}
		batch := &pgx.Batch{}
		batch.Queue(proof)
		queue(batch)
		return runTxBatch(ctx, tx, batch, func(r pgx.BatchResults) error {
			if err := check(r.QueryRow()); err != nil {
				return err
			}
			return read(r)
		})
	}); err != nil {
		return "", err
	}
	return role, nil
}

// withAliveKeyStateAdmission runs query on tx and proves that the admission ctx
// carries is still alive, as AssertGlobalKeyStateAdmissionAlive does. They are two
// PostgreSQL sessions, so it asks both at once: the answers together say what one
// after the other did, that both held during this call. A lost admission is the
// error returned whatever query found.
func (s *Store) withAliveKeyStateAdmission(ctx context.Context, tx pgx.Tx, query func() error) error {
	grant, _ := ctx.Value(keyStateAdmissionContextKey{}).(*keyStateAdmissionGrant)
	if grant == nil || grant.session == nil || grant.session == tx.Conn() {
		if err := s.AssertGlobalKeyStateAdmissionAlive(ctx); err != nil {
			return err
		}
		return query()
	}
	alive := make(chan error, 1)
	go func() { alive <- s.AssertGlobalKeyStateAdmissionAlive(ctx) }()
	queryErr := query()
	if err := <-alive; err != nil {
		return err
	}
	return queryErr
}

func (s *Store) keyStateReplayContext(ctx context.Context, tx pgx.Tx) (context.Context, error) {
	marker := uuid.NewString()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.key_state_replay_owner', $1, true)`, marker); err != nil {
		return nil, fmt.Errorf("%w: set rebuild transaction marker: %v", ErrKeyStateOwnerUnavailable, err)
	}
	return context.WithValue(ctx, keyStateReplayContextKey{}, &keyStateReplayGrant{store: s, tx: tx, marker: marker}), nil
}
