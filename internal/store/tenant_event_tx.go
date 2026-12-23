// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

var ErrTenantEventTxUnavailable = errors.New("store: tenant event transaction is unavailable")

type tenantEventTxContextKey struct{}

type tenantEventTxScope struct {
	mu         sync.Mutex
	store      *Store
	tenantID   string
	tx         pgx.Tx
	failed     error
	unresolved map[*events.IngressAppend]error
	active     bool
	savepoint  stageSavepoint
	staged     stagedProjections
}

// stagedProjections remembers which events this transaction has staged, by event ID.
// An attempt's receipt counts once the attempt has succeeded.
type stagedProjections struct {
	mu      sync.Mutex
	attempt *stagedProjection
	events  map[string]stagedProjection
}

type stagedProjection struct {
	eventID  string
	sequence uint64
	digest   []byte
}

// noteStagedProjection remembers the receipt the current append attempt just wrote.
func noteStagedProjection(ctx context.Context, tx pgx.Tx, staged stagedProjection) {
	if scope, _ := ctx.Value(tenantEventTxContextKey{}).(*tenantEventTxScope); scope != nil && scope.tx == tx {
		scope.staged.mu.Lock()
		scope.staged.attempt = &staged
		scope.staged.mu.Unlock()
	}
}

// settleAttempt keeps or forgets the attempt's receipt with the rows it stands for.
func (s *stagedProjections) settleAttempt(succeeded bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if succeeded && s.attempt != nil {
		if s.events == nil {
			s.events = make(map[string]stagedProjection)
		}
		s.events[s.attempt.eventID] = *s.attempt
	}
	s.attempt = nil
}

// StagedProjectionInTx returns the digest of the projection that an append in this
// very transaction staged for the event, or nil. The staging took every lock and made
// every check a projector makes before it applies the event (AdmitProjectionTx), and
// the transaction still holds those locks.
func (s *Store) StagedProjectionInTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, sequence uint64) []byte {
	scope, _ := ctx.Value(tenantEventTxContextKey{}).(*tenantEventTxScope)
	if s == nil || scope == nil || scope.store != s || scope.tx != tx || scope.tenantID != tenantID {
		return nil
	}
	scope.staged.mu.Lock()
	defer scope.staged.mu.Unlock()
	staged, ok := scope.staged.events[eventID]
	if !ok || staged.sequence != sequence {
		return nil
	}
	return bytes.Clone(staged.digest)
}

// stageSavepoint is where the transaction stands with the savepoint of a staged
// append. The attempt's first round trip on the transaction sets it
// (queueStageSavepoint), and it stays open after a success: the next attempt, or the
// transaction's own end, releases it.
type stageSavepoint struct {
	pending atomic.Bool // an attempt has begun and must set the savepoint first
	open    bool        // set by an earlier attempt and not released
}

const (
	setStageSavepointSQL     = `SAVEPOINT trstctl_stage`
	releaseStageSavepointSQL = `RELEASE SAVEPOINT trstctl_stage`
	undoStageSavepointSQL    = `ROLLBACK TO SAVEPOINT trstctl_stage`
)

// queueStageSavepoint puts the savepoint of the append attempt that ctx belongs to at
// the head of batch, when tx is its transaction and no round trip has set it yet. The
// returned function reads those results; both do nothing for any other caller.
func queueStageSavepoint(ctx context.Context, tx pgx.Tx, batch *pgx.Batch) func(pgx.BatchResults) error {
	scope, _ := ctx.Value(tenantEventTxContextKey{}).(*tenantEventTxScope)
	if scope == nil || scope.tx != tx || !scope.savepoint.pending.CompareAndSwap(true, false) {
		return func(pgx.BatchResults) error { return nil }
	}
	statements := []string{setStageSavepointSQL}
	if scope.savepoint.open {
		statements = []string{releaseStageSavepointSQL, setStageSavepointSQL}
	}
	for _, statement := range statements {
		batch.Queue(statement)
	}
	scope.savepoint.open = true
	return func(results pgx.BatchResults) error {
		for range statements {
			if _, err := results.Exec(); err != nil {
				return fmt.Errorf("store: set event stage savepoint: %w", err)
			}
		}
		return nil
	}
}

// WithTenantEvent gives an event producer a tenant transaction and an append
// context bound to that exact transaction. Key-state admission is acquired
// before the transaction opens and remains held through its commit.
func (s *Store) WithTenantEvent(ctx context.Context, tenantID string,
	fn func(context.Context, pgx.Tx) error,
) error {
	if fn == nil {
		return ErrTenantEventTxUnavailable
	}
	return s.WithGlobalKeyStateAdmission(ctx, KeyStateShared, func(admitted context.Context) error {
		return s.WithTenant(context.WithValue(admitted, eventProjectionTxContextKey{}, eventTxOfProducer), tenantID, func(tx pgx.Tx) (err error) {
			scope := &tenantEventTxScope{store: s, tenantID: tenantID, tx: tx, active: true}
			defer func() {
				scope.mu.Lock()
				defer scope.mu.Unlock()
				scope.active = false
				err = errors.Join(err, scope.failed)
				for _, pending := range scope.unresolved {
					err = errors.Join(err, pending)
				}
			}()
			return fn(context.WithValue(admitted, tenantEventTxContextKey{}, scope), tx)
		})
	})
}

// UseTenantEventTx borrows the active transaction only for this store and
// tenant. found distinguishes a direct producer from an expired or mismatched
// scoped context; the latter must fail closed before event publication.
func (s *Store) UseTenantEventTx(ctx context.Context, tenantID string,
	fn func(pgx.Tx) error,
) (found bool, err error) {
	return s.useTenantEventTx(ctx, tenantID, false, fn)
}

// StageTenantEventTx is UseTenantEventTx for a callback whose first use of the
// transaction is the key-state owner's check or binding, which then carries the
// attempt's savepoint in its own round trip (queueStageSavepoint).
func (s *Store) StageTenantEventTx(ctx context.Context, tenantID string,
	fn func(pgx.Tx) error,
) (found bool, err error) {
	return s.useTenantEventTx(ctx, tenantID, true, fn)
}

func (s *Store) useTenantEventTx(ctx context.Context, tenantID string, ownerFirst bool,
	fn func(pgx.Tx) error,
) (found bool, err error) {
	scope, ok := ctx.Value(tenantEventTxContextKey{}).(*tenantEventTxScope)
	if !ok {
		return false, nil
	}
	if scope == nil || fn == nil {
		return true, ErrTenantEventTxUnavailable
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if !scope.active || scope.store != s || scope.tenantID != tenantID || scope.tx == nil {
		scope.failed = errors.Join(scope.failed, ErrTenantEventTxUnavailable)
		return true, ErrTenantEventTxUnavailable
	}
	var callbackErr error
	call := events.RetryableIngressAppend(ctx)
	if call == nil {
		callbackErr = fn(scope.tx)
	} else {
		callbackErr = scope.stageAttempt(ctx, call, ownerFirst, fn)
		if events.IsOnlyAppendPositionChanged(callbackErr) {
			return true, callbackErr
		}
	}
	if callbackErr != nil {
		scope.failed = errors.Join(scope.failed, callbackErr)
	}
	return true, callbackErr
}

// stageAttempt runs with scope.mu held. The log may repeat admission after a
// competing writer wins the stream position. Discard the losing projection
// before it can leave a receipt for the wrong sequence. Keep the original tx
// handle for the key-state owner's identity check.
func (scope *tenantEventTxScope) stageAttempt(ctx context.Context, call *events.IngressAppend, ownerFirst bool, fn func(pgx.Tx) error) error {
	scope.savepoint.pending.Store(true)
	if !ownerFirst {
		batch := &pgx.Batch{}
		read := queueStageSavepoint(ctx, scope.tx, batch)
		if err := runTxBatch(ctx, scope.tx, batch, read); err != nil {
			return err
		}
	}
	if err := fn(scope.tx); err != nil {
		scope.staged.settleAttempt(false)
		if scope.savepoint.pending.CompareAndSwap(true, false) {
			// There is no savepoint to return to, so another attempt cannot
			// resolve this call.
			if events.IsOnlyAppendPositionChanged(err) {
				return errors.Join(ErrTenantEventTxUnavailable, err)
			}
			return err
		}
		if _, rollbackErr := scope.tx.Exec(ctx, undoStageSavepointSQL); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
		// Only a pure position conflict with a successful rollback may
		// be resolved by this same call. Other failures stay fatal.
		if events.IsOnlyAppendPositionChanged(err) {
			if scope.unresolved == nil {
				scope.unresolved = make(map[*events.IngressAppend]error)
			}
			scope.unresolved[call] = err
		}
		return err
	}
	scope.savepoint.pending.Store(false)
	scope.staged.settleAttempt(true)
	delete(scope.unresolved, call)
	return nil
}

// BindTenantEventTx lends a tenant transaction that is already open, because a
// barrier or fence helper opened it, to the event appends made with the returned
// context, exactly as WithTenantEvent does for a transaction it opens itself. A
// producer that holds locks in such a transaction must append with the returned
// context: the served log stages the event's projection in the producer's
// transaction, and staging it on a second session would wait on the locks this
// transaction holds. Call release before the transaction ends; a context used
// after release fails closed before any event is published.
func (s *Store) BindTenantEventTx(ctx context.Context, tenantID string, tx pgx.Tx) (bound context.Context, release func()) {
	scope := &tenantEventTxScope{store: s, tenantID: tenantID, tx: tx, active: tx != nil}
	return context.WithValue(ctx, tenantEventTxContextKey{}, scope), func() {
		scope.mu.Lock()
		scope.active = false
		scope.mu.Unlock()
	}
}
