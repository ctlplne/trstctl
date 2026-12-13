// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"sync"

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
		return s.WithTenant(admitted, tenantID, func(tx pgx.Tx) (err error) {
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
		callbackErr = scope.stageAttempt(ctx, call, fn)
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
// handle for the key-state owner's identity check. pgx uses a savepoint on
// that same transaction for Begin, Rollback and Commit below.
func (scope *tenantEventTxScope) stageAttempt(ctx context.Context, call *events.IngressAppend, fn func(pgx.Tx) error) error {
	savepoint, err := scope.tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := fn(scope.tx); err != nil {
		if rollbackErr := savepoint.Rollback(ctx); rollbackErr != nil {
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
	if err := savepoint.Commit(ctx); err != nil {
		return err
	}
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
