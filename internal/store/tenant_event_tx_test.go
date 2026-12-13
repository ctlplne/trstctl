// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestTenantEventTransactionBorrowIsScopedToTenantAndCommit(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	if found, err := s.UseTenantEventTx(ctx, tenantA, func(pgx.Tx) error { return nil }); found || err != nil {
		t.Fatalf("direct producer has a transaction: found=%v, err=%v", found, err)
	}
	var retained context.Context
	err := s.WithTenantEvent(ctx, tenantA, func(eventCtx context.Context, tx pgx.Tx) error {
		retained = eventCtx
		found, borrowErr := s.UseTenantEventTx(eventCtx, tenantA, func(borrowed pgx.Tx) error {
			if borrowed != tx {
				return errors.New("tenant event borrow changed the transaction")
			}
			var tenant string
			if err := borrowed.QueryRow(eventCtx, `SELECT current_setting('trstctl.tenant_id')`).Scan(&tenant); err != nil {
				return err
			}
			if tenant != tenantA {
				return fmt.Errorf("tenant event borrow used %s, want %s", tenant, tenantA)
			}
			return nil
		})
		if !found || borrowErr != nil {
			return fmt.Errorf("borrow active tenant transaction: found=%v, err=%w", found, borrowErr)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	found, err := s.UseTenantEventTx(retained, tenantA, func(pgx.Tx) error {
		called = true
		return nil
	})
	if !found || !errors.Is(err, store.ErrTenantEventTxUnavailable) || called {
		t.Fatalf("borrow after commit: found=%v, err=%v, called=%v", found, err, called)
	}
	called = false
	err = s.WithTenantEvent(ctx, tenantA, func(eventCtx context.Context, _ pgx.Tx) error {
		found, borrowErr := s.UseTenantEventTx(eventCtx, tenantB, func(pgx.Tx) error {
			called = true
			return nil
		})
		if !found || !errors.Is(borrowErr, store.ErrTenantEventTxUnavailable) {
			return fmt.Errorf("cross-tenant borrow: found=%v, err=%v", found, borrowErr)
		}
		return nil
	})
	if !errors.Is(err, store.ErrTenantEventTxUnavailable) || called {
		t.Fatalf("cross-tenant borrow committed: err=%v, called=%v", err, called)
	}
}

func TestTenantEventAdmissionRemainsHeldThroughCommit(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	commandDone := make(chan error, 1)
	go func() {
		commandDone <- s.WithTenantEvent(ctx, tenantA, func(context.Context, pgx.Tx) error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-commandDone:
		t.Fatalf("tenant event admission: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	exclusiveDone := make(chan error, 1)
	go func() {
		exclusiveDone <- s.WithGlobalKeyStateAdmission(ctx, store.KeyStateExclusive,
			func(context.Context) error { return nil })
	}()
	select {
	case err := <-exclusiveDone:
		t.Fatalf("exclusive admission completed before tenant commit: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-commandDone; err != nil {
		t.Fatal(err)
	}
	if err := <-exclusiveDone; err != nil {
		t.Fatal(err)
	}
}

func TestTenantEventBorrowFailureRequiresRollback(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	stop := errors.New("tenant event apply failed")
	err := s.WithTenantEvent(t.Context(), tenantA, func(eventCtx context.Context, _ pgx.Tx) error {
		found, borrowErr := s.UseTenantEventTx(eventCtx, tenantA, func(pgx.Tx) error {
			return stop
		})
		if !found || !errors.Is(borrowErr, stop) {
			return fmt.Errorf("borrow failure: found=%v, err=%v", found, borrowErr)
		}
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatalf("tenant event transaction accepted an ignored apply failure: %v", err)
	}
}

// Use a real stale JetStream position after staging transaction-local work.
// The failed attempt must leave the producer's work intact, and its own
// staged changes must be gone when the next admission starts.
func TestTenantEventTransactionRetriesOnlyItsOwnLostPosition(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	var stale events.AppendStreamPosition
	var attempts int
	var alwaysStale bool
	log, err := events.Open(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()},
		events.WithRequiredAppendAdmission(),
		events.WithAppendAdmission(func(admitted context.Context, event events.Event,
			publish func(context.Context) (events.Event, error),
		) (events.Event, error) {
			head, err := events.IngressObserveAppendStream(admitted, tenantA)
			if err != nil {
				return events.Event{}, err
			}
			if event.Type == "fixture.advance" {
				stale = head
				return publish(admitted)
			}
			var published events.Event
			found, err := s.UseTenantEventTx(admitted, tenantA, func(tx pgx.Tx) error {
				attempts++
				var marker string
				if err := tx.QueryRow(admitted, `SELECT current_setting('trstctl.attempt_test')`).Scan(&marker); err != nil {
					return err
				}
				if marker != "producer" {
					return fmt.Errorf("previous staging survived at attempt %d: %s", attempts, marker)
				}
				if _, err := tx.Exec(admitted, `SELECT set_config('trstctl.attempt_test', 'staged', true)`); err != nil {
					return err
				}
				if alwaysStale || attempts == 1 {
					head = stale
				}
				var publishErr error
				published, publishErr = events.IngressAtStreamPosition(admitted, tenantA, head, publish)
				return publishErr
			})
			if !found {
				return events.Event{}, errors.New("missing producer transaction")
			}
			return published, err
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	if _, err := log.Append(ctx, events.Event{TenantID: tenantA, Type: "fixture.advance"}); err != nil {
		t.Fatal(err)
	}
	for _, abandon := range []bool{false, true} {
		attempts = 0
		alwaysStale = abandon
		e := events.Event{ID: events.NewID(), TenantID: tenantA, Type: "fixture.retry", Time: time.Now().UTC()}
		var won bool
		err := s.WithTenantEvent(ctx, tenantA, func(bound context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(bound, `SELECT set_config('trstctl.attempt_test', 'producer', true)`); err != nil {
				return err
			}
			if abandon {
				// Exhaust a whole call and deliberately ignore its error. Even
				// a successful second call with the same ID cannot repair it.
				if _, err := log.Append(bound, e); !errors.Is(err, events.ErrAppendPositionChanged) {
					return fmt.Errorf("expected position conflict, got %v", err)
				}
				alwaysStale = false
			}
			if _, err := log.Append(bound, e); err != nil {
				return err
			}
			var marker string
			if err := tx.QueryRow(bound, `SELECT current_setting('trstctl.attempt_test')`).Scan(&marker); err != nil {
				return err
			}
			won = marker == "staged"
			return nil
		})
		if !won || (!abandon && (err != nil || attempts != 2)) || (abandon && !errors.Is(err, events.ErrAppendPositionChanged)) {
			t.Fatalf("abandoned first append=%v, attempts=%d, staged=%v, transaction error=%v", abandon, attempts, won, err)
		}
	}
}
