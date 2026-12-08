// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/store"
)

// The restore-rehearsal gate requires every delivery row delivered with no
// receiver-pending token. Read the same facts it reads.
func callBoundedRow(t *testing.T, s *store.Store, id int64) (status string, pending int) {
	t.Helper()
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT status, cardinality(receiver_pending_ids) FROM outbox WHERE tenant_id=$1 AND id=$2`, tenantA, id).Scan(&status, &pending)
	}); err != nil {
		t.Fatal(err)
	}
	return status, pending
}

func zeroBackoffBox(s *store.Store, extra ...orchestrator.Option) *orchestrator.Outbox {
	opts := append([]orchestrator.Option{orchestrator.WithBackoff(func(int) time.Duration { return 0 }),
		orchestrator.WithRetryJitter(func(time.Duration) time.Duration { return 0 })}, extra...)
	return orchestrator.NewOutbox(s, opts...)
}

func TestCallBoundedDestinationSettlesAmbiguousFirstAttempt(t *testing.T) {
	for _, tc := range []struct {
		name        string
		destination string
		bounded     bool
		wantPending int
	}{
		{"call-bounded", "bounded.probe", true, 0},
		{"remote-unchanged", "remote-unknown.probe", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			mustRegisterTenant(t, s, tenantA)
			ctx := t.Context()
			var opts []orchestrator.Option
			if tc.bounded {
				opts = append(opts, orchestrator.WithCallBoundedDestinations(tc.destination))
			}
			ob := zeroBackoffBox(s, opts...)
			id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: tc.destination, IdempotencyKey: "ambiguous-then-ok", Payload: []byte(`{}`)})
			scope := orchestrator.DestinationScope{IncludePrefixes: []string{tc.destination}}
			for i, outcome := range []error{errors.New("first attempt failed after side effects"), nil} {
				claimed, err := ob.DispatchOneScoped(ctx, orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return outcome }), scope)
				if err != nil || !claimed {
					t.Fatalf("attempt %d: claimed=%v err=%v", i+1, claimed, err)
				}
				if i == 0 {
					if _, pending := callBoundedRow(t, s, id); pending != tc.wantPending {
						t.Fatalf("after the ambiguous attempt pending=%d, want %d", pending, tc.wantPending)
					}
				}
			}
			status, pending := callBoundedRow(t, s, id)
			if status != "delivered" || pending != tc.wantPending {
				t.Fatalf("status=%s pending=%d, want delivered/%d", status, pending, tc.wantPending)
			}
			if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE outbox SET delivered_at=now()-interval '48 hours' WHERE tenant_id=$1 AND id=$2`, tenantA, id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			swept, err := outboxgc.New(s, time.Hour).Sweep(ctx)
			if err != nil || int(swept) != 1-tc.wantPending {
				t.Fatalf("retention swept=%d err=%v, want %d", swept, err, 1-tc.wantPending)
			}
			err = s.RequireTenantAgentWorkQuiescent(ctx, tenantA)
			if tc.wantPending == 0 && err != nil {
				t.Fatalf("settled row still blocks lifecycle: %v", err)
			}
			if tc.wantPending > 0 && !errors.Is(err, store.ErrTenantServiceBusy) {
				t.Fatalf("remote destination lost its uncertainty: %v", err)
			}
		})
	}
}

// A stalled first invocation keeps its own hold even after a second worker
// succeeds, and its late return neither re-adds a token nor changes the row.
func TestCallBoundedLateReturnKeepsHoldUntilItReturns(t *testing.T) {
	s := newStore(t)
	mustRegisterTenant(t, s, tenantA)
	ctx := t.Context()
	const dest = "bounded.late"
	scope := orchestrator.DestinationScope{IncludePrefixes: []string{dest}}
	a := zeroBackoffBox(s, orchestrator.WithCallBoundedDestinations(dest), orchestrator.WithWorkerID("worker-a"), orchestrator.WithLeaseTTL(time.Hour))
	b := zeroBackoffBox(s, orchestrator.WithCallBoundedDestinations(dest), orchestrator.WithWorkerID("worker-b"), orchestrator.WithLeaseTTL(time.Hour))
	id := enqueue(t, s, a, orchestrator.Entry{TenantID: tenantA, Destination: dest, IdempotencyKey: "late", Payload: []byte(`{}`)})

	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := a.DispatchOneScoped(ctx, orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error {
			close(started)
			<-release
			return errors.New("late failure")
		}), scope)
		done <- err
	}()
	<-started
	// Worker A is presumed dead: its lease lapses and worker B recovers the row.
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET lease_until=now()-interval '1 minute' WHERE tenant_id=$1 AND id=$2`, tenantA, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err := b.DispatchOneScoped(ctx, orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return nil }), scope)
	if err != nil || !claimed {
		t.Fatalf("worker B claimed=%v err=%v", claimed, err)
	}
	if status, pending := callBoundedRow(t, s, id); status != "delivered" || pending != 1 {
		t.Fatalf("a later success must not release the still-running first invocation: status=%s pending=%d", status, pending)
	}
	close(release)
	<-done // A's finalize reports a lost lease; that error is expected and not the subject
	if status, pending := callBoundedRow(t, s, id); status != "delivered" || pending != 0 {
		t.Fatalf("late return must release only its own hold and leave the row delivered: status=%s pending=%d", status, pending)
	}
}
