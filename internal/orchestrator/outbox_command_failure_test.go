// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
)

// Twenty orders that fail on their own account share a CA's lane with one
// healthy order. None of them opens the lane's circuit, the urgent order goes
// first, and a later renewal goes ahead of the retries. A fault of the CA itself
// still opens the circuit.
func TestOutboxCommandFailuresDoNotHoldBackALane(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Add(time.Hour).Truncate(time.Millisecond)
	ob := orchestrator.NewOutbox(s,
		orchestrator.WithNow(func() time.Time { return now }),
		orchestrator.WithBackoff(func(int) time.Duration { return time.Second }),
		orchestrator.WithRetryJitter(func(d time.Duration) time.Duration { return d }),
		orchestrator.WithCircuitBreaker(3, time.Minute),
	)
	entry := func(key string, deadline time.Time) orchestrator.Entry {
		return orchestrator.Entry{TenantID: tenantA, Destination: "external-ca.issue", IdempotencyKey: key, Payload: []byte(`{}`),
			EffectLane: "external-ca.issue:authority:one", NotBefore: orchestrator.UrgentAt(deadline)}
	}
	for i := range 20 {
		enqueue(t, s, ob, entry("bad-"+strconv.Itoa(i), time.Time{}))
	}
	enqueue(t, s, ob, entry("urgent", now.Add(time.Minute)))
	var order []string
	handler := orchestrator.HandlerFunc(func(_ context.Context, m orchestrator.Message) error {
		order = append(order, m.IdempotencyKey)
		if strings.HasPrefix(m.IdempotencyKey, "bad-") {
			return orchestrator.CommandFailure(errors.New("this name is refused"), true)
		}
		return nil
	})
	if n, err := ob.Dispatch(ctx, handler); err != nil || n != 21 {
		t.Fatalf("dispatched %d of 21, err %v", n, err)
	}
	if order[0] != "urgent" {
		t.Fatalf("the urgent order waited: %v", order)
	}
	for _, circuit := range ob.CircuitStates() {
		if circuit.State != orchestrator.CircuitClosed {
			t.Fatalf("a refused name opened a circuit: %+v", circuit)
		}
	}
	order = nil
	now = now.Add(2 * time.Second)
	enqueue(t, s, ob, entry("renewal", time.Time{}))
	if _, err := ob.Dispatch(ctx, handler); err != nil {
		t.Fatal(err)
	}
	if order[0] != "renewal" {
		t.Fatalf("retries of failed orders went before a new renewal: %v", order[:3])
	}

	down := orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error { return errors.New("connection refused") })
	now = now.Add(time.Minute)
	if _, err := ob.Dispatch(ctx, down); err != nil {
		t.Fatal(err)
	}
	open := false
	for _, circuit := range ob.CircuitStates() {
		open = open || circuit.State == orchestrator.CircuitOpen
	}
	if !open {
		t.Fatal("a CA that does not work never opened its circuit")
	}
}

// A refusal of one request ends that request after its one attempt, with its
// reason, and keeps no other request of the lane waiting.
func TestOutboxARefusedRequestEndsAtOnce(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Add(time.Hour).Truncate(time.Millisecond)
	ob := orchestrator.NewOutbox(s,
		orchestrator.WithNow(func() time.Time { return now }),
		orchestrator.WithCircuitBreaker(1, time.Minute),
	)
	for _, key := range []string{"refused-one", "good-one"} {
		enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: "agentid.issue-chain-bound", IdempotencyKey: key, Payload: []byte(`{}`)})
	}
	var seen []string
	handler := orchestrator.HandlerFunc(func(_ context.Context, m orchestrator.Message) error {
		seen = append(seen, m.IdempotencyKey)
		if m.IdempotencyKey == "refused-one" {
			return orchestrator.EndRefused(errors.New("refused"), "hop 2 asks for a tool that hop 1 does not hold")
		}
		return nil
	})
	if n, err := ob.Dispatch(ctx, handler); err != nil || n != 2 {
		t.Fatalf("dispatched %d of 2, err %v", n, err)
	}
	now = now.Add(time.Hour)
	if n, err := ob.Dispatch(ctx, handler); err != nil || n != 0 {
		t.Fatalf("a refused request was tried again: %d, %v (%v)", n, err, seen)
	}
	for _, circuit := range ob.CircuitStates() {
		if circuit.State != orchestrator.CircuitClosed {
			t.Fatalf("a refusal opened a circuit: %+v", circuit)
		}
	}
	var status, reason string
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status, refusal_reason FROM outbox
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND idempotency_key = 'refused-one'`).Scan(&status, &reason)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || !strings.Contains(reason, "hop 2") {
		t.Fatalf("refused request is %q with reason %q", status, reason)
	}
}
