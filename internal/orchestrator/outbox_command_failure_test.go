// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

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
