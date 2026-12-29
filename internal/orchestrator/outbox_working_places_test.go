// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
)

// Few orders work at one moment, for all organizations together. One
// organization holds at most half of those places, and an order that waits for a
// place spends no attempt however long it waits.
func TestWaitingForAPlaceSpendsNoAttemptAndOneTenantCannotHoldThemAll(t *testing.T) {
	const order = "external-ca.issue"
	const tenantC = "33333333-3333-3333-3333-333333333333"
	s := newStore(t)
	// The limits of the product (8 for one CA, 16 for one organization, 4 at work) with a lease of
	// 200 ms where the product has 30 s.
	ob := orchestrator.NewOutbox(s, orchestrator.WithLeaseTTL(200*time.Millisecond),
		orchestrator.WithDestinationDeliveryTimeout(order, time.Minute),
		orchestrator.WithWaitingDestination(order, 8, 16, 4))
	answer := make(chan struct{})
	answerAll := sync.OnceFunc(func() { close(answer) })
	var mu sync.Mutex
	working := map[string]int{}
	var asked atomic.Int32
	handler := orchestrator.HandlerFunc(func(_ context.Context, m orchestrator.Message) error {
		if m.TenantID == tenantB {
			asked.Add(1)
			return errors.New("the CA is briefly not available")
		}
		mu.Lock()
		working[m.TenantID]++
		mu.Unlock()
		<-answer // a CA that takes its time
		return nil
	})
	atWork := func(tenant string) int {
		mu.Lock()
		defer mu.Unlock()
		return working[tenant]
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sweeps sync.WaitGroup
	pool := make(chan struct{}, 32)
	sweeper := make(chan struct{})
	go func() {
		defer close(sweeper)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			select {
			case pool <- struct{}{}:
				sweeps.Add(1)
				go func() {
					defer func() { <-pool; sweeps.Done() }()
					_, _ = ob.DispatchOneScoped(ctx, handler, orchestrator.DestinationScope{IncludeDestinations: []string{order}})
				}()
			default:
			}
		}
	}()
	defer answerAll() // a failed step must not leave deliveries waiting
	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("not in time: %s", what)
			}
		}
	}
	for i := range 4 {
		enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: order, IdempotencyKey: fmt.Sprint("a-", i), Payload: []byte(`{}`)})
	}
	until("two orders of the first organization at work", func() bool { return atWork(tenantA) == 2 })
	time.Sleep(time.Second)
	if n := atWork(tenantA); n != 2 {
		t.Fatalf("one organization works in %d of the 4 places", n)
	}
	for i := range 2 {
		enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantC, Destination: order, IdempotencyKey: fmt.Sprint("c-", i), Payload: []byte(`{}`)})
	}
	until("every place taken", func() bool { return atWork(tenantC) == 2 })
	id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantB, Destination: order, IdempotencyKey: "b", Payload: []byte(`{}`)})
	row := func() (status string, attempts int) {
		t.Helper()
		if err := s.SystemPool().QueryRow(t.Context(), `SELECT status, attempts FROM outbox WHERE id = $1`, id).Scan(&status, &attempts); err != nil {
			t.Fatal(err)
		}
		return status, attempts
	}
	time.Sleep(4 * time.Second) // ten minutes with the lease of the product
	_, spent := row()
	if spent > 1 || asked.Load() != 0 {
		t.Errorf("while it waited for a place: %d attempts spent, its CA asked %d times", spent, asked.Load())
	}
	answerAll()
	until("the end of the waiting order's first try", func() bool { status, _ := row(); return asked.Load() > 0 && status != "processing" })
	status, attempts := row()
	cancel()
	<-sweeper
	sweeps.Wait()
	if status == "failed" || attempts > 2 {
		t.Errorf("the order that waited is %s after %d attempts", status, attempts)
	}
}
