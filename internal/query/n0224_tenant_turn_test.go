// SPDX-License-Identifier: BUSL-1.1

package query

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// N0224: the query pool is shared by every tenant. One tenant's queries take
// turns, so its burst cannot hold every worker: its second query waits on its
// own deadline, and another tenant is let through at once.
func TestN0224OneQueryPerTenantAtATime(t *testing.T) {
	e := &Engine{}
	releaseA, err := e.takeTurn(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}

	// The same tenant's next query waits and gives up at its deadline.
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.takeTurn(short, "tenant-a"); !errors.Is(err, ErrDeadline) {
		t.Fatalf("second query of the same tenant = %v, want ErrDeadline", err)
	}

	// Another tenant is not held up.
	fast, cancelFast := context.WithTimeout(context.Background(), time.Second)
	defer cancelFast()
	releaseB, err := e.takeTurn(fast, "tenant-b")
	if err != nil {
		t.Fatalf("another tenant was held up: %v", err)
	}
	releaseB()

	// When the first query ends, the tenant's next one runs.
	got := make(chan error, 1)
	go func() {
		release, err := e.takeTurn(fast, "tenant-a")
		if err == nil {
			release()
		}
		got <- err
	}()
	releaseA()
	if err := <-got; err != nil {
		t.Fatalf("the tenant's next query did not run after the first ended: %v", err)
	}

	// Never more than one at a time per tenant, and nothing is kept for a
	// tenant with no query in flight.
	var running, most int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := e.takeTurn(context.Background(), "tenant-c")
			if err != nil {
				t.Error(err)
				return
			}
			now := atomic.AddInt32(&running, 1)
			for {
				seen := atomic.LoadInt32(&most)
				if now <= seen || atomic.CompareAndSwapInt32(&most, seen, now) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			atomic.AddInt32(&running, -1)
			release()
		}()
	}
	wg.Wait()
	if most != 1 {
		t.Fatalf("%d queries of one tenant ran at once", most)
	}
	e.turnsMu.Lock()
	left := len(e.turns)
	e.turnsMu.Unlock()
	if left != 0 {
		t.Fatalf("%d tenant slots kept with no query in flight", left)
	}
}
