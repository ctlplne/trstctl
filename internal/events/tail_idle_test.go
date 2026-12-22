// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// A tail of a quiet log leaves its caller's datastore alone: it admits a fetch only now
// and then. The first event after the pause still arrives at once.
func TestAnIdleTailAdmitsFewFetches(t *testing.T) {
	log, err := openFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var admitted, applied atomic.Int64
	arrived := make(chan Event, 4)
	done := make(chan error, 1)
	go func() {
		done <- log.TailFromAdmitted(ctx, func(context.Context) (uint64, error) { return uint64(applied.Load()), nil },
			func(ctx context.Context, read func(context.Context) error) error {
				admitted.Add(1)
				return read(ctx)
			}, func(_ context.Context, event Event) error {
				applied.Store(int64(event.Sequence)) // #nosec G115 -- a fixture's few events (CWE-190)
				arrived <- event
				return nil
			})
	}()
	add := func(id string) {
		t.Helper()
		sent := time.Now()
		if _, err := log.Append(ctx, Event{ID: id, Type: "test.idle-tail", TenantID: "tenant-idle", Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		select {
		case event := <-arrived:
			if event.ID != id {
				t.Fatalf("the tail delivered %s, want %s", event.ID, id)
			}
			if wait := time.Since(sent); wait > 3*time.Second {
				t.Errorf("%s took %s to arrive", id, wait)
			}
		case err := <-done:
			t.Fatalf("the tail stopped: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s never arrived", id)
		}
	}
	add("before the pause")
	time.Sleep(600 * time.Millisecond) // the fetch that finds nothing
	before := admitted.Load()
	time.Sleep(2 * time.Second)
	if n := admitted.Load() - before; n > 1 {
		t.Errorf("a tail with nothing to do admitted %d fetches in two seconds", n)
	}
	add("after the pause")
	stop()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("the tail ended with %v", err)
	}
}
