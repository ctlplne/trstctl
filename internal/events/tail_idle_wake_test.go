// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/config"
)

// This wrapper only observes completed metadata reads from the real broker. It
// neither changes the head nor supplies a fabricated response to the idle loop.
type idleReadWitness struct {
	jetstream.JetStream
	first chan struct{}
	reads atomic.Int64
}

type idleReadWitnessKey struct{}

func (w *idleReadWitness) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	stream, err := w.JetStream.Stream(ctx, name)
	if ctx.Value(idleReadWitnessKey{}) == true {
		w.reads.Add(1)
		select {
		case w.first <- struct{}{}:
		default:
		}
	}
	return stream, err
}

// A quiet worker must notice a burst before its former quarter-second polling
// delay can accumulate more than the live gate's 25-event lag allowance. The
// admission-free idle path still reads the actual broker and stays bounded.
func TestIdleTailNoticesNewHeadPromptly(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	log, err := openFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	before, err := log.Append(ctx, Event{ID: "idle-head-before", Type: "test.idle-tail", TenantID: "tenant-idle", Data: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	witness := &idleReadWitness{JetStream: log.js, first: make(chan struct{}, 1)}
	log.js = witness
	done := make(chan struct{})
	go func() {
		log.awaitTailWork(context.WithValue(ctx, idleReadWitnessKey{}, true), before.Sequence)
		close(done)
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-witness.first:
	case <-ctx.Done():
		t.Fatal("idle worker never read the real broker head")
	}
	started := time.Now()
	appended, err := log.Append(ctx, Event{ID: "idle-head-after", Type: "test.idle-tail", TenantID: "tenant-idle", Data: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if appended.Sequence <= before.Sequence {
		t.Fatal("the real broker head did not advance")
	}
	select {
	case <-done:
		if elapsed := time.Since(started); elapsed > 150*time.Millisecond {
			t.Fatalf("new broker head remained unnoticed for %s", elapsed)
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("idle tail did not notice the newly appended event within 150ms")
	}
	if reads := witness.reads.Load(); reads > 12 {
		t.Fatalf("idle detection busy-polled the broker: %d reads", reads)
	}
}
