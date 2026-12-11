// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"trstctl.com/trstctl/internal/config"
)

func TestTailFromReopensSharedConsumerAtDurableCheckpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	log, err := openRewriteLog(t, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const tenantID = "11111111-1111-1111-1111-111111111111"
	var checkpoint atomic.Uint64
	seen := make(chan Event, 2)
	done := make(chan error, 1)
	go func() {
		done <- log.TailFrom(ctx, func(context.Context) (uint64, error) {
			return checkpoint.Load(), nil
		}, func(event Event) error {
			checkpoint.Store(event.Sequence)
			seen <- event
			return nil
		})
	}()

	first, err := log.Append(ctx, Event{ID: "tail-first", Type: "owner.updated", TenantID: tenantID})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-seen:
		if got.ID != first.ID {
			t.Fatalf("first applied event = %q, want %q", got.ID, first.ID)
		}
	case err := <-done:
		t.Fatalf("tail stopped before first event: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	name, stream, err := log.resolveActiveStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for {
		consumer, err := stream.Consumer(ctx, tailConsumerName)
		if err == nil {
			info, err := consumer.Info(ctx)
			if err == nil && info.AckFloor.Stream >= first.Sequence {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("first event was not acknowledged before consumer replacement")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := log.js.DeleteConsumer(ctx, name, tailConsumerName); err != nil {
		t.Fatal(err)
	}
	second, err := log.Append(ctx, Event{ID: "tail-second", Type: "owner.updated", TenantID: tenantID})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-seen:
		if got.ID != second.ID || got.Sequence != first.Sequence+1 {
			t.Fatalf("continued tail = %q seq %d, want %q seq %d", got.ID, got.Sequence, second.ID, first.Sequence+1)
		}
	case err := <-done:
		t.Fatalf("tail stopped before second event: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("tail shutdown: %v", err)
	}
}

// A committed projection can survive a crash before its JetStream ACK.
func TestTailFromAcknowledgesAlreadyAppliedPrefixAfterRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	log, err := openRewriteLog(t, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	_, stream, err := log.resolveActiveStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.CreateConsumer(ctx, jetstream.ConsumerConfig{
		Durable: tailConsumerName, FilterSubject: subjectFilter, AckPolicy: jetstream.AckExplicitPolicy,
		DeliverPolicy: jetstream.DeliverByStartSequencePolicy, OptStartSeq: 1, MaxAckPending: 1,
	}); err != nil {
		t.Fatal(err)
	}
	const tenant = "11111111-1111-1111-1111-111111111111"
	first, err := log.Append(ctx, Event{ID: "projected", Type: "owner.updated", TenantID: tenant})
	if err != nil {
		t.Fatal(err)
	}
	second, err := log.Append(ctx, Event{ID: "next", Type: "owner.updated", TenantID: tenant})
	if err != nil {
		t.Fatal(err)
	}
	var got Event
	err = log.TailFrom(ctx, func(context.Context) (uint64, error) { return first.Sequence, nil }, func(event Event) error {
		got = event
		cancel()
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got.ID != second.ID || got.Sequence != second.Sequence {
		t.Fatalf("first callback after durable checkpoint %d = %q seq %d, want %q seq %d", first.Sequence, got.ID, got.Sequence, second.ID, second.Sequence)
	}
}

func TestTailConsumerRetryOnlyForMissingResponderOrConsumer(t *testing.T) {
	for _, err := range []error{nats.ErrNoResponders, jetstream.ErrConsumerDeleted, jetstream.ErrConsumerNotFound} {
		if !isRecoverableTailConsumerError(err) {
			t.Fatalf("consumer error %v was not retryable", err)
		}
	}
	if isRecoverableTailConsumerError(errors.New("invalid event envelope")) {
		t.Fatal("event validation error was retryable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitTailResponderRetry(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled retry = %v, want cancellation", err)
	}
}
