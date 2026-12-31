// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// The ordered consumer may reuse the surrounding shared grant, never
// prefetch or acknowledge a later message behind a failing callback.
func TestSharedTailAdmissionPreservesSingleDeliveryAndFailure(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
			defer stop()
			log, err := openFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = log.Close() })
			var sent []uint64
			for i := range 4 {
				event, err := log.Append(ctx, Event{ID: fmt.Sprintf("batch-test-%d", i), Type: "test.batch", TenantID: "one", Data: []byte("{}")})
				if err != nil {
					t.Fatal(err)
				}
				sent = append(sent, event.Sequence)
			}
			_, stream, err := log.resolveActiveStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var committed uint64
			var grants []int
			grant := 0
			var firstGrant time.Time
			var firstElapsed time.Duration
			stopAtSecond := errors.New("second projection did not commit")
			inspect := func(n int, event Event) error {
				if n >= len(sent) || sent[n] != event.Sequence {
					return fmt.Errorf("wrong delivery %d at %d", event.Sequence, n)
				}
				consumer, err := stream.Consumer(ctx, tailConsumerName)
				if err != nil {
					return err
				}
				info, err := consumer.Info(ctx)
				if err != nil {
					return err
				}
				if info.Config.MaxAckPending != 1 || info.NumAckPending != 1 || info.AckFloor.Stream != committed || info.Delivered.Stream != event.Sequence {
					return fmt.Errorf("unconfirmed predecessor or prefetched successor at sequence %d: %+v", event.Sequence, info)
				}
				return nil
			}
			run := func(f func(context.Context, Event) error) error {
				return log.TailFromAdmitted(ctx, func(context.Context) (uint64, error) { return committed, nil },
					func(ctx context.Context, read func(context.Context) error) error {
						grant++
						if grant == 1 {
							firstGrant = time.Now()
						}
						if shared {
							ctx = WithSharedTailBatch(ctx, true)
						}
						err := read(ctx)
						if grant == 1 {
							firstElapsed = time.Since(firstGrant)
						}
						return err
					}, f)
			}
			err = run(func(_ context.Context, event Event) error {
				if err := inspect(len(grants), event); err != nil {
					return err
				}
				grants = append(grants, grant)
				if len(grants) == 2 {
					return stopAtSecond
				}
				committed = event.Sequence
				return nil
			})
			if !errors.Is(err, stopAtSecond) || len(grants) != 2 || committed != sent[0] {
				t.Fatalf("error=%v grants=%v checkpoint=%d", err, grants, committed)
			}
			// A slow transport may consume the whole reuse allowance on the
			// first delivery. Only a measured expiration permits that rollover.
			if shared && firstElapsed >= 99*time.Millisecond && grants[0] != grants[1] {
				t.Logf("first admission took %s and yielded before the next delivery", firstElapsed)
			} else if shared != (grants[0] == grants[1]) {
				t.Fatalf("unexpected admission count, shared=%t grants=%v", shared, grants)
			}
			n := 1
			err = run(func(_ context.Context, event Event) error {
				if err := inspect(n, event); err != nil {
					return err
				}
				n++
				committed = event.Sequence
				if n == len(sent) {
					stop()
				}
				return nil
			})
			if !errors.Is(err, context.Canceled) || n != len(sent) || committed != sent[len(sent)-1] {
				t.Fatalf("restart error=%v n=%d checkpoint=%d", err, n, committed)
			}
			consumer, err := stream.Consumer(t.Context(), tailConsumerName)
			if err != nil {
				t.Fatal(err)
			}
			info, err := consumer.Info(t.Context())
			if err != nil || info.AckFloor.Stream != committed || info.NumAckPending != 0 {
				t.Fatalf("cancel left terminal delivery unconfirmed: %+v %v", info, err)
			}
		})
	}
}

func TestSharedTailAdmissionYieldsBetweenBacklogSlices(t *testing.T) {
	start := time.Unix(1, 0)
	window := newTailWindow(true)
	for i := range 8 {
		wait := window.next(start.Add(time.Duration(i) * time.Millisecond))
		if wait <= 0 || i > 0 && wait > time.Duration(100-i)*time.Millisecond {
			t.Fatalf("bad wait for delivery %d: %s", i, wait)
		}
	}
	if window.next(start.Add(9*time.Millisecond)) != 0 {
		t.Fatal("admission held past delivery limit")
	}
	window = newTailWindow(true)
	if window.next(start) != 250*time.Millisecond || window.next(start.Add(101*time.Millisecond)) != 0 {
		t.Fatal("slow first delivery extended the grant")
	}
	window = newTailWindow(false)
	if window.next(start) != 250*time.Millisecond || window.next(start) != 0 {
		t.Fatal("exclusive admission fetched more than once")
	}
}
