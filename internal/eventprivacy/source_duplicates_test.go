// SPDX-License-Identifier: BUSL-1.1

package eventprivacy_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
)

func TestSourceLifetimeHistoricalDuplicatesKeepFirstCanonicalOffboard(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "exact"
		if changed {
			name = "conflicting-payload"
		}
		t.Run(name, func(t *testing.T) {
			log, err := eventstest.OpenFixture(t.Context(), config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "events")}, events.WithDuplicateWindowForTesting(100*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = log.Close() })
			appendSource(t, log, "duplicate-registration", "tenant.registered", time.Now().UTC().Add(-time.Second), struct {
				Name string `json:"name"`
			}{"fixture"})
			first := appendSource(t, log, "duplicate-offboard", "tenant.offboarded", time.Now().UTC(), struct {
				RowsDeleted int `json:"rows_deleted"`
			}{0})
			repeat := first
			repeat.Sequence = 0
			if changed {
				repeat.Data, _ = json.Marshal(struct {
					RowsDeleted int `json:"rows_deleted"`
				}{1})
			}
			appendAfterBrokerDedup(t, log, repeat, first.Sequence)
			life, err := (eventprivacy.SourcePolicy{Log: log}).LatestLifetime(t.Context(), sourceTenant)
			if changed {
				if !errors.Is(err, eventprivacy.ErrSource) {
					t.Fatalf("conflicting historical duplicate accepted: %v", err)
				}
				return
			}
			if err != nil || life.Offboard == nil || life.Offboard.Sequence != first.Sequence || !life.Offboard.Time.Equal(first.Time) {
				t.Fatalf("exact duplicate lost its first canonical authority: %v", err)
			}
		})
	}
}

// JetStream expires its duplicate IDs on a background timer. Wait for its
// acknowledgement of a second stored event before checking source authority.
func appendAfterBrokerDedup(t *testing.T, log *events.Log, repeat events.Event, firstSequence uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		second, err := log.Append(ctx, repeat)
		if err != nil {
			t.Fatalf("publish historical duplicate after sequence %d: %v", firstSequence, err)
		}
		if second.Sequence != firstSequence {
			if second.Sequence != firstSequence+1 {
				t.Fatalf("historical duplicate at sequence %d, want %d", second.Sequence, firstSequence+1)
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("broker still acknowledged only sequence %d: %v", firstSequence, ctx.Err())
		case <-tick.C:
		}
	}
}
