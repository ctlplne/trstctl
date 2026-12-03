// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
)

// N0257 and N0223: the lifecycle authorities keep a fixed-size digest of each
// retained envelope instead of the event, and the digest separates exactly the
// fields the retained-envelope comparison used.
func TestN0257LifecycleEnvelopeDigestIsFixedSizeAndSeparatesEnvelopes(t *testing.T) {
	base := events.Event{
		ID: "evt-1", Type: EventDynamicSecretLeasePending, TenantID: "tenant-a", Sequence: 7,
		Time: time.Date(2026, 11, 2, 14, 0, 0, 0, time.UTC), Data: []byte(`{"id":"lease-1"}`),
	}
	digest := lifecycleEnvelopeDigest(base)
	if len(digest) != 64 {
		t.Fatalf("digest length %d, want a fixed-size SHA-256 hex string", len(digest))
	}
	moved := base
	moved.Sequence = 99
	if lifecycleEnvelopeDigest(moved) != digest {
		t.Fatal("the digest must ignore the sequence, as the envelope comparison does")
	}
	big := base
	big.Data = make([]byte, 1<<20)
	if len(lifecycleEnvelopeDigest(big)) != 64 {
		t.Fatal("a large payload must not grow the retained digest")
	}
	for name, mutate := range map[string]func(*events.Event){
		"id":     func(e *events.Event) { e.ID = "evt-2" },
		"type":   func(e *events.Event) { e.Type = EventDynamicSecretLeaseIssued },
		"tenant": func(e *events.Event) { e.TenantID = "tenant-b" },
		"time":   func(e *events.Event) { e.Time = e.Time.Add(time.Nanosecond) },
		"data":   func(e *events.Event) { e.Data = []byte(`{"id":"lease-2"}`) },
	} {
		changed := base
		mutate(&changed)
		if lifecycleEnvelopeDigest(changed) == digest {
			t.Errorf("a changed %s kept the same digest", name)
		}
	}
}
