// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
)

type countingExtension struct{ applied []uint64 }

func (c *countingExtension) Name() string                { return "counting" }
func (c *countingExtension) Reset(context.Context) error { c.applied = nil; return nil }
func (c *countingExtension) Apply(_ context.Context, e eventspec.Event) error {
	c.applied = append(c.applied, e.Sequence)
	return nil
}

// The live tail and a catch-up's reset-and-replay fold the same in-memory
// extension. The tail must wait for a rebuild in progress and must not fold an
// event the replay already folded (CI: "xrec drift: replay watermark regressed"
// failed a first issuance's CRL step).
func TestLiveTailWaitsForExtensionRebuildAndSkipsFoldedEvents(t *testing.T) {
	ext := &countingExtension{}
	p := &Projector{eventProjections: []EventProjection{ext}}
	ctx := context.Background()

	p.extensionRebuildMu.Lock()
	done := make(chan error, 1)
	go func() { done <- p.applyEventProjectionsTx(ctx, nil, events.Event{Type: "x.test", Sequence: 7}) }()
	select {
	case <-done:
		t.Fatal("the tail folded an event while a rebuild held the extensions")
	case <-time.After(100 * time.Millisecond):
	}
	p.extensionsFoldedThrough.Store(7) // the replay folded through 7
	p.extensionRebuildMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(ext.applied) != 0 {
		t.Fatalf("the tail re-folded an event the replay held: %v", ext.applied)
	}
	if err := p.applyEventProjectionsTx(ctx, nil, events.Event{Type: "x.test", Sequence: 8}); err != nil {
		t.Fatal(err)
	}
	if len(ext.applied) != 1 || ext.applied[0] != 8 {
		t.Fatalf("applied = %v, want [8]", ext.applied)
	}
}
