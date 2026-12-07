// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"testing"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A retry of an issue transition under the same idempotency key resolves to the
// first attempt's event. The first attempt's event ID is minted with a single-use
// token (events.MintEventID), which lets that one append skip the retained-ID
// lookup; the retry draws a new ID, so it must be the transition's own
// idempotency record, not the ID, that finds the first attempt.
func TestIssueTransitionRetryResolvesToTheFirstAttemptsEvent(t *testing.T) {
	ctx := t.Context()
	st, log := newStore(t), openLog(t)
	mustRegisterTenant(t, st, tenantA)
	orch := orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	owner, err := orch.CreateOwner(ctx, tenantA, "workload", "retry owner", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := orch.CreateIdentity(ctx, tenantA, store.Identity{Kind: store.KindX509Certificate,
		Name: "retry.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	issuedEvents := func() []events.Event {
		t.Helper()
		var out []events.Event
		if err := log.Replay(ctx, 0, func(e events.Event) error {
			if e.Type == "identity.issued" && e.TenantID == tenantA {
				out = append(out, e)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const key = "retry-mint-issue"
	if err := orch.TransitionWithIdempotency(ctx, tenantA, identity.ID, orchestrator.StateIssued, "first", key); err != nil {
		t.Fatal(err)
	}
	first := issuedEvents()
	if len(first) != 1 {
		t.Fatalf("first attempt appended %d identity.issued events, want 1", len(first))
	}
	head, err := log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Same key, same request: whatever the retry returns, it appends nothing.
	_ = orch.TransitionWithIdempotency(ctx, tenantA, identity.ID, orchestrator.StateIssued, "first", key)
	after := issuedEvents()
	if len(after) != 1 || after[0].ID != first[0].ID || after[0].Sequence != first[0].Sequence {
		t.Fatalf("retry changed the issued events: %v -> %v", first, after)
	}
	if got, err := log.LastSequence(ctx); err != nil || got != head {
		t.Fatalf("retry appended events: head %d -> %d (%v)", head, got, err)
	}
}
