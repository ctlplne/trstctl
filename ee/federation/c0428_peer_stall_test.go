// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"fmt"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// C0428: a peer that cannot be read does not starve the peer configured after
// it, and the stall is reported with the source position and its cause.
func TestC0428OneStalledPeerDoesNotStarveTheNext(t *testing.T) {
	ctx := context.Background()
	targetStore := newIsolatedFederationTestStore(t, "fed_c0428_dst")
	brokenSource := openProtectedFederationLog(t, newIsolatedFederationTestStore(t, "fed_c0428_unreadable"))
	goodSource := openProtectedFederationLog(t, newIsolatedFederationTestStore(t, "fed_c0428_healthy"))
	targetLog := openProtectedFederationLog(t, targetStore)
	if _, err := goodSource.Append(ctx, events.Event{
		Type: projections.EventTenantRegistered, TenantID: federationTenantA,
		Data: mustJSON(t, struct {
			Name string `json:"name"`
		}{Name: "Second Peer Tenant"}),
	}); err != nil {
		t.Fatal(err)
	}
	if err := brokenSource.Close(); err != nil {
		t.Fatal(err)
	}
	worker, err := New(ctx, targetLog, projections.New(targetStore, projections.WithCanonicalEventSource(targetLog)), NewCheckpoints(targetStore), Config{
		Enabled: true, ClusterID: "c0428-target", RPO: time.Hour,
		Peers: []Peer{{ID: "c0428-broken", SourceLog: brokenSource}, {ID: "c0428-good", SourceLog: goodSource}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(ctx); err == nil {
		t.Fatal("a pass with an unreadable peer reported success")
	}
	tenant, err := targetStore.GetTenant(ctx, federationTenantA)
	if err != nil || tenant.Name != "Second Peer Tenant" {
		t.Fatalf("the peer after the stalled one was not imported: %+v %v", tenant, err)
	}
	stalls := worker.Stalls()
	if len(stalls) != 1 || stalls[0].PeerID != "c0428-broken" || stalls[0].Sequence != 1 || stalls[0].Cause != "import" || stalls[0].RPOBreached {
		t.Fatalf("stalls = %+v, want only the broken peer at source sequence 1", stalls)
	}
}

// A sealed source event is named as the cause, the stall keeps its first-seen
// time across retries, and a later clean pass clears it.
func TestC0428SealedEventStallIsClassified(t *testing.T) {
	w := &Worker{cfg: Config{RPO: time.Nanosecond, Peers: []Peer{{ID: "east"}}}}
	sealed := fmt.Errorf("replay: %w", events.ErrEventProtectionUnavailable)
	w.noteStall(Peer{ID: "east"}, 41, sealed)
	first := w.Stalls()
	if len(first) != 1 || first[0].Cause != "sealed_event" || first[0].Sequence != 42 {
		t.Fatalf("stall = %+v, want a sealed event at source sequence 42", first)
	}
	time.Sleep(2 * time.Millisecond)
	w.noteStall(Peer{ID: "east"}, 41, sealed)
	again := w.Stalls()
	if !again[0].Since.Equal(first[0].Since) || !again[0].RPOBreached {
		t.Fatalf("retry reset the stall or missed the objective: %+v", again[0])
	}
	w.clearStall("east")
	if got := w.Stalls(); len(got) != 0 {
		t.Fatalf("a clean pass left a stall: %+v", got)
	}
}
