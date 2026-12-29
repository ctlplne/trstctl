// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// sealingSource reads a real source log but reports the named tenant's events
// as sealed while locked, the way a log opened without that tenant's key does.
type sealingSource struct {
	log *events.Log
	mu  sync.Mutex
	// sealed is the tenants this reader cannot open.
	sealed map[string]bool
}

func (s *sealingSource) lock(tenantID string, locked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sealed[tenantID] = locked
}

func (s *sealingSource) ReplayPassingSealed(ctx context.Context, from, through uint64, fn func(events.Event) error, sealed func(events.SealedEvent) error) error {
	return s.log.ReplayPassingSealed(ctx, from, through, func(e events.Event) error {
		s.mu.Lock()
		locked := s.sealed[e.TenantID]
		s.mu.Unlock()
		if locked {
			return sealed(events.SealedEvent{Sequence: e.Sequence, TenantID: e.TenantID, ID: e.ID, Type: e.Type})
		}
		return fn(e)
	}, sealed)
}

func appendFederationTenantChange(t *testing.T, log *events.Log, eventType, tenantID, name string) events.Event {
	t.Helper()
	e, err := log.Append(context.Background(), events.Event{
		Type: eventType, TenantID: tenantID,
		Data: mustJSON(t, struct {
			Name string `json:"name"`
		}{Name: name}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// C0428: one source tenant whose events cannot be opened is held from its
// first unreadable event; the peer's other tenants keep importing, the hold
// survives a new worker, and once the events can be read the tenant catches
// up in order and the hold is released.
func TestC0428SealedTenantIsHeldAndOthersKeepImporting(t *testing.T) {
	t.Run("retained repeated registrations", func(t *testing.T) {
		targetStore := newIsolatedFederationTestStore(t, "fed_c0428_legacy")
		checkFederationTenantHold(t, targetStore, openHistoricalFederationLog(t), openHistoricalFederationLog(t), projections.EventTenantRegistered)
	})
	t.Run("protected registration and rename", func(t *testing.T) {
		targetStore := newIsolatedFederationTestStore(t, "fed_c0428_hold")
		sourceStore := newIsolatedFederationTestStore(t, "fed_c0428_src")
		checkFederationTenantHold(t, targetStore, openProtectedFederationLog(t, sourceStore), openProtectedFederationLog(t, targetStore), projections.EventTenantRenamed)
	})
}

func checkFederationTenantHold(t *testing.T, targetStore *store.Store, sourceLog, targetLog *events.Log, renameEvent string) {
	t.Helper()
	ctx := context.Background()
	source := &sealingSource{log: sourceLog, sealed: map[string]bool{federationTenantB: true}}

	first := appendFederationTenantChange(t, sourceLog, projections.EventTenantRegistered, federationTenantA, "Open Tenant")
	sealedFirst := appendFederationTenantChange(t, sourceLog, projections.EventTenantRegistered, federationTenantB, "Sealed Tenant")
	appendFederationTenantChange(t, sourceLog, renameEvent, federationTenantA, "Open Tenant Renamed")

	newWorker := func() *Worker {
		worker, err := New(ctx, targetLog, projections.New(targetStore, projections.WithCanonicalEventSource(targetLog)), NewCheckpoints(targetStore), Config{
			Enabled: true, ClusterID: "c0428-hold-target", RPO: time.Hour, HoldRetry: time.Nanosecond,
			Peers: []Peer{{ID: "c0428-hold-peer", source: source}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	worker := newWorker()
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatalf("a sealed tenant failed the pass: %v", err)
	}
	checkFederatedTenantRename(t, targetStore, federationTenantA, "Open Tenant", renameEvent)
	if _, err := targetStore.GetTenant(ctx, federationTenantB); err == nil {
		t.Fatal("the sealed tenant was imported")
	}
	if stalls := worker.Stalls(); len(stalls) != 0 {
		t.Fatalf("a held tenant stalled the peer: %+v", stalls)
	}
	holds := worker.HeldTenants()
	if len(holds) != 1 || holds[0].TenantID != federationTenantB || holds[0].ResumeSeq != sealedFirst.Sequence || holds[0].Cause != "sealed_event" || worker.HeldTenantCount() != 1 {
		t.Fatalf("holds = %+v, want the sealed tenant resuming at %d", holds, sealedFirst.Sequence)
	}
	head, err := sourceLog.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if at, err := NewCheckpoints(targetStore).FederationCheckpoint(ctx, "c0428-hold-peer"); err != nil || at != head || first.Sequence == 0 {
		t.Fatalf("peer cursor = %d %v, want the head %d", at, err, head)
	}

	// A later event of the held tenant arrives and the worker is replaced: the
	// hold is on disk, so the new worker must not apply it over the gap.
	renamed := appendFederationTenantChange(t, sourceLog, renameEvent, federationTenantB, "Sealed Tenant Renamed")
	worker = newWorker()
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := targetStore.GetTenant(ctx, federationTenantB); err == nil {
		t.Fatal("a later event of the held tenant was applied over the gap")
	}
	if holds := worker.HeldTenants(); len(holds) != 1 || holds[0].ResumeSeq != sealedFirst.Sequence {
		t.Fatalf("the hold did not survive a new worker: %+v", holds)
	}

	source.lock(federationTenantB, false)
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	checkFederatedTenantRename(t, targetStore, federationTenantB, "Sealed Tenant", renameEvent)
	if holds := worker.HeldTenants(); len(holds) != 0 {
		t.Fatalf("the hold was not released: %+v", holds)
	}
	if at, err := NewCheckpoints(targetStore).FederationCheckpoint(ctx, "c0428-hold-peer"); err != nil || at != renamed.Sequence {
		t.Fatalf("peer cursor = %d %v, want %d", at, err, renamed.Sequence)
	}
}

// The old producer repeated registration, replacing the tenant row's name.
// Current renames change the operator-visible label and preserve that receipt.
func checkFederatedTenantRename(t *testing.T, st *store.Store, tenantID, original, eventType string) {
	t.Helper()
	displayName := original + " Renamed"
	registeredName := original
	if eventType == projections.EventTenantRegistered {
		registeredName = displayName
	}
	tenant, err := st.GetTenant(t.Context(), tenantID)
	if err != nil || tenant.Name != registeredName {
		t.Fatalf("imported registration = %+v, %v; want %q", tenant, err, registeredName)
	}
	checklist, err := st.TenantSetupChecklistFor(t.Context(), tenantID)
	if err != nil || checklist.OrganizationName != displayName || checklist.OrganizationNamed != (eventType == projections.EventTenantRenamed) {
		t.Fatalf("imported organization label = %q, named=%t, err=%v; want %q", checklist.OrganizationName, checklist.OrganizationNamed, err, displayName)
	}
}
