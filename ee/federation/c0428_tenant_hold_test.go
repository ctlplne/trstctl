// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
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

func registerFederationTenant(t *testing.T, log *events.Log, tenantID, name string) events.Event {
	t.Helper()
	e, err := log.Append(context.Background(), events.Event{
		Type: projections.EventTenantRegistered, TenantID: tenantID,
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
	ctx := context.Background()
	targetStore := newIsolatedFederationTestStore(t, "fed_c0428_hold")
	sourceLog := openFederationTestLog(t)
	targetLog := openFederationTestLog(t)
	source := &sealingSource{log: sourceLog, sealed: map[string]bool{federationTenantB: true}}

	first := registerFederationTenant(t, sourceLog, federationTenantA, "Open Tenant")
	sealedFirst := registerFederationTenant(t, sourceLog, federationTenantB, "Sealed Tenant")
	registerFederationTenant(t, sourceLog, federationTenantA, "Open Tenant Renamed")

	newWorker := func() *Worker {
		worker, err := New(ctx, targetLog, projections.New(targetStore), targetStore, Config{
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
	if tenant, err := targetStore.GetTenant(ctx, federationTenantA); err != nil || tenant.Name != "Open Tenant Renamed" {
		t.Fatalf("the open tenant did not import past the sealed one: %+v %v", tenant, err)
	}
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
	if at, err := targetStore.FederationCheckpoint(ctx, "c0428-hold-peer"); err != nil || at != head || first.Sequence == 0 {
		t.Fatalf("peer cursor = %d %v, want the head %d", at, err, head)
	}

	// A later event of the held tenant arrives and the worker is replaced: the
	// hold is on disk, so the new worker must not apply it over the gap.
	renamed := registerFederationTenant(t, sourceLog, federationTenantB, "Sealed Tenant Renamed")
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
	tenant, err := targetStore.GetTenant(ctx, federationTenantB)
	if err != nil || tenant.Name != "Sealed Tenant Renamed" {
		t.Fatalf("the released tenant did not catch up in order: %+v %v", tenant, err)
	}
	if holds := worker.HeldTenants(); len(holds) != 0 {
		t.Fatalf("the hold was not released: %+v", holds)
	}
	if at, err := targetStore.FederationCheckpoint(ctx, "c0428-hold-peer"); err != nil || at != renamed.Sequence {
		t.Fatalf("peer cursor = %d %v, want %d", at, err, renamed.Sequence)
	}
}
