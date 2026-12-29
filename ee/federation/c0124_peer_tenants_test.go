// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

const federationTenantB = "22222222-2222-2222-2222-222222222222"

// C0124: a peer with a tenant list supplies events only for those tenants. An
// event it serves for another tenant is passed over, the peer's own tenant
// after it is still imported, and the cursor ends past both.
func TestC0124PeerEventOutsideItsTenantListIsNotImported(t *testing.T) {
	ctx := context.Background()
	targetStore := newIsolatedFederationTestStore(t, "fed_c0124_dst")
	source := openProtectedFederationLog(t, newIsolatedFederationTestStore(t, "fed_c0124_src"))
	targetLog := openProtectedFederationLog(t, targetStore)
	register := func(tenantID, name string) {
		t.Helper()
		if _, err := source.Append(ctx, events.Event{
			Type: projections.EventTenantRegistered, TenantID: tenantID,
			Data: mustJSON(t, struct {
				Name string `json:"name"`
			}{Name: name}),
		}); err != nil {
			t.Fatal(err)
		}
	}
	register(federationTenantB, "Outside The Peer's List")
	register(federationTenantA, "Inside The Peer's List")
	worker, err := New(ctx, targetLog, projections.New(targetStore, projections.WithCanonicalEventSource(targetLog)), NewCheckpoints(targetStore), Config{
		Enabled: true, ClusterID: "c0124-target", RPO: time.Hour,
		Peers: []Peer{{ID: "c0124-peer", SourceLog: source, Tenants: []string{federationTenantA}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if tenant, err := targetStore.GetTenant(ctx, federationTenantA); err != nil || tenant.Name != "Inside The Peer's List" {
		t.Fatalf("the listed tenant was not imported: %+v %v", tenant, err)
	}
	if tenant, err := targetStore.GetTenant(ctx, federationTenantB); err == nil {
		t.Fatalf("a tenant outside the peer's list was imported: %+v", tenant)
	}
	if got := worker.RefusedEvents(); got != 1 {
		t.Fatalf("refused events = %d, want 1", got)
	}
	if at, err := NewCheckpoints(targetStore).FederationCheckpoint(ctx, "c0124-peer"); err != nil || at != 2 {
		t.Fatalf("checkpoint = %d %v, want 2 (past the refused event and the imported one)", at, err)
	}
	if stalls := worker.Stalls(); len(stalls) != 0 {
		t.Fatalf("a refused event stalled the peer: %+v", stalls)
	}
}
