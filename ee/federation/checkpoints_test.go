// SPDX-License-Identifier: LicenseRef-trstctl-EE

package federation

import (
	"context"
	"testing"
)

// C0428: a peer's held tenants are recorded on its cursor row. The first hold
// for a tenant wins, catch-up only moves a resume point forward, and a release
// removes that tenant alone.
func TestC0428FederationTenantHoldsAreRecordedPerPeer(t *testing.T) {
	st := NewCheckpoints(newIsolatedFederationTestStore(t, "c0428_holds"))
	ctx := context.Background()
	const peer, other = "c0428-holds-east", "c0428-holds-west"
	const tenantOne, tenantTwo = "aaaaaaaa-0428-4000-8000-000000000001", "aaaaaaaa-0428-4000-8000-000000000002"
	if err := st.HoldFederationTenant(ctx, peer, tenantOne, 7, "sealed_event"); err == nil {
		t.Fatal("a hold was recorded for a peer with no cursor")
	}
	for _, id := range []string{peer, other} {
		if err := st.EnsureFederationCheckpoint(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if holds, err := st.FederationTenantHolds(ctx, peer); err != nil || len(holds) != 0 {
		t.Fatalf("a new peer starts with holds: %+v %v", holds, err)
	}
	if err := st.HoldFederationTenant(ctx, peer, tenantOne, 7, "sealed_event"); err != nil {
		t.Fatal(err)
	}
	if err := st.HoldFederationTenant(ctx, peer, tenantOne, 9, "later"); err != nil {
		t.Fatal(err)
	}
	if err := st.HoldFederationTenant(ctx, peer, tenantTwo, 12, "sealed_event"); err != nil {
		t.Fatal(err)
	}
	holds, err := st.FederationTenantHolds(ctx, peer)
	if err != nil || len(holds) != 2 {
		t.Fatalf("holds = %+v %v, want two", holds, err)
	}
	if holds[0].TenantID != tenantOne || holds[0].ResumeSeq != 7 || holds[0].Cause != "sealed_event" || holds[0].HeldAt.IsZero() || holds[0].PeerID != peer {
		t.Fatalf("the first hold was replaced: %+v", holds[0])
	}
	if holds[1].TenantID != tenantTwo || holds[1].ResumeSeq != 12 {
		t.Fatalf("second hold = %+v", holds[1])
	}
	if other, err := st.FederationTenantHolds(ctx, other); err != nil || len(other) != 0 {
		t.Fatalf("a hold leaked to another peer: %+v %v", other, err)
	}
	for _, seq := range []uint64{10, 8} {
		if err := st.AdvanceFederationTenantHold(ctx, peer, tenantOne, seq); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ReleaseFederationTenantHold(ctx, peer, tenantTwo); err != nil {
		t.Fatal(err)
	}
	holds, err = st.FederationTenantHolds(ctx, peer)
	if err != nil || len(holds) != 1 || holds[0].TenantID != tenantOne || holds[0].ResumeSeq != 10 {
		t.Fatalf("after catch-up and release: %+v %v, want only the first tenant resuming at 10", holds, err)
	}
	// The cursor itself is untouched by holds.
	if seq, err := st.FederationCheckpoint(ctx, peer); err != nil || seq != 0 {
		t.Fatalf("peer cursor = %d %v", seq, err)
	}
}
