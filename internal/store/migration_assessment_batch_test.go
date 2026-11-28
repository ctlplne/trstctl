// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestMigrationIdentityBatchReadsOnlySelectedTenantRows(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	ownerA, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "Assessment team A"})
	if err != nil {
		t.Fatal(err)
	}
	ownerB, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantB, Kind: store.OwnerTeam, Name: "Assessment team B"})
	if err != nil {
		t.Fatal(err)
	}
	const selected = "00000000-0000-4000-8000-000000000031"
	const unselected = "00000000-0000-4000-8000-000000000032"
	for _, identity := range []store.Identity{
		{ID: selected, TenantID: tenantA, OwnerID: ownerA.ID, Kind: store.KindX509Certificate, Name: "selected.example.test", Status: "issued"},
		{ID: unselected, TenantID: tenantA, OwnerID: ownerA.ID, Kind: store.KindX509Certificate, Name: "unselected.example.test", Status: "issued"},
		{ID: selected, TenantID: tenantB, OwnerID: ownerB.ID, Kind: store.KindX509Certificate, Name: "other-tenant.example.test", Status: "issued"},
	} {
		if err := s.UpsertIdentity(ctx, identity); err != nil {
			t.Fatal(err)
		}
	}
	identities, err := s.ListIdentitiesByIDs(ctx, tenantA, []string{selected, "00000000-0000-4000-8000-000000000099"})
	if err != nil || len(identities) != 1 || identities[0].ID != selected || identities[0].Name != "selected.example.test" {
		t.Fatalf("selected tenant identities = %+v, err=%v", identities, err)
	}
}
