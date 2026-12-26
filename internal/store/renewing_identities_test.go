// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// A sweep that looks at a bounded number of renewals must reach the later ones too.
func TestRenewingIdentitiesGoesOnAfterTheLastOneSeen(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	var want []store.UnfinishedRenewal
	for _, tenant := range []string{tenantA, tenantB} {
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenant, Kind: store.OwnerTeam, Name: "sweep owner"})
		if err != nil {
			t.Fatal(err)
		}
		for id, status := range map[string]string{
			"11111111-1111-4111-8111-111111111111": "renewing",
			"22222222-2222-4222-8222-222222222222": "deployed",
			"33333333-3333-4333-8333-333333333333": "renewing",
		} {
			if err := s.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenant, OwnerID: owner.ID,
				Kind: store.KindX509Certificate, Name: id[:8] + ".example.test", Status: status}); err != nil {
				t.Fatal(err)
			}
		}
		want = append(want, store.UnfinishedRenewal{TenantID: tenant, IdentityID: "11111111-1111-4111-8111-111111111111"},
			store.UnfinishedRenewal{TenantID: tenant, IdentityID: "33333333-3333-4333-8333-333333333333"})
	}
	var got []store.UnfinishedRenewal
	var after store.UnfinishedRenewal
	for {
		page, err := s.RenewingIdentities(ctx, after, 3)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, page...)
		if len(page) < 3 {
			break
		}
		after = page[len(page)-1]
	}
	if !slices.Equal(got, want) {
		t.Fatalf("renewals seen: %v, want %v", got, want)
	}
}
