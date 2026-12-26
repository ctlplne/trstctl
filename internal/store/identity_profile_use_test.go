// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestIdentitiesByProfileCountsEveryOpenIdentityAndListsTheFirst(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	seedTwoTenants(t, s)
	const ownerID = "2f700000-0000-4000-8000-000000000001"
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenant, Kind: store.OwnerService, Name: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	add := func(tenant, id, name, status, attributes string) {
		t.Helper()
		if err := s.UpsertIdentity(ctx, store.Identity{ID: id, TenantID: tenant, OwnerID: ownerID, Name: name,
			Kind: store.KindX509Certificate, Status: status, Attributes: []byte(attributes)}); err != nil {
			t.Fatal(err)
		}
	}
	add(tenantA, "2f700000-0000-4000-8000-000000000011", "web-a", "deployed", `{"profile_name":"servers"}`)
	add(tenantA, "2f700000-0000-4000-8000-000000000012", "web-b", "issued", `{"profile":"servers"}`)
	add(tenantA, "2f700000-0000-4000-8000-000000000013", "web-c", "retired", `{"profile_name":"servers"}`)
	add(tenantA, "2f700000-0000-4000-8000-000000000014", "none", "deployed", `{}`)
	add(tenantB, "2f700000-0000-4000-8000-000000000015", "other", "deployed", `{"profile_name":"servers"}`)

	got, err := s.IdentitiesByProfile(ctx, tenantA, 1)
	if err != nil {
		t.Fatal(err)
	}
	group := got["servers"]
	if len(got) != 1 || group.Total != 2 || len(group.First) != 1 || group.First[0].Name != "web-a" {
		t.Fatalf("identities by rule = %+v; want 2 under servers and web-a listed", got)
	}
}
