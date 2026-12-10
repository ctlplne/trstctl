// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"
)

// Free-form identity metadata can contain numbers beyond float64. The graph
// still has to report each string deployment reference in its original order.
func TestGraphIdentityKeepsResourceLinksAlongsideOpaqueMetadata(t *testing.T) {
	ctx := t.Context()
	st := newStore(t)
	seedTwoTenants(t, st)
	for _, tenant := range []string{tenantA, tenantB} {
		owner := uuid(tenant, 182)
		id := uuid(tenant, 183)
		if err := st.UpsertOwner(ctx, store.Owner{TenantID: tenant, ID: owner, Kind: store.OwnerService, Name: "platform"}); err != nil {
			t.Fatal(err)
		}
		attrs := []byte(`{
            "deployment_target": " web ", "target": "web", "resource": "api",
            "location": "site", "provenance": "agent",
            "deployment_targets": ["db", true, "web"], "resources": ["app", 1e400],
            "locations": [" rack "], "reachable_resources": ["audit"],
            "inventory_counter": 1e500, "extra": {"location": "unrelated"}
        }`)
		if tenant == tenantB {
			attrs = []byte(`{"deployment_target":"neighbor"}`)
		}
		if err := st.UpsertIdentity(ctx, store.Identity{TenantID: tenant, ID: id, OwnerID: owner, Kind: store.KindX509Certificate, Name: "ingress", Status: "requested", Attributes: attrs}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertIdentity(ctx, store.Identity{TenantID: tenant, ID: uuid(tenant, 184), OwnerID: owner, Kind: store.KindX509Certificate, Name: "unassigned", Status: "requested"}); err != nil {
			t.Fatal(err)
		}
	}
	g, err := graph.BuildWith(ctx, st, tenantA, graph.BuildOptions{OmitAccess: true})
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	for _, e := range g.Edges() {
		if e.From == "id:"+uuid(tenantA, 184) && e.Type == graph.EdgeDeployedTo {
			t.Fatalf("unassigned identity inherited deployment target %s", e.To)
		}
		if e.From == "id:"+uuid(tenantA, 183) && e.Type == graph.EdgeDeployedTo {
			targets = append(targets, e.To)
		}
	}
	want := []string{"res:web", "res:api", "res:site", "res:agent", "res:db", "res:app", "res:rack", "res:audit"}
	if !slices.Equal(targets, want) {
		t.Fatalf("deployment targets in graph order = %v, want %v", targets, want)
	}
	for _, name := range []string{"neighbor", "unrelated"} {
		if _, ok := g.Node("res:" + name); ok {
			t.Errorf("unexpected resource %s", name)
		}
	}
}
