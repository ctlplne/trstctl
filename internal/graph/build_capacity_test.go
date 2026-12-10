// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

func TestListingAndTraversalInventoryRelationships(t *testing.T) {
	owner := "owner-one"
	inventory := store.GraphCredentialInventory{
		Owners:       []store.GraphOwner{{ID: owner, Name: "billing"}},
		Certificates: []store.GraphCertificate{{ID: "leaf", Subject: "billing.example", OwnerID: &owner}},
	}
	listing := makeExportBase(&inventory, newListingGraph).g
	traversal := makeExportBase(&inventory, newGraph).g
	if listing.in != nil {
		t.Fatal("listing allocated an incoming relationship index")
	}
	if !reflect.DeepEqual(listing.Nodes(), traversal.Nodes()) || !reflect.DeepEqual(listing.Edges(), traversal.Edges()) {
		t.Fatal("listing and traversal inventory differ")
	}
	from, to := workloadID(owner), credentialID("cert", "leaf")
	if neighbors := listing.Neighbors(from, EdgeOwns); len(neighbors) != 1 || neighbors[0].ID != to {
		t.Fatalf("listing owner has unexpected certificate neighbors: %v", neighbors)
	}
	if owners := traversal.IncomingNeighbors(to, EdgeOwns); len(owners) != 1 || owners[0].ID != from {
		t.Fatalf("reverse traversal has unexpected owners: %v", owners)
	}
}

func TestInventoryEdgeCapacityTracksReferencesInSparseImports(t *testing.T) {
	issuers := map[string]string{"built-in": "iss:one"}
	inventory := store.GraphCredentialInventory{
		Certificates: make([]store.GraphCertificate, 1024),
	}
	for i := range inventory.Certificates {
		inventory.Certificates[i].Issuer = "unconfigured external issuer"
	}
	if got := inventoryEdgeCapacity(&inventory, issuers); got != 0 {
		t.Fatalf("imported certificates with no graph references reserved %d edges", got)
	}
	owner, issuer := "owner-one", "issuer-one"
	inventory.Certificates[0] = store.GraphCertificate{OwnerID: &owner, Issuer: "built-in", DeploymentLocation: "web"}
	inventory.Identities = []store.GraphIdentity{{OwnerID: owner, IssuerID: &issuer, ResourceRefs: []string{"web", "worker"}}}
	inventory.Bindings = []store.GraphCertificateBinding{{CertificateID: "cert-one", IdentityID: "identity-one"}}
	if got := inventoryEdgeCapacity(&inventory, issuers); got != 8 {
		t.Fatalf("one linked certificate, identity and binding reserved %d edges, want 8", got)
	}
}
