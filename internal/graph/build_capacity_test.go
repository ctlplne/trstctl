// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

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
