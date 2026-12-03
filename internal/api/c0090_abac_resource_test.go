// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0090CallerAttributesCannotShadowRowDerivedABACKeys proves a caller
// supplied identity attribute named like a row-derived key never replaces the
// stored row's value in the ABAC deny-overlay resource.
func TestC0090CallerAttributesCannotShadowRowDerivedABACKeys(t *testing.T) {
	it := store.Identity{
		ID: "id-1", Name: "real-name", Status: "deployed", OwnerID: "owner-real",
		Attributes: []byte(`{"owner_id":"fake","identity.kind":"fake","identity":{"name":"fake","status":"fake","id":"fake"},"team":"blue"}`),
	}
	it.Kind = "x509_certificate"
	got := identityABACResource(it)
	want := map[string]string{
		"identity.id": "id-1", "identity.kind": "x509_certificate", "identity.name": "real-name",
		"identity.status": "deployed", "owner_id": "owner-real", "team": "blue",
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("resource[%q] = %q, want %q", k, got[k], v)
		}
	}
}
