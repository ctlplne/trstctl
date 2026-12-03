// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// C0555: disjoint profile and CA DNS constraints refuse issuance instead of
// emptying the allow-list.
func TestC0555DisjointProfileAndCADNSConstraintsRefused(t *testing.T) {
	h := &caHierarchyService{}
	ca := store.CAAuthority{ID: "ca-1", PermittedDNSNames: []string{"corp.example"}}
	if _, err := h.leafProfileForAuthority("t", ca, crypto.LeafProfile{PermittedDNSSuffixes: []string{"other.test"}}); err == nil {
		t.Fatal("disjoint suffixes were accepted")
	}
	got, err := h.leafProfileForAuthority("t", ca, crypto.LeafProfile{PermittedDNSSuffixes: []string{"a.corp.example"}})
	if err != nil || len(got.PermittedDNSSuffixes) != 1 {
		t.Fatalf("overlapping suffixes: %v %v", got.PermittedDNSSuffixes, err)
	}
}
