// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
)

// TestM0031TokenPrincipalCarriesMinterRoles proves role-keyed overlays see a
// member's tokens while the role names grant nothing.
func TestM0031TokenPrincipalCarriesMinterRoles(t *testing.T) {
	p := auth.APIToken{TenantID: "t1", Subject: "alice", Scopes: []string{"certs:read"}}.Principal()
	p = withMemberRoleNames(p, []string{"contractor", "api-token"})
	roles := principalRoles(p)
	if !slices.Contains(roles, "contractor") || !slices.Contains(roles, "api-token") {
		t.Fatalf("roles = %v", roles)
	}
	target := authz.Scope{TenantID: "t1"}
	if p.Can(authz.SecretsRead, target) || !p.Can(authz.CertsRead, target) {
		t.Fatal("role names changed the permissions")
	}
}
