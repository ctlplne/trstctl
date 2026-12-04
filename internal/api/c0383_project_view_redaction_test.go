// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0383ProjectViewRedactsCrossDomainFields proves a secrets:read caller does
// not get the owner name, owner inventory or member list of a project.
func TestC0383ProjectViewRedactsCrossDomainFields(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	scope := authz.Scope{TenantID: tenant}
	principal := func(perms ...authz.Permission) authz.Principal {
		return authz.Principal{TenantID: tenant, Subject: "reader", Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: scope}}}
	}
	view := func() secretProjectResponse {
		return secretProjectResponse{Slug: "shop", Owner: "Payments team", OwnerResources: &secretProjectOwnerResources{Certificates: 3},
			Members: []secretProjectMemberResponse{{Subject: "alice"}}}
	}
	v := view()
	redactSecretProjectView(&v, principal(authz.SecretsRead), scope)
	if v.Owner != secretOwnerUnknown || v.OwnerResources != nil || v.Members != nil {
		t.Fatalf("secrets:read view not redacted: %+v", v)
	}
	v = view()
	redactSecretProjectView(&v, principal(authz.SecretsRead, authz.OwnersRead, authz.CertsRead, authz.IdentitiesRead, authz.AccessRead), scope)
	if v.Owner != "Payments team" || v.OwnerResources == nil || len(v.Members) != 1 {
		t.Fatalf("fully entitled view was redacted: %+v", v)
	}
	v = view()
	v.Members = append(v.Members, secretProjectMemberResponse{Subject: "reader"})
	redactSecretProjectView(&v, principal(authz.SecretsRead), scope)
	if len(v.Members) != 2 {
		t.Fatalf("a member lost the member list: %+v", v.Members)
	}
}
