// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0288RedefiningHeldRoleNeedsRoleAssignAuthority proves changing the
// permissions of a role members hold needs access:role.assign, as assigning it
// does.
func TestC0288RedefiningHeldRoleNeedsRoleAssignAuthority(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	api := New(nil, nil, nil)
	withRole := func(perms ...authz.Permission) context.Context {
		role := authz.Role{Name: "editor", Permissions: perms}
		p := authz.Principal{TenantID: tenant, Subject: "role-writer", Grants: []authz.Grant{{Role: role, Scope: authz.Scope{TenantID: tenant}}}}
		return context.WithValue(context.Background(), principalCtxKey, p)
	}
	err := api.authorizeHeldRoleRedefinition(withRole(authz.AccessWrite), tenant, "auditor")
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("access:write only = %v, want 403", err)
	}
	if err := api.authorizeHeldRoleRedefinition(withRole(authz.AccessWrite, authz.AccessRoleAssign), tenant, "auditor"); err != nil {
		t.Fatalf("with access:role.assign = %v, want nil", err)
	}
	if !sameStringSet([]string{"a", "b"}, []string{"b", "a"}) || sameStringSet([]string{"a"}, []string{"a", "b"}) {
		t.Fatal("sameStringSet is wrong")
	}
}
