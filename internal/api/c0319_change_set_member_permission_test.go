// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0319ChangeSetMemberStepNeedsAccessWrite proves the member step demands
// access:write as well as access:role.assign, as the operator route does, so a
// principal holding changes:write and access:role.assign only is refused.
func TestC0319ChangeSetMemberStepNeedsAccessWrite(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	a := New(nil, nil, nil)
	steps := a.changeSteps(tenant, ChangeSet{Members: []BaselineMember{{Subject: "dev@example.test", Roles: []string{"viewer"}}}})
	var found bool
	for _, st := range steps {
		if st.perm != authz.AccessRoleAssign {
			continue
		}
		found = true
		scope := authz.Scope{TenantID: tenant}
		narrow := authz.Principal{TenantID: tenant, Subject: "assigner", Grants: []authz.Grant{{
			Role:  authz.Role{Name: "assigner", Permissions: []authz.Permission{authz.ChangesWrite, authz.AccessRoleAssign}},
			Scope: scope,
		}}}
		if !narrow.Can(st.perm, scope) {
			t.Fatal("fixture principal must hold access:role.assign")
		}
		if st.alsoPerm != authz.AccessWrite || narrow.Can(st.alsoPerm, scope) {
			t.Fatalf("member step also-permission = %q; a principal without it must be refused", st.alsoPerm)
		}
	}
	if !found {
		t.Fatal("no member step was planned")
	}
}
