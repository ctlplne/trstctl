// SPDX-License-Identifier: BUSL-1.1

package authz_test

import (
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// The two roles for people who only work with secrets read, or read and write, secrets and manage
// nothing else, so holding one never lets a person add themselves to a project.
func TestSecretsRolesHoldNoAccessManagement(t *testing.T) {
	scope := authz.Scope{TenantID: "t1"}
	for name, want := range map[string]struct{ read, write bool }{
		"secrets-reader":    {read: true},
		"secrets-developer": {read: true, write: true},
	} {
		role, ok := authz.BuiltinRoles()[name]
		if !ok {
			t.Fatalf("no built-in role %s", name)
		}
		p := authz.Principal{TenantID: "t1", Subject: "dev", Grants: []authz.Grant{{Role: role, Scope: scope}}}
		if p.Can(authz.SecretsRead, scope) != want.read || p.Can(authz.SecretsWrite, scope) != want.write {
			t.Errorf("%s: read/write = %v/%v, want %v/%v", name, p.Can(authz.SecretsRead, scope), p.Can(authz.SecretsWrite, scope), want.read, want.write)
		}
		for _, denied := range []authz.Permission{authz.AccessWrite, authz.AccessRoleAssign, authz.AccessRead, authz.CertsIssue, authz.Wildcard} {
			if p.Can(denied, scope) {
				t.Errorf("%s holds %s", name, denied)
			}
		}
		if !authz.LocalInvitationRole(name) {
			t.Errorf("an invitation cannot grant %s", name)
		}
	}
}
