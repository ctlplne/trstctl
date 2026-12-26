// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// The administrator invitation types carry only what the last release accepts in them. Every
// other role takes the member invitation types, which that release skips.
func TestInvitationRolePerRecordType(t *testing.T) {
	for _, role := range []string{"viewer", "auditor", "operator", "ra-officer"} {
		if _, err := InvitationRole(EventAdministratorInvitationIssued, RoleInvitationSchema, role); err != nil {
			t.Errorf("%s: %v", role, err)
		}
	}
	for _, role := range []string{"secrets-developer", "secrets-reader", "cert-readers"} {
		if ReleasedInvitationRole(role) {
			t.Errorf("%s is reported as a role of the last release", role)
		}
		if _, err := InvitationRole(EventAdministratorInvitationIssued, RoleInvitationSchema, role); err == nil {
			t.Errorf("%s: accepted in an administrator invitation", role)
		}
		if _, err := InvitationRole(EventMemberInvitationIssued, 1, role); err != nil {
			t.Errorf("%s: %v", role, err)
		}
	}
	if !authz.LocalInvitationRole("secrets-reader") {
		t.Fatal("secrets-reader is no longer an invitation role")
	}
}
