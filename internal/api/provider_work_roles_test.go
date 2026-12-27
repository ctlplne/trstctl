// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// What the customer reads beside a role follows from the role's rights.
func TestProviderCapabilitiesFollowTheRolesRights(t *testing.T) {
	roles := authz.BuiltinRoles()
	for _, name := range []string{"admin", "operator"} {
		can := providerCapabilities(roles[name])
		for _, want := range []string{"read_secrets", "issue_certificates", "enroll_hosts"} {
			if !slices.Contains(can, want) {
				t.Errorf("%s does not say %s: %v", name, want, can)
			}
		}
	}
	viewer := providerCapabilities(roles["viewer"])
	if slices.Contains(viewer, "read_secrets") || slices.Contains(viewer, "issue_certificates") || !slices.Contains(viewer, "read_inventory") {
		t.Errorf("viewer = %v", viewer)
	}
}
