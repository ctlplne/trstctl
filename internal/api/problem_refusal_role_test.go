// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// A refusal tells a person what they may not do and which role to ask for.
func TestRefusalNamesARoleToAskFor(t *testing.T) {
	for perm, role := range map[authz.Permission]string{
		authz.CertsRead:                "viewer",
		authz.CertsRequest:             "ra-officer",
		authz.SecretsRead:              "secrets-reader",
		authz.SecretsWrite:             "secrets-developer",
		authz.AuditRead:                "auditor",
		authz.KeysWrite:                "operator",
		authz.AccessRoleAssign:         "operator",
		authz.ProviderPermissionsWrite: "admin",
	} {
		p := deniedRoutePermission(perm)
		if p.Extensions["suggested_role"] != role || p.Extensions["permission_summary"] == "" {
			t.Errorf("%s: role %v, summary %v; want %s", perm, p.Extensions["suggested_role"], p.Extensions["permission_summary"], role)
		}
	}
}
