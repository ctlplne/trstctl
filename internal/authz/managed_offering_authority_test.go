// SPDX-License-Identifier: BUSL-1.1

package authz_test

import (
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

func TestProviderTenantProvisionGrantStaysWithOperators(t *testing.T) {
	roles := authz.BuiltinRoles()
	for _, name := range []string{"admin", "operator"} {
		if !roles[name].Allows(authz.ProviderTenantsProvision) {
			t.Errorf("%s lacks Provider tenant provisioning authority", name)
		}
	}
	for _, name := range []string{"cli", "agent", "mcp", "viewer", "auditor"} {
		if roles[name].Allows(authz.ProviderTenantsProvision) {
			t.Errorf("%s inherited Provider tenant provisioning authority", name)
		}
	}
	for _, permission := range authz.CustomRoleVocabulary() {
		if permission == authz.ProviderTenantsProvision {
			t.Fatal("tenant custom roles can grant Provider tenant provisioning authority")
		}
	}
}
