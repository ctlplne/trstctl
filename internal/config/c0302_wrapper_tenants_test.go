// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// C0302: a wrapper's allowed_tenants holds canonical tenant UUIDs, each once.
func TestC0302WrapperAllowedTenantsAreValidated(t *testing.T) {
	const tenant = "1a1a1a1a-1111-4111-8111-11111111abcd"
	if errs := validateTenantSealLocalWrappers([]TenantSealLocalWrapper{{ID: "a", File: "/k", AllowedTenants: []string{tenant}}}); len(errs) != 0 {
		t.Fatalf("a valid allow-list was refused: %v", errs)
	}
	for name, tenants := range map[string][]string{
		"not a UUID": {"customer-b"},
		"upper case": {strings.ToUpper(tenant)},
		"nil UUID":   {"00000000-0000-0000-0000-000000000000"},
		"duplicate":  {tenant, tenant},
	} {
		if errs := validateTenantSealLocalWrappers([]TenantSealLocalWrapper{{ID: "a", File: "/k", AllowedTenants: tenants}}); len(errs) == 0 {
			t.Errorf("local wrapper: %s accepted", name)
		}
		if errs := validateTenantSealPKCS11Wrappers([]TenantSealPKCS11Wrapper{{ID: "a", AllowedTenants: tenants}}); len(errs) == 0 {
			t.Errorf("pkcs11 wrapper: %s accepted", name)
		}
		if errs := validateTenantSealKMSWrappers([]TenantSealKMSWrapper{{ID: "a", AllowedTenants: tenants}}, nil); len(errs) == 0 {
			t.Errorf("kms wrapper: %s accepted", name)
		}
	}
}
