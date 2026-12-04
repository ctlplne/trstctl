// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/tenantseal"
)

// C0302: the configured allow-lists reach the key-domain lifecycle's policy;
// a wrapper with no list stays open to every tenant.
func TestC0302WrapperTenantsComeFromConfig(t *testing.T) {
	const a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	policy := wrapperTenantsFromConfig(config.Secrets{
		TenantSealLocalWrappers:  []config.TenantSealLocalWrapper{{ID: "open", File: "/k"}, {ID: "customer-b", File: "/k2", AllowedTenants: []string{b}}},
		TenantSealPKCS11Wrappers: []config.TenantSealPKCS11Wrapper{{ID: "hsm-b", AllowedTenants: []string{b}}},
		TenantSealKMSWrappers:    []config.TenantSealKMSWrapper{{ID: "kms-a", AllowedTenants: []string{a}}},
	})
	for _, tc := range []struct {
		tenant, kind, id string
		want             bool
	}{
		{a, tenantseal.WrapperKindLocalFile, "open", true},
		{a, tenantseal.WrapperKindLocalFile, "customer-b", false},
		{b, tenantseal.WrapperKindLocalFile, "customer-b", true},
		{a, tenantseal.WrapperKindPKCS11, "hsm-b", false},
		{b, tenantseal.WrapperKindPKCS11, "hsm-b", true},
		{a, tenantseal.WrapperKindKMS, "kms-a", true},
		{b, tenantseal.WrapperKindKMS, "kms-a", false},
		// The same ID under another kind is a different wrapper.
		{a, tenantseal.WrapperKindKMS, "customer-b", true},
	} {
		if got := policy.Permits(tc.tenant, tenantseal.WrapperRef{Kind: tc.kind, ID: tc.id}); got != tc.want {
			t.Errorf("tenant %s on %s/%s = %t, want %t", tc.tenant, tc.kind, tc.id, got, tc.want)
		}
	}
}
