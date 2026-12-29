// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// The private address behind a name is told only to someone who may allow it, and only when
// a tenant may allow it here.
func TestPrivateAddressOfAnEndpointIsToldOnlyWhereItCanBeAllowed(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(t.Context(), principalCtxKey, authz.Principal{TenantID: tenant, Grants: []authz.Grant{
			{Role: authz.Role{Name: "test", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	a := &API{tenantPrivateEgressCeiling: []string{"10.0.0.0/8"}}
	for _, c := range []struct {
		name, address, outcome string
		ctx                    context.Context
	}{
		{"allowed", "10.1.2.3", DERRecoveryPrivateAddress, as(authz.PrivateEgress)},
		{"outside the operator's ranges", "192.168.1.5", DERRecoveryUnreachable, as(authz.PrivateEgress)},
		{"no permission", "10.1.2.3", DERRecoveryUnreachable, as(authz.CertsWrite)},
	} {
		out := CertificateDERRecovery{Outcome: DERRecoveryPrivateAddress, PrivateAddress: c.address}
		if err := a.settlePrivateAddress(c.ctx, tenant, &out); err != nil {
			t.Fatal(err)
		}
		if out.Outcome != c.outcome || (out.Outcome == DERRecoveryUnreachable) != (out.PrivateAddress == "") || out.Detail == "" {
			t.Fatalf("%s: %+v", c.name, out)
		}
	}
}
