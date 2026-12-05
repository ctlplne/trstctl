// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// snRef is a reference to an environment variable, not a credential.
const snRef = "env:SN_TOKEN"

// TestC0091ServiceNowBindingCanBeBoundToATenant proves a binding that names a
// tenant matches that tenant only, at queue time and at delivery, and that a
// binding with no tenant matches nobody.
func TestC0091ServiceNowBindingCanBeBoundToATenant(t *testing.T) {
	const owner, other = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	bindings := []ServiceNowBinding{{TenantID: owner, InstanceURL: "https://example.service-now.com", TokenRef: snRef}}
	req := serviceNowTicketRequest{InstanceURL: "https://example.service-now.com", TokenRef: snRef, tenantID: owner}
	if _, err := matchServiceNowBinding(bindings, req, false); err != nil {
		t.Fatalf("the bound tenant was refused: %v", err)
	}
	req.tenantID = other
	if _, err := matchServiceNowBinding(bindings, req, false); err == nil {
		t.Fatal("another tenant matched a tenant-bound binding")
	}
	if _, err := MatchServiceNowBinding(bindings, other, "https://example.service-now.com", "env:SN_TOKEN", false); err == nil {
		t.Fatal("delivery matched a tenant-bound binding for another tenant")
	}
	if _, err := MatchServiceNowBinding(bindings, owner, "https://example.service-now.com", "env:SN_TOKEN", false); err != nil {
		t.Fatalf("delivery refused the bound tenant: %v", err)
	}
	open := []ServiceNowBinding{{InstanceURL: "https://example.service-now.com", TokenRef: snRef}}
	for _, tenant := range []string{owner, other} {
		req.tenantID = tenant
		if _, err := matchServiceNowBinding(open, req, false); err == nil {
			t.Fatalf("a binding with no tenant matched tenant %s", tenant)
		}
	}
	req.anyTenant = true
	if _, err := matchServiceNowBinding(open, req, false); err == nil {
		t.Fatal("a binding with no tenant approved a destination")
	}
}
