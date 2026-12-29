// SPDX-License-Identifier: BUSL-1.1

package authz

import "testing"

// A work session never holds the rights over who gets in, even with a role that lists them all.
func TestAWorkSessionHoldsNoRightOverPeople(t *testing.T) {
	admin := Principal{TenantID: "t", Grants: []Grant{{Role: BuiltinRoles()["admin"], Scope: Scope{TenantID: "t"}}}}
	work := admin
	work.ProviderWork = true
	for _, perm := range []Permission{Wildcard, AccessWrite, AccessApprove, AccessRoleAssign, ProviderPermissionsWrite, EstateManage, EstateExport, PolicyFleetManage, PolicyFleetSync} {
		if !admin.Can(perm, Scope{TenantID: "t"}) || work.Can(perm, Scope{TenantID: "t"}) {
			t.Errorf("%s: own administrator %v, work session %v", perm, admin.Can(perm, Scope{TenantID: "t"}), work.Can(perm, Scope{TenantID: "t"}))
		}
	}
	for _, perm := range []Permission{AccessRead, CertsIssue, SecretsWrite, IssuersWrite} {
		if !work.Can(perm, Scope{TenantID: "t"}) {
			t.Errorf("%s: a work session with the role admin works with it", perm)
		}
	}
}

// A provider's person in a work session and their own account are one person at every gate
// that asks for two, in any spelling.
func TestAWorkSessionSubjectIsThePersonBehindIt(t *testing.T) {
	for _, pair := range [][2]string{
		{"op@msp.example (provider)", "op@msp.example"},
		{"OP@msp.example (Provider)", "op@msp.example"},
		{"bundle-run:op@msp.example (provider)", "Op@MSP.example"},
	} {
		if !SameApprovalPrincipal(pair[0], pair[1]) || !SameApprovalPrincipal(pair[1], pair[0]) || !SameEmergencyPrincipal(" "+pair[0]+" ", pair[1]) {
			t.Errorf("%q and %q are one person", pair[0], pair[1])
		}
	}
	if SameApprovalPrincipal("op@msp.example (provider)", "other@msp.example") {
		t.Error("another account is another person")
	}
}
