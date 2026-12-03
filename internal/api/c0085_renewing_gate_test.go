// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

// TestC0085RenewingTransitionRunsTheIssuanceGate proves an operator-initiated
// renewal is gated like an issuance: a principal without certs:issue is refused,
// and an ABAC deny rule vetoes it.
func TestC0085RenewingTransitionRunsTheIssuanceGate(t *testing.T) {
	scope := authz.Scope{TenantID: gateTenant}
	noIssue := authz.Principal{TenantID: gateTenant, Subject: "writer",
		Grants: []authz.Grant{{Role: authz.Role{Name: "idw", Permissions: []authz.Permission{authz.IdentitiesWrite}}, Scope: scope}}}
	err := MutationGate{}.check(context.Background(), noIssue, gateTenant, "identity-1", orchestrator.StateRenewing, nil)
	if ge := asGateErr(t, err); ge.status != http.StatusForbidden {
		t.Fatalf("renewing without certs:issue = %v, want 403", err)
	}

	issuer := authz.Principal{TenantID: gateTenant, Subject: "issuer",
		Grants: []authz.Grant{{Role: roleIssuer, Scope: scope}}}
	abac := &fakeABAC{deny: true, reason: "change freeze"}
	err = MutationGate{ABAC: abac}.check(context.Background(), issuer, gateTenant, "identity-1", orchestrator.StateRenewing,
		map[string]string{"transition.to": "renewing"})
	if ge := asGateErr(t, err); ge.status != http.StatusForbidden {
		t.Fatalf("renewing under an ABAC deny = %v, want 403", err)
	}
	if abac.got.Resource["transition.to"] != "renewing" {
		t.Fatalf("ABAC did not see the renewing transition: %+v", abac.got)
	}

	if err := (MutationGate{}).check(context.Background(), issuer, gateTenant, "identity-1", orchestrator.StateRenewing, nil); err != nil {
		t.Fatalf("an issuer's renewal was refused: %v", err)
	}
}
