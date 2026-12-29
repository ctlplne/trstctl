// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/policy"
)

// For every permission that a broader one includes, a deny rule written for the
// broader word stops a route that asks for the narrower one.
func TestDenyRuleForAWidePermissionStopsWhatWasSplitOffIt(t *testing.T) {
	pairs := 0
	for _, name := range authz.KnownPermissions() {
		narrow := authz.Permission(name)
		for _, broaderName := range authz.PermissionsGranting(narrow) {
			broad := authz.Permission(broaderName)
			if broad == narrow || broad == authz.Wildcard {
				continue
			}
			pairs++
			rules, err := policy.NewABAC(policy.ABACConfig{Module: "package trstctl.abac\ndefault deny := false\n" +
				"deny if { input.permission == \"" + broaderName + "\" }"})
			if err != nil {
				t.Fatal(err)
			}
			a := &API{abac: rules}
			principal := authz.Principal{TenantID: "f7000000-0000-4000-8000-000000000001", Subject: "pipeline"}
			request := httptest.NewRequest("POST", "/api/v1/anything", nil)
			if err := a.checkABAC(context.Background(), request, principal, narrow, authz.Scope{TenantID: principal.TenantID}); err == nil {
				t.Errorf("a deny rule for %s does not stop %s", broad, narrow)
			}
		}
	}
	// certs:revoke, certs:attest, access sessions, key signing and the two decoy rights.
	if pairs < 6 {
		t.Fatalf("only %d pairs of a broader and a narrower permission found", pairs)
	}
}
