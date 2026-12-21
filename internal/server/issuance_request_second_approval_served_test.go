// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
)

// Blind trial 7: a second reviewer approving an already-approved issuance
// request got a 500 internal error for a correct action. It is a conflict with
// the request's state, answered 409 with what to do.
func TestServedSecondApprovalOfAnApprovedRequestIsAConflict(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
	})
	applicant := seedScopedTokenSubject(t, h.store, h.tenant, "applicant@example.test", string(authz.CertsRequest), string(authz.CertsRead))
	scopes := []string{string(authz.IdentitiesWrite), string(authz.IdentitiesRead), string(authz.CertsRead), string(authz.CertsIssue)}
	first := seedScopedTokenSubject(t, h.store, h.tenant, "first-reviewer@example.test", scopes...)
	second := seedScopedTokenSubject(t, h.store, h.tenant, "second-reviewer@example.test", scopes...)
	request := openRequest(t, h, applicant, "second-approval", "second.example.test")
	path := "/api/v1/issuance-requests/" + request.ID + "/approve"
	if code, _ := secretsReqKey(t, h, http.MethodPost, path, first, "approve-first", nil); code != http.StatusOK {
		t.Fatalf("first approval returned %d", code)
	}
	code, body := secretsReqKey(t, h, http.MethodPost, path, second, "approve-second", nil)
	if code != http.StatusConflict || !strings.Contains(string(body), "already approved") {
		t.Fatalf("second approval = %d %s, want 409 naming the approved state", code, body)
	}
}
