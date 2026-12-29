// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// An only operator's confirmed issuance stays accepted when a rebuild reads the log after the
// tenant has pinned an approver key: the standing that counted was the one of that moment.
func TestRebuildKeepsASoleOperatorsIssuanceAfterZeroTrustApprovalIsTurnedOn(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
	})
	const subject = "solo-issuer@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, subject, "*")
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, subject); err != nil {
		t.Fatal(err)
	}
	request := openRequest(t, h, solo, "solo-first", "first.solo.example.test")
	path := "/api/v1/issuance-requests/" + request.ID
	if code, body := secretsReqKey(t, h, http.MethodPost, path+"/approve", solo, "solo-approve", map[string]any{"single_operator": true}); code != http.StatusOK {
		t.Fatalf("approve %d %s", code, body)
	}
	code, body := secretsReqKey(t, h, http.MethodPost, path+"/prepare", solo, "solo-prepare", nil)
	var prepared struct{ Request servedRequest }
	if code != http.StatusOK || json.Unmarshal(body, &prepared) != nil || prepared.Request.IdentityID == "" {
		t.Fatalf("prepare %d %s", code, body)
	}
	if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+prepared.Request.IdentityID+"/transitions", solo,
		"issuance-request-issue:"+request.ID, map[string]string{"to": "issued"}); code != http.StatusOK {
		t.Fatalf("issue %d %s", code, body)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	h.store.SetTenantApprovalPinnedProbe(func(string) bool { return true })
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("rebuild after zero-trust approval was turned on: %v", err)
	}
}
