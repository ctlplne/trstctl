// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
)

// Where one approval is asked for, the approval of the certificate request is
// the one its signing needs. The request's page, the approval record and the
// event of the issuance say that this decision covered it, who took it and when.
func TestServedSigningCoveredByTheRequestsApprovalSaysSo(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.RequireApproval = true; d.RequiredApprovals = 1 })
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "cover-admin", string(authz.OwnersWrite), string(authz.ProfilesWrite))
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "cover-requester", string(authz.CertsRequest), string(authz.CertsRead))
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "cover-reviewer", string(authz.CertsIssue), string(authz.CertsRead))
	issuer := seedScopedTokenSubject(t, h.store, h.tenant, "cover-issuer", string(authz.IdentitiesWrite), string(authz.IdentitiesRead),
		string(authz.CertsIssue), string(authz.CertsRead))
	ownerID := servedCreateID(t, h, admin, "cover-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "payments"})
	name := "cover.payments.example.test"
	hostKey, err := trstcrypto.GenerateHostSubjectKey(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	defer hostKey.Destroy()
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hostKey.CSRDER}))
	must := func(wantStatus int, method, path, key, token string, body any) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		if status != wantStatus {
			t.Fatalf("%s %s = %d %s", method, path, status, raw)
		}
		return raw
	}
	var opened servedRequest
	if err := json.Unmarshal(must(http.StatusCreated, http.MethodPost, "/api/v1/issuance-requests", "cover-open", requester,
		map[string]any{"subject": name, "owner_id": ownerID, "csr_pem": csr}), &opened); err != nil {
		t.Fatal(err)
	}
	must(http.StatusOK, http.MethodPost, "/api/v1/issuance-requests/"+opened.ID+"/approve", "cover-approve", reviewer, nil)
	covered := `"issue_covered_by":{"issuance_request_id":"` + opened.ID + `","decided_by":"cover-reviewer","decided_at":"`
	view := string(must(http.StatusOK, http.MethodGet, "/api/v1/issuance-requests/"+opened.ID, "", reviewer, nil))
	for _, want := range []string{`"issue_approvals":1`, `"issue_approvals_required":1`, covered} {
		if !strings.Contains(view, want) {
			t.Fatalf("approved request does not say what covers its signing, want %s in %s", want, view)
		}
	}
	var prepared struct {
		Request servedRequest `json:"request"`
		CSRPEM  string        `json:"csr_pem"`
	}
	if err := json.Unmarshal(must(http.StatusOK, http.MethodPost, "/api/v1/issuance-requests/"+opened.ID+"/prepare",
		"issuance-request-prepare:"+opened.ID, issuer, nil), &prepared); err != nil {
		t.Fatal(err)
	}
	transition := "/api/v1/identities/" + prepared.Request.IdentityID + "/transitions"
	issueKey := "issuance-request-issue:" + opened.ID
	body := map[string]any{"to": "issued", "reason": "fulfill " + opened.ID, "subject_csr_pem": prepared.CSRPEM}
	status, raw := secretsReqKey(t, h, http.MethodPost, transition, issuer, issueKey, body)
	if status == http.StatusForbidden { // the first attempt opens the covered request
		status, raw = secretsReqKey(t, h, http.MethodPost, transition, issuer, issueKey, body)
	}
	if status != http.StatusOK {
		t.Fatalf("issue = %d %s", status, raw)
	}
	list := string(must(http.StatusOK, http.MethodGet, "/api/v1/approval-requests?status=consumed", "", reviewer, nil))
	for _, want := range []string{`"approval_count":1`, `"covered_by":{"issuance_request_id":"` + opened.ID + `","decided_by":"cover-reviewer"`} {
		if !strings.Contains(list, want) {
			t.Fatalf("approval record does not say who covered it, want %s in %s", want, list)
		}
	}
	var recorded string
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID == h.tenant && event.Type == "identity.issued" {
			recorded = string(event.Data)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(recorded, `"approval_covered_by":{"issuance_request_id":"`+opened.ID+`","decided_by":"cover-reviewer"`) {
		t.Fatalf("identity.issued does not name the covering decision: %s", recorded)
	}
}

// A request that can never be issued is refused when it is made: without a
// certificate request, where the server makes no keys.
func TestServedRequestWithoutCSRIsRefusedWhereTheServerMakesNoKeys(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "keygen-admin", string(authz.OwnersWrite), string(authz.AccessWrite))
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "keygen-requester", string(authz.CertsRequest), string(authz.CertsRead))
	ownerID := servedCreateID(t, h, admin, "keygen-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "web"})
	if status, raw := secretsReqKey(t, h, http.MethodPut, "/api/v1/tenant/key-generation", admin, "keygen-off",
		map[string]any{"enabled": false, "reason": "keys stay on their hosts"}); status != http.StatusOK {
		t.Fatalf("switch off = %d %s", status, raw)
	}
	ask := map[string]any{"subject": "web.platform.example.test", "owner_id": ownerID}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests", requester, "keygen-open", ask)
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "csr_pem") || !strings.Contains(string(raw), "key generation is off") {
		t.Fatalf("request without a certificate request = %d %s", status, raw)
	}
	if rows, err := h.store.ListIssuanceRequests(t.Context(), h.tenant, "", 10); err != nil || len(rows) != 0 {
		t.Fatalf("a refused request was kept: %d %v", len(rows), err)
	}
}
