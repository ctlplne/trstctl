// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
)

// TestServedSingleOperatorApprovesOwnIssuanceRequest: a requester approving
// their own issuance request is refused without the explicit single_operator
// mark and while the tenant's mode is off; with both it is accepted, recorded
// as a single-operator decision, and the request proceeds to issuance. A second
// operator ends the standing and nobody but the requester can use the mark.
func TestServedSingleOperatorApprovesOwnIssuanceRequest(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const soloSubject = "solo-issuer@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "issuance-outsider@example.test",
		string(authz.CertsRequest), string(authz.CertsIssue))

	approve := func(token, key, id string, single bool) (int, string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests/"+id+"/approve", token, key,
			map[string]any{"single_operator": single})
		return st, string(body)
	}
	setMode := func(enabled bool) {
		t.Helper()
		if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, enabled, soloSubject); err != nil {
			t.Fatalf("set single-operator mode: %v", err)
		}
	}

	owner := servedCreateID(t, h, solo, "solo-preview-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "solo-preview-owner"})
	checkGuidance := func(enabled bool) {
		t.Helper()
		status, preview := secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", solo, map[string]any{"subject": "first.solo.example.test", "owner_id": owner, "justification": "test preview"})
		if status != http.StatusOK || strings.Contains(string(preview), "explicitly confirm sole approval") != enabled || strings.Contains(string(preview), "independent approver") == enabled {
			t.Fatalf("incorrect preview in single-operator mode %v, HTTP %d", enabled, status)
		}
		status, list := secretsReq(t, h, http.MethodGet, "/api/v1/issuance-requests", solo, nil)
		if status != http.StatusOK || strings.Contains(string(list), "explicitly confirm sole approval") != enabled || strings.Contains(string(list), "A different principal") == enabled {
			t.Fatalf("incorrect list guidance in single-operator mode %v, HTTP %d", enabled, status)
		}
	}
	checkGuidance(false)
	first := openRequest(t, h, solo, "solo-issue-first", "first.solo.example.test")
	if st, body := approve(solo, "solo-plain", first.ID, false); st != http.StatusForbidden || !strings.Contains(body, "cannot decide") {
		t.Fatalf("own approval without the mark: %d %s", st, body)
	}
	if st, body := approve(solo, "solo-mode-off", first.ID, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval while the mode is off: %d %s", st, body)
	}
	setMode(true)
	checkGuidance(true)
	standing := func(want bool) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/tenant/single-operator", solo, nil)
		if status != http.StatusOK || !strings.Contains(string(body), `"enabled":true`) || !strings.Contains(string(body), `"sole_operator_standing":`+strconv.FormatBool(want)) {
			t.Fatalf("setting and actual standing disagree, HTTP %d, want standing %t", status, want)
		}
	}
	standing(true)
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "limited-operator", string(authz.CertsRequest), string(authz.CertsRead))
	status, preview := secretsReq(t, h, http.MethodPost, "/api/v1/issuance-requests/preview", requester, map[string]any{"subject": "limited.solo.example.test", "owner_id": owner, "justification": "scoped preview"})
	if status != http.StatusOK || strings.Contains(string(preview), "explicitly confirm sole approval") || !strings.Contains(string(preview), "independent approver") {
		t.Fatalf("a requester without approval permission received incorrect guidance, HTTP %d", status)
	}

	if st, body := approve(other, "outsider-mark", first.ID, true); st != http.StatusForbidden || !strings.Contains(body, "single_operator is for the requester") {
		t.Fatalf("another subject using the mark: %d %s", st, body)
	}
	st, body := approve(solo, "solo-approve", first.ID, true)
	if st != http.StatusOK || !strings.Contains(body, `"status":"approved"`) || !strings.Contains(body, `"sole_operator":true`) {
		t.Fatalf("single-operator approval: %d %s", st, body)
	}
	var sole bool
	var decidedBy string
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT sole_operator, decided_by FROM issuance_requests WHERE tenant_id = $1 AND id = $2`,
		h.tenant, first.ID).Scan(&sole, &decidedBy); err != nil || !sole || decidedBy != soloSubject {
		t.Fatalf("recorded decision: sole_operator=%v decided_by=%q err=%v", sole, decidedBy, err)
	}
	// The approved request proceeds to issuance: it can be prepared.
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests/"+first.ID+"/prepare", solo, "solo-prepare", nil); st != http.StatusOK ||
		!strings.Contains(string(body), "issue_idempotency_key") {
		t.Fatalf("prepare after the single-operator approval: %d %s", st, body)
	}

	// A second operator ends the standing by existing.
	second := openRequest(t, h, solo, "solo-issue-second", "second.solo.example.test")
	if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/second-operator", solo, "solo-second",
		map[string]any{"display_name": "second", "email": "second@solo.example.test", "roles": []string{"operator"}, "source": "manual"}); st != http.StatusOK {
		t.Fatalf("add a second operator: %d %s", st, body)
	}
	// The setting stays enabled. A second operator removes actual standing.
	checkGuidance(false)
	standing(false)
	if st, body := approve(solo, "solo-second-approve", second.ID, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval with a second operator present: %d %s", st, body)
	}
}
