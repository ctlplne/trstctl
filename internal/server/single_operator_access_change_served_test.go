// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// TestServedSingleOperatorApprovesOwnAccessChange: an access change request that
// asks for several approvals is satisfied by the requester's own approval only
// with the explicit single_operator mark and only while the tenant's mode
// stands; the decision is recorded as such and the request is approved. A
// second operator ends the standing and nobody but the requester can use the mark.
func TestServedSingleOperatorApprovesOwnAccessChange(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	const soloSubject = "solo-access@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "access-outsider@example.test", "access:read", "access:write")

	open := func(id string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/requests", solo, "open-"+id, map[string]any{
			"id": id, "requested_action": "grant", "nhi_id": "github-app:solo-deployer", "nhi_kind": "oauth_app",
			"resource": "github:org/solo", "entitlement": "repo:contents:write", "change_ref": "github:solo/repo#1",
			"reason": "single operator change", "required_approvals": 3,
		})
		if st != http.StatusCreated {
			t.Fatalf("open access request: %d %s", st, body)
		}
	}
	decide := func(token, key, id string, single bool) (int, string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/requests/"+id+"/decisions", token, key,
			map[string]any{"decision": "approved", "single_operator": single})
		return st, string(body)
	}
	setMode := func(enabled bool) {
		t.Helper()
		if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, enabled, soloSubject); err != nil {
			t.Fatalf("set single-operator mode: %v", err)
		}
	}

	const first = "58000000-0000-4000-8000-000000000001"
	const second = "58000000-0000-4000-8000-000000000002"
	open(first)
	if st, body := decide(solo, "solo-plain", first, false); st != http.StatusForbidden {
		t.Fatalf("own approval without the mark: %d %s", st, body)
	}
	if st, body := decide(solo, "solo-mode-off", first, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval while the mode is off: %d %s", st, body)
	}
	setMode(true)
	if st, body := decide(other, "outsider-mark", first, true); st != http.StatusForbidden || !strings.Contains(body, "single_operator is for the requester") {
		t.Fatalf("another subject using the mark: %d %s", st, body)
	}
	st, body := decide(solo, "solo-approve", first, true)
	if st != http.StatusOK || !strings.Contains(body, `"status":"approved"`) || !strings.Contains(body, `"approval_count":3`) ||
		!strings.Contains(body, `"sole_operator":true`) {
		t.Fatalf("single-operator approval: %d %s", st, body)
	}
	var sole bool
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT sole_operator FROM access_change_request_decisions WHERE tenant_id = $1 AND request_id = $2 AND approver_subject = $3`,
		h.tenant, first, soloSubject).Scan(&sole); err != nil || !sole {
		t.Fatalf("recorded decision: sole_operator=%v err=%v", sole, err)
	}
	if st, body := secretsReq(t, h, http.MethodGet, "/api/v1/access/requests/"+first, solo, nil); st != http.StatusOK || !strings.Contains(string(body), `"status":"approved"`) {
		t.Fatalf("the access change did not apply: %d %s", st, body)
	}

	// A second operator ends the standing by existing.
	open(second)
	if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/second-operator", solo, "solo-second",
		map[string]any{"display_name": "second", "email": "second@solo.example.test", "roles": []string{"operator"}, "source": "manual"}); st != http.StatusOK {
		t.Fatalf("add a second operator: %d %s", st, body)
	}
	if st, body := decide(solo, "solo-second-approve", second, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval with a second operator present: %d %s", st, body)
	}
}
