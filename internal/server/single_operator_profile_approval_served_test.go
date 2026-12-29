// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// TestServedSingleOperatorApprovesOwnProfileEdit: a governed profile create or
// edit parks behind dual control. A tenant's only operator can approve their
// own parked request only with the explicit single_operator mark and only while
// the tenant's single-operator mode stands; the approval is recorded as such
// and the profile then comes into being. A second operator ends the standing,
// and nobody but the requester can use the mark.
func TestServedSingleOperatorApprovesOwnProfileEdit(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "single-operator profile tenant")
	const soloSubject = "solo-profile@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "profile-outsider@example.test", "profiles:read", "profiles:write")

	park := func(name string) string {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", solo, "park-"+name,
			map[string]any{"name": name, "spec": map[string]any{"requires_approval": true, "max_validity": "24h"}})
		if st != http.StatusAccepted {
			t.Fatalf("park %s: %d %s", name, st, body)
		}
		var accepted struct {
			ApprovalID string `json:"approval_id"`
		}
		if err := json.Unmarshal(body, &accepted); err != nil || accepted.ApprovalID == "" {
			t.Fatalf("decode %s: %v %s", name, err, body)
		}
		return accepted.ApprovalID
	}
	approve := func(token, key, id string, single bool) (int, string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles/approvals/"+id+"/approvals", token, key,
			map[string]any{"single_operator": single})
		return st, string(body)
	}
	setMode := func(enabled bool) {
		t.Helper()
		if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, enabled, soloSubject); err != nil {
			t.Fatalf("set single-operator mode: %v", err)
		}
	}

	first := park("solo-profile-first")
	// Asking for the same change again, with another key, is the same request.
	st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", solo, "park-again",
		map[string]any{"name": "solo-profile-first", "spec": map[string]any{"max_validity": "24h", "requires_approval": true}})
	if st != http.StatusAccepted || !strings.Contains(string(body), first) {
		t.Fatalf("the same proposal again: %d %s, want request %s", st, body, first)
	}
	if st, body := approve(solo, "solo-plain", first, false); st != http.StatusForbidden || !strings.Contains(body, "dual control") {
		t.Fatalf("own approval without the mark: %d %s", st, body)
	}
	if st, body := approve(solo, "solo-mode-off", first, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval while the mode is off: %d %s", st, body)
	}
	setMode(true)
	if st, body := approve(other, "outsider-mark", first, true); st != http.StatusForbidden || !strings.Contains(body, "single_operator is for the requester") {
		t.Fatalf("another subject using the mark: %d %s", st, body)
	}
	if st, body := approve(solo, "solo-approve", first, true); st != http.StatusOK || !strings.Contains(body, `"state":"issued"`) || !strings.Contains(body, `"sole_operator":true`) {
		t.Fatalf("single-operator approval: %d %s", st, body)
	}
	var sole bool
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT approvals @> '[{"approver":"`+soloSubject+`","sole_operator":true}]'::jsonb FROM profile_edit_approvals WHERE tenant_id = $1 AND id = $2`,
		h.tenant, first).Scan(&sole); err != nil || !sole {
		t.Fatalf("recorded decision: sole_operator=%v err=%v", sole, err)
	}
	if st, body := secretsReq(t, h, http.MethodGet, "/api/v1/profiles", solo, nil); st != http.StatusOK || !strings.Contains(string(body), "solo-profile-first") {
		t.Fatalf("the approved profile did not come into being: %d %s", st, body)
	}

	// A second operator ends the standing by existing.
	second := park("solo-profile-second")
	if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/second-operator", solo, "solo-second",
		map[string]any{"display_name": "second", "email": "second@solo.example.test", "roles": []string{"operator"}, "source": "manual"}); st != http.StatusOK {
		t.Fatalf("add a second operator: %d %s", st, body)
	}
	if st, body := approve(solo, "solo-second-approve", second, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval with a second operator present: %d %s", st, body)
	}
}
