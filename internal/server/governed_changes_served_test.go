// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
)

// afterASecondPerson sends a change that a second person decides, has each of the others
// approve it and sends it again.
func afterASecondPerson(t *testing.T, ts *httptest.Server, send func() (int, []byte), approvers ...string) {
	t.Helper()
	code, body := send()
	pending := regexp.MustCompile(`request_id=([0-9a-f-]+) intent_digest=(sha256:[0-9a-f]+)`).FindSubmatch(body)
	if code != http.StatusForbidden || pending == nil {
		t.Fatalf("a governed change before a second person decided = %d %s", code, body)
	}
	path := "/api/v1/approval-requests/" + string(pending[1]) + "/approvals"
	for i, approver := range approvers {
		key := fmt.Sprintf("approve-%s-%d", pending[1], i)
		if code, body := doBearer(t, ts, http.MethodPost, path, approver, key, map[string]string{"intent_digest": string(pending[2])}); code != http.StatusOK {
			t.Fatalf("approve a governed change = %d %s", code, body)
		}
	}
	if code, body := send(); code != http.StatusOK {
		t.Fatalf("a governed change after the approval = %d %s", code, body)
	}
}

// Where a second person decides, activating a rule, giving a role that decides and erasing a
// person are each asked for, decided by somebody else and recorded with the reason and what
// changes.
func TestServedGovernanceChangesNeedASecondPerson(t *testing.T) {
	h := newHistoryHarness(t, Deps{EnablePolicyGate: true, RequireApproval: true, RequiredApprovals: 1})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "first-admin", "*")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
	refusal := regexp.MustCompile(`request_id=([0-9a-f-]+) intent_digest=(sha256:[0-9a-f]+)`)

	// held sends a change, expects it to wait for somebody else, has them approve it and sends
	// it again.
	held := func(method, path, key string, body any, done int) {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, admin, key, body)
		found := refusal.FindSubmatch(raw)
		if status != http.StatusForbidden || found == nil {
			t.Fatalf("%s %s before approval: %d %s", method, path, status, raw)
		}
		approve := "/api/v1/approval-requests/" + string(found[1]) + "/approvals"
		decision := map[string]any{"intent_digest": string(found[2]), "reason": "checked"}
		if status, raw := secretsReqKey(t, h, http.MethodPost, approve, admin, key+"-self", decision); status != http.StatusForbidden {
			t.Fatalf("the requester approved their own change: %d %s", status, raw)
		}
		if status, raw := secretsReqKey(t, h, http.MethodPost, approve, other, key+"-approve", decision); status != http.StatusOK {
			t.Fatalf("approve: %d %s", status, raw)
		}
		if status, raw := secretsReqKey(t, h, method, path, admin, key, body); status != done {
			t.Fatalf("%s %s after approval: %d %s", method, path, status, raw)
		}
	}
	recorded := func(wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !h.logContains(t, want) {
				t.Errorf("no record holds %q", want)
			}
		}
	}

	// Two people who can decide have to exist before anybody can be asked.
	for _, subject := range []string{"first-admin", "second-admin"} {
		// Nobody assigns their own roles, so each administrator adds the other.
		by := admin
		if subject == "first-admin" {
			by = other
		}
		if status, raw := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/"+subject, by, "member-"+subject,
			map[string]any{"roles": []string{"admin"}, "reason": "first administrators"}); status >= 300 {
			t.Fatalf("first members: %d %s", status, raw)
		}
	}
	recorded("Nobody could approve it yet")
	held(http.MethodPut, "/api/v1/access/members/third-person", "member-third",
		map[string]any{"roles": []string{"operator"}, "reason": "joins the PKI team"}, http.StatusOK)
	recorded("joins the PKI team", "third-person gets the operator role")

	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/versions", admin, "rule-create",
		map[string]any{"module": "package trstctl.policy\n\ndefault allow := true\n"})
	var version struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &version) != nil {
		t.Fatalf("create rule: %d %s", status, raw)
	}
	held(http.MethodPost, "/api/v1/policy/versions/"+version.ID+"/activate", "rule-activate",
		map[string]any{"reason": "quarterly rule update"}, http.StatusOK)
	recorded("quarterly rule update", "Activate rule version "+version.ID)

	preview := reviewedErasure(t, h.ts, admin, map[string]string{"subject": "third-person", "reason": "they asked"})
	held(http.MethodPost, "/api/v1/privacy/subject-erasures", "erase-third", preview, http.StatusCreated)
	recorded("they asked", "This cannot be undone.")
}
