// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
)

// TestServedSingleOperatorApprovesOwnRequest: under dual control that asks for
// two approvals, a tenant's only operator can still work once the tenant has
// turned single-operator mode on. Their own approval is refused without the
// explicit single_operator mark and refused while the mode is off; with both
// it stands for the whole quorum, is recorded as a single-operator approval,
// and the governed operation then runs. A member who can only look does not
// end the standing; a second operator does, at once, and nobody but the
// requester can use the mark.
func TestServedSingleOperatorApprovesOwnRequest(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 2
	})
	const soloSubject = "solo@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, soloSubject, "*")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "outsider@example.test",
		string(authz.CertsIssue), string(authz.IdentitiesRead))

	st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners", solo, "solo-owner", map[string]any{"kind": "workload", "name": "solo-payments"})
	if st != http.StatusCreated {
		t.Fatalf("create owner: %d %s", st, body)
	}
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &owner); err != nil || owner.ID == "" {
		t.Fatalf("decode owner: %v %s", err, body)
	}
	governed := func(name string) (identityID, requestID, digest string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities", solo, "solo-identity-"+name,
			map[string]any{"kind": "x509_certificate", "name": name + ".solo.example.test", "owner_id": owner.ID})
		if st != http.StatusCreated {
			t.Fatalf("create identity: %d %s", st, body)
		}
		var identity struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &identity); err != nil || identity.ID == "" {
			t.Fatalf("decode identity: %v %s", err, body)
		}
		st, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", solo, "solo-issue-"+name,
			map[string]any{"to": "issued", "reason": "single operator"})
		if st != http.StatusForbidden || !strings.Contains(string(body), "dual control") {
			t.Fatalf("governed transition attempt: %d %s (want 403 dual control)", st, body)
		}
		st, body = secretsReq(t, h, http.MethodGet, "/api/v1/approval-requests", solo, nil)
		if st != http.StatusOK {
			t.Fatalf("list approval requests: %d %s", st, body)
		}
		var listed struct {
			Items []struct {
				ID           string `json:"id"`
				ResourceID   string `json:"resource_id"`
				IntentDigest string `json:"intent_digest"`
			} `json:"items"`
		}
		if err := json.Unmarshal(body, &listed); err != nil {
			t.Fatal(err)
		}
		for _, it := range listed.Items {
			if it.ResourceID == identity.ID {
				return identity.ID, it.ID, it.IntentDigest
			}
		}
		t.Fatalf("no approval request for %s: %s", identity.ID, body)
		return "", "", ""
	}
	approve := func(token, key, requestID, digest string, single bool) (int, string) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+requestID+"/approvals", token, key,
			map[string]any{"intent_digest": digest, "single_operator": single})
		return st, string(body)
	}
	setMode := func(enabled bool) {
		t.Helper()
		if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, enabled, soloSubject); err != nil {
			t.Fatalf("set single-operator mode: %v", err)
		}
	}

	identityID, requestID, digest := governed("first")
	if st, body := approve(solo, "solo-plain", requestID, digest, false); st != http.StatusForbidden || !strings.Contains(body, "cannot approve their own request") {
		t.Fatalf("own approval without the mark: %d %s", st, body)
	}
	if st, body := approve(solo, "solo-mode-off", requestID, digest, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval while the mode is off: %d %s", st, body)
	}

	setMode(true)
	// A member who can only look is not a second operator.
	if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/viewer-solo", solo, "solo-viewer",
		map[string]any{"display_name": "viewer", "email": "viewer@solo.example.test", "roles": []string{"viewer"}, "source": "manual"}); st != http.StatusOK {
		t.Fatalf("add a viewer: %d %s", st, body)
	}
	if st, body := approve(other, "outsider-mark", requestID, digest, true); st != http.StatusForbidden || !strings.Contains(body, "single_operator is for the requester") {
		t.Fatalf("another subject using the mark: %d %s", st, body)
	}
	st, raw := approve(solo, "solo-approve", requestID, digest, true)
	var decided struct {
		Status            string `json:"status"`
		ApprovalCount     int    `json:"approval_count"`
		RequiredApprovals int    `json:"required_approvals"`
	}
	if st != http.StatusOK || json.Unmarshal([]byte(raw), &decided) != nil || decided.Status != "approved" || decided.RequiredApprovals != 2 {
		t.Fatalf("single-operator approval: %d %s", st, raw)
	}
	var sole bool
	var approver string
	if err := h.store.SystemPool().QueryRow(t.Context(),
		`SELECT sole_operator, approver FROM operation_approval_decisions WHERE tenant_id = $1 AND request_id = $2`,
		h.tenant, requestID).Scan(&sole, &approver); err != nil || !sole || approver != soloSubject {
		t.Fatalf("recorded decision: sole_operator=%v approver=%q err=%v", sole, approver, err)
	}
	if st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identityID+"/transitions", solo, "solo-issue-first",
		map[string]any{"to": "issued", "reason": "single operator"}); st != http.StatusOK {
		t.Fatalf("governed transition after the single-operator approval: %d %s", st, body)
	}

	// Repeating the same pending request must show current standing,
	// without deciding it or retaining an exception after membership changes.
	checkHint := func(identityID, name string, soloAvailable bool) {
		t.Helper()
		st, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identityID+"/transitions", solo, "solo-issue-"+name,
			map[string]any{"to": "issued", "reason": "single operator"})
		var problem struct {
			Detail  string `json:"detail"`
			Request string `json:"approval_request_id"`
			Alone   bool   `json:"may_approve_alone"`
		}
		if st != http.StatusForbidden || json.Unmarshal(body, &problem) != nil || problem.Request == "" || problem.Alone != soloAvailable ||
			strings.Contains(problem.Detail, "--single-operator=true") != soloAvailable ||
			soloAvailable && (strings.Contains(problem.Detail, "second person") || strings.Contains(problem.Detail, "Nobody else")) {
			t.Errorf("waiting for approval, single operator=%v: %d %s", soloAvailable, st, body)
		}
	}

	// A second operator ends the standing by existing.
	secondID, secondRequest, secondDigest := governed("second")
	checkHint(secondID, "second", true)
	if st, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/second-operator", solo, "solo-second",
		map[string]any{"display_name": "second", "email": "second@solo.example.test", "roles": []string{"operator"}, "source": "manual"}); st != http.StatusOK {
		t.Fatalf("add a second operator: %d %s", st, body)
	}
	checkHint(secondID, "second", false)
	if st, body := approve(solo, "solo-second-approve", secondRequest, secondDigest, true); st != http.StatusForbidden || !strings.Contains(body, "single-operator approval is not available") {
		t.Fatalf("single-operator approval with a second operator present: %d %s", st, body)
	}
}
