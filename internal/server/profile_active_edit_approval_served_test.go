// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// An issuance rule can widen policy even when it does not ask for approval of
// each certificate. That issuance flag must not turn off review of rule edits.
func TestActiveUngovernedProfileEditWaitsForIndependentReview(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "active profile review tenant")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "profile-edit-requester", "profiles:read", "profiles:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "profile-edit-reviewer", "profiles:read", "profiles:write")
	path := "/api/v1/profiles"
	name := "active-web-rule"
	create := map[string]any{"name": name, "spec": map[string]any{"max_validity": "24h", "requires_approval": false}}
	if status, body := secretsReqKey(t, h, http.MethodPost, path, requester, "active-web-create", create); status != http.StatusCreated {
		t.Fatalf("first profile version: %d %s", status, body)
	}
	edit := map[string]any{"name": name, "spec": map[string]any{"max_validity": "48h", "requires_approval": false}}
	status, body := secretsReqKey(t, h, http.MethodPost, path, requester, "active-web-edit", edit)
	var parked struct {
		ApprovalID string `json:"approval_id"`
	}
	if status != http.StatusAccepted || json.Unmarshal(body, &parked) != nil || parked.ApprovalID == "" {
		t.Fatalf("policy widening should be parked: %d %s", status, body)
	}
	active, err := h.store.GetActiveProfile(t.Context(), h.tenant, name)
	if err != nil || active.Version != 1 {
		t.Fatalf("unreviewed rule changed active version: %+v, %v", active, err)
	}
	approvalPath := "/api/v1/profiles/approvals/" + parked.ApprovalID + "/approvals"
	if status, body := secretsReqKey(t, h, http.MethodPost, approvalPath, requester, "active-web-self", map[string]any{"reason": "mine"}); status != http.StatusForbidden {
		t.Fatalf("requester approved own widening: %d %s", status, body)
	}
	active, err = h.store.GetActiveProfile(t.Context(), h.tenant, name)
	if err != nil || active.Version != 1 {
		t.Fatalf("self-review changed active version: %+v, %v", active, err)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, approvalPath, reviewer, "active-web-review", map[string]any{"reason": "reviewed exact lifetime"}); status != http.StatusOK {
		t.Fatalf("independent review: %d %s", status, body)
	}
	active, err = h.store.GetActiveProfile(t.Context(), h.tenant, name)
	if err != nil || active.Version != 2 {
		t.Fatalf("reviewed rule not active: %+v, %v", active, err)
	}
	var spec struct {
		MaxValidity string `json:"max_validity"`
	}
	if err := json.Unmarshal(active.Spec, &spec); err != nil || spec.MaxValidity != "48h" {
		t.Fatalf("reviewed spec differs: %s, %v", active.Spec, err)
	}
}

// createReviewedProfile creates a rule that another person has to look at first: it lets a
// requester have, without a review, what a rule in force gives only after one.
func createReviewedProfile(t *testing.T, h *servedHarness, author, reviewer, key string, rule map[string]any) {
	t.Helper()
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", author, key, rule)
	if status != http.StatusAccepted {
		t.Fatalf("create the rule %s = %d %s, want it to wait for a review", key, status, body)
	}
	approveServedProfileChange(t, h, reviewer, body)
}

func approveServedProfileChange(t *testing.T, h *servedHarness, reviewer string, response []byte) {
	t.Helper()
	var parked struct {
		ApprovalID string `json:"approval_id"`
	}
	if err := json.Unmarshal(response, &parked); err != nil || parked.ApprovalID == "" {
		t.Fatalf("profile edit did not return an approval id: %s (%v)", response, err)
	}
	path := "/api/v1/profiles/approvals/" + parked.ApprovalID + "/approvals"
	if status, body := secretsReqKey(t, h, http.MethodPost, path, reviewer, "review-"+parked.ApprovalID, map[string]any{"reason": "reviewed exact profile change"}); status != http.StatusOK {
		t.Fatalf("independent profile review: %d %s", status, body)
	}
}

func TestOlderProfileProposalCannotReplaceANewerReviewedRule(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "stale profile proposal tenant")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "stale-profile-requester", "profiles:read", "profiles:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "stale-profile-reviewer", "profiles:read", "profiles:write")
	name := "concurrent-web-rule"
	path := "/api/v1/profiles"
	if status, body := secretsReqKey(t, h, http.MethodPost, path, requester, "concurrent-web-create", map[string]any{
		"name": name, "spec": map[string]any{"max_validity": "24h"},
	}); status != http.StatusCreated {
		t.Fatalf("first version: %d %s", status, body)
	}
	proposal := func(key, validity string) string {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, path, requester, key, map[string]any{
			"name": name, "spec": map[string]any{"max_validity": validity},
		})
		var parked struct {
			ApprovalID string `json:"approval_id"`
		}
		if status != http.StatusAccepted || json.Unmarshal(body, &parked) != nil || parked.ApprovalID == "" {
			t.Fatalf("park %s: %d %s", validity, status, body)
		}
		return parked.ApprovalID
	}
	older := proposal("concurrent-web-older", "48h")
	newer := proposal("concurrent-web-newer", "12h")
	approve := func(key, id string) (int, []byte) {
		t.Helper()
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles/approvals/"+id+"/approvals", reviewer, key,
			map[string]any{"reason": "reviewed current rule and exact proposal"})
	}
	if status, body := approve("concurrent-web-newer-review", newer); status != http.StatusOK {
		t.Fatalf("approve newer proposal: %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/profiles/approvals/"+older, reviewer, nil); status != http.StatusOK || !json.Valid(body) {
		t.Fatalf("read stale proposal: %d %s", status, body)
	} else {
		var record struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(body, &record); err != nil || record.State != "superseded" {
			t.Fatalf("stale proposal still appears actionable: %s %v", body, err)
		}
	}
	if status, body := approve("concurrent-web-older-review", older); status != http.StatusConflict {
		t.Fatalf("stale proposal replaced newer rule: %d %s", status, body)
	}
	active, err := h.store.GetActiveProfile(t.Context(), h.tenant, name)
	if err != nil || active.Version != 2 {
		t.Fatalf("newer version lost: %+v %v", active, err)
	}
	var spec struct {
		MaxValidity string `json:"max_validity"`
	}
	if err := json.Unmarshal(active.Spec, &spec); err != nil || spec.MaxValidity != "12h" {
		t.Fatalf("newer reviewed spec changed: %s %v", active.Spec, err)
	}
}

// The requester takes a waiting rule change back with the command that takes every other
// request back, and the same create run again after the approval opens no second request.
func TestServedProfileChangeRequestIsWithdrawnAndNotAskedTwice(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "profile request tenant")
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "rule-author", "profiles:read", "profiles:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "rule-reviewer", "profiles:read", "profiles:write")
	rule := map[string]any{"name": "release-rule", "spec": map[string]any{"requires_approval": true, "max_validity": "24h"}}

	waiting := func(key string) string {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", requester, key, rule)
		var parked struct {
			ApprovalRequestID string `json:"approval_request_id"`
		}
		if status != http.StatusAccepted || json.Unmarshal(body, &parked) != nil || parked.ApprovalRequestID == "" {
			t.Fatalf("create %s = %d %s; want it to wait", key, status, body)
		}
		return parked.ApprovalRequestID
	}
	first := waiting("rule-1")
	withdraw := "/api/v1/approval-requests/" + first + "/withdrawals"
	if status, body := secretsReqKey(t, h, http.MethodPost, withdraw, reviewer, "other-withdraws", map[string]any{}); status != http.StatusNotFound {
		t.Fatalf("another person takes the request back: %d %s; want not found", status, body)
	}
	status, body := secretsReqKey(t, h, http.MethodPost, withdraw, requester, "author-withdraws", map[string]any{})
	var withdrawn struct {
		Status      string `json:"status"`
		EndedReason string `json:"ended_reason"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &withdrawn) != nil || withdrawn.Status != "superseded" || withdrawn.EndedReason != "withdrawn_by_requester" {
		t.Fatalf("the requester takes the request back: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles/approvals/"+first+"/approvals", reviewer, "late-approval", map[string]any{}); status == http.StatusOK && strings.Contains(string(body), `"state":"issued"`) {
		t.Fatalf("a request that was taken back was applied: %d %s", status, body)
	}

	second := waiting("rule-2")
	if second == first {
		t.Fatal("the withdrawn request is asked again")
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles/approvals/"+second+"/approvals", reviewer, "review-2", map[string]any{}); status != http.StatusOK {
		t.Fatalf("review: %d %s", status, body)
	}
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", requester, "rule-3", rule)
	if status != http.StatusCreated || !strings.Contains(string(body), `"version":1`) {
		t.Fatalf("the same create after the approval: %d %s; want the version that was approved", status, body)
	}
	listed, err := h.srv.orch.ListProfileEditApprovals(t.Context(), h.tenant)
	if err != nil || len(listed) != 2 {
		t.Fatalf("requests = %d, %v; want the withdrawn one and the approved one only", len(listed), err)
	}
	// Somebody else asking for the same is told that nothing has to change either way: their
	// request is their own.
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", reviewer, "rule-4", rule); status != http.StatusAccepted {
		t.Fatalf("another person's identical save: %d %s; want it reviewed", status, body)
	}
}
