// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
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
