// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// A review is assigned only to a reviewer who can decide it. The requester is
// never the reviewer, except the tenant's only operator while single-operator
// mode holds, and that review records the mark.
func TestServedAccessReviewReviewerAuthorityAndSoleOperator(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	for _, m := range []store.TenantMember{
		{Subject: "review-lead", Roles: []string{"operator"}, Source: "test"},
		{Subject: "review-auditor", Roles: []string{"auditor"}, Source: "test"},
	} {
		if _, err := h.srv.orch.UpsertTenantMember(ctx, h.tenant, m); err != nil {
			t.Fatal(err)
		}
	}
	lead := seedScopedTokenSubject(t, h.store, h.tenant, "review-lead", "access:read", "access:write")
	_, tokenID := seedM1Token(t, h, "ci-deployer", "certs:read")
	campaign := func(reviewer string, sole bool) map[string]any {
		body := map[string]any{"name": "CI tokens", "items": []map[string]any{
			{"nhi_id": "token:" + tokenID, "nhi_kind": "api_token", "resource": "trstctl api", "entitlement": "certs:read"}}}
		if reviewer != "" {
			body["reviewer_subject"] = reviewer
		}
		if sole {
			body["single_operator"] = true
		}
		return body
	}
	key := 0
	start := func(body map[string]any) (int, string) {
		key++
		status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/reviews", lead, "review-"+strings.Repeat("x", key), body)
		return status, string(raw)
	}

	if status, raw := start(campaign("review-auditor", false)); status != http.StatusUnprocessableEntity || !strings.Contains(raw, "access:write") {
		t.Fatalf("a reviewer who cannot decide = %d %s; want 422 naming access:write", status, raw)
	}
	if status, raw := start(campaign("review-lead", false)); status != http.StatusBadRequest || !strings.Contains(raw, "single_operator") {
		t.Fatalf("the requester as reviewer = %d %s; want 400 naming single_operator", status, raw)
	}
	if status, raw := start(campaign("", true)); status != http.StatusForbidden {
		t.Fatalf("single_operator with the mode off = %d %s; want 403", status, raw)
	}

	if _, err := h.srv.orch.SetSingleOperator(ctx, h.tenant, true, "review-lead"); err != nil {
		t.Fatal(err)
	}
	// The auditor can only look, so the lead is the tenant's only operator.
	status, raw := start(campaign("", true))
	if status != http.StatusCreated || !strings.Contains(raw, `"sole_operator":true`) || !strings.Contains(raw, `"reviewer_subject":"review-lead"`) {
		t.Fatalf("sole operator review = %d %s", status, raw)
	}
	var created q1Campaign
	if err := json.Unmarshal([]byte(raw), &created); err != nil || len(created.Items) != 1 {
		t.Fatalf("decode the campaign: %v", err)
	}
	if status, raw := start(campaign("", false)); status != http.StatusCreated || strings.Contains(raw, "sole_operator") {
		t.Fatalf("a review open to any other reviewer = %d %s", status, raw)
	}
	decision := "/api/v1/access/reviews/" + created.ID + "/items/" + created.Items[0].ItemID + "/decision"
	status, body := secretsReqKey(t, h, http.MethodPost, decision, lead, "sole-decision", map[string]any{"decision": "certified"})
	if status != http.StatusOK {
		t.Fatalf("the sole operator's decision = %d %s", status, body)
	}
}
