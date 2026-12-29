// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A rule copied yesterday must never be presented as an edit of today's rule.
// The precondition protects the interval before a review request exists.
func TestProfileProposalPinsTheVersionTheAuthorRead(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "profile draft version")
	author := seedScopedTokenSubject(t, h.store, h.tenant, "draft-author", "profiles:read", "profiles:write")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "draft-reviewer", "profiles:read", "profiles:write")
	propose := func(key string, base any, hours string, want int) []byte {
		t.Helper()
		body := map[string]any{"name": "app-rule", "spec": map[string]any{"max_validity": hours}, "expected_active_version": base}
		got, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", author, key, body)
		if got != want {
			t.Fatalf("%s = %d %s, want %d", key, got, raw, want)
		}
		return raw
	}
	propose("no-active-rule", 1, "144h", http.StatusConflict)
	for _, bad := range []struct {
		key   string
		value any
	}{{"zero", 0}, {"negative", -1}, {"decimal", 1.5}, {"null", nil}, {"string", "1"}} {
		propose(bad.key, bad.value, "144h", http.StatusBadRequest)
	}
	if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/profiles", author, "create", map[string]any{"name": "app-rule", "spec": map[string]any{"max_validity": "168h"}}); code != http.StatusCreated {
		t.Fatalf("initial version = %d %s", code, body)
	}
	raw := propose("v1-edit", 1, "192h", http.StatusAccepted)
	approveServedProfileChange(t, h, reviewer, raw)
	replay := propose("v1-edit", 1, "192h", http.StatusAccepted)
	var first, second struct {
		ID string `json:"approval_id"`
	}
	if json.Unmarshal(raw, &first) != nil || json.Unmarshal(replay, &second) != nil || first.ID == "" || first != second {
		t.Fatal("retry did not return the original accepted request")
	}
	propose("old-draft", 1, "144h", http.StatusConflict)
	propose("future-draft", 3, "144h", http.StatusConflict)
	requests, err := h.store.ListProfileEditApprovals(t.Context(), h.tenant)
	if err != nil || len(requests) != 1 || requests[0].ID != first.ID || requests[0].ExpectedActiveVersion != 1 {
		t.Fatalf("stale draft created another review, requests=%d err=%v", len(requests), err)
	}
	active, err := h.store.GetActiveProfile(t.Context(), h.tenant, "app-rule")
	if err != nil || active.Version != 2 {
		t.Fatalf("draft changed active rule, got v%d, err=%v", active.Version, err)
	}
	propose("v2-edit", 2, "144h", http.StatusAccepted)
}
