// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
)

// C0367: a second create under an id that already names an access change request
// is refused with 409 before any event is appended, even with a new
// Idempotency-Key, so exactly one created record exists.
func TestServedC0367AccessChangeRequestDuplicateIDConflicts(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "platform-dev@example.test", "access:read", "access:write")

	requestID := "88888888-8888-4888-8888-888888888888"
	create := map[string]any{
		"id":                 requestID,
		"requested_action":   "grant",
		"nhi_id":             "github-app:c0367-deployer",
		"nhi_kind":           "oauth_app",
		"display_name":       "c0367 deployer GitHub App",
		"owner_ref":          "team:platform",
		"resource":           "github:org/prod-infra",
		"entitlement":        "repo:contents:write",
		"change_ref":         "github:trstctl/prod-infra#4822",
		"change_url":         "https://github.com/trstctl/prod-infra/pull/4822",
		"risk":               "high",
		"reason":             "duplicate id must not append a second created event",
		"evidence_refs":      []string{"pull:4822/checks"},
		"required_approvals": 1,
	}
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/requests", tok, "c0367-create-1", create); status != http.StatusCreated {
		t.Fatalf("first create = %d %s", status, body)
	}
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/access/requests", tok, "c0367-create-2", create); status != http.StatusConflict {
		t.Fatalf("duplicate id create = %d %s, want 409", status, body)
	}
	if events := nhiReviewEvents(t, h.log, projections.EventAccessChangeRequestCreated, requestID); len(events) != 1 {
		t.Fatalf("created events for %s = %d, want exactly 1", requestID, len(events))
	}
}
