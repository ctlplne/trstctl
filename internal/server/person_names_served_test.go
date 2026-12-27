// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// With single sign-on the history holds an ID that nobody knows. A reader who may read people
// sees the name and address beside it, another reader sees the ID alone, the record keeps the
// ID, and an erased person has no name anywhere.
func TestServedAnswersNameAPersonOnlyToWhoMayReadPeople(t *testing.T) {
	h, _, _, admin := providerWorkspace(t)
	tenant, ctx := h.tenant, t.Context()
	const subject = "00u1a2b3c4d5e6f7g8h9"
	const named = "Priya Raman <priya.raman@example.com>"
	if err := h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return h.store.ApplySSOSignInTx(ctx, tx, tenant, privacy.SubjectRef(tenant, subject), subject,
			"Priya Raman", "priya.raman@example.com", "oidc", []string{"operator"}, "group_rule", time.Now().UTC(), 1)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.UpsertTenantMember(events.ContextWithActor(ctx, events.Actor{Subject: subject}), tenant,
		store.TenantMember{Subject: "colleague", Roles: []string{"viewer"}}); err != nil {
		t.Fatal(err)
	}
	reader := seedServedAPIToken(t, ctx, h.store, tenant, "auditor", []string{"audit:read"})
	peopleReader := seedServedAPIToken(t, ctx, h.store, tenant, "people-auditor", []string{"audit:read", "access:read"})
	history := func(token string) string {
		t.Helper()
		status, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/audit/events?limit=200", token, "", nil)
		if status != http.StatusOK || !strings.Contains(string(body), subject) {
			t.Fatalf("history = %d %s", status, body)
		}
		return string(body)
	}
	var answer struct {
		Events []struct {
			Actor map[string]any `json:"actor"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(history(peopleReader)), &answer); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range answer.Events {
		if event.Actor["subject"] == subject {
			found = event.Actor["subject_person"] == named
		}
	}
	if !found {
		t.Fatalf("a reader of people sees no name beside the ID: %+v", answer.Events)
	}
	if body := history(reader); strings.Contains(body, "Priya") || strings.Contains(body, "priya.raman") {
		t.Fatalf("a reader without access:read sees the name: %s", body)
	}

	status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/privacy/subject-erasures/preview", admin, "",
		map[string]string{"subject": subject, "reason": "asked for by the person"})
	var review struct {
		NormalizedRequest map[string]any `json:"normalized_request"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &review) != nil {
		t.Fatalf("preview of the erasure = %d %s", status, body)
	}
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/privacy/subject-erasures", admin, "erase-1", review.NormalizedRequest); status >= http.StatusMultipleChoices {
		t.Fatalf("erasure = %d %s", status, body)
	}
	if status, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/audit/events?limit=200", peopleReader, "", nil); status != http.StatusOK ||
		strings.Contains(string(body), "Priya") || strings.Contains(string(body), "priya.raman") {
		t.Fatalf("history after the erasure = %d %s", status, body)
	}
}
