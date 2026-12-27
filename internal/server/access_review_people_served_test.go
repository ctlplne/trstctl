// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// A review of everybody lists members with their roles and access keys; a revoke decision
// removes the role or the person and the item closes when that is true. Nobody decides the
// review of their own access.
func TestServedAccessReviewOfPeopleRolesAndKeys(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	lead := seedScopedTokenSubject(t, h.store, h.tenant, "review-lead", "*")
	bob := seedScopedTokenSubject(t, h.store, h.tenant, "review-bob", "*")
	post := func(path, who, key string, body any) (int, []byte) {
		t.Helper()
		return secretsReqKey(t, h, http.MethodPost, path, who, key, body)
	}
	for _, member := range []map[string]any{
		{"subject": "review-bob", "roles": []string{"admin"}},
		{"subject": "erin.leaver", "roles": []string{"operator", "viewer"}},
		{"subject": "sam.stays", "roles": []string{"operator", "viewer"}},
	} {
		subject := member["subject"].(string)
		delete(member, "subject")
		if status, raw := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/members/"+subject, lead, "people-"+subject, member); status >= 300 {
			t.Fatalf("member: %d %s", status, raw)
		}
	}
	status, raw := post("/api/v1/access/reviews/generate", lead, "people-generate",
		map[string]any{"name": "everybody", "source": "people_and_keys", "reviewer_subject": "review-bob"})
	var generated struct {
		Campaign q1Campaign `json:"campaign"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &generated) != nil {
		t.Fatalf("generate: %d %s", status, raw)
	}
	campaign := generated.Campaign
	items := map[string]q1Item{}
	for _, item := range campaign.Items {
		items[item.NHIID] = item
		if strings.HasSuffix(item.NHIID, ":review-bob") {
			t.Errorf("the reviewer reviews themselves: %+v", item)
		}
	}
	decide := func(nhiID, key string) q1Item {
		t.Helper()
		item, ok := items[nhiID]
		if !ok {
			t.Fatalf("no item %s in %s", nhiID, raw)
		}
		status, body := post("/api/v1/access/reviews/"+campaign.ID+"/items/"+item.ItemID+"/decision", bob, key,
			map[string]any{"decision": "revoked", "reason": "no longer needed"})
		var after q1Campaign
		if status != http.StatusOK || json.Unmarshal(body, &after) != nil {
			t.Fatalf("decide %s: %d %s", nhiID, status, body)
		}
		for _, updated := range after.Items {
			if updated.ItemID == item.ItemID {
				return updated
			}
		}
		t.Fatalf("item %s is gone", nhiID)
		return q1Item{}
	}
	if got := decide("member-role:operator:sam.stays", "people-role"); got.RevocationStatus != "requested" {
		t.Fatalf("role removal = %+v", got)
	}
	if got := decide("member:erin.leaver", "people-person"); got.RevocationStatus != "requested" {
		t.Fatalf("person removal = %+v", got)
	}
	sam, err := h.store.GetTenantMember(t.Context(), h.tenant, "sam.stays")
	if err != nil || len(sam.Roles) != 1 || sam.Roles[0] != "viewer" {
		t.Fatalf("sam = %+v, %v", sam, err)
	}
	erin, err := h.store.GetTenantMember(t.Context(), h.tenant, "erin.leaver")
	if err != nil || erin.Status == "active" {
		t.Fatalf("erin = %+v, %v", erin, err)
	}
	// The leader's reconcile closes an item once what it asked for reads true.
	actorCtx := events.ContextWithActor(t.Context(), events.Actor{Subject: nhiReviewReconcileActor})
	if _, err := h.srv.api.ReconcileNHIReviewRevocations(actorCtx, h.tenant, time.Now().UTC().Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/access/reviews/"+campaign.ID, lead, nil)
	if status != http.StatusOK || strings.Count(string(body), `"revocation_status":"closed"`) != 2 {
		t.Fatalf("closed items = %d %s", status, body)
	}
}
