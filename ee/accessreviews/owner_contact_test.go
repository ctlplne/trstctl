// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/internal/store"
)

// The rule "owner" finds the address of a team's record, a row that goes to the
// named person instead says so, and a round starts without a request body.
func TestOwnerRuleReadsTheTeamsAddressAndSaysWhenItDoesNot(t *testing.T) {
	e := departments(t)
	reachable := e.world.owner(store.OwnerTeam, "platform-team", "paylead@x.test", "Platform")
	silent := e.world.owner(store.OwnerTeam, "quiet-team", "nobody@x.test", "Platform")
	ids := map[string]string{}
	for name, owner := range map[string]string{"web": reachable.ID, "batch": silent.ID} {
		identity, err := e.orch.CreateIdentity(t.Context(), e.tenant, store.Identity{TenantID: e.tenant, Kind: store.KindWorkloadIdentity, Name: name, OwnerID: owner})
		e.ok(err)
		ids[name] = "id:" + identity.ID
	}
	var campaign accessreviews.CampaignView
	e.must("admin", http.MethodPost, "/api/v1/access/campaigns", map[string]any{"name": "Platform",
		"scope":        map[string]any{"type": "department", "value": "Platform"},
		"reviewers":    []any{map[string]any{"kind": "owner"}, map[string]any{"kind": "named", "subjects": []string{"cfo"}}},
		"every_months": 3, "window_days": 14, "remind_days": 7, "escalate_days": 3, "undecided": "leave", "escalate_to": "cfo"}, &campaign)
	var round accessreviews.RoundView
	e.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+campaign.ID+"/rounds", nil, &round)
	if got := row(t, round, ids["web"]); got.Reviewer != "paylead" || got.ReviewerRule != "owner named by the owner record" {
		t.Errorf("team address: reviewed by %q (%s)", got.Reviewer, got.ReviewerRule)
	}
	if got := row(t, round, ids["batch"]); got.Reviewer != "cfo" || got.ReviewerRule != "named reviewer: the owner record names nobody who can review this" {
		t.Errorf("fallback: reviewed by %q (%s)", got.Reviewer, got.ReviewerRule)
	}
}
