// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

func (w *world) reviewNamed(by string, def map[string]any) string {
	w.t.Helper()
	var out accessreviews.CampaignView
	w.must(by, http.MethodPost, "/api/v1/access/campaigns", def, &out)
	return out.ID
}

// Two people decide. "A person from whom the requester took the right within the last thirty
// days still counts", so that one administrator cannot first take the right from everybody
// else and then make another administrator alone. A review that the same administrator
// decides takes the right too: by hand it is noted, by the worker it is not.
func TestNobodyStandsAloneAfterTheirOwnReview(t *testing.T) {
	for _, way := range []string{"by hand", "withdraw in the review", "an exception that runs out after a minute", "silence in the first administrator's review"} {
		t.Run(way, func(t *testing.T) {
			w := newWorld(t)
			w.role("reviewer", authz.AccessReview, authz.AccessRead)
			w.member("first", "admin")
			w.member("second", "admin", "viewer")
			w.member("vera", "reviewer")
			w.member("friend", "viewer")
			w.api = w.newAPI(api.WithAccessCampaigns(w.service), api.WithEventLog(w.log), api.WithRegulatedGovernance(true))

			makeAdmin := func() (int, string) {
				return w.call("first", http.MethodPut, "/api/v1/access/members/friend",
					map[string]any{"display_name": "Friend", "email": "friend@x.test", "roles": []string{"admin"}, "source": "manual", "reason": "help"}, nil)
			}
			if code, text := makeAdmin(); code < 300 {
				t.Fatalf("control: while second can decide, first is not asked: %d %s", code, text)
			}
			review := func(reviewer, undecided string) (accessreviews.RoundView, accessreviews.ItemView) {
				id := w.reviewNamed("first", map[string]any{"name": "q", "scope": map[string]any{"type": "organization", "kinds": []string{"role"}},
					"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{reviewer}}}, "every_months": 0, "window_days": 1, "undecided": undecided,
					"escalate_to": "first", "first_start": w.clock.Add(24 * time.Hour)})
				var round accessreviews.RoundView
				w.must("first", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
				return round, row(t, round, "member-role:admin:second")
			}
			switch way {
			case "by hand":
				w.must("first", http.MethodPut, "/api/v1/access/members/second",
					map[string]any{"display_name": "Second", "email": "second@x.test", "roles": []string{"viewer"}, "source": "manual"}, nil)
			case "withdraw in the review":
				round, item := review("first", "leave")
				w.must("first", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
					map[string]any{"decisions": []any{map[string]any{"item_id": item.ID, "decision": "withdraw", "reason": "reorganized"}}}, nil)
			case "an exception that runs out after a minute":
				round, item := review("first", "leave")
				w.must("first", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
					map[string]any{"decisions": []any{map[string]any{"item_id": item.ID, "decision": "exception", "reason": "until the handover", "control": "none",
						"accountable": "vera", "ends_at": w.clock.Add(time.Minute)}}}, nil)
				w.clock = w.clock.Add(2 * time.Minute)
				w.tick()
				w.tick()
			case "silence in the first administrator's review":
				review("vera", "withdraw")
				w.clock = w.clock.Add(25 * time.Hour)
				w.tick()
				w.tick()
			}
			m, err := w.st.GetTenantMember(t.Context(), w.tenant, "second")
			w.ok(err)
			if slices.Contains(m.Roles, "admin") {
				t.Fatalf("second still is an administrator: %v", m.Roles)
			}
			code, text := makeAdmin()
			t.Logf("first makes friend an administrator: %d %.260s", code, text)
			friend, err := w.st.GetTenantMember(t.Context(), w.tenant, "friend")
			w.ok(err)
			if slices.Contains(friend.Roles, "admin") {
				t.Errorf("first took second's role away through %q and then made friend an administrator without a second person", way)
			}
		})
	}
}
