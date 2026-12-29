// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/internal/authz"
)

// Who may offboard somebody, or take a role away, by hand and who may through a review agree
// in every case.
func TestByHandAndByReviewAgree(t *testing.T) {
	w := newWorld(t)
	w.role("reviewer", authz.AccessReview, authz.AccessRead)
	w.role("desk", authz.AccessReview, authz.AccessRead, authz.AccessWrite)
	w.role("lead", authz.AccessReview, authz.AccessRead, authz.AccessWrite, authz.AccessRoleAssign)
	w.member("admin", "admin")
	w.member("spare", "admin")
	actors := []string{"spare", "olga", "rita", "dana", "lea"}
	w.member("olga", "operator")
	w.member("rita", "reviewer")
	w.member("dana", "desk")
	w.member("lea", "lead")
	targets := []string{"admin", "operator", "viewer", "reviewer"}
	name := func(way, actor, target, act string) string {
		return fmt.Sprintf("%s-%s-%s-%s", way, actor, target, act)
	}
	for _, actor := range actors {
		for _, target := range targets {
			for _, act := range []string{"offboard", "role"} {
				w.member(name("hand", actor, target, act), target, "viewer")
				w.member(name("review", actor, target, act), target, "viewer")
			}
		}
	}
	var round accessreviews.RoundView
	id := w.campaign("admin", map[string]any{"name": "q", "scope": map[string]any{"type": "organization", "kinds": []string{"person", "role"}},
		"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"admin"}}}, "every_months": 0, "escalate_to": "admin",
		"first_start": time.Now().Add(time.Hour)})
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+id+"/rounds", map[string]any{}, &round)
	for _, actor := range actors {
		for _, target := range targets {
			for _, act := range []string{"offboard", "role"} {
				hand, reviewed := name("hand", actor, target, act), name("review", actor, target, act)
				ref := "member:" + reviewed
				var byHand int
				if act == "offboard" {
					byHand, _ = w.call(actor, http.MethodPost, "/api/v1/access/members/"+hand+"/offboard", map[string]any{"reason": "x"}, nil)
				} else {
					ref = "member-role:" + target + ":" + reviewed
					left := []string{"viewer"}
					if target == "viewer" {
						ref, left = "member-role:viewer:"+reviewed, []string{}
					}
					byHand, _ = w.call(actor, http.MethodPut, "/api/v1/access/members/"+hand,
						map[string]any{"display_name": hand, "email": hand + "@x.test", "roles": left, "source": "manual"}, nil)
				}
				item := row(t, round, ref)
				// An administrator of the review gives the row to the actor, who decides it.
				w.must("admin", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/reassign",
					map[string]any{"item_ids": []string{item.ID}, "reviewer": actor, "reason": "table"}, nil)
				w.must(actor, http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions",
					map[string]any{"decisions": []any{map[string]any{"item_id": item.ID, "decision": "withdraw", "reason": "table"}}}, nil)
				after := row(t, w.round("admin", round.ID), ref)
				gone := after.Withdrawal == accessreviews.WithdrawalProven
				// A role that the one that stays gives in full too is taken away and stays
				// reported: the person holds the same rights.
				same := act == "role" && target == "viewer"
				if byHandDid := byHand < 300; !same && byHandDid != gone {
					t.Errorf("%s, %s of a %s: by hand %d, through the review %s (%s)", actor, act, target, byHand, after.Withdrawal, after.Detail)
				}
			}
		}
	}
}
