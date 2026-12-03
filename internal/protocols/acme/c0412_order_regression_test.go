// SPDX-License-Identifier: BUSL-1.1

package acme

import "testing"

// C0412: a challenge-validated event naming "ready" must not move an order
// that has already progressed (processing, valid, invalid) back to ready.
func TestC0412ChallengeEventNeverRegressesAnOrder(t *testing.T) {
	for _, from := range []string{statusProcessing, statusValid, statusInvalid} {
		s := New(nil, AcceptAll{})
		s.orders["o1"] = &order{id: "o1", status: from}
		s.authzs["a1"] = &authorization{id: "a1", orderID: "o1", status: statusValid}
		s.challenges["c1"] = &challenge{id: "c1", authzID: "a1", status: statusValid}
		err := s.applyChallengeValidatedEventLocked(acmeChallengeValidatedEvent{
			ChallengeID: "c1", AuthzID: "a1", OrderID: "o1", OrderStatus: statusReady,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := s.orders["o1"].status; got != from {
			t.Fatalf("order moved from %q to %q", from, got)
		}
	}
	s := New(nil, AcceptAll{})
	s.orders["o1"] = &order{id: "o1", status: statusPending}
	s.authzs["a1"] = &authorization{id: "a1", orderID: "o1"}
	s.challenges["c1"] = &challenge{id: "c1", authzID: "a1"}
	if err := s.applyChallengeValidatedEventLocked(acmeChallengeValidatedEvent{ChallengeID: "c1", AuthzID: "a1", OrderID: "o1", OrderStatus: statusReady}); err != nil {
		t.Fatal(err)
	}
	if s.orders["o1"].status != statusReady {
		t.Fatal("a pending order no longer becomes ready")
	}
}
