// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"testing"
	"time"
)

// A client that names an end date in newOrder (RFC 8555 section 7.4) asks for a
// lifetime; one that names none leaves it to the certificate profile.
func TestOrderNotAfterBecomesTheRequestedLifetime(t *testing.T) {
	request, err := ParseOrderRequest([]byte(`{"identifiers":[{"type":"dns","value":"printer.example.test"}],"notAfter":"2027-12-24T12:00:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2027, 12, 24, 12, 0, 0, 0, time.UTC)
	if !request.NotAfter.Equal(want) {
		t.Fatalf("notAfter = %s, want %s", request.NotAfter, want)
	}
	o := &order{notAfter: request.NotAfter}
	now := want.Add(-100 * 24 * time.Hour)
	if got := o.requestedLifetime(now); got != 100*24*time.Hour {
		t.Fatalf("requested lifetime = %s, want 100 days", got)
	}
	if got := (&order{}).requestedLifetime(now); got != 0 {
		t.Fatalf("an order with no notAfter asks for %s, want none", got)
	}
	if got := o.requestedLifetime(want.Add(time.Hour)); got != time.Second {
		t.Fatalf("an end date already past asks for %s, want the shortest lifetime", got)
	}
	if _, err := ParseOrderRequest([]byte(`{"identifiers":[{"type":"dns","value":"a.example.test"}],"notAfter":"next year"}`)); err == nil {
		t.Fatal("a notAfter that is not an RFC 3339 time was accepted")
	}
	payload := notAfterUnix(want)
	if got := notAfterFromUnix(payload); !got.Equal(want) || !notAfterFromUnix(0).IsZero() {
		t.Fatalf("notAfter does not survive the stored order: %s", got)
	}
}
