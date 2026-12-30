// SPDX-License-Identifier: BUSL-1.1

package cloudhttp

import (
	"net/http"
	"testing"
	"time"
)

func TestRetryAfterAcceptsOnlyHTTPDatesOrDeltaSeconds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	date := now.Add(3 * time.Minute)
	if got := retryAfter(date.Format(http.TimeFormat)); !got.Equal(date) {
		t.Fatal("HTTP-date delay lost")
	}
	if got := retryAfter("9"); got.Before(now.Add(9*time.Second)) || got.After(time.Now().Add(9*time.Second)) {
		t.Fatal("delay-seconds lost")
	}
	for _, invalid := range []string{"", "-1", "8 minutes", "99,120", "credential text", "99999999999999999999999999"} {
		if !retryAfter(invalid).IsZero() {
			t.Fatal("malformed delay accepted")
		}
	}
}
