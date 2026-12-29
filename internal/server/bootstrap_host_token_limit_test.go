// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"
)

// A token of the deployment host for a customer that its own people hold ends within the limit.
func TestHostTokenForAHeldCustomerEndsWithinTheLimit(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	long, short := now.Add(90*24*time.Hour), now.Add(time.Hour)
	for name, planned := range map[string]*time.Time{"the deployment default": &long, "no end": nil} {
		got, err := hostTokenExpiry(0, planned, 24*time.Hour, now)
		if err != nil || !got.Equal(now.Add(24*time.Hour)) {
			t.Errorf("%s: end = %v %v, want 24 hours", name, got, err)
		}
	}
	if got, err := hostTokenExpiry(time.Hour, &short, 24*time.Hour, now); err != nil || !got.Equal(short) {
		t.Errorf("a shorter token = %v %v", got, err)
	}
	if _, err := hostTokenExpiry(72*time.Hour, &long, 24*time.Hour, now); err == nil {
		t.Error("a token of 72 hours was made although the customer allows 24")
	}
}
