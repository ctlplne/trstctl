// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"testing"
	"time"
)

// What is left of a certificate is shared equally: every person who is asked gets as long as
// the others, and as long is left for the team.
func TestExpiryDeadlineSharesTheTimeThatIsLeft(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	end := now.Add(6 * time.Minute)
	e := &ExpiryOwners{window: time.Hour}
	first := e.deadline(now, end, 1)
	if first != now.Add(2*time.Minute) {
		t.Fatalf("the owner of a certificate with one backup has until %s, want two of six minutes", first)
	}
	if second := e.deadline(first, end, 0); second != now.Add(4*time.Minute) {
		t.Fatalf("the backup has until %s, want two more minutes", second)
	}
	if alone := e.deadline(now, end, 0); alone != now.Add(3*time.Minute) {
		t.Fatalf("an owner without a backup has until %s, want half of the time", alone)
	}
	e.window = time.Minute
	if short := e.deadline(now, end, 1); short != now.Add(time.Minute) {
		t.Fatalf("a shorter answer time from the settings gives %s", short)
	}
}
