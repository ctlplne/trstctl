// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"strings"
	"testing"
	"time"
)

// What is left of a certificate is shared equally: every person who is asked gets as long as
// the others, and as long is left for the team.
func TestExpiryDeadlineSharesTheTimeThatIsLeft(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	end := now.Add(6 * time.Minute)
	e := &ExpiryOwners{window: time.Hour}
	deadline := func(from, to time.Time, backups int) time.Time {
		due, _ := e.deadline(from, to, backups)
		return due
	}
	first := deadline(now, end, 1)
	if first != now.Add(2*time.Minute) {
		t.Fatalf("the owner of a certificate with one backup has until %s, want two of six minutes", first)
	}
	if second := deadline(first, end, 0); second != now.Add(4*time.Minute) {
		t.Fatalf("the backup has until %s, want two more minutes", second)
	}
	if alone := deadline(now, end, 0); alone != now.Add(3*time.Minute) {
		t.Fatalf("an owner without a backup has until %s, want half of the time", alone)
	}
	e.window = time.Minute
	if short := deadline(now, end, 1); short != now.Add(time.Minute) {
		t.Fatalf("a shorter answer time from the settings gives %s", short)
	}
}

// A deadline that the certificate shortened says so, for lifetimes of 6 minutes, 1 hour,
// 1 day and 47 days, with the owner and one backup.
func TestExpiryDeadlineSaysWhyItIsShort(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	e := &ExpiryOwners{window: 3 * time.Minute}
	for name, tc := range map[string]struct {
		life    time.Duration
		short   bool
		wantDue time.Duration
	}{
		"6 minutes": {6 * time.Minute, true, 2 * time.Minute},
		"1 hour":    {time.Hour, false, 3 * time.Minute},
		"1 day":     {24 * time.Hour, false, 3 * time.Minute},
		"47 days":   {47 * 24 * time.Hour, false, 3 * time.Minute},
	} {
		end := now.Add(tc.life)
		due, limited := e.deadline(now, end, 1)
		if due != now.Add(tc.wantDue) || limited != tc.short {
			t.Errorf("%s: due in %s, limited %t; want %s, %t", name, due.Sub(now), limited, tc.wantDue, tc.short)
		}
		note := ExpiryRequest{DueAt: due, LimitedByExpiry: limited}.ShortDeadlineNote(end)
		if tc.short != strings.Contains(note, "the certificate ends at "+end.Format(time.RFC3339)) {
			t.Errorf("%s: note = %q", name, note)
		}
	}
}
