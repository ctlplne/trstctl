// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"fmt"
	"testing"
	"time"
)

// A question about the last days starts where they begin, and reads a handful of events to
// find that place.
func TestSequenceSinceFindsWhereAPeriodBegins(t *testing.T) {
	log := openBackupHistoryTestLog(t)
	ctx := t.Context()
	first := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const days = 60
	for day := range days {
		if _, err := log.Append(ctx, Event{ID: fmt.Sprintf("day-%d", day), Type: "test.day", TenantID: "11111111-1111-4111-8111-111111111111",
			Time: first.AddDate(0, 0, day), Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		at   time.Time
		want uint64
	}{
		"before all of them":  {first.AddDate(-1, 0, 0), 1},
		"on the first":        {first, 1},
		"between two of them": {first.AddDate(0, 0, 41).Add(time.Hour), 43},
		"exactly on one":      {first.AddDate(0, 0, 41), 42},
		"after all of them":   {first.AddDate(1, 0, 0), days + 1},
	} {
		if got, err := log.SequenceSince(ctx, tc.at); err != nil || got != tc.want {
			t.Errorf("%s: %d %v, want %d", name, got, err, tc.want)
		}
	}
}

func TestSequenceSinceOfAnEmptyLog(t *testing.T) {
	if got, err := openBackupHistoryTestLog(t).SequenceSince(t.Context(), time.Now()); err != nil || got != 1 {
		t.Fatalf("%d %v", got, err)
	}
}
