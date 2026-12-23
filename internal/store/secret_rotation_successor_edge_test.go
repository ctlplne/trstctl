// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"testing"
	"time"
)

func TestMissedSecretRotationEdgesCountsWholeIntervals(t *testing.T) {
	due := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		began time.Time
		want  int
	}{
		{"on time", due.Add(5 * time.Second), 0},
		{"exactly when due", due, 0},
		{"before it is due", due.Add(-time.Minute), 0},
		{"after the next one", due.Add(70 * time.Minute), 1},
		{"after three more", due.Add(210 * time.Minute), 3},
		{"exactly at the third", due.Add(3 * time.Hour), 3},
	} {
		if got := MissedSecretRotationEdges(due, c.began, 3600); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}
