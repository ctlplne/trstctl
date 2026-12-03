// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"testing"
	"time"
)

// N0064: a later collection dates a new connection from the previous read, not
// from the start of the whole lookback.
func TestN0064MySQLSignInEarliestNarrowsToPreviousRead(t *testing.T) {
	since := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if got := mysqlSignInEarliest(since, time.Time{}); !got.Equal(since) {
		t.Fatalf("first read earliest %s, want the lookback start", got)
	}
	last := since.Add(50 * time.Minute)
	if got := mysqlSignInEarliest(since, last); !got.Equal(last) {
		t.Fatalf("later read earliest %s, want the previous read %s", got, last)
	}
}
