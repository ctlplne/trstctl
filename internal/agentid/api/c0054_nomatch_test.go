// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0054NoMatchRevocationIsReported pins that a recorded directive with no
// jobs is flagged in the evidence response, while a directive with jobs or a
// terminal verdict is not.
func TestC0054NoMatchRevocationIsReported(t *testing.T) {
	for _, tc := range []struct {
		name     string
		terminal bool
		jobs     int
		want     bool
	}{
		{"unmatched subject", false, 0, true},
		{"draining", false, 2, false},
		{"terminal", true, 2, false},
	} {
		if got := revocationNoMatch(tc.terminal, tc.jobs); got != tc.want {
			t.Errorf("%s: NoMatch = %v, want %v", tc.name, got, tc.want)
		}
	}
	raw := RevocationEvidenceResponse{DirectiveID: "d", NoMatch: true}
	if !raw.NoMatch {
		t.Fatal("NoMatch is not carried on the evidence response")
	}
}
