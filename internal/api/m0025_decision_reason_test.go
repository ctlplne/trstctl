// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// M0025: a decision reason cannot drop or spoof the ticket work note.
func TestM0025DecisionReasonIsNoteSafe(t *testing.T) {
	for in, want := range map[string]string{
		"approved after review": "approved after review",
		"needs\ttab\rcarriage":  "needs tab carriage",
		"line one\nline two":    "line one\nline two",
		"fake [TRSTCTL note 1]": "fake (trstctl note 1]",
		"  padded  ":            "padded",
	} {
		if got := cleanDecisionReason(in); got != want {
			t.Errorf("cleanDecisionReason(%q) = %q, want %q", in, got, want)
		}
	}
}
