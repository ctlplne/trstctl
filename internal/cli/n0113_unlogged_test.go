// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"testing"

	"trstctl.com/trstctl/internal/auditanchor"
)

// N0113: a consistency check against an earlier head fails when the export's
// signed head leaves more than a small tail of anchors outside the log.
func TestN0113UnloggedAnchorsRefusal(t *testing.T) {
	tail := func(n int) auditanchor.VerificationResult {
		return auditanchor.VerificationResult{AnchorLog: &auditanchor.AnchorLogResult{UnloggedTail: n}}
	}
	for _, tc := range []struct {
		name    string
		res     auditanchor.VerificationResult
		earlier bool
		limit   int
		wantErr bool
	}{
		{"replayed head, long tail", tail(40), true, -1, true},
		{"lagging log within default", tail(2), true, -1, false},
		{"one past default", tail(3), true, -1, true},
		{"raised limit", tail(40), true, 64, false},
		{"no earlier head, no limit", tail(40), false, -1, false},
		{"no earlier head, explicit limit", tail(1), false, 0, true},
		{"zero tail, zero limit", tail(0), true, 0, false},
		{"no anchor log", auditanchor.VerificationResult{}, true, 0, false},
	} {
		if err := unloggedAnchorsRefusal(tc.res, tc.earlier, tc.limit); (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}
