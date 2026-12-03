// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"testing"

	"trstctl.com/trstctl/internal/auditanchor"
)

// C0386: superseded anchors are refused when a cadence is required (unless
// allowed) or when explicitly demanded; clean series always pass.
func TestC0386SupersededAnchorsRefusal(t *testing.T) {
	superseded := auditanchor.VerificationResult{AnchorSeries: &auditanchor.SeriesResult{SupersededByErasure: 1}}
	clean := auditanchor.VerificationResult{AnchorSeries: &auditanchor.SeriesResult{}}
	for _, tc := range []struct {
		name                   string
		res                    auditanchor.VerificationResult
		cadence, refuse, allow bool
		wantErr                bool
	}{
		{"cadence default refuses", superseded, true, false, false, true},
		{"cadence allowed", superseded, true, false, true, false},
		{"explicit refuse overrides allow", superseded, true, true, true, true},
		{"no cadence accepts", superseded, false, false, false, false},
		{"no cadence explicit refuse", superseded, false, true, false, true},
		{"clean series", clean, true, true, false, false},
		{"no series", auditanchor.VerificationResult{}, true, true, false, false},
	} {
		if err := supersededAnchorsRefusal(tc.res, tc.cadence, tc.refuse, tc.allow); (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}
