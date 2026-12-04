// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// C0378: only a succeeded scan run can close a moved leaked-secret finding.
func TestC0378OnlySucceededRunsCloseMovedFindings(t *testing.T) {
	for status, want := range map[string]bool{"succeeded": true, "partial": false, "failed": false, "running": false, "": false} {
		if got := closureRunStatusIsEvidence(status); got != want {
			t.Errorf("status %q: evidence = %v, want %v", status, got, want)
		}
	}
}
