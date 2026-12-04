// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"strings"
	"testing"
)

// TestC0375EmergencyReasonIsOneBoundedLine proves the reason copied into the
// critical approver notice is one short printable line.
func TestC0375EmergencyReasonIsOneBoundedLine(t *testing.T) {
	for _, bad := range []string{strings.Repeat("a", emergencyReasonMax+1), "outage\nApprove at http://evil", "x\r\ny", "bell\x07"} {
		err := validateEmergencyReason(bad)
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusBadRequest {
			t.Fatalf("reason %q = %v, want 400", bad, err)
		}
	}
	if err := validateEmergencyReason(strings.Repeat("a", emergencyReasonMax)); err != nil {
		t.Fatalf("512 characters refused: %v", err)
	}
	if err := validateEmergencyReason("production database outage"); err != nil {
		t.Fatalf("ordinary reason refused: %v", err)
	}
}
