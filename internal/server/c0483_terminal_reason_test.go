// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
)

// C0483: an agent-derived terminal reason is capped.
func TestC0483TerminalReasonIsBounded(t *testing.T) {
	got := boundedTerminalReason(strings.Repeat("é", 100000))
	if n := len([]rune(got)); n != maxTerminalReasonRunes {
		t.Fatalf("reason has %d runes", n)
	}
	if boundedTerminalReason("short") != "short" {
		t.Fatal("short reason changed")
	}
}

// C0483: an oversized failed-report detail is refused at the entry.
func TestC0483FailedDetailCappedAtEntry(t *testing.T) {
	big := &transport.ReportJobResultRequest{Outcome: transport.JobOutcomeFailed, Detail: strings.Repeat("x", maxFailedDetailBytes+1)}
	if checkFailedDetailSize(big) == nil {
		t.Fatal("oversized failed detail accepted")
	}
	big.Detail = strings.Repeat("x", maxFailedDetailBytes)
	if checkFailedDetailSize(big) != nil {
		t.Fatal("detail at the cap refused")
	}
	exec := &transport.ReportJobResultRequest{Outcome: transport.JobOutcomeExecuted, Detail: strings.Repeat("x", maxFailedDetailBytes+1)}
	if checkFailedDetailSize(exec) != nil {
		t.Fatal("non-failed outcome must not be capped here")
	}
}
