// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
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
