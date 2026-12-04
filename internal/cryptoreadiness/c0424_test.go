// SPDX-License-Identifier: BUSL-1.1

package cryptoreadiness

import (
	"strings"
	"testing"
)

// C0424: a ';' inside free text starts a new cell in a ';'-separator
// spreadsheet, so every segment is neutralized, not only the field start.
func TestC0424SpreadsheetSafeNeutralizesEverySegment(t *testing.T) {
	got := SpreadsheetSafe("alice;=cmd|' /C calc'!A0;ok; @SUM(1)")
	for _, seg := range strings.Split(got, ";") {
		trimmed := strings.TrimLeft(seg, " ")
		if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
			t.Fatalf("segment %q is a formula in %q", seg, got)
		}
	}
	if SpreadsheetSafe("plain;text") != "plain;text" {
		t.Fatal("benign value changed")
	}
}
