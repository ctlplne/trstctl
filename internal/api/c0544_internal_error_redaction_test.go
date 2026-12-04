// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestC0544RedactorMasksLongEscapedAndUnterminatedQuotes proves the 500-path
// log redactor masks before truncating and handles escaped and unterminated
// quotes.
func TestC0544RedactorMasksLongEscapedAndUnterminatedQuotes(t *testing.T) {
	for name, msg := range map[string]string{
		"escaped quote":      `bad value "ab\"SECRETTAIL" here`,
		"unterminated":       `bad value "SECRETTAIL never closed`,
		"unterminated apos":  `bad value 'SECRETTAIL never closed`,
		"long quoted value":  `bad value "` + strings.Repeat("x", 300) + `SECRETTAIL"`,
		"long before quoted": strings.Repeat("y", 235) + ` "SECRETTAIL"`,
	} {
		got := truncateForLog(redactQuoted(msg), 240)
		if strings.Contains(got, "SECRETTAIL") || strings.Contains(got, "xxxxxxxx") {
			t.Fatalf("%s: value in the clear: %q", name, got)
		}
	}
	cut := truncateForLog(strings.Repeat("é", 200), 241)
	if !utf8.ValidString(cut) {
		t.Fatalf("truncation split a rune: %q", cut)
	}
}
