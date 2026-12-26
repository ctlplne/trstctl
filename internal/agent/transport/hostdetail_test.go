// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"strings"
	"testing"
)

func TestHostDetailIsBoundedAndLeavesThePhraseWhole(t *testing.T) {
	joined := JoinHostDetail(RenewInstallFailedReload, []string{"1", "2", "", "3\x1b[31m", "4\u202e", "5", "six\r"})
	phrase, lines := SplitHostDetail(joined)
	if phrase != RenewInstallFailedReload || strings.Join(lines, "|") != "2|3[31m|4|5|six" {
		t.Fatalf("phrase=%q lines=%q", phrase, lines)
	}
	long := BoundHostDetail([]string{"early", strings.Repeat("é", 400)})
	if len(long) != 1 || len(long[0]) > 600 || !strings.HasPrefix(long[0], "é") {
		t.Fatalf("long=%d lines, %d bytes", len(long), len(long[0]))
	}
	if got := JoinHostDetail("phrase", []string{" ", ""}); got != "phrase" {
		t.Fatalf("empty detail changed the phrase: %q", got)
	}
}
