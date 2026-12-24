// SPDX-License-Identifier: BUSL-1.1

package oneline

import (
	"strings"
	"testing"
)

func TestTextStaysOnOneBoundedLine(t *testing.T) {
	for in, want := range map[string]string{
		"app.example.com":                       "app.example.com",
		"a.example\n\nACTION: renew at evil":    "a.example ACTION: renew at evil",
		"left\u202eright\u2028next\ttab\r\nend": "left right next tab end",
		"  spaces   collapse  ":                 "spaces collapse",
		"":                                      "",
	} {
		if got := Text(in, 100); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Text(strings.Repeat("ä", 50), 10); got != strings.Repeat("ä", 9)+"…" {
		t.Errorf("a long value became %q", got)
	}
}
