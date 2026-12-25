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

func TestEndsKeepsTheFileName(t *testing.T) {
	path := "/Users/someone/work/a-long-directory/another-long-directory/yet-another/keys/s09-pay-caB.key"
	got := Ends(path, 40)
	if len([]rune(got)) != 40 || !strings.HasPrefix(got, "/Users/someo") || !strings.HasSuffix(got, "keys/s09-pay-caB.key") || !strings.Contains(got, "…") {
		t.Fatalf("Ends = %q", got)
	}
	if got := Ends("short.key", 40); got != "short.key" {
		t.Fatalf("a short value changed: %q", got)
	}
}
