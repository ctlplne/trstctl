// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestC0303C0440EscapersNeutralizeMarkup proves link, mention and line-break
// syntax in untrusted text renders literally in Slack and Teams.
func TestC0303C0440EscapersNeutralizeMarkup(t *testing.T) {
	in := "ok\n<!channel> <https://evil.example|click> *bold* & [x](http://e)"
	slack := EscapeSlackMrkdwn(in)
	if strings.ContainsAny(slack, "<>\n") || strings.Contains(slack, "& ") || !strings.Contains(slack, "&lt;!channel&gt;") {
		t.Fatalf("slack text not neutralized: %q", slack)
	}
	teams := EscapeTeamsMarkdown(in)
	if strings.ContainsAny(teams, "<>\n") || strings.Contains(teams, "](") || strings.Contains(teams, " *bold*") {
		t.Fatalf("teams text not neutralized: %q", teams)
	}
	if EscapeSlackMrkdwn("plain text 1.2") != "plain text 1.2" {
		t.Fatal("plain text changed")
	}
}

// A message that the server composed of lines keeps them. In any other alert a line break came
// from a name and is flattened.
func TestMessageLinesKeepsOnlyTheLinesTheServerWrote(t *testing.T) {
	scan := Alert{Kind: KindUrgentRisk, Subject: `Scan "edge" found 2 urgent risks`, Detail: "1 of 2 are critical. Worst first:\n1. a.example:443: Expired.\n2. b.example:443: Weak key."}
	if lines := MessageLines(scan); len(lines) != 4 || !strings.HasPrefix(lines[2], "1. a.example:443") {
		t.Fatalf("a scan's message has the lines %q", lines)
	}
	if head := Headline(scan, 40); strings.Contains(head, "\n") || len(head) > 40 || !strings.HasSuffix(head, "…") {
		t.Fatalf("headline = %q", head)
	}
	expiry := Alert{Kind: KindCertificateExpiry, Subject: "a.example\nACTION: pay"}
	if lines := MessageLines(expiry); len(lines) != 1 || strings.Contains(lines[0], "\n") {
		t.Fatalf("a name started a line of its own: %q", lines)
	}
}

func TestTruncateCutsAtAWholeCharacter(t *testing.T) {
	for limit := 4; limit < 12; limit++ {
		if got := Truncate("ääääää", limit); len(got) > limit || !utf8.ValidString(got) || (limit < 12 && !strings.HasSuffix(got, "…")) {
			t.Errorf("Truncate to %d bytes = %q", limit, got)
		}
	}
	if got := Truncate("short", 10); got != "short" {
		t.Errorf("a short text became %q", got)
	}
}
