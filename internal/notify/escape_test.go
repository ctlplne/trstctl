// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"strings"
	"testing"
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
