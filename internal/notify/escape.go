// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"strings"
	"unicode/utf8"
)

// flattenText replaces line breaks and other control characters with a space,
// so a single-line field cannot start a new line of its own.
func flattenText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
}

// composedLineByLine names the kinds whose detail the server writes as one fact to a line, with
// every name in it already bounded to its line. In any other alert a line break came from
// outside and must not start a line of its own.
var composedLineByLine = map[string]bool{KindApprovalRequest: true, KindUrgentRisk: true}

// MessageLines is an alert's message line by line, for a channel that can show lines.
func MessageLines(a Alert) []string {
	text := FormatMessage(a)
	if !composedLineByLine[a.Kind] {
		return []string{flattenText(text)}
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = flattenText(line)
	}
	return lines
}

// Headline is the first line of an alert's message within limit bytes, for a field that a
// service bounds, such as the summary of an incident.
func Headline(a Alert, limit int) string { return Truncate(MessageLines(a)[0], limit) }

// Truncate cuts text to at most limit bytes at a whole character and says so with an ellipsis.
func Truncate(text string, limit int) string {
	const more = "…"
	if len(text) <= limit {
		return text
	}
	cut := limit - len(more)
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + more
}

// EscapeSlackMrkdwn makes untrusted text render literally in a Slack message
// (C0303, C0440): it escapes the three characters Slack treats as control
// syntax (& < >, which also carry links and @channel mentions) and flattens
// line breaks.
func EscapeSlackMrkdwn(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(flattenText(s))
}

// EscapeTeamsMarkdown makes untrusted text render literally in a Teams
// MessageCard, which renders Markdown: it backslash-escapes the Markdown and
// HTML metacharacters and flattens line breaks. Parentheses are escaped so no
// [text](url) link can form; the plain brackets alerts use stay as they are.
func EscapeTeamsMarkdown(s string) string {
	return strings.NewReplacer(
		`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "(", `\(`, ")", `\)`, "~", `\~`, "|", `\|`, "#", `\#`,
		"&", "&amp;", "<", "&lt;", ">", "&gt;",
	).Replace(flattenText(s))
}
