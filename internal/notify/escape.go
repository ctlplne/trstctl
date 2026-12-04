// SPDX-License-Identifier: BUSL-1.1

package notify

import "strings"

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
