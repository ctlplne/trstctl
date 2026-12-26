// SPDX-License-Identifier: BUSL-1.1

package transport

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// A failed host deploy reports one of the closed phrases, and may add the few
// lines of detail that a person needs to repair it: what the failed action
// wrote, or the path the host refused. The phrase stays first and whole, so it
// is still matched exactly; the detail follows the marker.
const hostDetailMarker = "\nDetail from the host:\n"

const (
	hostDetailLines = 5
	hostDetailBytes = 600
)

// JoinHostDetail appends the bounded lines to a closed phrase.
func JoinHostDetail(phrase string, lines []string) string {
	if lines = BoundHostDetail(lines); len(lines) == 0 {
		return phrase
	}
	return phrase + hostDetailMarker + strings.Join(lines, "\n")
}

// SplitHostDetail separates a reported detail into its phrase and its lines.
func SplitHostDetail(detail string) (string, []string) {
	phrase, rest, found := strings.Cut(detail, hostDetailMarker)
	if !found {
		return detail, nil
	}
	return phrase, BoundHostDetail(strings.Split(rest, "\n"))
}

// BoundHostDetail keeps the last five lines and at most 600 bytes of them, with
// control and formatting characters removed and empty lines dropped. Both the
// agent and the control plane apply it: the control plane does not rely on an
// agent's own bound.
func BoundHostDetail(lines []string) []string {
	var out []string
	left := hostDetailBytes
	for i := len(lines) - 1; i >= 0 && len(out) < hostDetailLines && left > 0; i-- {
		line := strings.TrimSpace(strings.Map(func(r rune) rune {
			if r == '\t' {
				return ' '
			}
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
				return -1
			}
			return r
		}, strings.ToValidUTF8(lines[i], "")))
		if line == "" {
			continue
		}
		if len(line) > left {
			cut := left
			for cut > 0 && !utf8.RuneStart(line[cut]) {
				cut--
			}
			line = line[:cut]
		}
		left -= len(line)
		out = append([]string{line}, out...)
	}
	return out
}
