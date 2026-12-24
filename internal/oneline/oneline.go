// SPDX-License-Identifier: BUSL-1.1

// Package oneline makes one bounded line out of text that somebody else wrote: a person, or the
// host that a scan read a certificate from. A notice puts such text on a line of its own, so it
// must not be able to start another.
package oneline

import (
	"strings"
	"unicode"
)

// Text replaces control and format characters (a line break, an override of the reading
// direction) with a space, collapses runs of space and cuts a long value with an ellipsis.
func Text(value string, limit int) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return ' '
		}
		return r
	}, value)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if runes := []rune(cleaned); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return cleaned
}
