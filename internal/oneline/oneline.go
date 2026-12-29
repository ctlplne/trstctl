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
	cleaned := clean(value)
	if runes := []rune(cleaned); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return cleaned
}

// Ends is Text for a path or another value whose end tells it apart from its siblings: a long
// value keeps its beginning and its end and loses the middle.
func Ends(value string, limit int) string {
	runes := []rune(clean(value))
	if len(runes) <= limit {
		return string(runes)
	}
	head := (limit - 1) / 3
	tail := limit - 1 - head
	return string(runes[:head]) + "…" + string(runes[len(runes)-tail:])
}

func clean(value string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return ' '
		}
		return r
	}, value)
	return strings.Join(strings.Fields(cleaned), " ")
}
