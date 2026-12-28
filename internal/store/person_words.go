// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The name of a person helps a reader and is no identity: somebody chose it, and not always
// somebody else than the person. The ID stands first wherever both are written, and a name
// is cleaned so that it cannot look like more than a name.

const (
	personNameLimit    = 80
	personAddressLimit = 100
	// NameSetBySelf marks a name that the person entered themselves.
	NameSetBySelf = " (name set by this person)"
)

// PersonWords writes a person for a reader: the ID, then the name when one is known.
func PersonWords(subject, name string) string {
	if name == "" {
		return subject
	}
	return subject + " · " + name
}

// nameSeparators are the marks that could end a name and begin what looks like an ID, an
// address or a second person; blankLetters show as nothing but count as letters.
const (
	nameSeparators = "<>·•‧∙⋅・"
	blankLetters   = "\u115f\u1160\u2800\u3164\uffa0"
)

// cleanName is one line of at most limit characters without separators, runs of blanks or
// characters that hide or reorder others.
func cleanName(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		switch {
		case unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs):
			return -1
		case unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune(nameSeparators+blankLetters, r):
			return ' '
		}
		return r
	}, strings.ToValidUTF8(value, ""))
	value = strings.Join(strings.Fields(value), " ")
	if utf8.RuneCountInString(value) > limit {
		value = string([]rune(value)[:limit]) + "…"
	}
	return value
}
