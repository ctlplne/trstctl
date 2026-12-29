// SPDX-License-Identifier: BUSL-1.1

package connector

import "strings"

// PlainKeyName makes an object name of a device fit a KeyReading, whose names
// hold only plain characters so that a reading can be kept in the history. A
// character outside them becomes an underscore.
func PlainKeyName(name string) string {
	name = strings.Map(func(r rune) rune {
		if keyReadingName.MatchString(string(r)) {
			return r
		}
		return '_'
	}, name)
	if len(name) > 255 {
		name = name[:255]
	}
	return name
}
