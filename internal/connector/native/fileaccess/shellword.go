// SPDX-License-Identifier: BUSL-1.1

package fileaccess

import "strings"

// ShellWord is word as a POSIX shell reads it back. Every command that trstctl
// shows a person, with a word in it that a host or a person chose, quotes that
// word with it: the command is often run as root.
func ShellWord(word string) string {
	plain := func(r rune) bool {
		return strings.ContainsRune("/._-+,:@", r) || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
	}
	if word != "" && strings.IndexFunc(word, func(r rune) bool { return !plain(r) }) < 0 {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}
