// SPDX-License-Identifier: BUSL-1.1

package auth

import (
	"strings"
	"unicode/utf8"
)

// NormalizeLocalUsername normalizes a user name to the member subject it names: lower
// case, 3 to 64 characters of letters, digits and . _ @ -, never in the
// control plane's reserved namespace.
func NormalizeLocalUsername(raw string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(raw))
	n := utf8.RuneCountInString(name)
	if n < 3 || n > 64 || ReservedSubject(name) {
		return "", false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_', c == '@', c == '-':
		default:
			return "", false
		}
	}
	return name, true
}
