// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A name is one short line that cannot pass for an ID, an address or a second person.
func TestCleanName(t *testing.T) {
	got := cleanName("Alice\u202e Admin <alice@example.com> · alice"+strings.Repeat("\u2003", 200)+"\u3164end", personNameLimit)
	if got != "Alice Admin alice@example.com alice end" {
		t.Errorf("name = %q", got)
	}
	if got = cleanName(strings.Repeat("a", 2000), personNameLimit); utf8.RuneCountInString(got) != personNameLimit+1 {
		t.Errorf("length = %d", utf8.RuneCountInString(got))
	}
	if got := PersonWords("00u1", "Priya Raman"); got != "00u1 · Priya Raman" {
		t.Errorf("words = %q", got)
	}
}
