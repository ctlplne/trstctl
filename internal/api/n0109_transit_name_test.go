// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
)

// N0109: control characters never enter a new transit key name.
func TestN0109TransitKeyNameRejectsControlCharacters(t *testing.T) {
	for name, want := range map[string]bool{
		"payments-kek": true, "team/app:v1": true, "clé-ünï": true,
		"bad\x01name": false, "bad\x7fname": false, "tab\tname": false, "line\nname": false,
		"zero\u200bwidth": false, "": false, strings.Repeat("a", 257): false,
	} {
		if got := validTransitKeyName(name); got != want {
			t.Errorf("validTransitKeyName(%q) = %v, want %v", name, got, want)
		}
	}
}
