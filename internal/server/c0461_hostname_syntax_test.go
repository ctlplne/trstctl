// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// C0461: a suffix-constrained profile must not admit non-hostname bytes in a
// protocol CSR's DNS identity just because the string ends in an allowed suffix.
func TestC0461HostnameSyntaxRefusesNonHostnames(t *testing.T) {
	for name, ok := range map[string]bool{
		"host.allowed.example":               true,
		"*.allowed.example":                  true,
		"a-b.c1.allowed.example.":            true,
		"victim.example\x00.allowed.example": false,
		"my host.allowed.example":            false,
		"a.*.allowed.example":                false,
		"-a.allowed.example":                 false,
		"a..allowed.example":                 false,
		"":                                   false,
	} {
		if got := hostnameSyntaxOK(name); got != ok {
			t.Errorf("hostnameSyntaxOK(%q) = %v, want %v", name, got, ok)
		}
	}
}
