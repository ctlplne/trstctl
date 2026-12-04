// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"strings"
	"testing"
)

// C0414: a new agent name is bounded and carries no bidirectional or other
// invisible formatting code points.
func TestC0414NewAgentCommonNameRefusesLookalikeFormatting(t *testing.T) {
	for _, cn := range []string{
		"web01‮",                 // right-to-left override
		"we​b01",                 // zero-width space
		"web⁦" + "01",            // isolate
		strings.Repeat("a", 254), // longer than a DNS name
	} {
		if err := ValidateNewAgentCommonName(cn); err == nil {
			t.Fatalf("new agent name %q accepted", cn)
		}
		// An already-enrolled name of this shape keeps authenticating.
		if len(cn) <= 253 {
			if err := ValidateAgentCommonName(cn); err != nil {
				t.Fatalf("existing name %q must still pass the legacy check: %v", cn, err)
			}
		}
	}
	for _, cn := range []string{"web01.corp.example", "WEB01", "host_1-a", "münchen-01"} {
		if err := ValidateNewAgentCommonName(cn); err != nil {
			t.Fatalf("ordinary name %q refused: %v", cn, err)
		}
	}
}
