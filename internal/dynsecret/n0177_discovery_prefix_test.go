// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import "testing"

func TestN0177DiscoveryHidesOnlyIssuedPrincipals(t *testing.T) {
	for _, name := range []string{"trstctl_admin", "trstctlbackdoor", "trstctl_deadbeef", "trstctl_zzzzzzzzzzzz", "trstctl_"} {
		if discoveryHidesIssuedPrincipal("trstctl", name) {
			t.Fatalf("%q shares the prefix but is not an issued principal; discovery must report it", name)
		}
	}
	for _, name := range []string{"trstctl_0123456789ab", "TRSTCTL_0123456789AB", "app_0123456789abcdef"} {
		prefix := "trstctl"
		if name == "app_0123456789abcdef" {
			prefix = "app"
		}
		if !discoveryHidesIssuedPrincipal(prefix, name) {
			t.Fatalf("%q is an issued principal and should stay out of discovery", name)
		}
	}
}
