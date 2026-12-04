// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// M0034: an oidc or jwt machine principal is namespaced by default.
func TestM0034MachinePrincipalPrefixDefaultsToTheMethodName(t *testing.T) {
	for name, want := range map[string]string{"oidc": "oidc:", "jwt": "jwt:"} {
		if got := machinePrincipalPrefix(config.MachineAuthMethod{Name: name}); got != want {
			t.Errorf("%s default prefix = %q, want %q", name, got, want)
		}
	}
	if got := machinePrincipalPrefix(config.MachineAuthMethod{Name: "oidc", PrincipalPrefix: " ci/ "}); got != "ci/" {
		t.Errorf("operator prefix = %q, want ci/", got)
	}
}
