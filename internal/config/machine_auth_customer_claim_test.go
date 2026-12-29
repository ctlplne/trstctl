// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

// "A shared issuer needs a bound": the names of the operator's own workloads. A claim that the
// workflows of every GitHub customer carry is none, and does not let a subject pattern pass that
// is refused by itself.
func TestAClaimThatEverybodyHasBoundsNoSharedIssuer(t *testing.T) {
	for name, m := range map[string]MachineAuthMethod{
		"the branch main":               {BoundClaims: map[string][]string{"ref": {"refs/heads/main"}}},
		"every push":                    {BoundClaims: map[string][]string{"event_name": {"push"}}},
		"any repository, and main only": {BoundSubjects: []string{"repo:*"}, BoundClaims: map[string][]string{"ref_type": {"branch"}}},
		"owners that begin like ours":   {BoundClaims: map[string][]string{"repository_owner": {"acme*"}}},
	} {
		m.Name, m.Issuer, m.Audience = "oidc", "https://token.actions.githubusercontent.com", "trstctl"
		if errs := validateMachineAuthBounds(0, "oidc", m); len(errs) == 0 {
			t.Errorf("%s: accepted as the bound of GitHub Actions, without a warning (listed as unbounded: %v)", name, len(UnboundedMachineAuth([]MachineAuthMethod{m})) > 0)
		}
	}
}
