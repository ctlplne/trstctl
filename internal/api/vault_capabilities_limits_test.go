// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

func TestVaultACLDecisionSetUsesOnePolicyView(t *testing.T) {
	state := vaultCompatSnapshot{policies: map[string]vaultCompatPolicy{
		"reader": {Policy: `path "secret/data/app/*" { capabilities = ["read"] }`},
		"guard":  {Policy: `path "secret/data/app/private" { capabilities = ["deny"] }`},
	}}
	decisions, err := newVaultACLDecisionSet(state, []string{"reader", "guard"})
	if err != nil {
		t.Fatalf("compile policies: %v", err)
	}
	state.policies["reader"] = vaultCompatPolicy{Policy: `path "secret/data/app/*" { capabilities = ["deny"] }`}
	if allowed, governed := decisions.decide("secret/data/app/db", "read"); !allowed || !governed {
		t.Fatalf("read decision = (%t, %t); want allowed and governed", allowed, governed)
	}
	if allowed, governed := decisions.decide("secret/data/app/private", "read"); allowed || !governed {
		t.Fatalf("private read decision = (%t, %t); want denied and governed", allowed, governed)
	}
	if allowed, governed := decisions.decide("secret/data/app/db", "update"); allowed || !governed {
		t.Fatalf("update decision = (%t, %t); want denied and governed", allowed, governed)
	}
}
