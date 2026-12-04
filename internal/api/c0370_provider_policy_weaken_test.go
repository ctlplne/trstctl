// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// TestC0370ProviderConsentPolicyWeakening proves switching consent off or
// lowering the approvals counts as weakening the rule.
func TestC0370ProviderConsentPolicyWeakening(t *testing.T) {
	cur := store.ProviderAccessPolicy{RequireTenantConsent: true, Approvals: 3}
	for _, c := range []struct {
		name    string
		found   bool
		cur     store.ProviderAccessPolicy
		require bool
		n       int
		want    bool
	}{
		{"switch off", true, cur, false, 3, true},
		{"lower", true, cur, true, 2, true},
		{"default two lowers three", true, cur, true, 0, true},
		{"raise", true, cur, true, 4, false},
		{"same", true, cur, true, 3, false},
		{"first configuration", false, store.ProviderAccessPolicy{}, false, 0, false},
		{"already off", true, store.ProviderAccessPolicy{Approvals: 2}, false, 1, false},
	} {
		if got := providerAccessPolicyWeakens(c.cur, c.found, c.require, c.n); got != c.want {
			t.Errorf("%s = %v, want %v", c.name, got, c.want)
		}
	}
}
