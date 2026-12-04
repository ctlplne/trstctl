// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// C0512: alias spellings of the surface tenant resolve to the configured
// exchange, not to a lazily created second one.
func TestC0512ExchangeTenantAliasesResolveToConfiguredExchange(t *testing.T) {
	const tenant = "10000000-0000-4000-8000-0000000000ab"
	s := &Server{protocols: &servedProtocols{spiffe: &spiffeProtocol{trustDomain: "example.test", tenantID: tenant}}}
	for _, alias := range []string{tenant, "10000000-0000-4000-8000-0000000000AB", "10000000000040008000" + "0000000000ab"} {
		ex := s.exchangeFor(canonicalExchangeTenant(alias))
		if ex == nil || ex.trustDomain != "example.test" {
			t.Fatalf("alias %q did not resolve to the configured exchange: %+v", alias, ex)
		}
	}
	if got := canonicalExchangeTenant("not-a-uuid"); got != "not-a-uuid" {
		t.Fatalf("non-UUID changed: %q", got)
	}
}
