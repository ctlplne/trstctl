// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// Where two people decide, a rule under a new name that grants more than the rules that
// exist waits like a change. One person cannot add a rule without approval beside a
// reviewed one and issue under it alone.
func TestServedNewRuleThatGrantsMoreWaitsForASecondPerson(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	author := seedServedAPIToken(t, ctx, h.store, h.tenant, "author@example.test", []string{"profiles:read", "profiles:write"})
	reviewer := seedServedAPIToken(t, ctx, h.store, h.tenant, "reviewer@example.test", []string{"profiles:read", "profiles:write"})
	create := func(name string, spec map[string]any, want int) {
		t.Helper()
		status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles", author, "new-rule-"+name,
			map[string]any{"name": name, "spec": spec})
		if status != want {
			t.Fatalf("new rule %s = %d %s, want %d", name, status, body, want)
		}
	}
	rule := func(life, suffix string) map[string]any {
		return map[string]any{"max_validity": life, "allowed_dns_suffixes": []string{suffix}}
	}

	// The first rules of an installation, where nothing asks for a second person, take effect.
	create("web", rule("24h", "shop.example.test"), http.StatusCreated)
	create("web-long", rule("48h", "shop.example.test"), http.StatusCreated)

	approval := parkGovernedProfile(t, h, author, "guarded")
	if status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/profiles/approvals/"+approval+"/approvals", reviewer,
		"new-rule-review", map[string]any{"reason": "reviewed"}); status != http.StatusOK {
		t.Fatalf("approve the governed rule = %d %s", status, body)
	}

	create("web-narrow", rule("12h", "a.shop.example.test"), http.StatusCreated)
	create("web-longer", rule("72h", "shop.example.test"), http.StatusAccepted)
	create("bank", rule("24h", "bank.example.test"), http.StatusAccepted)
	create("open", map[string]any{"max_validity": "24h"}, http.StatusAccepted)
	for _, name := range []string{"web-longer", "bank", "open"} {
		if _, err := h.store.GetActiveProfile(ctx, h.tenant, name); err == nil {
			t.Errorf("rule %s is active before a second person approved it", name)
		}
	}
}
