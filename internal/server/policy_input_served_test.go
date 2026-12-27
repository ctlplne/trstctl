// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A rule reads the names, lifetime, key, issuer, owner, source and roles of a request, and a
// candidate rule can be tried on the requests already decided.
func TestServedPolicyRuleReadsTheRequestAndIsTriedOnPastRequests(t *testing.T) {
	const module = `package trstctl.policy

default allow := false

refused if {
	input.action == "issue"
	not fits
}

fits if {
	input.request.dns_names == [input.request.common_name]
	input.request.lifetime_hours == 720
	input.request.key.algorithm == "ECDSA"
	input.request.issuer.source == "platform"
	input.request.owner.named == true
	input.request.owner.name == "payments"
	input.request.owner.team == "payments"
	input.request.source == "api"
}

allow if not refused

reason := sprintf("input was %v", [input.request]) if refused
`
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnablePolicyGate = true
		d.PolicyModule = module
	})
	tok := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue", "policy:write", "policy:read", "audit:read")
	create := func(path, key string, body any, want int) string {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, path, tok, key, body)
		var out struct {
			ID string `json:"id"`
		}
		if status != want || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("POST %s: %d %s", path, status, raw)
		}
		return out.ID
	}
	owner := create("/api/v1/owners", "input-owner", map[string]any{"kind": "team", "name": "payments"}, http.StatusCreated)
	identity := create("/api/v1/identities", "input-identity", map[string]any{"kind": "x509_certificate", "name": "api.payments.example.com", "owner_id": owner}, http.StatusCreated)
	create("/api/v1/identities/"+identity+"/transitions", "input-issue", map[string]any{"to": "issued", "reason": "input fixture"}, http.StatusOK)

	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/try-past", tok, "input-try", map[string]any{
		"module": "package trstctl.policy\n\ndefault allow := false\n\nreason := \"no certificate over a week\"\n\nallow if input.request.lifetime_hours <= 168\n"})
	var tried struct {
		Evaluated  int `json:"evaluated"`
		NowRefused int `json:"now_refused"`
		Changed    []struct {
			Subject    string   `json:"subject"`
			Names      []string `json:"names"`
			Reason     string   `json:"reason"`
			WouldAllow bool     `json:"would_allow"`
			Missing    []string `json:"missing"`
		} `json:"changed"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &tried) != nil {
		t.Fatalf("try: %d %s", status, raw)
	}
	if tried.Evaluated != 1 || tried.NowRefused != 1 || len(tried.Changed) != 1 || tried.Changed[0].Subject != identity ||
		tried.Changed[0].WouldAllow || !slices.Equal(tried.Changed[0].Names, []string{"api.payments.example.com"}) ||
		!strings.Contains(tried.Changed[0].Reason, "over a week") || len(tried.Changed[0].Missing) != 0 {
		t.Fatalf("try = %s", raw)
	}
	if h.logContains(t, "no certificate over a week") {
		t.Error("trying a rule recorded something")
	}
}
