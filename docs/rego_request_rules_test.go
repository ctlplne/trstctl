// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/policy"
)

// Each rule that the policy page prints for input.request does what the page says.
func TestDocumentedRequestRulesDecide(t *testing.T) {
	good := func() *policy.RequestFacts {
		return &policy.RequestFacts{CommonName: "api.payments.example.com", DNSNames: []string{"api.payments.example.com"}, LifetimeHours: 2160,
			Key: &policy.KeyFacts{Algorithm: "ECDSA", Bits: 256}, Issuer: &policy.IssuerFacts{Source: "private", Name: "Production Issuing CA"},
			Owner: policy.OwnerFacts{Named: true, Environment: "production"}}
	}
	refusals := map[string]func(*policy.RequestFacts){
		"lifetime":      func(f *policy.RequestFacts) { f.LifetimeHours++ },
		"owner":         func(f *policy.RequestFacts) { f.Owner = policy.OwnerFacts{} },
		"ecdsa":         func(f *policy.RequestFacts) { f.Key = &policy.KeyFacts{Algorithm: "RSA", Bits: 4096} },
		"production-ca": func(f *policy.RequestFacts) { f.Issuer.Name = "Test CA" },
		"wildcard":      func(f *policy.RequestFacts) { f.DNSNames = []string{"*.example.com"} },
	}
	seen := 0
	for _, example := range regoExamples(t) {
		name, ok := strings.CutPrefix(strings.SplitN(example.module, "\n", 2)[0], "# example: ")
		if !ok || refusals[name] == nil {
			continue
		}
		seen++
		engine, err := policy.New(policy.Config{Module: example.module})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		decide := func(action policy.Action, facts *policy.RequestFacts) policy.Decision {
			t.Helper()
			decision, err := engine.Preview(context.Background(), policy.Input{Action: action, TenantID: "t", Request: facts})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return decision
		}
		if d := decide(policy.ActionIssue, good()); !d.Allow {
			t.Errorf("%s: a request that meets the rule is refused: %s", name, d.Reason)
		}
		bad := good()
		refusals[name](bad)
		if d := decide(policy.ActionIssue, bad); d.Allow || d.Reason == "" {
			t.Errorf("%s: a request that breaks the rule gets allow=%v reason=%q", name, d.Allow, d.Reason)
		}
		if d := decide(policy.ActionRevoke, bad); !d.Allow {
			t.Errorf("%s: the rule stops a revocation: %s", name, d.Reason)
		}
	}
	if seen != len(refusals) {
		t.Errorf("found %d of the %d request rules on the pages", seen, len(refusals))
	}
}
