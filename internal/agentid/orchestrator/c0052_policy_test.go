// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/agentid/delegation/brokerstore"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/signing"
)

type c0052DenyPolicy struct{ calls int }

func (p *c0052DenyPolicy) Evaluate(_ context.Context, in policy.Input) (policy.Decision, error) {
	p.calls++
	if in.Action == policy.ActionIssue && in.Profile == "agent-delegation" {
		return policy.Decision{Allow: false, Reason: "tenant denies agent-delegation issue"}, nil
	}
	return policy.Decision{Allow: true}, nil
}

type c0052CountingGate struct{ calls int }

func (g *c0052CountingGate) VerifyIssuancePreconditions(context.Context, signing.IssuancePreconditions) (signing.IssuanceDecision, error) {
	g.calls++
	return signing.IssuanceDecision{}, errors.New("must not be reached")
}

// TestC0052ChainBoundIssuanceHonorsInjectedLifecyclePolicy proves the engine the
// licensed outbox deps carry is the one consulted for chain-bound issuance: a policy
// that denies action=issue yields ErrPolicyDenied and no signer GatedIssue call.
func TestC0052ChainBoundIssuanceHonorsInjectedLifecyclePolicy(t *testing.T) {
	pol := &c0052DenyPolicy{}
	gate := &c0052CountingGate{}
	w := &issuanceWorker{policyEngine: pol, signerGate: gate}
	s := staged("agent-1")
	s.IssuanceID = "iss-1"
	s.Scopes = []string{"read"}
	err := w.driveChainBoundIssuance(context.Background(), "tenant-a", s, brokerstore.ChainBoundRequest{})
	if err == nil || !errors.Is(err, brokerstore.ErrPolicyDenied) {
		t.Fatalf("err = %v, want ErrPolicyDenied", err)
	}
	if pol.calls == 0 {
		t.Fatal("injected policy engine was never consulted")
	}
	if gate.calls != 0 {
		t.Fatalf("signer gate called %d times after a policy deny", gate.calls)
	}
}
