// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/policy"
)

// attestedBindingGate allows the asserted-only evaluation, as a policy keyed on
// agent_id and scopes alone would, and denies once the verified attestation is
// an input unless the attested subject is the agent the caller asked to be.
type attestedBindingGate struct{ seenRequester string }

func (g *attestedBindingGate) Evaluate(_ context.Context, in policy.Input) (policy.Decision, error) {
	if checked, _ := in.Attrs["attestation_checked"].(bool); !checked {
		return policy.Decision{Allow: true, Reason: "asserted"}, nil
	}
	g.seenRequester, _ = in.Attrs["requester"].(string)
	if in.Attrs["attested_subject"] != in.Attrs["agent_id"] {
		return policy.Decision{Allow: false, Reason: "attested subject is not this agent"}, nil
	}
	return policy.Decision{Allow: true, Reason: "bound"}, nil
}

// N0252: a certs:issue holder with a valid proof for workload "agent-7" cannot
// obtain an identity for another agent id, and the signer is never reached.
func TestN0252BrokerPolicySeesTheAttestedSubject(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AgentBroker = AgentBrokerConfig{Enabled: true, TrustDomain: "served.test", PolicyModule: servedBrokerAllowPolicy,
			Attestors: []attest.Attestor{servedBrokerAttestor{}}}
	})
	gate := &attestedBindingGate{}
	h.srv.agentBroker.policy = gate
	signer := &countingEphemeralDigestSigner{DigestSigner: h.srv.agentBroker.caSigner}
	h.srv.agentBroker.caSigner = signer
	token := seedScopedTokenSubject(t, h.store, h.tenant, "n0252-requester", "certs:issue")
	body := func(agent string) map[string]any {
		return map[string]any{"agent_id": agent, "method": "stub_broker", "payload_base64": "Z2VudWluZQ==",
			"public_key_pem": servedAttestedPublicKeyPEM(t), "scopes": []string{"tool:inventory.read"}, "ttl_seconds": 120}
	}
	servedBrokerIssue(t, h, token, "n0252-other-agent", body("agent-9"), http.StatusForbidden)
	if signer.calls.Load() != 0 {
		t.Fatalf("a denied identity reached the signer %d times", signer.calls.Load())
	}
	servedBrokerIssue(t, h, token, "n0252-own-agent", body("agent-7"), http.StatusCreated)
	if gate.seenRequester != "n0252-requester" {
		t.Fatalf("policy saw requester %q, want the authenticated principal", gate.seenRequester)
	}
}
