// SPDX-License-Identifier: BUSL-1.1

package broker

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/policy"
)

func TestBrokerNewValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Error("empty TenantID accepted")
	}
	if _, err := New(Config{TenantID: "t1", Policy: gate{allow: true}, Graph: graph.New()}); err == nil {
		t.Error("missing Issuer accepted")
	}
}

func TestBrokerRevokeUnknownAgent(t *testing.T) {
	b := newBroker(t, graph.New(), gate{allow: true}, &memRevoker{}, &auditsink.Recorder{})
	if err := b.Revoke(context.Background(), "ghost"); err == nil {
		t.Error("revoking an unknown agent should error")
	}
}

func TestBrokerMissingAgentID(t *testing.T) {
	b := newBroker(t, graph.New(), gate{allow: true}, &memRevoker{}, &auditsink.Recorder{})
	wl, _ := crypto.GenerateLockedKey(crypto.ECDSAP256)
	defer wl.Destroy()
	if _, err := b.Issue(context.Background(), IssueRequest{Method: "stub", Payload: []byte("genuine"), PublicKeyDER: wl.Public().DER}); err == nil {
		t.Error("empty AgentID accepted")
	}
}

type attestedOnlyGate struct{ sawAttested bool }

func (g *attestedOnlyGate) Evaluate(_ context.Context, in policy.Input) (policy.Decision, error) {
	if checked, _ := in.Attrs["attestation_checked"].(bool); !checked {
		return policy.Decision{Allow: true}, nil
	}
	g.sawAttested = true
	if in.Attrs["attested_subject"] != "agent-workload" || in.Attrs["requester"] != "alice" {
		return policy.Decision{Allow: false, Reason: "attested subject not bound to agent"}, nil
	}
	return policy.Decision{Allow: true}, nil
}

// N0252: policy sees the attested subject and the requester, and a denial after
// attestation returns no identity and revokes what was minted.
func TestN0252PolicyEvaluatedWithAttestedSubject(t *testing.T) {
	g := graph.New()
	rev := &memRevoker{}
	pg := &attestedOnlyGate{}
	b := newBroker(t, g, pg, rev, &auditsink.Recorder{})
	wl, _ := crypto.GenerateLockedKey(crypto.ECDSAP256)
	defer wl.Destroy()
	req := IssueRequest{AgentID: "agent-7", Method: "stub", Payload: []byte("genuine"),
		PublicKeyDER: wl.Public().DER, Scopes: []string{"x"}, IdempotencyKey: "k-n0252-a", Requester: "alice"}
	if _, err := b.Issue(context.Background(), req); err != nil || !pg.sawAttested {
		t.Fatalf("allowed requester: err=%v sawAttested=%v", err, pg.sawAttested)
	}
	req.IdempotencyKey, req.Requester = "k-n0252-b", "mallory"
	if _, err := b.Issue(context.Background(), req); err == nil {
		t.Fatal("a requester the attested subject is not bound to was issued an identity")
	}
	if len(rev.revoked) != 1 {
		t.Fatalf("revoked = %v, want the denied credential revoked", rev.revoked)
	}
}
