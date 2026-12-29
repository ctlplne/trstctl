// SPDX-License-Identifier: BUSL-1.1

package receiver_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/receiver"
	"trstctl.com/trstctl/internal/crypto"
)

type nobodyWithdrawn struct{}

func (nobodyWithdrawn) IsRevoked(string, []byte) (bool, error) { return false, nil }

// An audience that a hop names holds for every hop after it. A later hop may name fewer
// services, but it may not leave the audience out: the check before the queue refuses that,
// and a receiver refuses such a chain whatever name it asks for.
func TestAHopMayNotLeaveOutTheAudienceOfItsParent(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	now := time.Now().UTC().Truncate(time.Second)
	recordKey := func() crypto.Signer {
		k, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	locked := func() *crypto.LockedSigner {
		k, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return k
	}
	maria, planner := recordKey(), recordKey()
	caKey, agentKey := locked(), locked()
	window := delegation.Window{NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(time.Hour).Unix()}
	grant := func(depth uint32, audiences ...string) delegation.Authority {
		a := delegation.Authority{Scopes: []string{"payments.write"}, AuthorityClasses: []string{"agent-worker"},
			Resources: []delegation.ResourceSelector{{Kind: "path", Value: "/data"}},
			Spend:     delegation.Budget{Currency: "usd"}, Rate: delegation.Rate{Limit: 10, Per: "minute"}, Depth: depth, Validity: window}
		for _, v := range audiences {
			a.Resources = append(a.Resources, delegation.ResourceSelector{Kind: receiver.AudienceKind, Value: v})
		}
		return a
	}
	sign := func(r delegation.Record, by crypto.Signer) delegation.RecordEnvelope {
		signed, err := r.Sign(by, nil)
		if err != nil {
			t.Fatal(err)
		}
		return delegation.RecordEnvelope{Record: signed, DelegatorPublicDER: by.Public().DER}
	}
	digest := func(e delegation.RecordEnvelope) []byte {
		d, err := e.Record.Digest(nil)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	caCert, err := crypto.SelfSignedCACert(caKey, "Agent issuing CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(agent, audience string, chain ...delegation.RecordEnvelope) receiver.Answer {
		credential, err := delegation.MintCredential(caCert, caKey, agentKey, agent, 1800, delegation.BindingMaterial{
			ChainHeadDigest: digest(chain[len(chain)-1]), DesignatedClass: "agent-worker", VerifiedHeadScopes: []string{"payments.write"},
			VerifiedHeadAuthorityClasses: []string{"agent-worker"}, ComparatorVersion: "1"})
		if err != nil {
			t.Fatal(err)
		}
		in := receiver.Input{TenantID: tenant, Credential: credential, IssuingCA: caCert, Roots: [][]byte{maria.Public().DER},
			Status: "active", StatusSHA256: crypto.SHA256Hex(credential), Scope: "payments.write", Caller: agent, Audience: audience, Now: now}
		for _, env := range chain {
			raw, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			in.Chain = append(in.Chain, raw)
		}
		return receiver.Check(in)
	}
	first := sign(delegation.Record{TenantID: tenant, DelegatorID: "person:maria", DelegatorKey: delegation.KeyRef{ID: "maria", Algorithm: string(maria.Algorithm())},
		DelegateID: "agent:planner", DelegateKeyThumbprint: delegation.DelegateKeyThumbprintOf(planner.Public().DER),
		Authority: grant(2, "tool-server", "billing"), DepthRemaining: 2, Validity: window, RootAnchor: true}, maria)
	next := func(audiences ...string) delegation.RecordEnvelope {
		return sign(delegation.Record{TenantID: tenant, DelegatorID: "agent:planner", DelegatorKey: delegation.KeyRef{ID: "planner", Algorithm: string(planner.Algorithm())},
			DelegateID: "agent:helper", Authority: grant(1, audiences...), DepthRemaining: 1, Validity: window, ParentDigest: digest(first)}, planner)
	}
	precheck := func(second delegation.RecordEnvelope) string {
		return delegation.Precheck(delegation.PrecheckInput{TenantID: tenant, AgentID: "agent:helper", DesignatedClass: "agent-worker",
			Chain: []delegation.RecordEnvelope{first, second}, RequestedTTL: 20 * time.Minute, Now: now,
			Revocations: nobodyWithdrawn{}, Anchors: map[string]delegation.RootAnchor{"maria": {PublicDER: maria.Public().DER}}})
	}

	dropped := next()
	if refused := precheck(dropped); !strings.Contains(refused, "hop 2 ") || !strings.Contains(refused, "audience") {
		t.Errorf("the check before the queue on a hop without the audience: %q", refused)
	}
	// A chain that was issued before the refusal existed: no service honors it.
	for _, name := range []string{"", "tool-server", "payroll"} {
		if got := ask("agent:helper", name, first, dropped); got.Allowed || !strings.Contains(got.Reason, "audience") {
			t.Errorf("a dropped audience at the service %q: allowed=%t %q", name, got.Allowed, got.Reason)
		}
	}

	narrower := next("tool-server")
	if refused := precheck(narrower); refused != "" {
		t.Errorf("a narrower list of audiences is refused before the queue: %s", refused)
	}
	if got := ask("agent:helper", "tool-server", first, narrower); !got.Allowed {
		t.Errorf("a narrower list of audiences at a service it names: %q", got.Reason)
	}
	for _, name := range []string{"", "billing"} {
		if got := ask("agent:helper", name, first, narrower); got.Allowed {
			t.Errorf("a narrower list of audiences at the service %q is allowed", name)
		}
	}
}
