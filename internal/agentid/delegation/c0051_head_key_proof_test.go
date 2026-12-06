// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// memoryProofConsumer is a one-use store for the test.
type memoryProofConsumer struct {
	mu    sync.Mutex
	spent map[string]bool
}

func (m *memoryProofConsumer) ConsumeProofNonce(tenantID string, nonce []byte, _ int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "\x00" + string(nonce)
	if m.spent[key] {
		return errors.New("already spent")
	}
	if m.spent == nil {
		m.spent = map[string]bool{}
	}
	m.spent[key] = true
	return nil
}

// TestC0051ChainHeadKeyMustBeProven proves the second half of C0051. A chain
// whose final record commits to its delegate's key mints only for a requester
// who signs this issuance with that key: no proof, another key's proof, a
// proof for another agent stack or tenant, a stale proof and a proof used
// before are all refused by the signer's gate. A chain whose head commits to
// no key is unaffected.
func TestC0051ChainHeadKeyMustBeProven(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	rootSigner, rootDER := signerWithDER(t)
	agentKey, agentDER := signerWithDER(t)
	otherKey, _ := signerWithDER(t)
	const tenant = "t1"

	headRecord := func(commit []byte) []RecordEnvelope {
		rec := Record{
			TenantID: tenant, DelegatorID: "root", DelegatorKey: KeyRef{ID: "root-key", Algorithm: "ECDSA-P256"},
			DelegateID: "agent-1", DelegateKeyThumbprint: commit,
			Authority: narrowerAuthority(), DepthRemaining: 1, Validity: openWindow(), RootAnchor: true,
		}
		signed, err := rec.Sign(rootSigner, nil)
		if err != nil {
			t.Fatal(err)
		}
		return []RecordEnvelope{{Record: signed, DelegatorPublicDER: rootDER}}
	}
	chain := headRecord(DelegateKeyThumbprintOf(agentDER))
	headDigest := HeadDigestOf(chain, nil)
	if len(headDigest) == 0 {
		t.Fatal("no head digest")
	}

	refusalKey, _ := signerWithDER(t)
	consumer := &memoryProofConsumer{}
	newGate := func(c ProofConsumer) *Gate {
		gate, err := NewGate(Config{
			SignerID: "test-signer", Roots: NewTrustStore(map[string]RootAnchor{"root-key": {PublicDER: rootDER, AuthRef: "fido2:root"}}),
			RefusalSigner: refusalKey, Revocations: NeverRevoked{}, Clock: func() time.Time { return now }, ProofConsumer: c,
		})
		if err != nil {
			t.Fatal(err)
		}
		return gate
	}
	gate := newGate(consumer)
	ask := func(g *Gate, tenantID string, chain []RecordEnvelope, proof []byte) (bool, string) {
		t.Helper()
		pre, err := encodePreconditionsForTest(PreconditionsBody{Chain: chain, HeadKeyProof: proof})
		if err != nil {
			t.Fatal(err)
		}
		decision, err := g.VerifyIssuancePreconditions(context.Background(), signing.IssuancePreconditions{
			TenantID: tenantID, TrustAnchorRef: "root-key", Preconditions: pre,
		})
		if err != nil {
			t.Fatal(err)
		}
		if decision.Approved {
			return true, ""
		}
		return false, decodeRefusalForTest(t, decision.RefusalRecord).FailedCheck
	}
	sign := func(key crypto.Signer, tenantID string, digest, repr []byte, when time.Time) []byte {
		t.Helper()
		proof, err := SignHeadKeyProof(key, tenantID, digest, repr, when)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	refused := func(name string, proof []byte) {
		t.Helper()
		if ok, check := ask(gate, tenant, chain, proof); ok || check != CheckHeadKeyProof {
			t.Fatalf("%s: approved=%v check=%q, want a %s refusal", name, ok, check, CheckHeadKeyProof)
		}
	}

	refused("no proof", nil)
	refused("not a proof", []byte("{"))
	refused("another key", sign(otherKey, tenant, headDigest, nil, now))
	refused("another agent stack", sign(agentKey, tenant, headDigest, []byte(`{"stack":"other"}`), now))
	refused("another tenant", sign(agentKey, "t2", headDigest, nil, now))
	refused("another chain head", sign(agentKey, tenant, []byte("some-other-head-digest-012345678"), nil, now))
	refused("stale", sign(agentKey, tenant, headDigest, nil, now.Add(-AttestationMaxAge-time.Second)))
	refused("ahead of the clock", sign(agentKey, tenant, headDigest, nil, now.Add(AttestationClockSkew+time.Second)))

	// A signature moved under another nonce does not verify.
	var moved HeadKeyProof
	if err := json.Unmarshal(sign(agentKey, tenant, headDigest, nil, now), &moved); err != nil {
		t.Fatal(err)
	}
	moved.Nonce[0] ^= 0x01
	tampered, _ := json.Marshal(moved)
	refused("changed nonce", tampered)

	// A signer with nowhere to record a spent proof refuses rather than mint twice.
	good := sign(agentKey, tenant, headDigest, nil, now)
	if ok, check := ask(newGate(nil), tenant, chain, good); ok || check != CheckHeadKeyProof {
		t.Fatalf("no proof custody: approved=%v check=%q", ok, check)
	}

	// The delegate's own proof mints once.
	if ok, check := ask(gate, tenant, chain, good); !ok {
		t.Fatalf("the delegate's own proof was refused: %s", check)
	}
	refused("used before", good)
	if ok, check := ask(gate, tenant, chain, sign(agentKey, tenant, headDigest, nil, now)); !ok {
		t.Fatalf("a fresh proof after a spent one was refused: %s", check)
	}

	// A head that commits to no key needs no proof, as before.
	if ok, check := ask(gate, tenant, headRecord(nil), nil); !ok {
		t.Fatalf("a chain with no committed head key was refused: %s", check)
	}
}

// FuzzCheckHeadKeyProof feeds arbitrary bytes to the proof check: nothing
// panics, and nothing but a well-formed proof under the committed key passes.
func FuzzCheckHeadKeyProof(f *testing.F) {
	backend := crypto.NewSoftwareBackend()
	key, err := backend.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		f.Fatal(err)
		return
	}
	now := time.Unix(2_000_000_000, 0)
	head := []byte("head-digest-0123456789abcdef0123")
	good, err := SignHeadKeyProof(key, "t1", head, nil, now)
	if err != nil {
		f.Fatal(err)
		return
	}
	f.Add(good)
	f.Add([]byte(`{"public_key":"AA==","issued_at":1,"nonce":"AA==","signature":"AA=="}`))
	f.Add([]byte("{"))
	committed := DelegateKeyThumbprintOf(key.Public().DER)
	f.Fuzz(func(t *testing.T, encoded []byte) {
		spend, _, err := checkHeadKeyProof(encoded, "t1", committed, head, nil, now)
		if err != nil {
			return
		}
		var p HeadKeyProof
		if json.Unmarshal(encoded, &p) != nil || len(spend) != 32 || !bytesEqual(DelegateKeyThumbprintOf(p.PublicDER), committed) {
			t.Fatalf("a proof passed that is not under the committed key")
		}
	})
}
