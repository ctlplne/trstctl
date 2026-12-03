// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"bytes"
	"context"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// TestC0278EvidenceDigestCommitsToTheEvidence proves two fresh attestations by the same
// workload yield different recorded evidence digests (so the per-tenant unique replay index
// does not refuse the second), while one attestation's digest is stable.
func TestC0278EvidenceDigestCommitsToTheEvidence(t *testing.T) {
	signer, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	store := NewDurableAttestationTrustStore(t.TempDir())
	if err := store.PutVerifier(context.Background(), "attestor-1", signer.Public().DER); err != nil {
		t.Fatal(err)
	}
	verify := func(nonce string) VerifiedAttestation {
		t.Helper()
		payload, err := SignAttestation(signer, "attestor-1", "software", "workload-1",
			map[string]string{"attestation_class": "software"}, []byte(nonce))
		if err != nil {
			t.Fatal(err)
		}
		got, err := store.VerifyEvidence("software", payload)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	first, second := verify("nonce-1"), verify("nonce-2")
	if bytes.Equal(attestationEvidenceDigest(first), attestationEvidenceDigest(second)) {
		t.Fatal("two different attestations by one workload share an evidence digest")
	}
	if !bytes.Equal(attestationEvidenceDigest(first), attestationEvidenceDigest(first)) {
		t.Fatal("digest is not stable")
	}
}
