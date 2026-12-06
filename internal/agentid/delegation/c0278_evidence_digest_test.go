// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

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

// TestC0278SignedEvidenceCarriesItsAge proves the signer's age rule: evidence
// with no issued_at, evidence older than the limit and evidence dated ahead of
// the signer's clock are refused, and none of them is marked spent.
func TestC0278SignedEvidenceCarriesItsAge(t *testing.T) {
	signer, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0)
	store := NewDurableAttestationTrustStore(t.TempDir())
	store.now = func() time.Time { return now }
	if err := store.PutVerifier(context.Background(), "attestor-1", signer.Public().DER); err != nil {
		t.Fatal(err)
	}
	// signed builds evidence by hand, so a missing or chosen issued_at is
	// under the attestor's signature like any other claim.
	signed := func(claims map[string]string) []byte {
		t.Helper()
		a := SignedAttestation{KeyID: "attestor-1", Method: "software", Subject: "workload-1", Claims: claims, Evidence: []byte("e")}
		sig, err := signer.Sign(a.signingBytes(), crypto.SignOptions{Hash: crypto.SHA256})
		if err != nil {
			t.Fatal(err)
		}
		a.Signature = sig
		payload, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	at := func(when time.Time) map[string]string {
		return map[string]string{AttestationIssuedAtClaim: strconv.FormatInt(when.Unix(), 10)}
	}
	for name, claims := range map[string]map[string]string{
		"no issued_at":       nil,
		"not a number":       {AttestationIssuedAtClaim: "yesterday"},
		"older than limit":   at(now.Add(-AttestationMaxAge - time.Second)),
		"ahead of the clock": at(now.Add(AttestationClockSkew + time.Second)),
	} {
		payload := signed(claims)
		for range 2 {
			// Twice: a refusal for age must not turn into a replay refusal.
			if _, err := store.VerifyEvidence("software", payload); !errors.Is(err, ErrAttestationInvalid) {
				t.Fatalf("%s: err = %v, want ErrAttestationInvalid", name, err)
			}
		}
	}
	for name, claims := range map[string]map[string]string{
		"at the limit":    at(now.Add(-AttestationMaxAge)),
		"within the skew": at(now.Add(AttestationClockSkew)),
	} {
		if _, err := store.VerifyEvidence("software", signed(claims)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The signing helper stamps the claim itself.
	store.now = nil
	payload, err := SignAttestation(signer, "attestor-1", "software", "workload-1", nil, []byte("fresh"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.VerifyEvidence("software", payload)
	if err != nil || got.Claims[AttestationIssuedAtClaim] == "" {
		t.Fatalf("helper-signed evidence: claims=%v err=%v", got.Claims, err)
	}
}
