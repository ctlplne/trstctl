// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"
)

// TestC0460SignerRefusesSubjectKeyBelowFloorWithoutProfile proves the floor
// lives in the signing path: an empty LeafProfile still refuses RSA-1024 and
// P-224, a bound profile may name its own RSA floor, and sound keys sign.
func TestC0460SignerRefusesSubjectKeyBelowFloorWithoutProfile(t *testing.T) {
	caKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	ca, err := SelfSignedHierarchyCA(caKey, HierarchyCAProfile{CommonName: "C0460 CA", MaxPathLen: 0, TTL: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	csrFor := func(key crypto.Signer) []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "k.example"}, DNSNames: []string{"k.example"},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- deliberately weak, to prove the floor
	if err != nil {
		t.Fatal(err)
	}
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(csr []byte, prof LeafProfile) error {
		_, err := SignLeafFromCSRWithProfile(ca.CertificateDER, caKey, csr, time.Hour, prof)
		return err
	}
	for name, csr := range map[string][]byte{"rsa-1024": csrFor(rsa1024), "p-224": csrFor(p224)} {
		err := sign(csr, LeafProfile{})
		if err == nil || !errors.Is(err, ErrWeakKey) {
			t.Errorf("%s with no profile: err = %v, want a weak-key refusal", name, err)
		}
		if _, err := EvaluateLeafRequest(ca.CertificateDER, csr, time.Hour, LeafProfile{}); err == nil {
			t.Errorf("%s: EvaluateLeafRequest approved what signing refuses", name)
		}
	}
	if err := sign(csrFor(rsa1024), LeafProfile{MinRSABits: 1024}); err != nil {
		t.Errorf("explicit profile RSA floor of 1024 refused: %v", err)
	}
	if err := sign(csrFor(rsa2048), LeafProfile{MinRSABits: 3072}); !errors.Is(err, ErrWeakKey) {
		t.Errorf("profile floor 3072 admitted RSA-2048: %v", err)
	}
	for name, csr := range map[string][]byte{"rsa-2048": csrFor(rsa2048), "p-256": csrFor(p256)} {
		if err := sign(csr, LeafProfile{}); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}
