// SPDX-License-Identifier: BUSL-1.1

package tpmquote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/deviceattesttest"
)

// tcgAIK is tcg-kp-AIKCertificate, the extended key usage of an AK certificate.
const tcgAIK = "2.23.133.8.3"

// fixtureT is what the fixture helpers use of a test. A fuzz target's
// *testing.F satisfies it; under the fuzzing build's shim it does not satisfy
// all of testing.TB.
type fixtureT interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Cleanup(func())
}

// akCertChainedTo issues an AK certificate signed by the given manufacturer CA.
func akCertChainedTo(t fixtureT, caCertDER []byte, caKey crypto.DigestSigner, ak crypto.DigestSigner) []byte {
	t.Helper()
	return leafChainedTo(t, caCertDER, caKey, ak, crypto.LeafProfile{AllowedExtKeyUsage: []string{tcgAIK}})
}

func leafChainedTo(t fixtureT, caCertDER []byte, caKey crypto.DigestSigner, key crypto.DigestSigner, profile crypto.LeafProfile) []byte {
	t.Helper()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "AK"}, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := crypto.SignLeafFromCSRWithProfile(caCertDER, caKey, csr, time.Hour, profile)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// signedQuote has the stand-in AK quote the given challenge and public key.
func signedQuote(t fixtureT, akCert []byte, ak crypto.DigestSigner, challenge, publicKey []byte) Quote {
	t.Helper()
	message := deviceattesttest.TPMQuoteBytes(QualifyingData(challenge, publicKey))
	sig, err := crypto.SignMessage(ak, message)
	if err != nil {
		t.Fatal(err)
	}
	return Quote{AKCertDER: akCert, Message: message, Signature: sig, Challenge: challenge}
}

// onceChecker accepts each challenge it issued for one public key only, the
// way the served ledger does.
type onceChecker struct {
	issued map[string]bool
	usedBy map[string][]byte
}

func newOnceChecker(challenges ...[]byte) *onceChecker {
	c := &onceChecker{issued: map[string]bool{}, usedBy: map[string][]byte{}}
	for _, challenge := range challenges {
		c.issued[string(challenge)] = true
	}
	return c
}

func (c *onceChecker) check(_ context.Context, challenge, publicKey []byte) error {
	if !c.issued[string(challenge)] {
		return errors.New("not issued here")
	}
	if prior, used := c.usedBy[string(challenge)]; used && !bytes.Equal(prior, publicKey) {
		return errors.New("already used with another key")
	}
	c.usedBy[string(challenge)] = append([]byte(nil), publicKey...)
	return nil
}

func tpmFixture(t fixtureT) (rootCert []byte, root crypto.DigestSigner, akCert []byte, ak crypto.DigestSigner) {
	t.Helper()
	manu, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manu.Destroy)
	manuCert, err := crypto.SelfSignedCACert(manu, "TPM Manufacturer CA", 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	akKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(akKey.Destroy)
	return manuCert, manu, akCertChainedTo(t, manuCert, manu, akKey), akKey
}

func TestTPMQuoteConforms(t *testing.T) {
	manuCert, _, akCert, ak := tpmFixture(t)
	challenge, key := []byte("challenge-one"), []byte("requested public key")
	quote := signedQuote(t, akCert, ak, challenge, key)
	good, _ := json.Marshal(quote)
	quote.Signature = append([]byte{}, quote.Signature...)
	quote.Signature[len(quote.Signature)-1] ^= 0xff
	forged, _ := json.Marshal(quote)

	a := &Attestor{ManufacturerRoots: [][]byte{manuCert}, Challenge: newOnceChecker(challenge).check, PublicKey: key}
	if err := attest.Conform(a, good, forged); err != nil {
		t.Fatalf("Conform: %v", err)
	}
}

func TestTPMQuoteRejectsUntrustedAK(t *testing.T) {
	trustedCert, _, _, _ := tpmFixture(t)
	rogueCert, rogue, _, _ := tpmFixture(t)
	ak, _ := crypto.GenerateLockedKey(crypto.ECDSAP256)
	defer ak.Destroy()
	challenge := []byte("challenge")
	a := &Attestor{ManufacturerRoots: [][]byte{trustedCert}, Challenge: newOnceChecker(challenge).check}
	untrusted, _ := json.Marshal(signedQuote(t, akCertChainedTo(t, rogueCert, rogue, ak), ak, challenge, nil))
	if _, err := a.Attest(context.Background(), untrusted); err == nil {
		t.Error("attested an AK from an untrusted manufacturer")
	}
}
