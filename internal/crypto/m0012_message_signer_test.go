// SPDX-License-Identifier: BUSL-1.1

package crypto_test

import (
	"bytes"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// messageRecorder is a signer whose approver wants the signed content.
type messageRecorder struct {
	*crypto.LockedSigner
	messages, digests [][]byte
	blind             int
}

func (m *messageRecorder) SignDigest(digest []byte, opts crypto.SignOptions) ([]byte, error) {
	m.blind++
	return m.LockedSigner.SignDigest(digest, opts)
}

func (m *messageRecorder) SignDigestOfMessage(message, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	m.messages = append(m.messages, append([]byte(nil), message...))
	m.digests = append(m.digests, append([]byte(nil), digest...))
	return m.LockedSigner.SignDigest(digest, opts)
}

// M0012: issuing a certificate hands the signer the to-be-signed body, so an
// approval authority can read what it approves; the body is exactly what the
// digest covers and is the one in the issued certificate.
func TestCertificateIssuanceShowsTheSignerWhatItSigns(t *testing.T) {
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	signer := &messageRecorder{LockedSigner: caKey}
	caDER, err := crypto.SelfSignedCACert(signer, "M0012 CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer leafKey.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "svc.m0012.test", DNSNames: []string{"svc.m0012.test"},
	}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := crypto.SignLeafFromCSR(caDER, signer, csr, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyLeafSignedByCA(leafDER, caDER); err != nil {
		t.Fatalf("the leaf does not verify: %v", err)
	}
	if signer.blind != 0 || len(signer.messages) != 2 {
		t.Fatalf("the signer saw %d bodies and %d bare digests, want 2 and 0", len(signer.messages), signer.blind)
	}
	for i, message := range signer.messages {
		if !bytes.Equal(crypto.SHA256Sum(message), signer.digests[i]) {
			t.Fatalf("body %d does not hash to the digest that was signed", i)
		}
	}
	if !bytes.Contains(caDER, signer.messages[0]) || !bytes.Contains(leafDER, signer.messages[1]) {
		t.Fatal("the body shown to the signer is not the body of the issued certificate")
	}
	if !bytes.Contains(signer.messages[1], []byte("svc.m0012.test")) {
		t.Fatal("the leaf body does not carry the requested name")
	}
}

// An approver is never shown content other than what will be signed.
func TestSignIntentCarriesOnlyTheContentItsDigestCovers(t *testing.T) {
	content := []byte("to be signed")
	intent := crypto.SignIntent{KeyHandle: "ca", Purpose: 1, Hash: crypto.SHA256, Digest: crypto.SHA256Sum(content)}
	if got := intent.WithMessage(content); !bytes.Equal(got.Message, content) {
		t.Fatal("the matching content was dropped")
	}
	if got := intent.WithMessage([]byte("something else")); got.Message != nil {
		t.Fatal("content that does not hash to the digest was attached")
	}
	if got := intent.WithMessage(nil); got.Message != nil {
		t.Fatal("empty content was attached")
	}
	secret := bytes.Repeat([]byte{7}, 32)
	authorizer, err := crypto.NewSignAuthorizer(secret)
	if err != nil {
		t.Fatal(err)
	}
	defer authorizer.Destroy()
	token, err := authorizer.Authorize(intent.WithMessage(content))
	if err != nil {
		t.Fatal(err)
	}
	if !authorizer.Verify(intent, token) {
		t.Fatal("attaching the content changed the token the signer verifies")
	}
}
