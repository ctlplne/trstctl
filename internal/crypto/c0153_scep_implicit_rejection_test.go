// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"
)

// A SCEP request whose key-transport block does not decrypt to valid PKCS#1
// v1.5 padding is not refused at the padding check: it yields a random content
// key and fails at the content like any other bad request (C0153, C0156).
func TestSCEPKeyTransportUsesImplicitRejectionC0153(t *testing.T) {
	newRSA := func(name string) (*LockedSigner, []byte, []byte) {
		t.Helper()
		signer, err := GenerateLockedKey(RSA2048)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(signer.Destroy)
		certDER, err := SelfSignedCACert(signer, name, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		pkcs8, err := signer.PKCS8()
		if err != nil {
			t.Fatal(err)
		}
		return signer, certDER, pkcs8
	}
	_, raCertDER, raKeyPKCS8 := newRSA("SCEP RA")
	_, _, otherKeyPKCS8 := newRSA("SCEP other")
	clientSigner, clientCertDER, clientKeyPKCS8 := newRSA("SCEP client")
	csrDER, err := CreateCertificateRequest(CertificateRequestTemplate{CommonName: "device-c0153"}, clientSigner)
	if err != nil {
		t.Fatal(err)
	}
	requestDER, err := BuildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, raCertDER, "txn-c0153")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSCEPRequest(requestDER, raCertDER, raKeyPKCS8); err != nil {
		t.Fatalf("a well-formed request was refused: %v", err)
	}

	requestP7, err := safeParsePKCS7(requestDER)
	if err != nil {
		t.Fatal(err)
	}
	if got := cmsEnvelopeContentKeyLen(requestP7.Content); got != 32 {
		t.Fatalf("content key length = %d, want 32 (AES-256-CBC)", got)
	}

	// The same request opened with another RSA key: the block decrypts to
	// bytes that are not valid padding.
	_, err = ParseSCEPRequest(requestDER, raCertDER, otherKeyPKCS8)
	if err == nil {
		t.Fatal("a request for another key was accepted")
	}
	if strings.Contains(err.Error(), "crypto/rsa") {
		t.Fatalf("the refusal came from the RSA padding check: %v", err)
	}

	// The wrapper itself: a block with invalid padding gives a key, not an error.
	raKey, err := rsaKeyFromPKCS8(raKeyPKCS8)
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, raKey.Size())
	if _, err := rand.Read(block[1:]); err != nil {
		t.Fatal(err)
	}
	key, err := scepImplicitRejectionKey{key: raKey, sessionKeyLen: 32}.Decrypt(rand.Reader, block, &rsa.PKCS1v15DecryptOptions{}) //nolint:staticcheck // RFC 8894 key transport under test.
	if err != nil || len(key) != 32 {
		t.Fatalf("implicit rejection = (%d bytes, %v), want a 32-byte key", len(key), err)
	}
	if _, err := (scepImplicitRejectionKey{key: raKey}).Decrypt(rand.Reader, block, &rsa.PKCS1v15DecryptOptions{}); err == nil { //nolint:staticcheck // RFC 8894 key transport under test.
		t.Fatal("with no known key length the padding error must still surface")
	}
}
