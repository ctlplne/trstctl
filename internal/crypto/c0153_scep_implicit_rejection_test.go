// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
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
	_, raCertDER, raKeyPKCS8 := newRSA("SCEP recipient A")
	_, otherCertDER, otherKeyPKCS8 := newRSA("SCEP recipient B")
	publicKey := func(certDER []byte) *rsa.PublicKey {
		t.Helper()
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			t.Fatal(err)
		}
		return cert.PublicKey.(*rsa.PublicKey)
	}
	// Encrypt to the smaller modulus. Every ciphertext produced for that
	// recipient is then also in range for the other RSA-2048 key.
	if publicKey(raCertDER).N.Cmp(publicKey(otherCertDER).N) > 0 {
		raCertDER = otherCertDER
		raKeyPKCS8, otherKeyPKCS8 = otherKeyPKCS8, raKeyPKCS8
	}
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

	_, err = ParseSCEPRequest(requestDER, raCertDER, otherKeyPKCS8)
	if err == nil {
		t.Fatal("a request for another key was accepted")
	}
	if strings.Contains(err.Error(), "crypto/rsa") {
		t.Fatalf("an in-range request for another key failed at RSA key transport: %v", err)
	}

	// The wrapper itself: a block with invalid padding gives a key, not an error.
	raKey, err := rsaKeyFromPKCS8(raKeyPKCS8)
	if err != nil {
		t.Fatal(err)
	}
	opts := &rsa.PKCS1v15DecryptOptions{} //nolint:staticcheck // RFC 8894 key transport under test.
	wrapped := scepImplicitRejectionKey{key: raKey, sessionKeyLen: 32}
	// The modulus itself is outside the public range [0, N). Zero is
	// inside that range and decrypts to zero, which has no valid padding.
	outside := raKey.N.FillBytes(make([]byte, raKey.Size()))
	if _, err := wrapped.Decrypt(rand.Reader, outside, opts); !errors.Is(err, rsa.ErrDecryption) {
		t.Fatalf("out-of-range RSA block: got %v, want ErrDecryption", err)
	}
	block := make([]byte, raKey.Size())
	key, err := wrapped.Decrypt(rand.Reader, block, opts)
	if err != nil || len(key) != 32 {
		t.Fatalf("implicit rejection = (%d bytes, %v), want a 32-byte key", len(key), err)
	}
	if _, err := (scepImplicitRejectionKey{key: raKey}).Decrypt(rand.Reader, block, opts); err == nil {
		t.Fatal("with no known key length the padding error must still surface")
	}
}
