// SPDX-License-Identifier: LicenseRef-trstctl-EE

package awskms_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"trstctl.com/trstctl/ee/kms/awskms"
	"trstctl.com/trstctl/internal/crypto"
)

// An ML-DSA key is created in KMS, its public key comes back as trstctl's
// FIPS 204 form, and it signs whole messages: small ones as RAW, ones past the
// service's 4096-byte limit as the 64-byte message representative. Both verify
// as ordinary pure ML-DSA signatures over the message.
func TestAWSKMSHoldsMLDSAKeys(t *testing.T) {
	ctx := context.Background()
	for _, alg := range []crypto.Algorithm{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(string(alg), func(t *testing.T) {
			f := newFakeKMS(t)
			b := awskms.New("us-east-1", awskms.Credentials{AccessKeyID: testAK, SecretAccessKey: []byte(testSK)},
				awskms.WithEndpoint(f.srv.URL), awskms.WithHTTPClient(f.srv.Client()))
			signer, ref, err := b.GenerateManagedKey(ctx, alg)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if ref.Algorithm != alg || signer.Algorithm() != alg {
				t.Fatalf("ref %+v", ref)
			}
			if err := crypto.CheckMLDSAPublicKey(signer.Public()); err != nil {
				t.Fatalf("public key: %v", err)
			}

			small := []byte("a certificate-sized message")
			large := bytes.Repeat([]byte("large CRL "), 1000) // 10 kB, past the RAW limit
			f.mu.Lock()
			f.pending = [][]byte{large}
			f.mu.Unlock()

			// The crypto.Signer path (custody self-test, direct use).
			for _, message := range [][]byte{small, large} {
				sig, err := signer.Sign(message, crypto.SignOptions{})
				if err != nil {
					t.Fatalf("sign %d bytes: %v", len(message), err)
				}
				if err := crypto.VerifyPureSignature(signer.Public(), message, sig); err != nil {
					t.Fatalf("verify %d bytes: %v", len(message), err)
				}
			}
			// The managed path the signer process uses: the bytes are the
			// whole message, marked crypto.HashNone.
			for _, message := range [][]byte{small, large} {
				sig, err := b.SignManagedDigest(ctx, ref, message, crypto.SignOptions{Hash: crypto.HashNone})
				if err != nil {
					t.Fatalf("managed sign %d bytes: %v", len(message), err)
				}
				if err := crypto.VerifyPureSignature(signer.Public(), message, sig); err != nil {
					t.Fatalf("managed verify %d bytes: %v", len(message), err)
				}
			}
			f.mu.Lock()
			signs := slices.Clone(f.signs)
			f.mu.Unlock()
			if want := []string{"RAW", "EXTERNAL_MU", "RAW", "EXTERNAL_MU"}; !slices.Equal(signs, want) {
				t.Fatalf("message types = %v, want %v", signs, want)
			}

			// A pre-hash is refused before any request: an ML-DSA signature
			// over a digest would not verify as one over the message.
			if _, err := signer.Sign(small, crypto.SignOptions{Hash: crypto.SHA256}); err == nil {
				t.Fatal("a SHA-256 pre-hash was accepted for an ML-DSA key")
			}
			if _, err := b.SignManagedDigest(ctx, ref, make([]byte, 32), crypto.SignOptions{Hash: crypto.SHA256}); err == nil {
				t.Fatal("a digest was accepted for an ML-DSA key")
			}
			if _, err := signer.Sign(small, crypto.SignOptions{RSAPadding: crypto.RSAPSS}); err == nil {
				t.Fatal("RSA-PSS padding was accepted for an ML-DSA key")
			}
		})
	}
}

// A provider that answers with a key of another type than the one asked for
// is refused: the public key decides what the signatures will verify under.
func TestAWSKMSRefusesAnMLDSAKeyOfAnotherParameterSet(t *testing.T) {
	ctx := context.Background()
	f := newFakeKMS(t)
	b := awskms.New("us-east-1", awskms.Credentials{AccessKeyID: testAK, SecretAccessKey: []byte(testSK)},
		awskms.WithEndpoint(f.srv.URL), awskms.WithHTTPClient(f.srv.Client()))
	_, ref, err := b.GenerateManagedKey(ctx, crypto.Algorithm("ML-DSA-44"))
	if err != nil {
		t.Fatal(err)
	}
	// Signing a large message under a wrong parameter set reads the public
	// key for mu and finds it is not the declared type.
	wrong := crypto.KeyRef{ID: ref.ID, Algorithm: crypto.Algorithm("ML-DSA-87")}
	if _, err := b.SignManagedDigest(ctx, wrong, make([]byte, 5000), crypto.SignOptions{Hash: crypto.HashNone}); err == nil {
		t.Fatal("a key of another parameter set was used")
	}
}
