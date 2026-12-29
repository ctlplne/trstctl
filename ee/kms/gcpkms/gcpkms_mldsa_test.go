// SPDX-License-Identifier: LicenseRef-trstctl-EE

package gcpkms_test

import (
	"bytes"
	"context"
	"testing"

	"trstctl.com/trstctl/ee/kms/gcpkms"
	"trstctl.com/trstctl/internal/crypto"
)

// An ML-DSA key is created in Cloud KMS as an external-mu key, its public key
// is read in the NIST_PQC format, and whole messages of any size are signed
// through the 64-byte message representative. The results verify as ordinary
// pure ML-DSA signatures over the message.
func TestGCPKMSHoldsMLDSAKeys(t *testing.T) {
	ctx := context.Background()
	for _, alg := range []crypto.Algorithm{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(string(alg), func(t *testing.T) {
			f := newFakeKMS(t)
			b := gcpkms.New(testParent, gcpkms.Credentials{BearerToken: []byte(testToken)},
				gcpkms.WithEndpoint(f.srv.URL), gcpkms.WithHTTPClient(f.srv.Client()))
			signer, err := b.GenerateKeyContext(ctx, alg)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if signer.Algorithm() != alg {
				t.Fatalf("algorithm = %s", signer.Algorithm())
			}
			if err := crypto.CheckMLDSAPublicKey(signer.Public()); err != nil {
				t.Fatalf("public key: %v", err)
			}
			small := []byte("a certificate-sized message")
			large := bytes.Repeat([]byte("large CRL "), 20000) // 200 kB
			f.mu.Lock()
			f.pending = [][]byte{small, large}
			var versionName string
			for name := range f.pq {
				versionName = name
			}
			f.mu.Unlock()
			for _, message := range [][]byte{small, large} {
				sig, err := signer.Sign(message, crypto.SignOptions{})
				if err != nil {
					t.Fatalf("sign %d bytes: %v", len(message), err)
				}
				if err := crypto.VerifyPureSignature(signer.Public(), message, sig); err != nil {
					t.Fatalf("verify %d bytes: %v", len(message), err)
				}
				// The managed path the signer process uses.
				sig, err = b.SignManagedDigest(ctx, crypto.KeyRef{ID: versionName, Algorithm: alg}, message, crypto.SignOptions{Hash: crypto.HashNone})
				if err != nil {
					t.Fatalf("managed sign %d bytes: %v", len(message), err)
				}
				if err := crypto.VerifyPureSignature(signer.Public(), message, sig); err != nil {
					t.Fatalf("managed verify %d bytes: %v", len(message), err)
				}
			}
			if _, err := signer.Sign(small, crypto.SignOptions{Hash: crypto.SHA256}); err == nil {
				t.Fatal("a SHA-256 pre-hash was accepted for an ML-DSA key")
			}
			if _, err := b.SignManagedDigest(ctx, crypto.KeyRef{ID: versionName, Algorithm: alg}, make([]byte, 32), crypto.SignOptions{Hash: crypto.SHA256}); err == nil {
				t.Fatal("a digest was accepted for an ML-DSA key")
			}
			// A key version of another parameter set than the one declared
			// is refused when its public key is read.
			wrong := crypto.Algorithm("ML-DSA-44")
			if alg == wrong {
				wrong = "ML-DSA-87"
			}
			if _, err := b.SignManagedDigest(ctx, crypto.KeyRef{ID: versionName, Algorithm: wrong}, small, crypto.SignOptions{Hash: crypto.HashNone}); err == nil {
				t.Fatal("a key of another parameter set was used")
			}
		})
	}
}
