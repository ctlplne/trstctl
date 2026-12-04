// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"testing"
	"time"
)

// A protocol RA identity is a self-signed end-entity certificate: its own
// signature verifies, VerifyLeafSignedByCA refuses it as an issuer, and a
// certificate signed by another key is not self-signed.
func TestVerifyCertificateSelfSignatureAcceptsAnEndEntity(t *testing.T) {
	key, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	ra, err := SelfSignedTransportCert(key, "ra identity", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCertificateSelfSignature(ra); err != nil {
		t.Fatalf("self-signed end-entity certificate refused: %v", err)
	}
	if err := VerifyLeafSignedByCA(ra, ra); err == nil {
		t.Fatal("an end-entity certificate was accepted as an issuer")
	}
	tampered := append([]byte(nil), ra...)
	tampered[len(tampered)-1] ^= 0x01
	if err := VerifyCertificateSelfSignature(tampered); err == nil {
		t.Fatal("a certificate with a changed signature verified")
	}
	if err := VerifyCertificateSelfSignature([]byte("not a certificate")); err == nil {
		t.Fatal("garbage verified")
	}
}
