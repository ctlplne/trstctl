// SPDX-License-Identifier: BUSL-1.1

package tpmquote

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func TestC0385NoNonceAndExpiredAKAreRefused(t *testing.T) {
	manu, _ := crypto.GenerateLockedKey(crypto.ECDSAP256)
	defer manu.Destroy()
	manuCert, _ := crypto.SelfSignedCACert(manu, "TPM Manufacturer CA", 48*time.Hour)
	ak, _ := crypto.GenerateLockedKey(crypto.ECDSAP256)
	defer ak.Destroy()
	akCert := akCertChainedTo(t, manuCert, manu, ak)
	nonce := []byte("challenge-nonce-123")
	message := append([]byte("PCR0:abcd|nonce:"), nonce...)
	sig, err := crypto.SignMessage(ak, message)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(Quote{AKCertDER: akCert, Message: message, Signature: sig, Nonce: nonce})

	if _, err := (&Attestor{ManufacturerRoots: [][]byte{manuCert}}).Attest(context.Background(), raw); err == nil {
		t.Fatal("a quote verified against a trust source with no expected nonce")
	}
	later := func() time.Time { return time.Now().Add(24 * time.Hour) }
	if _, err := (&Attestor{ManufacturerRoots: [][]byte{manuCert}, ExpectedNonce: nonce, Now: later}).Attest(context.Background(), raw); err == nil {
		t.Fatal("an expired AK certificate was accepted")
	}
	if _, err := (&Attestor{ManufacturerRoots: [][]byte{manuCert}, ExpectedNonce: nonce}).Attest(context.Background(), raw); err != nil {
		t.Fatalf("a fresh quote with the nonce was refused: %v", err)
	}
}
