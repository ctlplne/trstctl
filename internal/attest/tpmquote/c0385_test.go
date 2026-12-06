// SPDX-License-Identifier: BUSL-1.1

package tpmquote

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func attestWith(t *testing.T, a *Attestor, q Quote) error {
	t.Helper()
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Attest(context.Background(), raw)
	return err
}

// C0385, C0093: a quote is good for one challenge and one public key. A
// copied envelope cannot be replayed for another key, signed bytes that are
// not a quote are refused, and so is a challenge this control plane did not
// issue.
func TestC0385QuoteIsBoundToItsChallengeAndKey(t *testing.T) {
	manuCert, _, akCert, ak := tpmFixture(t)
	challenge, other := []byte("challenge-one"), []byte("challenge-two")
	workloadKey, thiefKey := []byte("the workload's public key"), []byte("a thief's public key")
	checker := newOnceChecker(challenge, other)
	attestor := func(key []byte) *Attestor {
		return &Attestor{ManufacturerRoots: [][]byte{manuCert}, Challenge: checker.check, PublicKey: key}
	}
	envelope := signedQuote(t, akCert, ak, challenge, workloadKey)

	if err := attestWith(t, attestor(workloadKey), envelope); err != nil {
		t.Fatalf("the workload's own quote was refused: %v", err)
	}
	// The same envelope again for the same key is the workload retrying.
	if err := attestWith(t, attestor(workloadKey), envelope); err != nil {
		t.Fatalf("a retry with the same key was refused: %v", err)
	}
	// The copied envelope presented for another key: the quote is not over it.
	if err := attestWith(t, attestor(thiefKey), envelope); err == nil || !strings.Contains(err.Error(), "not made over this challenge and public key") {
		t.Fatalf("a copied envelope was accepted for another key: %v", err)
	}
	// A quote over a challenge the control plane never issued.
	foreign := signedQuote(t, akCert, ak, []byte("made up by the caller"), thiefKey)
	if err := attestWith(t, attestor(thiefKey), foreign); err == nil || !strings.Contains(err.Error(), "challenge") {
		t.Fatalf("a self-made challenge was accepted: %v", err)
	}
	// The envelope's challenge swapped for another issued one: the quote is
	// over the first, so the binding fails before anything is spent.
	swapped := envelope
	swapped.Challenge = other
	if err := attestWith(t, attestor(workloadKey), swapped); err == nil {
		t.Fatal("a quote was accepted under a challenge it was not made over")
	}
	if _, spent := checker.usedBy[string(other)]; spent {
		t.Fatal("a refused quote spent a challenge")
	}
	// An AK signature over bytes that are not a quote (the old envelope).
	opaque := []byte("PCR0:abcd|nonce:challenge-one")
	sig, err := crypto.SignMessage(ak, opaque)
	if err != nil {
		t.Fatal(err)
	}
	if err := attestWith(t, attestor(workloadKey), Quote{AKCertDER: akCert, Message: opaque, Signature: sig, Challenge: challenge}); err == nil {
		t.Fatal("an AK signature over arbitrary bytes passed as a quote")
	}
	// No challenge, and no checker.
	none := envelope
	none.Challenge = nil
	if err := attestWith(t, attestor(workloadKey), none); err == nil {
		t.Fatal("a quote with no challenge was accepted")
	}
	if err := attestWith(t, &Attestor{ManufacturerRoots: [][]byte{manuCert}, PublicKey: workloadKey}, envelope); err == nil {
		t.Fatal("a quote verified with no challenge checker")
	}
}

// C0385: the AK certificate must be in its validity period and must be able
// to be an attestation key certificate.
func TestC0385AKCertificateIsChecked(t *testing.T) {
	manuCert, manu, akCert, ak := tpmFixture(t)
	challenge := []byte("challenge")
	fresh := func() *Attestor {
		return &Attestor{ManufacturerRoots: [][]byte{manuCert}, Challenge: newOnceChecker(challenge).check}
	}
	expired := fresh()
	expired.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	if err := attestWith(t, expired, signedQuote(t, akCert, ak, challenge, nil)); err == nil {
		t.Fatal("an expired AK certificate was accepted")
	}
	// A TLS certificate the same root issued, with its key signing a
	// well-formed quote: not an attestation key certificate.
	tlsCert := leafChainedTo(t, manuCert, manu, ak, crypto.LeafProfile{})
	if err := attestWith(t, fresh(), signedQuote(t, tlsCert, ak, challenge, nil)); err == nil || !strings.Contains(err.Error(), "extended key usage") {
		t.Fatalf("a TLS certificate from the trusted root passed as an AK certificate: %v", err)
	}
	if err := attestWith(t, fresh(), signedQuote(t, akCert, ak, challenge, nil)); err != nil {
		t.Fatalf("a valid AK certificate was refused: %v", err)
	}
}
