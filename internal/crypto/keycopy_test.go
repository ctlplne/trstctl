// SPDX-License-Identifier: BUSL-1.1

package crypto_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
)

const copyTenant = "11111111-1111-4111-8111-111111111111"

func copyAgent(t *testing.T, ca *mtls.CA, tenantID, name string) *mtls.AgentIdentity {
	t.Helper()
	id, err := mtls.GenerateAgentKey(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Destroy)
	csr, err := id.CSR()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ca.SignClientCSRWithTenant(csr, tenantID, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := id.UseCertificate(chain); err != nil {
		t.Fatal(err)
	}
	return id
}

func copyKey(t *testing.T) (keyPEM, spki []byte) {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	keyPEM, err = key.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	return keyPEM, key.Public().DER
}

func verifierFor(ca *mtls.CA) crypto.StatementVerifier {
	return func(cert, statement, signature []byte, at time.Time) (string, string, error) {
		return mtls.VerifyAgentStatement(ca.BundlePEM(), cert, statement, signature, at)
	}
}

func TestACopyOfAKeyArrivesOnlyWhereItWasSealedFor(t *testing.T) {
	ca, err := mtls.NewCA("agent CA")
	if err != nil {
		t.Fatal(err)
	}
	receiver := copyAgent(t, ca, copyTenant, "fw-relay")
	pinKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer pinKey.Destroy()
	oneTime, err := crypto.GenerateKeyImportKey()
	if err != nil {
		t.Fatal(err)
	}
	defer oneTime.Destroy()
	place := crypto.KeyCopyPlace{TenantID: copyTenant, RolloutID: "r1", RunID: "run1", DestinationID: "d1", Agent: "fw-relay", Device: "firewall.example.com:443"}
	now := time.Now()
	offer, err := crypto.NewKeyCopyOffer(place, oneTime.Public(), now, receiver, receiver.CertificateDER(), pinKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := offer.Verify(place, verifierFor(ca), now); err != nil {
		t.Fatalf("a good offer: %v", err)
	}
	if !crypto.ValidKeyCopyReceiverPin(offer.ReceiverPin()) || offer.ReceiverPin() != crypto.KeyCopyReceiverPin(pinKey.Public().DER) {
		t.Fatalf("pin = %q", offer.ReceiverPin())
	}

	keyPEM, spki := copyKey(t)
	defer secret.Wipe(keyPEM)
	sealed, err := crypto.SealKeyCopy(offer, spki, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, keyPEM[40:80]) {
		t.Fatal("the sealed copy holds the key in the clear")
	}
	opened, err := oneTime.OpenKeyCopy(place, spki, sealed)
	if err != nil || !bytes.Equal(opened, keyPEM) {
		t.Fatalf("open: %v", err)
	}
	secret.Wipe(opened)

	otherKeyPEM, otherSPKI := copyKey(t)
	defer secret.Wipe(otherKeyPEM)
	for name, change := range map[string]func(*crypto.KeyCopyPlace){
		"another tenant":      func(p *crypto.KeyCopyPlace) { p.TenantID = "22222222-2222-4222-8222-222222222222" },
		"another rollout":     func(p *crypto.KeyCopyPlace) { p.RolloutID = "r2" },
		"another run":         func(p *crypto.KeyCopyPlace) { p.RunID = "run2" },
		"another destination": func(p *crypto.KeyCopyPlace) { p.DestinationID = "d2" },
		"another receiver":    func(p *crypto.KeyCopyPlace) { p.Agent = "other-relay" },
		"another device":      func(p *crypto.KeyCopyPlace) { p.Device = "collector.example.com:443" },
	} {
		elsewhere := place
		change(&elsewhere)
		if _, err := oneTime.OpenKeyCopy(elsewhere, spki, sealed); !errors.Is(err, crypto.ErrKeyCopyOpen) {
			t.Errorf("replay into %s: %v", name, err)
		}
		if err := offer.Verify(elsewhere, verifierFor(ca), now); err == nil {
			t.Errorf("the offer passed for %s", name)
		}
		// A control plane that rewrites the offer breaks the signatures.
		rewritten := offer
		rewritten.KeyCopyPlace = elsewhere
		if err := rewritten.Verify(elsewhere, verifierFor(ca), now); err == nil {
			t.Errorf("a rewritten offer passed for %s", name)
		}
	}
	// Another certificate's public key: the copy does not open.
	if _, err := oneTime.OpenKeyCopy(place, otherSPKI, sealed); !errors.Is(err, crypto.ErrKeyCopyOpen) {
		t.Errorf("open for another certificate: %v", err)
	}
	// Another one-time key.
	other, err := crypto.GenerateKeyImportKey()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	if _, err := other.OpenKeyCopy(place, spki, sealed); !errors.Is(err, crypto.ErrKeyCopyOpen) {
		t.Errorf("open with another one-time key: %v", err)
	}
	// A key that is not the certificate's is never sealed, and the error holds no key.
	if _, err := crypto.SealKeyCopy(offer, spki, otherKeyPEM); !errors.Is(err, crypto.ErrKeyCopyMismatch) {
		t.Errorf("seal another certificate's key: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("no key"), append(append([]byte(nil), keyPEM...), otherKeyPEM...)} {
		_, err := crypto.SealKeyCopy(offer, spki, bad)
		if err == nil || len(bad) > 80 && strings.Contains(err.Error(), string(bad[40:80])) {
			t.Errorf("seal of %d bad bytes: %v", len(bad), err)
		}
	}
	// A sender that seals a key which is not the certificate's: the receiver refuses it.
	forged, err := crypto.SealKeyImport(offer.PublicKey, crypto.KeyCopyInfoForTest(place, spki), otherKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oneTime.OpenKeyCopy(place, spki, forged); !errors.Is(err, crypto.ErrKeyCopyMismatch) {
		t.Errorf("open a sealed key of another certificate: %v", err)
	}

	// Offers that do not count.
	if err := offer.Verify(place, verifierFor(ca), now.Add(crypto.KeyCopyOfferLifetime)); err == nil {
		t.Error("an expired offer passed")
	}
	foreignCA, err := mtls.NewCA("foreign CA")
	if err != nil {
		t.Fatal(err)
	}
	if err := offer.Verify(place, verifierFor(foreignCA), now); err == nil {
		t.Error("an offer of an agent of another installation passed")
	}
	impostor := copyAgent(t, ca, copyTenant, "other-relay")
	lied, err := crypto.NewKeyCopyOffer(place, oneTime.Public(), now, impostor, impostor.CertificateDER(), pinKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := lied.Verify(place, verifierFor(ca), now); err == nil {
		t.Error("another agent's signature passed as the named receiver")
	}
	foreignTenant := copyAgent(t, ca, "22222222-2222-4222-8222-222222222222", "fw-relay")
	lied, err = crypto.NewKeyCopyOffer(place, oneTime.Public(), now, foreignTenant, foreignTenant.CertificateDER(), pinKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := lied.Verify(place, verifierFor(ca), now); err == nil {
		t.Error("an agent of another tenant passed")
	}
	swapped := offer
	swapped.PublicKey = other.Public()
	if err := swapped.Verify(place, verifierFor(ca), now); err == nil {
		t.Error("an offer with another one-time key passed")
	}
	otherPin, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer otherPin.Destroy()
	swapped = offer
	swapped.ReceiverKey = otherPin.Public().DER
	if err := swapped.Verify(place, verifierFor(ca), now); err == nil {
		t.Error("an offer with another receiver key passed")
	}
}
