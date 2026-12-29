// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest/tpmquote"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/deviceattesttest"
)

// C0385, C0093: on the served attested-issuance route a TPM quote is made over
// a challenge the control plane issued and the public key the SVID is for. The
// device's own request mints; the captured envelope presented for another key
// does not; the device can attest again for a new key (no one-time slot to
// squat); an AK signature over bytes that are not a quote, a self-made
// challenge and another tenant's challenge are refused.
func TestC0385TPMQuoteIsBoundToAServedChallenge(t *testing.T) {
	manu, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manu.Destroy)
	manuCert, err := crypto.SelfSignedCACert(manu, "C0385 TPM Manufacturer", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ak, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ak.Destroy)
	akCSR, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "AK"}, ak)
	if err != nil {
		t.Fatal(err)
	}
	// An attestation-key certificate carries the TCG AK extended key usage.
	akCert, err := crypto.SignLeafFromCSRWithProfile(manuCert, manu, akCSR, time.Hour,
		crypto.LeafProfile{AllowedExtKeyUsage: []string{"2.23.133.8.3"}})
	if err != nil {
		t.Fatal(err)
	}

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{
			Enabled: true, TrustDomain: "served.test", DefaultTTL: 10 * time.Minute, MaxTTL: time.Hour,
		}
	})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "c0385-trust-admin@example.test",
		"certs:issue", "certs:read", "issuers:read", "issuers:write")
	// No stored nonce: the source needs only its roots.
	trust := func(name string, manufacturer []byte) {
		t.Helper()
		if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attester-trust-sources", admin, "create-"+name,
			map[string]any{"name": name, "method": "tpm",
				"root_certs_pem": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: manufacturer}))}}); status != http.StatusCreated {
			t.Fatalf("create tpm trust source: %d %s", status, body)
		}
	}
	trust("c0385-tpm", manuCert)
	issuer := seedScopedToken(t, h.store, h.tenant, "certs:issue", "certs:read")

	newKey := func() (string, []byte) {
		t.Helper()
		k, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return string(crypto.MarshalPublicKeyPEM(k.Public().DER)), append([]byte(nil), k.Public().DER...)
	}
	challengeFrom := func(path, token string) []byte {
		t.Helper()
		status, body := secretsReqKey(t, h, http.MethodPost, path, token, "", map[string]any{"method": "tpm"})
		if status != http.StatusOK {
			t.Fatalf("challenge from %s: %d %s", path, status, body)
		}
		var out struct {
			Method    string    `json:"method"`
			Challenge []byte    `json:"challenge"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.Method != "tpm" || len(out.Challenge) == 0 ||
			!out.ExpiresAt.After(time.Now()) || out.ExpiresAt.After(time.Now().Add(tpmChallengeTTL+time.Minute)) {
			t.Fatalf("challenge response %s: %v", body, err)
		}
		return out.Challenge
	}
	quoteFor := func(message, challenge []byte) []byte {
		t.Helper()
		sig, err := crypto.SignMessage(ak, message)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(tpmquote.Quote{AKCertDER: akCert, Message: message, Signature: sig, Challenge: challenge})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	envelope := func(challenge, publicKeyDER []byte) []byte {
		return quoteFor(deviceattesttest.TPMQuoteBytes(tpmquote.QualifyingData(challenge, publicKeyDER)), challenge)
	}
	issue := func(idem string, proof []byte, publicKeyPEM string) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attested-issuance", issuer, idem, map[string]any{
			"method": "tpm", "payload_base64": base64.StdEncoding.EncodeToString(proof),
			"public_key_pem": publicKeyPEM, "ttl_seconds": 600,
		})
	}
	const challenges = "/api/v1/workloads/attestation-challenges"

	// The challenge routes: each needs the permission its attested route needs.
	if status, body := secretsReqKey(t, h, http.MethodPost, challenges, issuer, "", map[string]any{"method": "aws_iid"}); status != http.StatusBadRequest {
		t.Fatalf("a challenge for a method with no challenge step: %d %s", status, body)
	}
	reader := seedScopedToken(t, h.store, h.tenant, "certs:read")
	if status, body := secretsReqKey(t, h, http.MethodPost, challenges, reader, "", map[string]any{"method": "tpm"}); status != http.StatusForbidden {
		t.Fatalf("a challenge without certs:issue: %d %s", status, body)
	}
	challengeFrom("/api/v1/ephemeral/attestation-challenges", seedScopedToken(t, h.store, h.tenant, "certs:request"))
	challengeFrom("/api/v1/access/attestation-challenges", seedScopedToken(t, h.store, h.tenant, "access:sessions.open"))

	// The device's own request.
	ownerPEM, ownerDER := newKey()
	challenge := challengeFrom(challenges, issuer)
	proof := envelope(challenge, ownerDER)
	status, body := issue("c0385-owner", proof, ownerPEM)
	if status != http.StatusCreated {
		t.Fatalf("the device's own quote: %d %s", status, body)
	}
	var first servedAttestedIssueResponse
	if err := json.Unmarshal(body, &first); err != nil {
		t.Fatal(err)
	}

	// The captured envelope presented for another key.
	thiefPEM, thiefDER := newKey()
	if status, body := issue("c0385-replay", proof, thiefPEM); status == http.StatusCreated {
		t.Fatalf("a captured quote minted for another key: %s", body)
	}
	// A quote the AK really made for the thief's key, but over the spent
	// challenge, is still the device's doing; what a thief can do without the
	// TPM is covered above. A self-made challenge is refused outright.
	if status, body := issue("c0385-self-made", envelope([]byte("made up by the caller, 57 bytes long, never issued here!!"), thiefDER), thiefPEM); status == http.StatusCreated {
		t.Fatalf("a self-made challenge minted: %s", body)
	}
	// Another tenant's challenge.
	foreign, _, err := issueTPMChallenge("99999999-9999-4999-8999-999999999999", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status, body := issue("c0385-foreign", envelope(foreign, thiefDER), thiefPEM); status == http.StatusCreated {
		t.Fatalf("another tenant's challenge minted: %s", body)
	}
	// An AK signature over bytes that are not a quote (the old envelope).
	fresh := challengeFrom(challenges, issuer)
	if status, body := issue("c0385-opaque", quoteFor(append([]byte("PCR0:abcd|nonce:"), fresh...), fresh), thiefPEM); status == http.StatusCreated {
		t.Fatalf("an AK signature over arbitrary bytes minted: %s", body)
	}

	// The same envelope and key under a new HTTP retry key is the same leaf.
	status, body = issue("c0385-owner-retry", proof, ownerPEM)
	var retry servedAttestedIssueResponse
	if status != http.StatusCreated || json.Unmarshal(body, &retry) != nil || retry.CertificatePEM != first.CertificatePEM {
		t.Fatalf("a retry with the same quote and key: %d %s", status, body)
	}

	// The device attests again for a new key: a new challenge, a new quote, a
	// new leaf. There is no lifetime slot for a first presenter to take.
	rotatedPEM, rotatedDER := newKey()
	status, body = issue("c0385-rotated", envelope(challengeFrom(challenges, issuer), rotatedDER), rotatedPEM)
	var second servedAttestedIssueResponse
	if status != http.StatusCreated || json.Unmarshal(body, &second) != nil || second.CertificatePEM == first.CertificatePEM ||
		second.Attestation.Subject != first.Attestation.Subject {
		t.Fatalf("the device could not attest again for a new key: %d %s", status, body)
	}

	// The devices of a second manufacturer come with a second trust source. Those of the first
	// go on, and their quotes are checked as before.
	other, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Destroy)
	otherCert, err := crypto.SelfSignedCACert(other, "C0385 other manufacturer", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	trust("c0385-tpm-other", otherCert)
	laterPEM, laterDER := newKey()
	if status, body := issue("c0385-two-sources", envelope(challengeFrom(challenges, issuer), laterDER), laterPEM); status != http.StatusCreated {
		t.Fatalf("a quote beside a second trust source: %d %s", status, body)
	}
	if status, body := issue("c0385-two-sources-replay", envelope(challenge, laterDER), laterPEM); status == http.StatusCreated {
		t.Fatalf("a used challenge was accepted for another key: %s", body)
	}
}
