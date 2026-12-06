// SPDX-License-Identifier: BUSL-1.1

// Package tpmquote is the TPM 2.0 quote attester (S11.3, F30). A node proves
// it holds a hardware TPM by having the TPM quote, under its attestation key
// (AK), qualifying data the control plane chose: a digest of a challenge the
// control plane issued for this one request and of the public key the
// credential is requested for. The attester checks the AK certificate, the
// quote's signature, that the signed bytes are a quote a TPM made, that the
// quote carries exactly that digest, and that the challenge is the control
// plane's own, unexpired and unused. A copied envelope is therefore worth
// nothing: it names a spent challenge and one public key (C0385, C0093).
package tpmquote

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/deviceattest"
)

// Quote is the envelope a node sends.
type Quote struct {
	AKCertDER []byte `json:"ak_cert"`   // attestation-key certificate, issued by a trusted manufacturer or attestation CA
	Message   []byte `json:"message"`   // the TPMS_ATTEST structure TPM2_Quote returned
	Signature []byte `json:"signature"` // the AK's signature over Message
	Challenge []byte `json:"challenge"` // the challenge the control plane issued for this request
}

// ChallengeChecker accepts a challenge only if this control plane issued it
// for this tenant and caller, it has not expired, and it has not been used
// with a different public key. It records the use.
type ChallengeChecker func(ctx context.Context, challenge, publicKey []byte) error

// Attestor verifies TPM 2.0 quotes.
type Attestor struct {
	// ManufacturerRoots are the trusted AK-issuing CA certificates (DER).
	ManufacturerRoots [][]byte
	// Challenge checks and spends the quote's challenge. It is required:
	// without it a quote would be a static bearer credential, so a nil
	// checker refuses every quote.
	Challenge ChallengeChecker
	// PublicKey is the public key the credential is requested for. The quote
	// must be made over it, so an envelope cannot be reused for another key.
	// A route that issues nothing key-bound leaves it empty, and the quote is
	// then made over the challenge alone.
	PublicKey []byte
	// Now supplies the clock for the AK certificate validity check; nil is
	// the system clock.
	Now func() time.Time
}

// Method implements attest.Attestor.
func (a *Attestor) Method() string { return "tpm" }

const qualifyingDataLabel = "trstctl-tpm-quote-v1"

// QualifyingData is the value a node passes to TPM2_Quote as qualifyingData:
// SHA-256 over a label, the length-prefixed challenge and the DER public key
// the credential is requested for (empty when the route issues nothing
// key-bound).
func QualifyingData(challenge, publicKey []byte) []byte {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(challenge))) // #nosec G115 -- a challenge is at most a few hundred bytes (CWE-190)
	wire := make([]byte, 0, len(qualifyingDataLabel)+1+4+len(challenge)+len(publicKey))
	wire = append(wire, qualifyingDataLabel...)
	wire = append(wire, 0)
	wire = append(wire, size[:]...)
	wire = append(wire, challenge...)
	wire = append(wire, publicKey...)
	return crypto.SHA256Sum(wire)
}

// maxChallengeBytes bounds the challenge a quote may carry.
const maxChallengeBytes = 1024

// Attest verifies the AK certificate, the quote signature, the quote
// structure, its binding to the challenge and public key, and the challenge.
func (a *Attestor) Attest(ctx context.Context, payload []byte) (attest.Attestation, error) {
	var q Quote
	if err := json.Unmarshal(payload, &q); err != nil {
		return attest.Attestation{}, fmt.Errorf("tpm: parse quote: %w", err)
	}
	if len(q.AKCertDER) == 0 || len(q.Message) == 0 || len(q.Signature) == 0 {
		return attest.Attestation{}, fmt.Errorf("tpm: quote missing ak_cert/message/signature")
	}
	if len(q.Challenge) == 0 || len(q.Challenge) > maxChallengeBytes {
		return attest.Attestation{}, errors.New("tpm: the quote carries no challenge; request one and quote it")
	}
	if a.Challenge == nil {
		return attest.Attestation{}, errors.New("tpm: no challenge checker is configured; a quote with no checked challenge is replayable, so it is refused")
	}
	endorsed := false
	for _, root := range a.ManufacturerRoots {
		if crypto.VerifyLeafSignedByCA(q.AKCertDER, root) == nil {
			endorsed = true
			break
		}
	}
	if !endorsed {
		return attest.Attestation{}, fmt.Errorf("tpm: AK is not endorsed by a trusted manufacturer root")
	}
	if err := deviceattest.CheckTPMAttestationKeyCertificate(q.AKCertDER); err != nil {
		return attest.Attestation{}, fmt.Errorf("tpm: %w", err)
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	notBefore, notAfter, err := crypto.CertValidity(q.AKCertDER)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("tpm: AK certificate validity: %w", err)
	}
	if t := now(); t.Before(notBefore) || t.After(notAfter) {
		return attest.Attestation{}, fmt.Errorf("tpm: AK certificate is outside its validity period")
	}
	akPub, err := crypto.PublicKeyDERFromCert(q.AKCertDER)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("tpm: %w", err)
	}
	if err := crypto.VerifyMessage(akPub, q.Message, q.Signature); err != nil {
		return attest.Attestation{}, fmt.Errorf("tpm: quote signature: %w", err)
	}
	quote, err := deviceattest.ParseTPMQuote(q.Message)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("tpm: %w", err)
	}
	if !bytes.Equal(quote.ExtraData, QualifyingData(q.Challenge, a.PublicKey)) {
		return attest.Attestation{}, errors.New("tpm: the quote was not made over this challenge and public key")
	}
	// Last, so a quote that fails any check above spends nothing.
	if err := a.Challenge(ctx, q.Challenge, a.PublicKey); err != nil {
		return attest.Attestation{}, fmt.Errorf("tpm: challenge: %w", err)
	}
	fp := crypto.SHA256Hex(q.AKCertDER)
	return attest.Attestation{
		Subject:   fp,
		Selectors: []string{"tpm:ak-fingerprint:" + fp},
		Claims:    map[string]string{"ak_fingerprint": fp},
	}, nil
}
