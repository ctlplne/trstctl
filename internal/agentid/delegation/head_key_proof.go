// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// A chain's final record may commit to the key its delegate holds
// (Record.DelegateKeyThumbprint). When it does, an issuance under that chain
// must come with proof that the requester holds that key (C0051): a chain is
// not a secret, and without the proof anyone who could read it could ask for
// the credential it authorizes.

const headKeyProofDomain = "trstctl.agentid.head-key-proof.v1"

// CheckHeadKeyProof names the refusal for a missing, stale, replayed or wrong
// proof of the chain head's delegate key.
const CheckHeadKeyProof = "head_key_proof"

// HeadKeyProof is the delegate's signature over this one issuance: the tenant,
// the chain head it was given, the agent-stack representation the credential
// will bind, the time, and a nonce of its own.
type HeadKeyProof struct {
	// PublicDER is the delegate's public key (PKIX). Its thumbprint must be
	// the one the head record commits to.
	PublicDER []byte `json:"public_key"`
	// IssuedAt is the Unix second the proof was signed. The signer accepts it
	// for AttestationMaxAge, allowing AttestationClockSkew ahead of its clock.
	IssuedAt int64 `json:"issued_at"`
	// Nonce is 32 random bytes; the signer spends it, so a proof mints once.
	Nonce     []byte `json:"nonce"`
	Signature []byte `json:"signature"`
}

func headKeyProofMessage(tenantID string, headDigest, subjectRepr []byte, issuedAt int64, nonce []byte) []byte {
	b, _ := json.Marshal(struct {
		Domain      string `json:"domain"`
		TenantID    string `json:"tenant_id"`
		HeadDigest  []byte `json:"head_digest"`
		SubjectRepr []byte `json:"subject_repr_sha256"`
		IssuedAt    int64  `json:"issued_at"`
		Nonce       []byte `json:"nonce"`
	}{headKeyProofDomain, tenantID, headDigest, crypto.SHA256Sum(subjectRepr), issuedAt, nonce})
	return b
}

// HeadDigestOf returns the digest of a chain's final record as the signer
// computes it, for a delegate building its proof. It is nil for an empty chain
// or a record that does not encode.
func HeadDigestOf(chain []RecordEnvelope, reg *ToolRegistry) []byte {
	if len(chain) == 0 {
		return nil
	}
	digest, err := chain[len(chain)-1].Record.Digest(reg)
	if err != nil {
		return nil
	}
	return digest
}

// SignHeadKeyProof builds the proof a delegate sends with its issuance
// request. The key stays with the delegate; only the signature travels.
func SignHeadKeyProof(signer crypto.Signer, tenantID string, headDigest, subjectRepr []byte, now time.Time) ([]byte, error) {
	if signer == nil || tenantID == "" || len(headDigest) == 0 {
		return nil, errors.New("delegation: a head key proof needs the delegate's key, the tenant and the chain head")
	}
	nonce, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	p := HeadKeyProof{PublicDER: bytes.Clone(signer.Public().DER), IssuedAt: now.Unix(), Nonce: nonce}
	p.Signature, err = signer.Sign(headKeyProofMessage(tenantID, headDigest, subjectRepr, p.IssuedAt, p.Nonce), crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

// checkHeadKeyProof verifies everything about a proof except its single use.
// It returns the value to spend. committed is the head record's
// DelegateKeyThumbprint.
func checkHeadKeyProof(encoded []byte, tenantID string, committed, headDigest, subjectRepr []byte, now time.Time) (spend []byte, expiresAt int64, err error) {
	if len(encoded) == 0 {
		return nil, 0, errors.New("the chain head commits to its delegate's key and the request carries no proof of that key")
	}
	var p HeadKeyProof
	if err := json.Unmarshal(encoded, &p); err != nil {
		return nil, 0, errors.New("the head key proof does not decode")
	}
	if len(p.Nonce) != 32 || len(p.Signature) == 0 || p.IssuedAt <= 0 {
		return nil, 0, errors.New("the head key proof is malformed")
	}
	if !bytesEqual(DelegateKeyThumbprintOf(p.PublicDER), committed) {
		return nil, 0, errors.New("the head key proof is made with a key the chain head does not commit to")
	}
	issued := time.Unix(p.IssuedAt, 0)
	if issued.After(now.Add(AttestationClockSkew)) || now.Sub(issued) > AttestationMaxAge {
		return nil, 0, errors.New("the head key proof is stale or dated ahead of the signer's clock")
	}
	message := headKeyProofMessage(tenantID, headDigest, subjectRepr, p.IssuedAt, p.Nonce)
	if err := crypto.VerifyMessage(p.PublicDER, message, p.Signature); err != nil {
		return nil, 0, errors.New("the head key proof signature does not verify")
	}
	// What is spent is the signed message, not the signature: a signature can
	// be re-encoded into another that verifies, a message cannot.
	return crypto.SHA256Sum(message), issued.Add(AttestationMaxAge + AttestationClockSkew).UnixNano(), nil
}
