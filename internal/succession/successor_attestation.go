// SPDX-License-Identifier: BUSL-1.1

package succession

import (
	"bytes"
	"errors"
	"fmt"

	"trstctl.com/trstctl/internal/crypto"
)

// successor_attestation.go is the one place the signer's successor-key
// attestation message is built and verified (N0071). The isolated signer signs it
// with its reserved attestation key to say "I generated and hold this successor
// key for this tenant, identity and epoch". A workload agent verifies it against a
// key pinned from the signer host before it co-signs a succession to that
// successor, so a compromised control plane cannot choose a successor key the
// signer does not hold. Signer and agent both call this pair, so they cannot drift.

// SuccessorAttestationDomain separates this signature from every other message the
// signer or an agent signs.
const SuccessorAttestationDomain = "trstctl/pcas/successor-key-attestation/v1"

// SuccessorAttestationHandle is the reserved signer handle of the attestation key.
// No generic signer RPC accepts it; only AttestPCASSuccessorKey signs with it.
const SuccessorAttestationHandle = "pcas/successor-attestation/v1"

// SuccessorAttestationAlgorithm is the attestation key's algorithm.
const SuccessorAttestationAlgorithm = crypto.ECDSAP384

// MaxSuccessorAttestationBytes bounds an attestation signature carried over the
// co-sign transport (a P-384 ASN.1 signature is at most 104 bytes).
const MaxSuccessorAttestationBytes = 256

// ErrSuccessorAttestation is returned when an attestation is missing, malformed or
// does not verify for the stated tenant, identity, epoch and key.
var ErrSuccessorAttestation = errors.New("succession: successor key attestation invalid or missing")

// SuccessorAttestationMessage returns the domain-separated, length-prefixed message
// the signer's attestation key signs for one successor key.
func SuccessorAttestationMessage(tenantID, identityID string, epoch uint64, alg crypto.Algorithm, successorPub []byte) ([]byte, error) {
	if tenantID == "" || identityID == "" || epoch == 0 || alg == "" || len(successorPub) == 0 {
		return nil, fmt.Errorf("%w: incomplete binding", ErrSuccessorAttestation)
	}
	var b bytes.Buffer
	writeField(&b, []byte(SuccessorAttestationDomain))
	writeField(&b, []byte(tenantID))
	writeField(&b, []byte(identityID))
	writeUint(&b, epoch)
	writeField(&b, []byte(alg))
	writeField(&b, successorPub)
	return b.Bytes(), nil
}

// VerifySuccessorAttestation checks signature over the successor key's binding
// with the pinned attestation public key (SubjectPublicKeyInfo DER).
func VerifySuccessorAttestation(pinnedPublicDER []byte, tenantID, identityID string, epoch uint64, alg crypto.Algorithm, successorPub, signature []byte) error {
	if len(pinnedPublicDER) == 0 || len(signature) == 0 || len(signature) > MaxSuccessorAttestationBytes {
		return ErrSuccessorAttestation
	}
	msg, err := SuccessorAttestationMessage(tenantID, identityID, epoch, alg, successorPub)
	if err != nil {
		return err
	}
	if err := crypto.VerifyAlgorithmMessage(crypto.PublicKey{Algorithm: SuccessorAttestationAlgorithm, DER: pinnedPublicDER}, msg, signature); err != nil {
		return ErrSuccessorAttestation
	}
	return nil
}
