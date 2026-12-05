// SPDX-License-Identifier: BUSL-1.1

package succession

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"trstctl.com/trstctl/internal/crypto"
)

const recoverySuccessorDomain = "trstctl/pcas/recovery-successor/v1\x00"
const recoverySuccessorAttestationDomain = "trstctl/pcas/recovery-successor-attestation/v1\x00"
const recoveryRecordDomain = "trstctl/pcas/recovery-record/v1\x00"
const recoveryProofDomain = "trstctl/pcas/recovery-proof/v1\x00"
const kemRewrapRecordDomain = "trstctl/pcas/kem-rewrap-record/v1\x00"
const kemRewrapRequestDomain = "trstctl/pcas/kem-rewrap-request/v1\x00"
const kemRewrapOperationDomain = "trstctl/pcas/kem-rewrap-operation/v1\x00"
const kemDataKeyRegisteredDomain = "trstctl/pcas/kem-data-key-registered/v1\x00"
const kemDataKeyRewrappedDomain = "trstctl/pcas/kem-data-key-rewrapped/v1\x00"
const genesisPossessionDomain = "trstctl/pcas/genesis-possession/v1\x00"
const rpAckDomain = "trstctl/pcas/rp-ack/v1\x00"
const kemRewrapStageCompletedDomain = "trstctl/pcas/kem-rewrap-stage-completed/v1\x00"
const cutoverSuccessionDomain = "trstctl/pcas/cutover-succession/v1\x00"
const cutoverRetirementDomain = "trstctl/pcas/cutover-retirement/v1\x00"

// CutoverSuccessionEventID binds one announced succession to its predecessor.
func CutoverSuccessionEventID(tenantID, identityID string, predecessorEpoch uint64) string {
	bound, _ := json.Marshal(struct {
		TenantID         string `json:"tenant_id"`
		IdentityID       string `json:"identity_id"`
		PredecessorEpoch uint64 `json:"predecessor_epoch"`
	}{tenantID, identityID, predecessorEpoch})
	return recoveryEventID(cutoverSuccessionDomain, bound)
}

// CutoverRetirementEventID binds one completed retirement to its predecessor.
func CutoverRetirementEventID(tenantID, identityID string, predecessorEpoch uint64) string {
	bound, _ := json.Marshal(struct {
		TenantID         string `json:"tenant_id"`
		IdentityID       string `json:"identity_id"`
		PredecessorEpoch uint64 `json:"predecessor_epoch"`
	}{tenantID, identityID, predecessorEpoch})
	return recoveryEventID(cutoverRetirementDomain, bound)
}

// KEMDataKeyEventID fences one data-key envelope per tenant identity epoch and
// target: the first registration (or re-wrap receipt) at that tuple wins.
func KEMDataKeyEventID(tenantID, identityID string, epoch uint64, targetRef string, rewrapped bool) string {
	bound, _ := json.Marshal(struct {
		TenantID   string `json:"tenant_id"`
		IdentityID string `json:"identity_id"`
		Epoch      uint64 `json:"epoch"`
		TargetRef  string `json:"target_ref"`
	}{tenantID, identityID, epoch, targetRef})
	if rewrapped {
		return recoveryEventID(kemDataKeyRewrappedDomain, bound)
	}
	return recoveryEventID(kemDataKeyRegisteredDomain, bound)
}

// KEMRewrapStageCompletedEventID fences one stage completion per request.
func KEMRewrapStageCompletedEventID(tenantID, requestID, stage string) string {
	bound, _ := json.Marshal(struct {
		TenantID  string `json:"tenant_id"`
		RequestID string `json:"request_id"`
		Stage     string `json:"stage"`
	}{tenantID, requestID, stage})
	return recoveryEventID(kemRewrapStageCompletedDomain, bound)
}

// KEMDataKeyAAD is the envelope binding both the registering client and the
// signer use: identity, epoch and target reference, so an envelope cannot be
// replayed for another epoch or target.
func KEMDataKeyAAD(identityID string, epoch uint64, targetRef string) []byte {
	return []byte("trstctl/pcas/kem-data-key/v1|" + identityID + "|" + fmt.Sprint(epoch) + "|" + targetRef)
}

// KEMRewrapOperationRequestID makes an authenticated operation retry recover
// the same outbox row and event after a response is lost between those writes.
func KEMRewrapOperationRequestID(tenantID, operationID string) string {
	bound, _ := json.Marshal(struct {
		TenantID    string `json:"tenant_id"`
		OperationID string `json:"operation_id"`
	}{tenantID, operationID})
	return recoveryEventID(kemRewrapOperationDomain, bound)
}

func KEMRewrapRequestEventID(tenantID, requestID string) string {
	bound, _ := json.Marshal(struct {
		TenantID  string `json:"tenant_id"`
		RequestID string `json:"request_id"`
	}{tenantID, requestID})
	return recoveryEventID(kemRewrapRequestDomain, bound)
}

// KEMRewrapRecordEventID is the first-writer fence for one tenant identity's
// paired-signing/KEM successor at an epoch.
func KEMRewrapRecordEventID(tenantID, identityID string, epoch uint64) string {
	bound, _ := json.Marshal(struct {
		TenantID   string `json:"tenant_id"`
		IdentityID string `json:"identity_id"`
		Epoch      uint64 `json:"epoch"`
	}{tenantID, identityID, epoch})
	return recoveryEventID(kemRewrapRecordDomain, bound)
}

// RecoveryProofEventID is the unique proof decision for one recovery record.
func RecoveryProofEventID(tenantID, identityID string, epoch uint64) string {
	bound, _ := json.Marshal(struct {
		TenantID   string `json:"tenant_id"`
		IdentityID string `json:"identity_id"`
		Epoch      uint64 `json:"epoch"`
	}{tenantID, identityID, epoch})
	return recoveryEventID(recoveryProofDomain, bound)
}

// RecoveryRecordEventID fences a recovery record by its authenticated tenant,
// stable identity and epoch, independent of request ID. Competing approved
// requests cannot both become the source of the same succession epoch.
func RecoveryRecordEventID(tenantID, identityID string, epoch uint64) string {
	bound, _ := json.Marshal(struct {
		TenantID   string `json:"tenant_id"`
		IdentityID string `json:"identity_id"`
		Epoch      uint64 `json:"epoch"`
	}{tenantID, identityID, epoch})
	return recoveryEventID(recoveryRecordDomain, bound)
}

// RecoverySuccessorEventID is a first-writer fence for one tenant identity's
// epoch. The event log's indexed ID lookup makes admission and crash retries
// bounded even when the tenant has a long history.
func RecoverySuccessorEventID(tenantID, identityID string, epoch uint64) string {
	bound, _ := json.Marshal(struct {
		TenantID   string `json:"tenant_id"`
		IdentityID string `json:"identity_id"`
		Epoch      uint64 `json:"epoch"`
	}{tenantID, identityID, epoch})
	return recoveryEventID(recoverySuccessorDomain, bound)
}

// The first-writer event IDs use a domain-separated SHA-256 UUIDv8. Keeping
// this derivation here avoids pulling a general UUID package (and its SQL
// driver dependency) into the isolated signing process through succession.
// GenesisPossessionMessage is what a workload signs to prove it holds the
// private half of the key an operator asks to anchor as its genesis (N0266).
// The message names the tenant, identity, deployment scope and exact key, so a
// proof for one anchor authorizes no other.
func GenesisPossessionMessage(tenantID, identityID, deploymentScope string, algorithm crypto.Algorithm, publicKeyDER []byte) []byte {
	keyDigest := crypto.SHA256Sum(publicKeyDER)
	bound, _ := json.Marshal(struct {
		TenantID        string           `json:"tenant_id"`
		IdentityID      string           `json:"identity_id"`
		DeploymentScope string           `json:"deployment_scope"`
		Algorithm       crypto.Algorithm `json:"algorithm"`
		PublicKey       []byte           `json:"public_key_sha256"`
	}{tenantID, identityID, deploymentScope, algorithm, keyDigest[:]})
	return slices.Concat([]byte(genesisPossessionDomain), bound)
}

// SignGenesisPossession signs GenesisPossessionMessage with the workload key.
func SignGenesisPossession(signer crypto.Signer, tenantID, identityID, deploymentScope string) ([]byte, error) {
	pub := signer.Public()
	return signer.Sign(GenesisPossessionMessage(tenantID, identityID, deploymentScope, signer.Algorithm(), pub.DER), crypto.SignOptions{Hash: crypto.SHA256})
}

// RPAckEventID is the one ledger event a relying party's acknowledgment may
// occupy for an identity epoch, roster key and admission slot (N0269). A repeat
// inside the slot resolves to the event already recorded, so the ledger holds
// at most one acknowledgment per roster member and slot however often it is
// submitted.
func RPAckEventID(tenantID, identityID string, epoch uint64, relyingParty string, rosterKeyDER []byte, slot int64) string {
	keyDigest := crypto.SHA256Sum(rosterKeyDER)
	bound, _ := json.Marshal(struct {
		TenantID     string `json:"tenant_id"`
		IdentityID   string `json:"identity_id"`
		Epoch        uint64 `json:"epoch"`
		RelyingParty string `json:"relying_party"`
		RosterKey    []byte `json:"roster_key_sha256"`
		Slot         int64  `json:"slot"`
	}{tenantID, identityID, epoch, relyingParty, keyDigest[:], slot})
	return recoveryEventID(rpAckDomain, bound)
}

func recoveryEventID(domain string, bound []byte) string {
	message := slices.Concat([]byte(domain), bound)
	digest := crypto.SHA256Sum(message)
	digest[6] = (digest[6] & 0x0f) | 0x80 // UUID version 8
	digest[8] = (digest[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}

// RecoverySuccessorSigningMessage includes every public field except the
// signature. Its explicit domain keeps a signature for this custody receipt
// from authorizing any other signer command.
func RecoverySuccessorSigningMessage(p RecoverySuccessorPreparedV1) ([]byte, error) {
	bound, err := json.Marshal(struct {
		TenantID        string `json:"tenant_id"`
		IdentityID      string `json:"identity_id"`
		Epoch           uint64 `json:"epoch"`
		Algorithm       string `json:"algorithm"`
		Handle          string `json:"handle"`
		PublicKeyDER    []byte `json:"public_key_der"`
		DeploymentScope string `json:"deployment_scope"`
		RequestID       string `json:"request_id"`
	}{p.TenantID, p.IdentityID, p.Epoch, p.Algorithm, p.Handle,
		p.PublicKeyDER, p.DeploymentScope, p.RequestID})
	if err != nil {
		return nil, err
	}
	return append([]byte(recoverySuccessorDomain), bound...), nil
}

// IsRecoverySuccessorHandle reports whether handle is where a prepared recovery
// successor for this tenant, identity and epoch is held: the recovery handle
// (N0273), or the epoch's own key handle for a receipt an earlier signer
// recorded before preparations had their own handle.
func IsRecoverySuccessorHandle(handle, tenantID, identityID string, epoch uint64) bool {
	return handle == TenantRecoveryKeyHandle(tenantID, identityID, epoch) ||
		handle == TenantKeyHandle(tenantID, identityID, epoch)
}

// VerifyRecoverySuccessorPrepared proves that the signer holding the exact
// tenant-scoped key acknowledged this immutable public receipt.
func VerifyRecoverySuccessorPrepared(p RecoverySuccessorPreparedV1) error {
	if p.TenantID == "" || p.IdentityID == "" || p.Epoch == 0 ||
		p.Algorithm == "" || p.DeploymentScope == "" || p.RequestID == "" ||
		len(p.PublicKeyDER) == 0 || len(p.SignerSignature) == 0 {
		return errors.New("pcas recovery: incomplete prepared successor receipt")
	}
	if !IsRecoverySuccessorHandle(p.Handle, p.TenantID, p.IdentityID, p.Epoch) {
		return errors.New("pcas recovery: prepared successor handle is not tenant bound")
	}
	message, err := RecoverySuccessorSigningMessage(p)
	if err != nil {
		return err
	}
	if err := crypto.VerifyAlgorithmMessage(crypto.PublicKey{
		Algorithm: crypto.Algorithm(p.Algorithm), DER: p.PublicKeyDER,
	}, message, p.SignerSignature); err != nil {
		return fmt.Errorf("pcas recovery: prepared successor signature: %w", err)
	}
	return nil
}

// RecoveryAttestationHandle names the isolated signer's one receipt
// attestation key. The handle sits in the signer's custody-only namespace, so
// the generic Sign RPC refuses it: only PrepareRecoverySuccessor signs with it,
// and only over a key it generated or read back from its own custody.
const RecoveryAttestationHandle = "pcas:recovery-attest:v1"

// RecoveryAttestationAlgorithm is the attestation key's algorithm.
const RecoveryAttestationAlgorithm = crypto.ECDSAP256

// RecoverySuccessorAttestationMessage is what the signer's attestation key
// signs: every public field of the receipt, under its own domain.
func RecoverySuccessorAttestationMessage(p RecoverySuccessorPreparedV1) ([]byte, error) {
	bound, err := json.Marshal(struct {
		TenantID        string `json:"tenant_id"`
		IdentityID      string `json:"identity_id"`
		Epoch           uint64 `json:"epoch"`
		Algorithm       string `json:"algorithm"`
		Handle          string `json:"handle"`
		PublicKeyDER    []byte `json:"public_key_der"`
		DeploymentScope string `json:"deployment_scope"`
		RequestID       string `json:"request_id"`
	}{p.TenantID, p.IdentityID, p.Epoch, p.Algorithm, p.Handle,
		p.PublicKeyDER, p.DeploymentScope, p.RequestID})
	if err != nil {
		return nil, err
	}
	return append([]byte(recoverySuccessorAttestationDomain), bound...), nil
}

// VerifyRecoverySuccessorAttestation proves that the signer whose attestation
// key the caller pinned generated and holds the receipt's key. The pinned key
// must come from the signer host, not from the party that served the receipt.
func VerifyRecoverySuccessorAttestation(p RecoverySuccessorPreparedV1, pinnedPublicKeyDER []byte) error {
	if err := VerifyRecoverySuccessorPrepared(p); err != nil {
		return err
	}
	if len(pinnedPublicKeyDER) == 0 {
		return errors.New("pcas recovery: no pinned signer attestation key")
	}
	if len(p.AttestationSignature) == 0 || len(p.AttestationPublicKeyDER) == 0 {
		return errors.New("pcas recovery: prepared successor carries no signer attestation")
	}
	if !bytes.Equal(p.AttestationPublicKeyDER, pinnedPublicKeyDER) ||
		p.AttestationAlgorithm != string(RecoveryAttestationAlgorithm) {
		return errors.New("pcas recovery: prepared successor is attested by a key other than the pinned signer key")
	}
	message, err := RecoverySuccessorAttestationMessage(p)
	if err != nil {
		return err
	}
	if err := crypto.VerifyAlgorithmMessage(crypto.PublicKey{
		Algorithm: RecoveryAttestationAlgorithm, DER: pinnedPublicKeyDER,
	}, message, p.AttestationSignature); err != nil {
		return fmt.Errorf("pcas recovery: signer attestation: %w", err)
	}
	return nil
}
