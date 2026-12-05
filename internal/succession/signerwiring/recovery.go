// SPDX-License-Identifier: BUSL-1.1

package signerwiring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/recovery"
)

func validRecoveryIdentity(tenantID, identityID string) bool {
	return canonicalTenantUUID(tenantID) && identityID != "" && strings.TrimSpace(identityID) == identityID
}

// PrepareRecoverySuccessor creates or reads back one signer-held, custody-only
// successor and signs the fixed preparation receipt in the same address space.
func (p *ProductionMinter) PrepareRecoverySuccessor(_ context.Context, req signing.RecoveryPrepareRequest) ([]byte, error) {
	p.pairedMu.Lock()
	defer p.pairedMu.Unlock()
	if p.custody == nil || !validRecoveryIdentity(req.TenantID, req.IdentityID) ||
		req.Epoch == 0 || req.Epoch > math.MaxInt64 || req.DeploymentScope == "" ||
		strings.TrimSpace(req.DeploymentScope) != req.DeploymentScope || req.RequestID == "" ||
		strings.TrimSpace(req.RequestID) != req.RequestID {
		return nil, errors.New("invalid recovery preparation identity, scope or epoch")
	}
	// A preparation is not an approval: its key lives under the recovery
	// handle, never the epoch's own handle, so it cannot occupy the key an
	// ordinary or workload-held succession of the epoch generates. MintRecovery
	// binds it to the epoch handle once the recovery quorum approved (N0273).
	handle := succession.TenantRecoveryKeyHandle(req.TenantID, req.IdentityID, req.Epoch)
	// An epoch at or below the signer's own floor already has its key. A new
	// preparation there could only produce a second key for a settled epoch
	// (C0514); reading back what an earlier signer prepared stays allowed.
	if !req.EpochHandle && p.EpochFloor(req.TenantID, req.IdentityID) >= req.Epoch {
		return nil, errors.New("recovery preparation epoch is not above the signer's epoch floor")
	}
	if req.EpochHandle {
		// Read back a successor an earlier signer prepared under the epoch
		// handle; never generate there.
		handle = succession.TenantKeyHandle(req.TenantID, req.IdentityID, req.Epoch)
	}
	key, err := p.custody.ResolvePredecessor(handle)
	if status.Code(err) == codes.NotFound && !req.EpochHandle {
		key, err = p.custody.GenerateSuccessorKey(handle, req.Algorithm)
		if err != nil {
			if existing, readErr := p.custody.ResolvePredecessor(handle); readErr == nil {
				key, err = existing, nil
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("recovery successor custody: %w", err)
	}
	if key.Algorithm() != req.Algorithm {
		return nil, errors.New("recovery successor algorithm differs from requested algorithm")
	}
	receipt := succession.RecoverySuccessorPreparedV1{
		TenantID: req.TenantID, IdentityID: req.IdentityID, Epoch: req.Epoch,
		Algorithm: string(req.Algorithm), Handle: handle, PublicKeyDER: key.Public().DER,
		DeploymentScope: req.DeploymentScope, RequestID: req.RequestID,
	}
	message, err := succession.RecoverySuccessorSigningMessage(receipt)
	if err != nil {
		return nil, err
	}
	receipt.SignerSignature, err = key.Sign(message, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, err
	}
	attestor, err := p.recoveryAttestationKey()
	if err != nil {
		return nil, err
	}
	attested, err := succession.RecoverySuccessorAttestationMessage(receipt)
	if err != nil {
		return nil, err
	}
	receipt.AttestationAlgorithm = string(attestor.Algorithm())
	receipt.AttestationPublicKeyDER = attestor.Public().DER
	receipt.AttestationSignature, err = attestor.Sign(attested, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, err
	}
	if err := succession.VerifyRecoverySuccessorAttestation(receipt, attestor.Public().DER); err != nil {
		return nil, err
	}
	return json.Marshal(receipt)
}

// recoveryAttestationKey reads the signer's receipt attestation key, creating
// it on first use. The key is custody-only: no RPC signs a caller's bytes with
// it. The caller holds pairedMu or runs before the signer serves.
func (p *ProductionMinter) recoveryAttestationKey() (crypto.Signer, error) {
	if p.custody == nil {
		return nil, errors.New("recovery signer custody unavailable")
	}
	key, err := p.custody.ResolvePredecessor(succession.RecoveryAttestationHandle)
	if status.Code(err) == codes.NotFound {
		key, err = p.custody.GenerateSuccessorKey(succession.RecoveryAttestationHandle, succession.RecoveryAttestationAlgorithm)
		if err != nil {
			if existing, readErr := p.custody.ResolvePredecessor(succession.RecoveryAttestationHandle); readErr == nil {
				key, err = existing, nil
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("recovery attestation key: %w", err)
	}
	if key.Algorithm() != succession.RecoveryAttestationAlgorithm {
		return nil, errors.New("recovery attestation key has an unexpected algorithm")
	}
	return key, nil
}

// RecoveryAttestationPublicKey returns the public half of the receipt
// attestation key, creating the key when the signer does not hold one yet.
// The signer prints it at startup so custodians can pin it from the signer
// host instead of from the control plane.
func (p *ProductionMinter) RecoveryAttestationPublicKey() (crypto.PublicKey, error) {
	p.pairedMu.Lock()
	defer p.pairedMu.Unlock()
	key, err := p.recoveryAttestationKey()
	if err != nil {
		return crypto.PublicKey{}, err
	}
	return key.Public(), nil
}

// MintRecovery verifies the trust-root-rooted approver authorization before
// signing the fixed recovery commitment with the prepared successor key.
func (p *ProductionMinter) MintRecovery(_ context.Context, req signing.RecoveryMintRequest) ([]byte, error) {
	p.pairedMu.Lock()
	defer p.pairedMu.Unlock()
	if p.custody == nil {
		return nil, errors.New("recovery signer custody unavailable")
	}
	var fields succession.CommitmentFields
	if err := json.Unmarshal(req.CommitmentFieldsJSON, &fields); err != nil {
		return nil, fmt.Errorf("decode recovery commitment: %w", err)
	}
	var auth recovery.RecoveryAuthorization
	if err := json.Unmarshal(req.AuthorizationJSON, &auth); err != nil {
		return nil, fmt.Errorf("decode recovery authorization: %w", err)
	}
	if !validRecoveryIdentity(fields.TenantID, fields.IdentityID) || fields.Epoch == 0 ||
		fields.Epoch > math.MaxInt64 || fields.Epoch != fields.PredecessorEpoch+1 ||
		fields.Epoch != req.HighWaterEpoch+1 || fields.DeploymentScope == "" ||
		fields.CommitmentVersion != 2 || fields.RecordType != succession.RecordType("recovery") ||
		!strings.HasPrefix(fields.PolicyRef, "pcas:recovery:") || len(fields.PolicyRef) == len("pcas:recovery:") ||
		fields.HashAlg != succession.HashAlgSHA256 || auth.Statement.DeploymentScope != fields.DeploymentScope {
		return nil, errors.New("recovery commitment has invalid tenant, epoch, type or policy")
	}
	// Recovery policy's trust root is an operator-configured offline authority,
	// distinct from the signer's PCAS genesis root. The control plane's policy
	// check binds it to the identity, but the control plane is the peer asking
	// for the mint: the signer accepts the root only when its own operator
	// pinned it in the custody directory (C0514).
	if err := p.pinnedRecoveryRoot(req.TrustRootPublicDER); err != nil {
		return nil, err
	}
	// A successor prepared by this signer waits under the recovery handle; one
	// an earlier signer prepared sits at the epoch handle already.
	epochHandle := succession.TenantKeyHandle(fields.TenantID, fields.IdentityID, fields.Epoch)
	preparedHandle := succession.TenantRecoveryKeyHandle(fields.TenantID, fields.IdentityID, fields.Epoch)
	successor, err := p.custody.ResolvePredecessor(preparedHandle)
	if status.Code(err) == codes.NotFound {
		preparedHandle = ""
		successor, err = p.custody.ResolvePredecessor(epochHandle)
	}
	if err != nil {
		return nil, fmt.Errorf("resolve prepared recovery successor: %w", err)
	}
	if fields.SuccessorAlg != "" && fields.SuccessorAlg != successor.Algorithm() {
		return nil, errors.New("recovery successor algorithm differs from prepared key")
	}
	if len(fields.SuccessorPub) > 0 && !bytes.Equal(fields.SuccessorPub, successor.Public().DER) {
		return nil, errors.New("recovery successor public key differs from prepared key")
	}
	return p.GuardRecoverySuccession(fields.TenantID, fields.IdentityID, req.HighWaterEpoch, func() ([]byte, error) {
		record, err := recovery.Mint(fields, auth, req.TrustRootPublicDER, successor, req.HighWaterEpoch)
		if err != nil {
			return nil, err
		}
		if preparedHandle != "" {
			// The quorum approved this successor: it becomes the epoch's key.
			binder, ok := p.custody.(signing.SuccessorKeyBinder)
			if !ok {
				return nil, errors.New("recovery signer custody cannot bind the approved successor")
			}
			if _, err := binder.BindSuccessorKey(preparedHandle, epochHandle); err != nil {
				return nil, fmt.Errorf("bind approved recovery successor: %w", err)
			}
		}
		return json.Marshal(record)
	})
}
