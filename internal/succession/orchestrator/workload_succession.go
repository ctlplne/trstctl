// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/succession"
	"trstctl.com/trstctl/internal/succession/agent"
	"trstctl.com/trstctl/internal/succession/minter"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
	"trstctl.com/trstctl/internal/translog"
)

// KeyCustody is the slice of the isolated signer the workload-held succession
// needs: the tenant trust root (to sign the inclusion log) and successor key
// generation under the deterministic per-epoch handle. editionseam.KEMCustody
// satisfies it through the adapter in serverfactory; tests use software keys.
type KeyCustody interface {
	SignerForHandle(ctx context.Context, handle string) (crypto.Signer, error)
	GenerateKeyHandle(ctx context.Context, algorithm crypto.Algorithm, handle string) (crypto.Signer, error)
	// AttestSuccessorKey has the isolated signer attest the successor key it holds
	// at succession.TenantKeyHandle(tenant, identity, epoch) (N0071), or, while
	// none is bound there, the one pending approval under
	// succession.TenantPendingKeyHandle for algorithm (N0273).
	AttestSuccessorKey(ctx context.Context, tenantID, identityID string, epoch uint64, algorithm crypto.Algorithm) (SuccessorKeyAttestation, error)
	// SignWorkloadHeldSuccessor returns the held successor key's possession
	// signature over the commitment built from fields. The signer rebuilds the
	// commitment, verifies the predecessor co-signature and signs only then; the
	// generic Sign RPC refuses custody handles, so this is the only way.
	SignWorkloadHeldSuccessor(ctx context.Context, fields succession.CommitmentFields, predecessorCoSignature []byte) ([]byte, error)
}

// SuccessorKeyAttestation is the isolated signer's attestation of one successor
// key: its algorithm and public key, and a signature over their binding to the
// tenant, identity and epoch (succession.SuccessorAttestationMessage).
type SuccessorKeyAttestation struct {
	Algorithm    crypto.Algorithm
	PublicKeyDER []byte
	Signature    []byte
}

// WithWorkloadCoSign equips a succession request worker with the custody and
// dialer the workload-held path needs. Without it, an identity anchored in
// workload custody fails closed.
func (w *SuccessionRequestWorker) WithWorkloadCoSign(custody KeyCustody, dialer WorkloadCoSignerDialer) *SuccessionRequestWorker {
	w.custody = custody
	w.cosigners = dialer
	return w
}

// handleWorkloadHeld is the FIG. 5 flow on the control-plane side (PCAS-claim-19):
// the control plane forms the commitment over the agent-held predecessor and a
// successor the isolated signer generated, obtains the predecessor co-signature
// from the agent over the co-sign RPC, verifies it against the commitment it
// supplied, has the successor sign inside the signer, and binds the record to a
// tenant-root transparency log inclusion proof (mandatory for this mode) before
// recording it with the same transaction every succession uses.
func (w *SuccessionRequestWorker) handleWorkloadHeld(ctx context.Context, tenantID string, p requestPayload,
	anchor pcasstore.GenesisAnchor, epoch uint64, idempotencyKey string) error {
	// Reject an absent token before allocating the successor handle. The agent
	// remains the independent signature/nonce authority for a supplied token.
	if len(p.Authorization) == 0 {
		return errors.New("pcas succession: workload-held first succession requires independent approval")
	}
	if w.custody == nil || w.cosigners == nil {
		return errors.New("pcas succession: workload custody needs the isolated signer and a configured workload co-signer")
	}
	if rec, _, ok, err := w.orch.fetchByKey(ctx, tenantID, idempotencyKey); err != nil {
		return err
	} else if ok && len(rec) > 0 {
		return nil // exactly-once: this request already minted
	}
	repo := pcasstore.New(w.orch.core)
	predecessorAlg, predecessorPub := anchor.Genesis.Algorithm, anchor.Genesis.PublicKey
	if epoch > 0 {
		latest, found, err := repo.LatestRecord(ctx, tenantID, p.IdentityID)
		if err != nil {
			return err
		}
		if !found || latest.Epoch != epoch {
			return fmt.Errorf("pcas succession: chain head %d does not match the serving epoch %d", latest.Epoch, epoch)
		}
		predecessorAlg, predecessorPub = crypto.Algorithm(latest.SuccessorAlg), latest.SuccessorPub
	}
	root, err := w.custody.SignerForHandle(ctx, succession.TenantRootHandle(tenantID))
	if err != nil {
		return fmt.Errorf("pcas succession: tenant trust root: %w", err)
	}
	if !bytes.Equal(root.Public().DER, anchor.TrustRootPublicDER) {
		return errors.New("pcas succession: isolated trust root differs from the genesis anchor")
	}
	// The agent has not approved this succession yet, so the successor is
	// generated under the pending handle for its algorithm, not the epoch's own
	// handle. The signer binds it to the epoch handle only after it verifies the
	// agent's co-signature, so an unapproved request cannot occupy the epoch or
	// fix its algorithm (N0273). A key already bound there (a retried approved
	// request, or one an earlier binary generated) is used as it is.
	targetAlgorithm := crypto.Algorithm(p.TargetAlgorithm)
	successor, err := w.custody.SignerForHandle(ctx, succession.TenantKeyHandle(tenantID, p.IdentityID, epoch+1))
	if status.Code(err) == codes.NotFound {
		pendingHandle := succession.TenantPendingKeyHandle(tenantID, p.IdentityID, epoch+1, targetAlgorithm)
		successor, err = w.custody.GenerateKeyHandle(ctx, targetAlgorithm, pendingHandle)
		if status.Code(err) == codes.AlreadyExists {
			successor, err = w.custody.SignerForHandle(ctx, pendingHandle)
		}
	}
	if err != nil {
		return fmt.Errorf("pcas succession: successor key in the isolated signer: %w", err)
	}
	if successor.Algorithm() != crypto.Algorithm(p.TargetAlgorithm) {
		return fmt.Errorf("pcas succession: successor handle holds %s, want %s", successor.Algorithm(), p.TargetAlgorithm)
	}
	// The signer, not this process, vouches that it holds this successor key. The
	// workload agent checks the attestation against a key pinned on its own host,
	// so a compromised control plane cannot substitute a key it holds itself.
	attestation, err := w.custody.AttestSuccessorKey(ctx, tenantID, p.IdentityID, epoch+1, targetAlgorithm)
	if err != nil {
		return fmt.Errorf("pcas succession: signer attestation of the successor key: %w", err)
	}
	if attestation.Algorithm != successor.Algorithm() || !bytes.Equal(attestation.PublicKeyDER, successor.Public().DER) {
		return errors.New("pcas succession: signer attested a key other than the successor key")
	}
	now := time.Now().UTC()
	fields := succession.CommitmentFields{
		DeploymentScope:   anchor.Genesis.DeploymentScope,
		IdentityID:        p.IdentityID,
		TenantID:          tenantID,
		PredecessorEpoch:  epoch,
		Epoch:             epoch + 1,
		PredecessorAlg:    predecessorAlg,
		PredecessorPub:    predecessorPub,
		PolicyRef:         p.PolicyRef,
		HashAlg:           succession.HashAlgSHA256,
		NotBefore:         now.Unix(),
		NotAfter:          now.Add(365 * 24 * time.Hour).Unix(),
		CommitmentVersion: 2,
	}
	cosigner, release, err := w.cosigners.CoSigner(ctx, tenantID, p.IdentityID)
	if err != nil {
		return err
	}
	defer release()
	rec, err := agent.MintWorkloadHeldWithPossession(fields, successor.Algorithm(), successor.Public().DER, cosigner, p.Authorization, attestation.Signature,
		func(_ []byte, f succession.CommitmentFields, coSignature []byte) ([]byte, error) {
			return w.custody.SignWorkloadHeldSuccessor(ctx, f, coSignature)
		})
	if err != nil {
		return fmt.Errorf("pcas succession: workload-held mint: %w", err)
	}
	// Inclusion proof over the identity's succession commitments, signed by the
	// tenant trust root inside the isolated signer. Leaves are commitments, so
	// the proof never depends on the proof bytes themselves.
	commitment, err := succession.Commit(rec.Fields)
	if err != nil {
		return err
	}
	chain, err := repo.FetchChain(ctx, tenantID, p.IdentityID)
	if err != nil {
		return err
	}
	log := translog.New(root)
	for _, prior := range chain {
		decoded, err := minter.DecodeRecord(prior.Encoded)
		if err != nil {
			return fmt.Errorf("pcas succession: decode chain record %d: %w", prior.Epoch, err)
		}
		leaf, err := succession.Commit(decoded.Fields)
		if err != nil {
			return err
		}
		log.AppendLeaf(leaf) // N0285: Prove signs the head once
	}
	index := log.AppendLeaf(commitment)
	proof, err := log.Prove(index)
	if err != nil {
		return err
	}
	rec.InclusionProof = translog.EncodeProof(proof)
	if err := agent.VerifyWorkloadHeld(rec, func(encoded []byte) error {
		return translog.VerifyEncodedInclusion(commitment, encoded, root.Public().DER)
	}); err != nil {
		return fmt.Errorf("pcas succession: workload-held record failed its own verification: %w", err)
	}
	encoded, err := minter.EncodeRecord(rec)
	if err != nil {
		return err
	}
	return w.orch.recordSuccession(ctx, tenantID, rec, encoded, idempotencyKey)
}
