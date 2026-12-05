// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/succession"
)

// pcas_workload_successor.go holds the one typed RPC through which the successor
// key of a workload-held PCAS succession signs its possession proof. Generic Sign
// refuses every pcas: custody handle, because it signs caller-chosen bytes. This
// call signs exactly one thing: the succession commitment the signer rebuilds from
// structured fields with succession.Commit (the function the verifier uses), after
// it has checked, with no caller-named handle involved, that
//
//   - the handle is derived here from tenant, identity and the successor epoch;
//   - the key held there is a custody key (never revoked) whose algorithm and public
//     key are the commitment's successor key;
//   - the commitment has the ordinary workload-held shape
//     (succession.CheckWorkloadHeldStructure, the agent's own check);
//   - the predecessor co-signature verifies over that commitment under the
//     predecessor public key in the fields.
//
// What binds the predecessor key: for a successor of epoch 1 the predecessor is the
// workload's genesis key, which is recorded in the control plane's database and which
// this process never sees, so nothing here pins it. The check is that someone
// holding the private key of the key named in the fields co-signed this exact
// commitment. A control plane that is fully compromised can therefore get, for a
// tenant, identity and epoch whose successor key this signer holds, the successor's
// possession signature over a well-formed commitment that names a predecessor key it
// controls. That signature is not a succession record: a relying party verifies the
// chain from the genesis-pinned key, so it fails there. From epoch 2 on the
// predecessor is the successor key this signer held at the previous epoch, and that
// is pinned here: the public key in the fields must equal the held one.

// maxPCASCoSignatureBytes bounds the co-signature (the largest post-quantum
// signature in use is well under this).
const maxPCASCoSignatureBytes = 64 << 10

// SignPCASWorkloadHeldSuccessor signs the successor possession proof of a
// workload-held succession. See the file comment for what it checks.
func (s *Server) SignPCASWorkloadHeldSuccessor(_ context.Context, req *signerpb.SignPCASWorkloadHeldSuccessorRequest) (*signerpb.SignPCASWorkloadHeldSuccessorResponse, error) {
	pf := req.GetFields()
	if pf == nil || pf.GetTenantId() == "" || pf.GetIdentityId() == "" || len(pf.GetTenantId()) > 64 || len(pf.GetIdentityId()) > 2048 ||
		len(pf.GetPredecessorPublicKey()) == 0 || len(pf.GetSuccessorPublicKey()) == 0 ||
		len(pf.GetPredecessorPublicKey()) > 16<<10 || len(pf.GetSuccessorPublicKey()) > 16<<10 ||
		len(pf.GetDeploymentScope()) > 2048 || len(pf.GetPolicyRef()) > 2048 ||
		len(req.GetPredecessorCosignature()) == 0 || len(req.GetPredecessorCosignature()) > maxPCASCoSignatureBytes {
		return nil, status.Error(codes.InvalidArgument, "incomplete or oversized workload-held successor request")
	}
	fields := succession.CommitmentFields{
		DeploymentScope:   pf.GetDeploymentScope(),
		IdentityID:        pf.GetIdentityId(),
		TenantID:          pf.GetTenantId(),
		PredecessorEpoch:  pf.GetPredecessorEpoch(),
		Epoch:             pf.GetEpoch(),
		PredecessorAlg:    crypto.Algorithm(pf.GetPredecessorAlgorithm()),
		PredecessorPub:    pf.GetPredecessorPublicKey(),
		SuccessorAlg:      crypto.Algorithm(pf.GetSuccessorAlgorithm()),
		SuccessorPub:      pf.GetSuccessorPublicKey(),
		PolicyRef:         pf.GetPolicyRef(),
		HashAlg:           pf.GetHashAlg(),
		NotBefore:         pf.GetNotBefore(),
		NotAfter:          pf.GetNotAfter(),
		CommitmentVersion: pf.GetCommitmentVersion(),
	}
	if err := succession.CheckWorkloadHeldStructure(fields); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	// The handle comes from the fields, never from the caller.
	handle := succession.TenantKeyHandle(fields.TenantID, fields.IdentityID, fields.Epoch)
	if err := refuseReservedAttestationHandle(handle); err != nil {
		return nil, err
	}
	held, err := s.lookupSigningInside(&signerpb.KeyHandle{Id: handle})
	// A successor generated before the agent approved the succession waits
	// under its pending handle; it is bound to the epoch handle below, only
	// once the predecessor co-signature verifies (N0273).
	pending := ""
	if status.Code(err) == codes.NotFound {
		pending = succession.TenantPendingKeyHandle(fields.TenantID, fields.IdentityID, fields.Epoch, fields.SuccessorAlg)
		held, err = s.lookupSigningInside(&signerpb.KeyHandle{Id: pending})
	}
	if status.Code(err) == codes.NotFound {
		return nil, status.Error(codes.FailedPrecondition, "signer holds no successor key for this tenant, identity and epoch")
	}
	if err != nil {
		return nil, err
	}
	if !held.constraints.custodyOnly && !held.constraints.genericPCAS {
		return nil, status.Error(codes.FailedPrecondition, "the key at the successor handle is not a succession custody key")
	}
	if held.signer.Algorithm() != fields.SuccessorAlg || !bytes.Equal(held.signer.Public().DER, fields.SuccessorPub) {
		return nil, status.Error(codes.FailedPrecondition, "the successor key in the commitment is not the key this signer holds for the epoch")
	}
	// From epoch 2 the predecessor is the successor key held at the previous epoch.
	if fields.PredecessorEpoch >= 1 {
		prev, err := s.lookupSigningInside(&signerpb.KeyHandle{Id: succession.TenantKeyHandle(fields.TenantID, fields.IdentityID, fields.PredecessorEpoch)})
		if err != nil {
			if status.Code(err) == codes.NotFound {
				return nil, status.Error(codes.FailedPrecondition, "signer holds no predecessor key for this tenant, identity and epoch")
			}
			return nil, err
		}
		if prev.signer.Algorithm() != fields.PredecessorAlg || !bytes.Equal(prev.signer.Public().DER, fields.PredecessorPub) {
			return nil, status.Error(codes.FailedPrecondition, "the predecessor key in the commitment is not the key this signer held for the previous epoch")
		}
	}
	commitment, err := succession.Commit(fields)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "commitment: %v", err)
	}
	if err := crypto.VerifyAlgorithmMessage(crypto.PublicKey{Algorithm: fields.PredecessorAlg, DER: fields.PredecessorPub}, commitment, req.GetPredecessorCosignature()); err != nil {
		return nil, status.Error(codes.PermissionDenied, "predecessor co-signature does not verify over the commitment")
	}
	possession := crypto.SignerFromDigestSigner(held.signer)
	if pending != "" {
		bound, err := s.BindSuccessorKey(pending, handle)
		if errors.Is(err, ErrSuccessorHandleTaken) {
			return nil, status.Error(codes.FailedPrecondition, "another successor key is already bound for this tenant, identity and epoch")
		}
		if err != nil {
			return nil, status.Errorf(codes.Internal, "bind approved successor key: %v", err)
		}
		possession = bound
	}
	sig, err := possession.Sign(commitment, crypto.SignOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "sign successor possession: %v", err)
	}
	return &signerpb.SignPCASWorkloadHeldSuccessorResponse{Signature: sig}, nil
}
