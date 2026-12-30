// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/managedkeystate"
)

// ManagedKeyCleanupUnconfirmed means a rejected provider key still needs
// independent reconciliation. No successful deletion has been established.
const ManagedKeyCleanupUnconfirmed = "cleanup_unconfirmed"

var errProofJournal = errors.New("cannot record managed-key cleanup")

// A rejected successor must never supersede the source, sign, or disappear
// from the tenant's billable allocation count. Write the reservation before
// requesting cleanup. A stopped process can then report an unresolved outcome
// without repeating a destructive request against a changed provider.
func (r *managedKeyRuntime) rejectManagedKey(ctx context.Context, provider crypto.RemoteKeyLifecycle, req managedKeyJournalRequest, ref crypto.KeyRef, cause error) error {
	slot := managedKeyOwnerKey(req.Provider, ref.ID)
	if ref.ID == "" || ref.ID == req.KeyID || ref.Algorithm != req.Algorithm {
		return errProofClosed
	}
	if owner, exists := r.owners[slot]; exists && managedkeystate.HoldsProviderCapacity(managedkeystate.PublicState(owner.Provider, owner.State)) {
		// A provider must never turn a failed proof into deletion of another key.
		return errProofClosed
	}
	owner := managedKeyOwner{
		TenantID: req.TenantID, Provider: req.Provider, KeyID: ref.ID, Algorithm: req.Algorithm,
		State: proofCleanup, Proof: &keyProofReservation{Command: req, Weak: errors.Is(cause, errManagedKeyWeak)},
	}
	r.clearCloudReservation(req)
	r.owners[slot] = owner
	if err := r.saveOwners(); err != nil {
		return errProofJournal
	}
	var err error
	if lifecycle, ok := provider.(crypto.OperationAwareRemoteKeyLifecycle); ok {
		err = lifecycle.ZeroizeKeyForOperation(ctx, req.rollbackID(), ref)
	} else {
		err = provider.ZeroizeKey(ctx, ref)
	}
	if err == nil {
		owner.State = managedkeystate.ZeroizeOutcome(req.Provider)
		r.owners[slot] = owner
		if err := r.saveOwners(); err != nil {
			return errProofJournal
		}
	}
	if owner.Proof.Weak {
		return errManagedKeyWeak
	}
	return errProofClosed
}

// A stop between ownership and operation writes must not run the initial
// proof a second time. Azure's resumable challenge has its own recovery path.
func (r *managedKeyRuntime) resumeRejectedProof(op *managedKeyOperation) error {
	for _, owner := range r.owners {
		if owner.State == proofAllocating || owner.Proof == nil || owner.Proof.Command != op.Request {
			continue
		}
		if owner.TenantID != op.Request.TenantID || owner.Provider != op.Request.Provider || owner.Algorithm != op.Request.Algorithm || owner.KeyID == "" || owner.KeyID == op.Request.KeyID || r.saveOwners() != nil {
			return managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		if owner.Proof.Weak {
			return r.failWeakManagedKey(op)
		}
		return r.failProof(op)
	}
	return nil
}
