// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"context"
	"errors"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// ManagedKeyAllocationUnconfirmed is an authenticated reconciliation result.
// A missing provider reply does not establish either deletion or absence.
const ManagedKeyAllocationUnconfirmed = "allocation_unconfirmed"

const cloudPrepared = "cloud_prepared"

var errCloudAllocation = errors.New("managed key allocation is still unconfirmed")

// Both cloud adapters check the operation and tenant before adopting a key.
// They must consult the signer immediately before an external CreateKey. A
// replay that cannot see a previous create must not issue a second create.
type cloudAllocator interface {
	ManagedAllocationScope() string
	AllocateManagedKey(context.Context, string, string, crypto.KeyRef, func() error) (crypto.Signer, crypto.KeyRef, error)
}

func isCloudAllocation(req managedKeyJournalRequest) bool {
	return (req.Provider == "aws-kms" || req.Provider == "gcp-kms") && (req.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE) || req.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE))
}

// Reserve before provider I/O. The operation's preflight state is written
// only by signers implementing this protocol. A legacy executing intent
// may already have sent create, so it can only find an existing allocation.
func (r *managedKeyRuntime) reserveCloudAllocation(op *managedKeyOperation, p cloudAllocator) (managedKeyOwner, error) {
	req := op.Request
	id := req.rollbackID()
	slot := managedKeyOwnerKey(req.Provider, id)
	scope := p.ManagedAllocationScope()
	owner, found := r.owners[slot]
	if scope == "" {
		return managedKeyOwner{}, errCloudAllocation
	}
	if found {
		if owner.Proof == nil || owner.Proof.Command != req || owner.Proof.Scope != scope || owner.TenantID != req.TenantID || owner.Provider != req.Provider || owner.Algorithm != req.Algorithm || owner.State != proofAllocating {
			return managedKeyOwner{}, errCloudAllocation
		}
	} else {
		if op.Status == cloudPrepared && r.tenantHoldsLimit(req.TenantID, req.Provider) {
			return managedKeyOwner{}, errManagedKeyTenantLimit
		}
		owner = managedKeyOwner{TenantID: req.TenantID, Provider: req.Provider, KeyID: id, Algorithm: req.Algorithm, State: proofAllocating,
			Proof: &keyProofReservation{Command: req, Scope: scope, Dispatched: op.Status != cloudPrepared}}
		r.owners[slot] = owner
	}
	if err := r.saveOwners(); err != nil {
		return managedKeyOwner{}, errProofJournal
	}
	if op.Status == cloudPrepared {
		op.Status = "executing"
		if err := r.saveOperation(*op); err != nil {
			return managedKeyOwner{}, errProofJournal
		}
	}
	return owner, nil
}

func (r *managedKeyRuntime) applyCloudAllocation(ctx context.Context, provider crypto.RemoteKeyLifecycle, p cloudAllocator, op *managedKeyOperation) (managedKeyJournalResult, error) {
	req := op.Request
	var empty managedKeyJournalResult
	if op.Status == cloudPrepared && req.KeyID != "" && r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)].State != "active" {
		return empty, errCloudAllocation
	}
	owner, err := r.reserveCloudAllocation(op, p)
	if err != nil {
		return empty, err
	}
	if req.KeyID != "" && r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)].State != "active" {
		return empty, errCloudAllocation
	}
	slot := managedKeyOwnerKey(owner.Provider, owner.KeyID)
	sentNow := false
	checkpoint := func() error {
		if owner.Proof.Dispatched {
			return errCloudAllocation
		}
		owner.Proof.Dispatched = true
		if err := r.saveOwners(); err != nil {
			return errProofJournal
		}
		sentNow = true
		return nil
	}
	source := crypto.KeyRef{ID: req.KeyID, Algorithm: req.Algorithm}
	signer, ref, err := p.AllocateManagedKey(ctx, req.OperationID, req.TenantID, source, checkpoint)
	if errors.Is(err, errProofJournal) {
		return empty, errProofJournal
	}
	if err != nil || signer == nil || ref.ID == "" || ref.ID == source.ID || ref.Algorithm != req.Algorithm {
		return empty, errCloudAllocation
	}
	if _, exists := r.owners[managedKeyOwnerKey(req.Provider, ref.ID)]; exists {
		return empty, errCloudAllocation
	}
	pub := signer.Public()
	if owner.Proof.ObservedID != "" && (owner.Proof.ObservedID != ref.ID || !bytes.Equal(owner.PublicDER, pub.DER)) {
		return empty, errCloudAllocation
	}
	// A later date lookup may fail even after the key has signed. Pin the
	// identity before the challenge and before trusting any replayed dates.
	owner.Proof.Dispatched = true
	owner.Proof.ObservedID = ref.ID
	owner.PublicDER = bytes.Clone(pub.DER)
	r.owners[slot] = owner
	if err := r.saveOwners(); err != nil {
		return empty, errProofJournal
	}
	if err := proveManagedKeyCustody(ctx, signer); err != nil {
		// Never delete a candidate discovered by lookup after an ambiguous reply.
		if !sentNow {
			return empty, errCloudAllocation
		}
		return empty, r.rejectManagedKey(ctx, provider, req, ref, err)
	}
	return managedKeyResult(req.Provider, ref, pub, "active"), nil
}

// Replace the reservation in the same atomic ownership write as the
// activated or rejected key. Never count an operation twice.
func (r *managedKeyRuntime) clearCloudReservation(req managedKeyJournalRequest) {
	if !isCloudAllocation(req) {
		return
	}
	slot := managedKeyOwnerKey(req.Provider, req.rollbackID())
	if owner, ok := r.owners[slot]; ok && owner.State == proofAllocating && owner.Proof != nil && owner.Proof.Command == req {
		delete(r.owners, slot)
	}
}

// The absence of the dispatch checkpoint is evidence only on a reservation
// created by this protocol. Block delayed deliveries before freeing the slot.
// A repeat after either write reuses the same authenticated rollback command.
func (r *managedKeyRuntime) cancelCloudPreflight(req managedKeyJournalRequest) error {
	slot := managedKeyOwnerKey(req.Provider, req.KeyID)
	owner, found := r.owners[slot]
	if !found {
		return nil
	}
	proof := owner.Proof
	if !isUnusedCloudReservation(owner) || proof.Command.rollbackID() != req.KeyID || proof.Command.TenantID != req.TenantID || proof.Command.Provider != req.Provider || proof.Command.OperationID != req.OperationID || proof.Command.Algorithm != req.Algorithm {
		return errProofJournal
	}
	if err := r.saveOperation(managedKeyOperation{Version: managedKeyJournalVersion, Request: req, Status: "failed", Failure: managedKeyFailureProviderAction}); err != nil {
		return err
	}
	delete(r.owners, slot)
	if err := r.saveOwners(); err != nil {
		r.owners[slot] = owner
		return err
	}
	return nil
}
func isUnusedCloudReservation(owner managedKeyOwner) bool {
	proof := owner.Proof
	return owner.State == proofAllocating && proof != nil && proof.Scope != "" && !proof.Dispatched && proof.ObservedID == "" && len(owner.PublicDER) == 0
}
