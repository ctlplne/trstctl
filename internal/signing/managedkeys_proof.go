// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/managedkeystate"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// Only a backend that can reopen the exact tenant-owned key and safely
// reconcile its cleanup may retain an unconfirmed key between deliveries.
type resumableKeyProof interface {
	crypto.OperationAwareRemoteKeyLifecycle
	crypto.KeyTenantScoper
	ProofAllocationID(string, crypto.KeyRef) string
	ConfirmProofAbsent(context.Context, string, crypto.KeyRef) error
	ResumeKeyProof(context.Context, string, crypto.KeyRef) (crypto.Signer, error)
	ProofRetryAt(error) (time.Time, bool)
	DiscardKeyProof(context.Context, string, crypto.KeyRef, []byte) error
}

const (
	proofAllocating     = "proof_allocating"
	proofUnresolved     = "proof_unresolved"
	proofPending        = "proof_pending"
	proofCleanup        = "proof_cleanup"
	proofWait           = "managed-key proof deferred until "
	proofRollbackPrefix = "pending-proof-v1:"
)

type keyProofReservation struct {
	Scope      string                   `json:"scope,omitempty"`
	Dispatched bool                     `json:"dispatched,omitempty"`
	ObservedID string                   `json:"observed_id,omitempty"`
	Weak       bool                     `json:"weak,omitempty"`
	Command    managedKeyJournalRequest `json:"command"`
	Attempts   int                      `json:"attempts"`
	ResumeAt   time.Time                `json:"resume_at"`
}

type proofDeferred struct {
	until     time.Time
	contacted bool
}

func (e proofDeferred) rpcError() error {
	code := codes.ResourceExhausted
	if e.contacted {
		code = codes.Aborted
	}
	return status.Error(code, e.Error())
}
func (e proofDeferred) Error() string { return proofWait + e.until.UTC().Format(time.RFC3339Nano) }

// IsManagedKeyTenantLimit recognizes only the fixed local quota refusal.
// Other ResourceExhausted replies may describe admission or a proof delay.
func IsManagedKeyTenantLimit(err error) bool {
	s, ok := status.FromError(err)
	return ok && s.Code() == codes.ResourceExhausted && s.Message() == errManagedKeyTenantLimit.Error()
}

// ManagedKeyProofResumeAt returns the next permitted proof attempt.
// ResourceExhausted means local preflight. Aborted means provider I/O.
func ManagedKeyProofResumeAt(err error) (time.Time, bool) {
	s, ok := status.FromError(err)
	if !ok || (s.Code() != codes.ResourceExhausted && s.Code() != codes.Aborted) || !strings.HasPrefix(s.Message(), proofWait) {
		return time.Time{}, false
	}
	until, parseErr := time.Parse(time.RFC3339Nano, strings.TrimPrefix(s.Message(), proofWait))
	return until, parseErr == nil
}

// ManagedKeyProofRollback builds an authenticated zeroize intent for the
// exact reservation, never an exposed provider handle. A pre-upgrade signer
// rejects reuse of the original operation ID with this different command.
func ManagedKeyProofRollback(command ManagedKeyCommand) ManagedKeyCommand {
	command.Provider = normalizeManagedKeyProvider(command.Provider)
	command.KeyID = proofRollbackPrefix + managedkeystate.OperationStamp(string(command.Action), command.OperationID, command.KeyID, string(command.Algorithm))
	command.Action = ManagedKeyZeroize
	return command
}

func (req managedKeyJournalRequest) rollbackID() string {
	action := ManagedKeyGenerate
	if signerpb.ManagedKeyAction(req.Action) == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE {
		action = ManagedKeyRotate
	}
	return ManagedKeyProofRollback(ManagedKeyCommand{
		TenantID: req.TenantID, Provider: req.Provider, OperationID: req.OperationID, Action: action, KeyID: req.KeyID, Algorithm: req.Algorithm,
	}).KeyID
}

// The caller already verified the lifecycle token for this exact alias,
// tenant, provider and operation. Never reinterpret an ordinary key ID.
func (r *managedKeyRuntime) cancelProof(ctx context.Context, req managedKeyJournalRequest, p resumableKeyProof) (managedKeyJournalResult, bool, error) {
	var empty managedKeyJournalResult
	prior, ok, err := r.loadOperation(req.OperationID)
	if err != nil {
		return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	noop := managedKeyJournalResult{KeyID: req.KeyID, Provider: req.Provider, Algorithm: req.Algorithm, State: "cancelled"}
	if !ok {
		// A delayed RPC must not start this operation after terminal cancellation.
		err := r.saveOperation(managedKeyOperation{Version: managedKeyJournalVersion, Request: req, Status: "failed", Failure: managedKeyFailureProviderAction})
		if err != nil {
			return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		return noop, false, nil
	}
	if prior.Request == req && prior.Status == "failed" {
		if p == nil && r.cancelCloudPreflight(req) != nil {
			return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		return noop, true, nil
	}
	original := prior.Request
	if original.TenantID != req.TenantID || original.Provider != req.Provider || original.OperationID != req.OperationID || original.Algorithm != req.Algorithm ||
		(original.Action != int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE) && original.Action != int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE)) ||
		original.rollbackID() != req.KeyID {
		return empty, false, status.Error(codes.PermissionDenied, "managed-key rollback identity mismatch")
	}
	if p == nil && (prior.Status == "executing" || prior.Status == cloudPrepared) {
		if result, found, err := r.recoverRecordedAllocation(&prior); found {
			return result, true, err
		}
	}
	if prior.Status == "proven" {
		return r.finishProof(&prior)
	}
	if prior.Status == "completed" {
		return prior.Result, true, nil
	}
	// A failed proof may already have scheduled provider deletion. Return
	// the same capacity outcome if the terminal acknowledgement was lost.
	if prior.Status != "executing" && prior.Status != "failed" && (p != nil || prior.Status != cloudPrepared) {
		return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	found := false
	for _, owner := range r.owners {
		if owner.Proof == nil || owner.Proof.Command != original {
			continue
		}
		found = true
		if owner.Provider != req.Provider || owner.Algorithm != req.Algorithm || owner.TenantID != req.TenantID {
			return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		if p == nil {
			// The stored receipt, not the last transport error or the current
			// quota, identifies an unresolved allocation or rejected key.
			switch owner.State {
			case proofAllocating:
				if isUnusedCloudReservation(owner) {
					if err := r.cancelCloudPreflight(req); err != nil {
						return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
					}
					return noop, false, nil
				}
				noop.State = ManagedKeyAllocationUnconfirmed
				return noop, true, nil
			case managedkeystate.DeletionPending:
				noop.State = managedkeystate.DeletionPending
			case proofCleanup:
				noop.State = ManagedKeyCleanupUnconfirmed
			default:
				return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
			}
			continue
		}
		if err := r.rollbackProof(ctx, p, owner); err != nil {
			return empty, false, managedKeyClosedFailure(codes.Aborted, managedKeyFailureProviderAction)
		}
		if current, retained := r.owners[managedKeyOwnerKey(owner.Provider, owner.KeyID)]; retained && managedkeystate.HoldsProviderCapacity(current.State) {
			if current.State != managedkeystate.DeletionPending {
				return empty, false, managedKeyClosedFailure(codes.Aborted, managedKeyFailureProviderAction)
			}
			noop.State = managedkeystate.DeletionPending
		}
	}
	if !found && p == nil {
		if prior.Status == cloudPrepared {
			// No reservation was committed. This preflight refusal could
			// not have dispatched CreateKey. Persist an exact tombstone.
			prior.Request = req
		} else {
			// Older executing journals may lack a reservation. Block a
			// fresh create even when the original reply never arrived.
			if allocator, ok := r.providers[original.Provider].(cloudAllocator); ok {
				if _, err := r.reserveCloudAllocation(&prior, allocator); err != nil {
					return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
				}
			}
			noop.State = ManagedKeyAllocationUnconfirmed
			return noop, true, nil
		}
	}
	if prior.Status == "failed" {
		return noop, true, nil
	}
	if !found && p != nil {
		// An executing intent from before this journal format may have sent
		// create even though it has no owner record. Never claim cleanup blindly.
		ref := crypto.KeyRef{ID: original.KeyID, Algorithm: original.Algorithm}
		if err := p.ConfirmProofAbsent(ctx, original.OperationID, ref); err != nil {
			return empty, false, managedKeyClosedFailure(codes.Aborted, managedKeyFailureProviderAction)
		}
	}
	prior.Status = "failed"
	prior.Failure = managedKeyFailureProviderAction
	if err := r.saveOperation(prior); err != nil {
		return empty, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	return noop, false, nil
}

func (r *managedKeyRuntime) reserveKeyProof(ctx context.Context, p resumableKeyProof, req managedKeyJournalRequest) (managedKeyJournalResult, error) {
	var empty managedKeyJournalResult
	source := crypto.KeyRef{ID: req.KeyID, Algorithm: req.Algorithm}
	allocationID := p.ProofAllocationID(req.OperationID, source)
	pendingSlot := managedKeyOwnerKey(req.Provider, allocationID)
	sourceActive := req.KeyID == "" || r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)].State == "active"
	for _, owner := range r.owners {
		if owner.Proof == nil {
			continue
		}
		if owner.Proof.Command.OperationID == req.OperationID {
			if owner.Proof.Command != req || owner.TenantID != req.TenantID || owner.Provider != req.Provider || owner.Algorithm != req.Algorithm {
				return empty, errors.New("managed-key proof identity mismatch")
			}
			if owner.State == proofAllocating && sourceActive {
				if owner.KeyID != allocationID {
					return empty, errors.New("managed-key allocation authority changed")
				}
				break
			}
			if !sourceActive || owner.State == proofUnresolved || owner.State == proofCleanup {
				if err := r.rollbackProof(ctx, p, owner); err != nil {
					return empty, err
				}
				return empty, errProofClosed
			}
			return r.resumeProof(ctx, p, owner, nil)
		}
		if req.KeyID != "" && req.Provider == owner.Provider && req.KeyID == owner.Proof.Command.KeyID && (owner.State == proofPending || owner.State == proofCleanup || owner.State == proofAllocating || owner.State == proofUnresolved) {
			return empty, errors.New("managed-key rotation awaits proof")
		}
	}
	if !sourceActive {
		return empty, errProofClosed
	}
	if prior, ok := r.owners[pendingSlot]; ok {
		if prior.Proof == nil || prior.Proof.Command != req || prior.State != proofAllocating {
			return empty, errors.New("managed-key name is reserved")
		}
	} else {
		if r.tenantHoldsLimit(req.TenantID, req.Provider) {
			return empty, errManagedKeyTenantLimit
		}
		r.owners[pendingSlot] = managedKeyOwner{TenantID: req.TenantID, Provider: req.Provider, Algorithm: req.Algorithm, KeyID: allocationID, State: proofAllocating, Proof: &keyProofReservation{Command: req}}
	}
	if err := r.saveOwners(); err != nil {
		return empty, err
	}
	scoped := p.ForKeyTenant(req.TenantID)
	var signer crypto.Signer
	var next crypto.KeyRef
	var err error
	if signerpb.ManagedKeyAction(req.Action) == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE {
		signer, next, err = scoped.GenerateManagedKeyForOperation(ctx, req.OperationID, req.Algorithm)
	} else {
		signer, next, err = scoped.RotateKeyForOperation(ctx, req.OperationID, crypto.KeyRef{ID: req.KeyID, Algorithm: req.Algorithm})
	}
	if err != nil {
		return empty, err
	}
	slot := managedKeyOwnerKey(req.Provider, next.ID)
	if _, exists := r.owners[slot]; exists || next.ID == "" || next.Algorithm != req.Algorithm || signer == nil || len(signer.Public().DER) == 0 {
		return empty, errors.New("managed-key reservation requires a new key")
	}
	owner := managedKeyOwner{TenantID: req.TenantID, Provider: req.Provider, Algorithm: req.Algorithm, KeyID: next.ID,
		PublicDER: bytes.Clone(signer.Public().DER), State: proofPending, Proof: &keyProofReservation{Command: req}}
	delete(r.owners, pendingSlot)
	r.owners[slot] = owner
	if err := r.saveOwners(); err != nil {
		return empty, err
	}
	return r.resumeProof(ctx, p, owner, signer)
}

// Each delivery makes at most one challenge. The outbox owns backoff.
// A lost RPC or deadline does not constitute permission to destroy a key.
func (r *managedKeyRuntime) resumeProof(ctx context.Context, p resumableKeyProof, owner managedKeyOwner, signer crypto.Signer) (managedKeyJournalResult, error) {
	var empty managedKeyJournalResult
	if owner.State != proofPending {
		return empty, errProofClosed
	}
	if owner.Proof.Attempts < 0 {
		return empty, errors.New("managed-key proof corrupt attempts")
	}
	if owner.Proof.ResumeAt.After(time.Now()) {
		return empty, proofDeferred{until: owner.Proof.ResumeAt}
	}
	ref := crypto.KeyRef{ID: owner.KeyID, Algorithm: owner.Algorithm}
	var err error
	if signer == nil {
		signer, err = p.ResumeKeyProof(ctx, owner.TenantID, ref)
	}
	if err == nil {
		if signer == nil || signer.Algorithm() != owner.Algorithm || !bytes.Equal(signer.Public().DER, owner.PublicDER) {
			err = errors.New("managed-key proof public key changed")
		} else {
			err = proveManagedKeyCustody(ctx, signer)
		}
	}
	if err == nil {
		return managedKeyResult(owner.Provider, ref, signer.Public(), "active"), nil
	}
	if at, retry := p.ProofRetryAt(err); retry {
		delay := time.Second << min(owner.Proof.Attempts, 5)
		owner.Proof.Attempts++
		owner.Proof.ResumeAt = time.Now().Add(delay)
		if at.After(owner.Proof.ResumeAt) {
			owner.Proof.ResumeAt = at
		}
		if saveErr := r.saveOwners(); saveErr != nil {
			return empty, saveErr
		}
		return empty, proofDeferred{until: owner.Proof.ResumeAt, contacted: true}
	}
	if cleanup := r.rollbackProof(ctx, p, owner); cleanup != nil {
		return empty, cleanup
	}
	return empty, errors.Join(errProofClosed, err)
}

var errProofClosed = errors.New("unconfirmed managed key retired")

// Persist cleanup intent before deletion. A restart during rollback can
// only finish cleanup, never activate the key or create another version.
func (r *managedKeyRuntime) rollbackProof(ctx context.Context, p resumableKeyProof, owner managedKeyOwner) error {
	slot := managedKeyOwnerKey(owner.Provider, owner.KeyID)
	if owner.State == proofAllocating || owner.State == proofUnresolved {
		owner.State = proofUnresolved
		r.owners[slot] = owner
		if err := r.saveOwners(); err != nil {
			return err
		}
		req := owner.Proof.Command
		source := crypto.KeyRef{ID: req.KeyID, Algorithm: req.Algorithm}
		if owner.KeyID != p.ProofAllocationID(req.OperationID, source) {
			return errors.New("managed-key allocation authority changed")
		}
		if err := p.ConfirmProofAbsent(ctx, req.OperationID, source); err != nil {
			return err
		}
		delete(r.owners, slot)
		return r.saveOwners()
	}
	if owner.State != proofPending && owner.State != proofCleanup {
		return nil
	}
	owner.State = proofCleanup
	r.owners[slot] = owner
	if err := r.saveOwners(); err != nil {
		return err
	}
	cleanup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ref := crypto.KeyRef{ID: owner.KeyID, Algorithm: owner.Algorithm}
	if err := p.DiscardKeyProof(cleanup, owner.TenantID, ref, owner.PublicDER); err != nil {
		return err
	}
	owner.State = managedkeystate.ZeroizeOutcome(owner.Provider)
	r.owners[slot] = owner
	return r.saveOwners()
}

func (r *managedKeyRuntime) failProof(op *managedKeyOperation) error {
	op.Status = "failed"
	op.Failure = managedKeyFailureProviderAction
	if err := r.saveOperation(*op); err != nil {
		return managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	return managedKeyClosedFailure(codes.FailedPrecondition, managedKeyFailureProviderAction)
}

// Recover a process stop between proving a key and completing its journal.
// If the owner was already updated, do not overwrite a subsequent revocation.
func (r *managedKeyRuntime) finishProof(op *managedKeyOperation) (managedKeyJournalResult, bool, error) {
	result := op.Result
	owner, ok := r.owners[managedKeyOwnerKey(result.Provider, result.KeyID)]
	if !ok || owner.TenantID != op.Request.TenantID || result.Provider != op.Request.Provider || result.State != "active" || owner.Algorithm != op.Request.Algorithm || !bytes.Equal(owner.PublicDER, result.PublicDER) {
		return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	if owner.Proof != nil {
		if owner.Proof.Command != op.Request || owner.State != proofPending {
			return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		if err := r.recordOwner(op.Request, result); err != nil {
			return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
	} else if err := r.saveOwners(); err != nil {
		return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	op.Status = "completed"
	if err := r.saveOperation(*op); err != nil {
		return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	return result, true, nil
}

// Unavailable is reserved for a lost signer transport. The client marks
// that status as an outage, which pauses the outbox failure budget. A
// reachable signer reporting a provider failure must consume an attempt.
func (r *managedKeyRuntime) proofFailure(p crypto.RemoteKeyLifecycle, op *managedKeyOperation, err error) error {
	if err == nil {
		return nil
	}
	// A reached signer can have a lower limit than the control plane.
	// There is no proof delay to refund and no transport outage.
	if errors.Is(err, errManagedKeyTenantLimit) {
		return status.Error(codes.ResourceExhausted, errManagedKeyTenantLimit.Error())
	}
	if errors.Is(err, errCloudAllocation) {
		return managedKeyClosedFailure(codes.Aborted, managedKeyFailureProviderAction)
	}
	if errors.Is(err, errProofJournal) {
		return managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	switch signerpb.ManagedKeyAction(op.Request.Action) {
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE, signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE:
		if errors.Is(err, errProofClosed) {
			return r.failProof(op)
		}
		if _, ok := p.(resumableKeyProof); !ok {
			return nil
		}
		var wait proofDeferred
		if errors.As(err, &wait) {
			return wait.rpcError()
		}
		return managedKeyClosedFailure(codes.Aborted, managedKeyFailureProviderAction)
	default:
		return nil
	}
}
