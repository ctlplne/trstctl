// SPDX-License-Identifier: BUSL-1.1

package signing

// This file is the AN-4 transport endpoint for cloud KMS and hardware-backed
// managed-key lifecycle operations. Provider implementations are injected by
// cmd/trstctl-signer; the control plane only sends durable, tenant-scoped public
// commands over gRPC. The signer has no SQL/NATS/HTTP-server dependency.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/managedkeystate"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

const (
	managedKeyJournalVersion        = 1
	managedKeySignMaxAuthorization  = 2 * time.Minute
	managedKeyFailureProviderAction = "provider_action_failed"
	managedKeyFailureProviderSign   = "provider_sign_failed"
	managedKeyFailureProviderEmpty  = "provider_empty_signature"
	managedKeyFailureJournal        = "provider_failure_journal_unavailable"
	// managedKeyFailureWeakKey is the signer's own verdict, not provider text:
	// the provider generated a key the weak-key checks refuse. A cleanup
	// request is distinct from confirmed destruction.
	managedKeyFailureWeakKey = "provider_key_weak"
)

// errManagedKeyWeak marks a custody proof that failed because the provider's
// key is weak, so the operation journals managedKeyFailureWeakKey.
var errManagedKeyWeak = errors.New("managed-key provider returned a weak key")

var errManagedKeySignAuthorizationReplay = errors.New("managed-key sign authorization nonce was already consumed")

var managedKeyCustodyProbe = []byte("trstctl managed-key custody proof v1")

// WithManagedKeyProviders installs signer-local provider lifecycles and their
// durable operation journal. journalDir must be on signer-owned storage in
// production (normally signer.key_store_dir). A completed operation survives a
// process restart and is returned on outbox redelivery without touching the
// provider a second time.
func WithManagedKeyProviders(journalDir string, providers map[string]crypto.RemoteKeyLifecycle) ServerOption {
	return func(s *Server) {
		if len(providers) == 0 {
			return
		}
		cloned := make(map[string]crypto.RemoteKeyLifecycle, len(providers))
		for name, provider := range providers {
			name = normalizeManagedKeyProvider(name)
			if name != "" && provider != nil {
				cloned[name] = provider
			}
		}
		s.managedKeys = newManagedKeyRuntime(journalDir, cloned)
	}
}

// WithManagedKeyTenantLimits sets, per provider, how many keys one tenant may
// hold there. The control plane enforces the same limit before it asks; the
// signer holds it too, so a control plane that asks anyway cannot let one
// tenant fill a provider every tenant shares. A provider with no entry uses
// managedkeystate.DefaultTenantKeyLimit.
func WithManagedKeyTenantLimits(limits map[string]int) ServerOption {
	return func(s *Server) {
		if s.managedKeys == nil {
			return
		}
		s.managedKeys.mu.Lock()
		defer s.managedKeys.mu.Unlock()
		s.managedKeys.tenantLimits = make(map[string]int, len(limits))
		for name, limit := range limits {
			s.managedKeys.tenantLimits[name] = limit
		}
	}
}

// errManagedKeyTenantLimit refuses a generation past the tenant's share.
var errManagedKeyTenantLimit = errors.New("the tenant holds as many keys under this provider as it is allowed")

// tenantHoldsLimit reports whether tenantID already owns its share of
// provider's key space. The caller holds r.mu.
func (r *managedKeyRuntime) tenantHoldsLimit(tenantID, provider string) bool {
	held := 0
	for _, owner := range r.owners {
		if owner.TenantID == tenantID && owner.Provider == provider && managedkeystate.HoldsProviderCapacity(managedkeystate.PublicState(owner.Provider, owner.State)) {
			held++
		}
	}
	return held >= managedkeystate.TenantKeyLimit(r.tenantLimits, provider)
}

type managedKeyRuntime struct {
	mu        sync.Mutex
	root      string
	providers map[string]crypto.RemoteKeyLifecycle
	owners    map[string]managedKeyOwner
	volatile  map[string]managedKeyOperation
	// volatileSigns journals managed-key signatures by operation id when the
	// runtime has no journal directory (tests).
	volatileSigns map[string]managedKeySignRecord
	usedNonces    map[string]int64
	loadErr       error
	unlock        func()
	tenantLimits  map[string]int
}

// A completed ownership write can outlive an interrupted result write.
// The exact allocating command and dates share that same atomic file.
type managedKeyAllocation struct {
	Command  managedKeyJournalRequest `json:"command"`
	Created  int64                    `json:"created,omitempty"`
	Deletion int64                    `json:"deletion,omitempty"`
}

type managedKeyOwner struct {
	Allocation *managedKeyAllocation `json:"allocation,omitempty"`
	Proof      *keyProofReservation  `json:"proof,omitempty"`
	TenantID   string                `json:"tenant_id"`
	Provider   string                `json:"provider"`
	KeyID      string                `json:"key_id"`
	Algorithm  crypto.Algorithm      `json:"algorithm"`
	PublicDER  []byte                `json:"public_der,omitempty"`
	State      string                `json:"state"`
}

type managedKeyOperation struct {
	Version int                      `json:"version"`
	Request managedKeyJournalRequest `json:"request"`
	Status  string                   `json:"status"`
	Result  managedKeyJournalResult  `json:"result,omitempty"`
	Failure string                   `json:"failure,omitempty"`
}

type managedKeyJournalRequest struct {
	TenantID    string           `json:"tenant_id"`
	Provider    string           `json:"provider"`
	OperationID string           `json:"operation_id"`
	Action      int32            `json:"action"`
	KeyID       string           `json:"key_id,omitempty"`
	Algorithm   crypto.Algorithm `json:"algorithm"`
}

type managedKeyJournalResult struct {
	Provider  string           `json:"provider"`
	KeyID     string           `json:"key_id"`
	Algorithm crypto.Algorithm `json:"algorithm"`
	PublicDER []byte           `json:"public_der,omitempty"`
	State     string           `json:"state"`
	// ProviderCreated and ProviderDeletion are the provider's own dates for
	// the key, in Unix seconds (A168-L3); 0 when not reported. A replay
	// returns the journaled dates.
	ProviderCreated  int64 `json:"provider_created_unix,omitempty"`
	ProviderDeletion int64 `json:"provider_deletion_unix,omitempty"`
}

func newManagedKeyRuntime(root string, providers map[string]crypto.RemoteKeyLifecycle) *managedKeyRuntime {
	r := &managedKeyRuntime{
		root: strings.TrimSpace(root), providers: providers,
		owners: make(map[string]managedKeyOwner), volatile: make(map[string]managedKeyOperation),
		volatileSigns: make(map[string]managedKeySignRecord),
		usedNonces:    make(map[string]int64),
	}
	if r.root != "" {
		unlock, err := lockManagedKeyRoot(r.root)
		if err != nil {
			r.loadErr = fmt.Errorf("lock managed-key state: %w", err)
			return r
		}
		r.unlock = unlock
	}
	if err := r.loadOwners(); err != nil {
		r.loadErr = fmt.Errorf("load managed-key ownership: %w", err)
	}
	if err := r.loadSignNonces(); err != nil {
		r.loadErr = errors.Join(r.loadErr, fmt.Errorf("load managed-key authorization nonces: %w", err))
	}
	return r
}

func normalizeManagedKeyProvider(in string) string {
	switch strings.ToLower(strings.TrimSpace(in)) {
	case "aws", "aws-kms":
		return "aws-kms"
	case "azure", "azure-kv", "azure-key-vault", "azure-managed-hsm":
		return "azure-key-vault"
	case "gcp", "gcp-kms":
		return "gcp-kms"
	case "pkcs11", "pkcs#11":
		return "pkcs11"
	case "tpm", "tpm2":
		return "tpm2"
	case "yubihsm", "yubihsm2":
		return "yubihsm2"
	default:
		return strings.ToLower(strings.TrimSpace(in))
	}
}

// ManageKey is the only signer RPC that drives a remote KMS/HSM lifecycle.
func (s *Server) ManageKey(ctx context.Context, req *signerpb.ManageKeyRequest) (*signerpb.ManageKeyResponse, error) {
	if s.managedKeys == nil {
		return nil, status.Error(codes.FailedPrecondition, "no managed-key provider is configured in the signer")
	}
	if err := s.authorizeManagedLifecycle(ctx, req); err != nil {
		return nil, err
	}
	result, replayed, err := s.managedKeys.execute(ctx, req, s.heldKeyRefusal)
	if err != nil {
		return nil, err
	}
	return &signerpb.ManageKeyResponse{
		Provider: result.Provider, KeyId: result.KeyID,
		Algorithm: algorithmToProto(result.Algorithm), PublicKey: bytes.Clone(result.PublicDER),
		State: result.State, Replayed: replayed,
		ProviderCreatedUnix: result.ProviderCreated, ProviderDeletionUnix: result.ProviderDeletion,
	}, nil
}

// SignManagedKey performs an existing provider-key digest signature only after
// signer-local tenant/provider/ref ownership validation. Provider credentials
// and the private operation stay in this separate process.
func (s *Server) SignManagedKey(ctx context.Context, req *signerpb.SignManagedKeyRequest) (*signerpb.SignManagedKeyResponse, error) {
	if s.managedKeys == nil {
		return nil, status.Error(codes.FailedPrecondition, "no managed-key provider is configured in the signer")
	}
	signature, replayed, err := s.managedKeys.signDigest(ctx, req, s.authorizer)
	if err != nil {
		return nil, err
	}
	return &signerpb.SignManagedKeyResponse{Signature: signature, Replayed: replayed}, nil
}

func (r *managedKeyRuntime) signDigest(ctx context.Context, req *signerpb.SignManagedKeyRequest, authorizer *crypto.SignAuthorizer) ([]byte, bool, error) {
	if req == nil || req.GetTenantId() == "" || req.GetProvider() == "" || req.GetKeyId() == "" {
		return nil, false, status.Error(codes.InvalidArgument, "managed-key tenant, provider, and key id are required")
	}
	if authorizer == nil {
		return nil, false, status.Error(codes.FailedPrecondition, "managed-key signing has no independent content authorizer configured")
	}
	defer secret.Wipe(req.AuthorizationToken)
	alg, err := algorithmFromProto(req.GetAlgorithm())
	if err != nil {
		return nil, false, status.Error(codes.InvalidArgument, err.Error())
	}
	hash, digestLength, err := hashFromProto(req.GetHash())
	switch pure := crypto.PureMessageSignatureAlgorithm(alg); {
	case err != nil:
		return nil, false, status.Errorf(codes.InvalidArgument, "managed-key digest length %d does not match the declared hash", len(req.GetDigest()))
	case pure != (hash == crypto.HashNone):
		// A post-quantum key signs the whole message (HASH_NONE); a classical
		// key signs a digest. Neither takes the other's input: a classical key
		// would sign arbitrary bytes as if they were a digest.
		return nil, false, status.Errorf(codes.InvalidArgument, "managed-key hash %v does not fit a %s key", req.GetHash(), alg)
	case pure:
		if len(req.GetDigest()) == 0 || len(req.GetDigest()) > maxPureMessageLen {
			return nil, false, status.Errorf(codes.InvalidArgument, "managed-key message is %d bytes; a whole-message signature takes 1 to %d", len(req.GetDigest()), maxPureMessageLen)
		}
	case len(req.GetDigest()) != digestLength:
		return nil, false, status.Errorf(codes.InvalidArgument, "managed-key digest length %d does not match the declared hash", len(req.GetDigest()))
	}
	if !validManagedKeySignPurpose(req.GetPurpose()) {
		return nil, false, status.Error(codes.PermissionDenied, "managed-key sign purpose is missing or unsupported")
	}
	now := time.Now()
	if req.GetAuthorizationExpiresUnix() <= now.Unix() || req.GetAuthorizationExpiresUnix() > now.Add(managedKeySignMaxAuthorization).Unix() {
		return nil, false, status.Error(codes.PermissionDenied, "managed-key sign authorization is expired or exceeds the maximum lifetime")
	}
	if len(req.GetAuthorizationNonce()) < 16 || len(req.GetAuthorizationNonce()) > 64 || len(req.GetAuthorizationToken()) == 0 {
		return nil, false, status.Error(codes.PermissionDenied, "managed-key sign authorization nonce and token are required")
	}
	providerName := normalizeManagedKeyProvider(req.GetProvider())
	opts := crypto.SignOptions{Hash: hash, RSAPadding: paddingFromProto(req.GetRsaPadding())}
	intent, err := ManagedKeySignAuthorizationIntent(
		req.GetTenantId(), providerName, req.GetKeyId(), alg, req.GetPurpose(),
		req.GetAuthorizationExpiresUnix(), req.GetAuthorizationNonce(), req.GetDigest(), opts,
	)
	if err != nil || !authorizer.Verify(intent, req.GetAuthorizationToken()) {
		return nil, false, status.Error(codes.PermissionDenied, "managed-key sign authorization is invalid for this request")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loadErr != nil {
		return nil, false, status.Errorf(codes.FailedPrecondition, "managed-key signer journal is unavailable: %v", r.loadErr)
	}
	provider := r.providers[providerName]
	if provider == nil {
		return nil, false, status.Errorf(codes.FailedPrecondition, "managed-key provider %q is not configured in the signer", providerName)
	}
	owner, ok := r.owners[managedKeyOwnerKey(providerName, req.GetKeyId())]
	if !ok || owner.TenantID != req.GetTenantId() || owner.Algorithm != alg {
		return nil, false, status.Error(codes.PermissionDenied, "managed-key ref is not owned by this tenant/provider/algorithm")
	}
	if owner.State != "active" {
		return nil, false, status.Errorf(codes.FailedPrecondition, "managed-key state %q cannot sign", owner.State)
	}
	if len(owner.PublicDER) == 0 {
		return nil, false, status.Error(codes.FailedPrecondition, "managed-key ownership record has no public key")
	}
	digestSigner, ok := provider.(crypto.RemoteKeyDigestSigner)
	if !ok {
		return nil, false, status.Error(codes.Unimplemented, "managed-key provider does not implement digest signing")
	}
	// An operation id binds the signature to one durable command (P9): a
	// redelivered command gets the journaled signature back rather than a
	// second one from the provider, and the id cannot sign another tuple.
	operationID := req.GetOperationId()
	var requestHash string
	if operationID != "" {
		requestHash, err = managedKeySignRequestHash(req, providerName, alg)
		if err != nil {
			return nil, false, status.Errorf(codes.Internal, "managed-key sign journal: %v", err)
		}
		prior, found, err := r.loadSignRecord(operationID)
		if err != nil {
			return nil, false, status.Errorf(codes.Internal, "managed-key sign journal: %v", err)
		}
		if found && prior.RequestHash != requestHash {
			return nil, false, status.Error(codes.AlreadyExists, "managed-key sign journal: the operation id already binds a different signing tuple")
		}
		if found && prior.State == managedKeySignCompleted {
			// The authorization is still consumed: a token signs at most once,
			// even when the answer is a journaled signature.
			if err := r.consumeSignNonce(req.GetAuthorizationNonce(), req.GetAuthorizationExpiresUnix(), now); err != nil {
				if errors.Is(err, errManagedKeySignAuthorizationReplay) {
					return nil, false, status.Error(codes.PermissionDenied, err.Error())
				}
				return nil, false, status.Errorf(codes.Internal, "persist managed-key sign authorization consumption: %v", err)
			}
			// Older signer versions saved results before checking the signature.
			// Never release an unverifiable result or silently sign it again.
			if !owner.verifies(req.GetDigest(), prior.Signature, opts) {
				return nil, false, managedKeyClosedFailure(codes.DataLoss, managedKeyFailureJournal)
			}
			return bytes.Clone(prior.Signature), true, nil
		}
	}
	if err := r.consumeSignNonce(req.GetAuthorizationNonce(), req.GetAuthorizationExpiresUnix(), now); err != nil {
		if errors.Is(err, errManagedKeySignAuthorizationReplay) {
			return nil, false, status.Error(codes.PermissionDenied, err.Error())
		}
		return nil, false, status.Errorf(codes.Internal, "persist managed-key sign authorization consumption: %v", err)
	}
	if operationID != "" {
		// Executing before the provider call: a signature cannot leave this
		// process before its completed record is durable, so an executing
		// record after a restart is a call that returned nothing.
		if err := r.saveSignRecord(managedKeySignRecord{
			Version: managedKeySignJournalVersion, OperationID: operationID, RequestHash: requestHash, State: managedKeySignExecuting,
		}); err != nil {
			return nil, false, status.Errorf(codes.Internal, "managed-key sign journal: %v", err)
		}
	}
	signature, err := digestSigner.SignManagedDigest(ctx, crypto.KeyRef{ID: owner.KeyID, Algorithm: owner.Algorithm}, bytes.Clone(req.GetDigest()), crypto.SignOptions{
		Hash: opts.Hash, RSAPadding: opts.RSAPadding,
	})
	if err != nil {
		return nil, false, managedKeyClosedFailure(codes.Unavailable, managedKeyFailureProviderSign)
	}
	if len(signature) == 0 {
		return nil, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureProviderEmpty)
	}
	if !owner.verifies(req.GetDigest(), signature, opts) {
		return nil, false, managedKeyClosedFailure(codes.Unavailable, managedKeyFailureProviderSign)
	}
	if operationID != "" {
		if err := r.saveSignRecord(managedKeySignRecord{
			Version: managedKeySignJournalVersion, OperationID: operationID, RequestHash: requestHash,
			State: managedKeySignCompleted, Signature: bytes.Clone(signature),
		}); err != nil {
			return nil, false, status.Errorf(codes.Internal, "managed-key sign journal completion: %v", err)
		}
	}
	return signature, false, nil
}

// The ownership record pins the public key proved at generation. A provider
// may later return a different key under the same handle.
func (owner managedKeyOwner) verifies(input, signature []byte, opts crypto.SignOptions) bool {
	pub := crypto.PublicKey{Algorithm: owner.Algorithm, DER: owner.PublicDER}
	if crypto.PureMessageSignatureAlgorithm(owner.Algorithm) {
		return crypto.VerifyPureSignature(pub, input, signature) == nil
	}
	return crypto.VerifyDigest(pub, input, signature, opts) == nil
}

const (
	managedKeySignJournalVersion = 1
	managedKeySignExecuting      = "executing"
	managedKeySignCompleted      = "completed"
)

// managedKeySignRecord is one journaled managed-key signature.
type managedKeySignRecord struct {
	Version     int    `json:"version"`
	OperationID string `json:"operation_id"`
	RequestHash string `json:"request_hash"`
	State       string `json:"state"`
	Signature   []byte `json:"signature,omitempty"`
}

// managedKeySignIntent is the tuple an operation id binds.
type managedKeySignIntent struct {
	TenantID  string              `json:"tenant_id"`
	Provider  string              `json:"provider"`
	KeyID     string              `json:"key_id"`
	Algorithm crypto.Algorithm    `json:"algorithm"`
	Digest    []byte              `json:"digest"`
	Hash      signerpb.Hash       `json:"hash"`
	Padding   signerpb.RSAPadding `json:"padding"`
	Purpose   signerpb.KeyPurpose `json:"purpose"`
}

func managedKeySignRequestHash(req *signerpb.SignManagedKeyRequest, provider string, algorithm crypto.Algorithm) (string, error) {
	body, err := json.Marshal(managedKeySignIntent{
		TenantID: req.GetTenantId(), Provider: provider, KeyID: req.GetKeyId(), Algorithm: algorithm,
		Digest: req.GetDigest(), Hash: req.GetHash(), Padding: req.GetRsaPadding(), Purpose: req.GetPurpose(),
	})
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(body), nil
}

func (r *managedKeyRuntime) signRecordPath(operationID string) string {
	return filepath.Join(r.root, "managed-key-operations", "sign-"+crypto.SHA256Hex([]byte(operationID))+".json")
}

func (r *managedKeyRuntime) loadSignRecord(operationID string) (managedKeySignRecord, bool, error) {
	if r.root == "" {
		record, ok := r.volatileSigns[operationID]
		return record, ok, nil
	}
	raw, err := os.ReadFile(r.signRecordPath(operationID)) // #nosec G304 -- the signer's own journal directory from its config (CWE-22)
	if errors.Is(err, os.ErrNotExist) {
		return managedKeySignRecord{}, false, nil
	}
	if err != nil {
		return managedKeySignRecord{}, false, err
	}
	var record managedKeySignRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return managedKeySignRecord{}, false, err
	}
	if record.Version != managedKeySignJournalVersion || record.OperationID != operationID ||
		(record.State != managedKeySignExecuting && record.State != managedKeySignCompleted) ||
		(record.State == managedKeySignCompleted && len(record.Signature) == 0) {
		return managedKeySignRecord{}, false, fmt.Errorf("invalid managed-key sign journal record")
	}
	return record, true, nil
}

func (r *managedKeyRuntime) saveSignRecord(record managedKeySignRecord) error {
	if r.root == "" {
		r.volatileSigns[record.OperationID] = record
		return nil
	}
	return atomicJSONFile(r.signRecordPath(record.OperationID), record)
}

func (r *managedKeyRuntime) execute(ctx context.Context, req *signerpb.ManageKeyRequest, refuseNew func() error) (managedKeyJournalResult, bool, error) {
	jr, err := validateManagedKeyRequest(req)
	if err != nil {
		return managedKeyJournalResult{}, false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loadErr != nil {
		return managedKeyJournalResult{}, false, status.Errorf(codes.FailedPrecondition, "managed-key signer journal is unavailable: %v", r.loadErr)
	}

	provider := r.providers[jr.Provider]
	if provider == nil {
		return managedKeyJournalResult{}, false, status.Errorf(codes.FailedPrecondition, "managed-key provider %q is not configured in the signer", jr.Provider)
	}
	if jr.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE) && strings.HasPrefix(jr.KeyID, proofRollbackPrefix) {
		if p, ok := provider.(resumableKeyProof); ok || jr.Provider == "aws-kms" || jr.Provider == "gcp-kms" {
			return r.cancelProof(ctx, jr, p)
		}
	}
	if prior, ok, err := r.loadOperation(jr.OperationID); err != nil {
		return managedKeyJournalResult{}, false, status.Errorf(codes.Internal, "load managed-key operation: %v", err)
	} else if ok {
		if prior.Request != jr {
			return managedKeyJournalResult{}, false, status.Error(codes.AlreadyExists, "managed-key operation id was already used for a different command")
		}
		switch prior.Status {
		case "proven":
			return r.finishProof(&prior)
		case "completed":
			return prior.Result, true, nil
		case "failed":
			return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.FailedPrecondition, closedManagedKeyFailureCode(prior.Failure))
		case "executing", cloudPrepared:
			if _, resumable := provider.(resumableKeyProof); !resumable {
				if failure := r.resumeRejectedProof(&prior); failure != nil {
					return managedKeyJournalResult{}, true, failure
				}
			}
			if result, found, err := r.recoverRecordedAllocation(&prior); found {
				return result, true, err
			}
			if _, ok := provider.(crypto.OperationAwareRemoteKeyLifecycle); !ok && jr.Action != int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY) {
				return managedKeyJournalResult{}, true, status.Error(codes.Aborted, "managed-key operation has an indeterminate provider outcome; configured provider cannot reconcile the durable operation id")
			}
			result, execErr := r.apply(ctx, provider, &prior)
			if errors.Is(execErr, errManagedKeyWeak) {
				return managedKeyJournalResult{}, true, r.failWeakManagedKey(&prior)
			}
			if err := r.proofFailure(provider, &prior, execErr); err != nil {
				return managedKeyJournalResult{}, true, err
			}
			if execErr != nil {
				// Keep the intent executing. Provider text is untrusted and never
				// persisted; an identical retry reconciles a provider mutation or
				// safely repeats this read-only custody proof.
				return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Unavailable, managedKeyFailureProviderAction)
			}
			if err := r.completeOperation(&prior, result); err != nil {
				return managedKeyJournalResult{}, true, status.Errorf(codes.Internal, "persist reconciled managed-key result: %v", err)
			}
			return result, true, nil
		default:
			return managedKeyJournalResult{}, true, status.Error(codes.Aborted, "managed-key operation has an indeterminate provider outcome; reconciliation is required before a new operation id is used")
		}
	}

	// Only a command not yet journaled is refused: one accepted before a
	// license lapsed is finished, and replays its result, above.
	if jr.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE) || jr.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE) {
		if err := refuseNew(); err != nil {
			return managedKeyJournalResult{}, false, err
		}
	}
	op := managedKeyOperation{Version: managedKeyJournalVersion, Request: jr, Status: "executing"}
	if _, ok := provider.(cloudAllocator); ok && isCloudAllocation(jr) {
		op.Status = cloudPrepared
	}
	if err := r.saveOperation(op); err != nil {
		return managedKeyJournalResult{}, false, status.Errorf(codes.Internal, "persist managed-key intent: %v", err)
	}
	result, execErr := r.apply(ctx, provider, &op)
	if errors.Is(execErr, errManagedKeyWeak) {
		return managedKeyJournalResult{}, false, r.failWeakManagedKey(&op)
	}
	if err := r.proofFailure(provider, &op, execErr); err != nil {
		return managedKeyJournalResult{}, false, err
	}
	if execErr != nil {
		if _, ok := provider.(crypto.OperationAwareRemoteKeyLifecycle); ok || jr.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY) {
			// An operation-aware provider can reconcile a mutation; a read-only
			// custody proof can be repeated safely. Preserve the durable intent
			// for retry instead of treating an ambiguous response as final.
			return managedKeyJournalResult{}, false, managedKeyClosedFailure(codes.Unavailable, managedKeyFailureProviderAction)
		}
		op.Status = "failed"
		// Provider errors are attacker-controlled network/device text and may echo
		// submitted credentials. Persist only this closed code; never the provider
		// string, even in a bounded/sanitized form (AN-8).
		op.Failure = managedKeyFailureProviderAction
		if saveErr := r.saveOperation(op); saveErr != nil {
			return managedKeyJournalResult{}, false, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		// Never automatically repeat an externally ambiguous failure. An operator
		// reconciles provider state and submits a new intent if it is safe.
		return managedKeyJournalResult{}, false, managedKeyClosedFailure(codes.Unavailable, managedKeyFailureProviderAction)
	}
	if err := r.completeOperation(&op, result); err != nil {
		return managedKeyJournalResult{}, false, status.Errorf(codes.Internal, "persist managed-key result: %v", err)
	}
	return result, false, nil
}

// Reconstruct only an already recorded generation or rotation. A retry at
// the tenant ceiling cannot allocate anything, even on a provider supporting
// deterministic operation IDs. No provider call or owner transition is needed.
func (r *managedKeyRuntime) recoverRecordedAllocation(op *managedKeyOperation) (managedKeyJournalResult, bool, error) {
	req := op.Request
	if req.Action != int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE) && req.Action != int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE) {
		return managedKeyJournalResult{}, false, nil
	}
	for _, owner := range r.owners {
		a := owner.Allocation
		if a == nil || a.Command.OperationID != req.OperationID {
			continue
		}
		if a.Command != req || owner.Proof != nil || owner.Provider != req.Provider || owner.Algorithm != req.Algorithm || owner.TenantID != req.TenantID || owner.KeyID == "" || owner.KeyID == req.KeyID || owner.State != "active" || len(owner.PublicDER) == 0 {
			return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		op.Status = "completed"
		op.Result = managedKeyJournalResult{Provider: req.Provider, Algorithm: req.Algorithm, KeyID: owner.KeyID, State: "active", PublicDER: bytes.Clone(owner.PublicDER), ProviderCreated: a.Created, ProviderDeletion: a.Deletion}
		// A failed write may have updated only the in-memory owner map.
		if r.saveOwners() != nil || r.saveOperation(*op) != nil {
			return managedKeyJournalResult{}, true, managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
		}
		return op.Result, true, nil
	}
	return managedKeyJournalResult{}, false, nil
}

func (r *managedKeyRuntime) completeOperation(op *managedKeyOperation, result managedKeyJournalResult) error {
	if op == nil {
		return errors.New("managed-key operation is required")
	}
	if owner := r.owners[managedKeyOwnerKey(result.Provider, result.KeyID)]; owner.Proof != nil && owner.Proof.Command == op.Request {
		op.Status = "proven"
		op.Result = result
		if err := r.saveOperation(*op); err != nil {
			return err
		}
	}
	if err := r.recordOwner(op.Request, result); err != nil {
		return fmt.Errorf("persist managed-key ownership: %w", err)
	}
	op.Status = "completed"
	op.Result = result
	return r.saveOperation(*op)
}

func validManagedKeySignPurpose(p signerpb.KeyPurpose) bool {
	switch p {
	case signerpb.KeyPurpose_KEY_PURPOSE_CA_SIGN,
		signerpb.KeyPurpose_KEY_PURPOSE_LEAF_TLS,
		signerpb.KeyPurpose_KEY_PURPOSE_SSH_CERT,
		signerpb.KeyPurpose_KEY_PURPOSE_CODE_SIGN,
		signerpb.KeyPurpose_KEY_PURPOSE_GENERIC,
		signerpb.KeyPurpose_KEY_PURPOSE_ACME_ACCOUNT:
		return true
	default:
		return false
	}
}

func validateManagedKeyRequest(req *signerpb.ManageKeyRequest) (managedKeyJournalRequest, error) {
	if req == nil {
		return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, "managed-key request is required")
	}
	provider := normalizeManagedKeyProvider(req.GetProvider())
	if req.GetTenantId() == "" || len(req.GetTenantId()) > 256 {
		return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, "managed-key tenant id is required and must be at most 256 bytes")
	}
	if provider == "" || len(provider) > 64 {
		return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, "managed-key provider is required")
	}
	if req.GetOperationId() == "" || len(req.GetOperationId()) > 256 {
		return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, "managed-key operation id is required and must be at most 256 bytes")
	}
	alg, err := algorithmFromProto(req.GetAlgorithm())
	if err != nil {
		return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, err.Error())
	}
	switch req.GetAction() {
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE:
		if req.GetKeyId() != "" {
			return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, "generate must not carry a key id")
		}
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE,
		signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_REVOKE,
		signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE,
		signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY:
		if req.GetKeyId() == "" || len(req.GetKeyId()) > 2048 {
			return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, "managed-key action requires a bounded key id")
		}
	default:
		return managedKeyJournalRequest{}, status.Error(codes.InvalidArgument, "managed-key action is required")
	}
	return managedKeyJournalRequest{
		TenantID: req.GetTenantId(), Provider: provider, OperationID: req.GetOperationId(),
		Action: int32(req.GetAction()), KeyID: req.GetKeyId(), Algorithm: alg,
	}, nil
}

func (r *managedKeyRuntime) apply(ctx context.Context, provider crypto.RemoteKeyLifecycle, op *managedKeyOperation) (managedKeyJournalResult, error) {
	req := op.Request
	result, err := r.applyAction(ctx, provider, op)
	if err != nil {
		return managedKeyJournalResult{}, err
	}
	// A168-L3: the provider's own dates for the key the result names, read
	// after the action so a scheduled deletion shows. A provider that cannot
	// be read leaves the operation to be retried, like any provider failure:
	// an operation-aware provider reconciles the action it already took.
	if dater, ok := provider.(crypto.RemoteKeyDater); ok {
		dates, err := dater.KeyDates(ctx, crypto.KeyRef{ID: result.KeyID, Algorithm: result.Algorithm})
		if err != nil {
			if _, ok := provider.(cloudAllocator); ok && isCloudAllocation(req) {
				return managedKeyJournalResult{}, errCloudAllocation
			}
			return managedKeyJournalResult{}, fmt.Errorf("read the provider's key dates: %w", err)
		}
		result.ProviderCreated, result.ProviderDeletion = unixSeconds(dates.Created), unixSeconds(dates.DeletionScheduled)
	}
	return result, nil
}

func unixSeconds(t time.Time) int64 {
	if t.IsZero() || t.Unix() <= 0 {
		return 0
	}
	return t.Unix()
}

func (r *managedKeyRuntime) applyAction(ctx context.Context, provider crypto.RemoteKeyLifecycle, op *managedKeyOperation) (managedKeyJournalResult, error) {
	req := op.Request
	ref := crypto.KeyRef{ID: req.KeyID, Algorithm: req.Algorithm}
	operationProvider, operationAware := provider.(crypto.OperationAwareRemoteKeyLifecycle)
	if scoper, ok := provider.(crypto.KeyTenantScoper); ok && operationAware && req.TenantID != "" {
		// A168-L2: a key the operation creates records its tenant, so tenants
		// sharing one provider account tell their keys apart.
		operationProvider = scoper.ForKeyTenant(req.TenantID)
	}
	if req.Action != int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE) {
		owner, ok := r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)]
		if !ok || owner.TenantID != req.TenantID || owner.Proof != nil {
			return managedKeyJournalResult{}, fmt.Errorf("key ref is not owned by this tenant/provider")
		}
		if owner.Algorithm != req.Algorithm {
			return managedKeyJournalResult{}, fmt.Errorf("key ref algorithm differs from the durable ownership record")
		}
	}
	if p, ok := provider.(resumableKeyProof); ok && (req.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE) || req.Action == int32(signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE)) {
		return r.reserveKeyProof(ctx, p, req)
	}
	if p, ok := provider.(cloudAllocator); ok && isCloudAllocation(req) {
		return r.applyCloudAllocation(ctx, provider, p, op)
	}
	// All shipped adapters retain the source key and allocate a separate
	// successor. Resumable proofs above count their own reservation exactly once.
	action := signerpb.ManagedKeyAction(req.Action)
	if req.TenantID != "" && (action == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE || action == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE) && r.tenantHoldsLimit(req.TenantID, req.Provider) {
		return managedKeyJournalResult{}, errManagedKeyTenantLimit
	}
	switch action {
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY:
		owner := r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)]
		if owner.State != "active" || len(owner.PublicDER) == 0 {
			return managedKeyJournalResult{}, fmt.Errorf("only an active owned key can prove custody")
		}
		signer, ok := provider.(crypto.RemoteKeyDigestSigner)
		if !ok {
			return managedKeyJournalResult{}, fmt.Errorf("provider does not support existing-key signing")
		}
		challenge, err := crypto.RandomBytes(32)
		if err != nil {
			return managedKeyJournalResult{}, err
		}
		probe := append([]byte("trstctl managed-key custody verification v1\x00"), challenge...)
		hash := managedKeyCustodyHash(owner.Algorithm)
		if crypto.PureMessageSignatureAlgorithm(owner.Algorithm) {
			// A post-quantum key signs the probe itself, not a digest of it.
			signature, err := signer.SignManagedDigest(ctx, ref, probe, crypto.SignOptions{Hash: crypto.HashNone})
			if err != nil {
				return managedKeyJournalResult{}, err
			}
			if err := crypto.VerifyPureSignature(crypto.PublicKey{Algorithm: owner.Algorithm, DER: owner.PublicDER}, probe, signature); err != nil {
				return managedKeyJournalResult{}, fmt.Errorf("provider signature does not match the owned public key: %w", err)
			}
			return managedKeyJournalResult{Provider: req.Provider, KeyID: req.KeyID, Algorithm: req.Algorithm, PublicDER: bytes.Clone(owner.PublicDER), State: "verified"}, nil
		}
		digest, err := crypto.Digest(hash, probe)
		if err != nil {
			return managedKeyJournalResult{}, err
		}
		opts := crypto.SignOptions{Hash: hash}
		signature, err := signer.SignManagedDigest(ctx, ref, digest, opts)
		if err != nil {
			return managedKeyJournalResult{}, err
		}
		if err := crypto.VerifyDigest(crypto.PublicKey{Algorithm: owner.Algorithm, DER: owner.PublicDER}, digest, signature, opts); err != nil {
			return managedKeyJournalResult{}, fmt.Errorf("provider signature does not match the owned public key: %w", err)
		}
		return managedKeyJournalResult{Provider: req.Provider, KeyID: req.KeyID, Algorithm: req.Algorithm, PublicDER: bytes.Clone(owner.PublicDER), State: "verified"}, nil
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_GENERATE:
		var signer crypto.Signer
		var next crypto.KeyRef
		var err error
		if operationAware {
			signer, next, err = operationProvider.GenerateManagedKeyForOperation(ctx, req.OperationID, req.Algorithm)
		} else {
			signer, next, err = provider.GenerateManagedKey(ctx, req.Algorithm)
		}
		if err != nil {
			return managedKeyJournalResult{}, err
		}
		if err := proveManagedKeyCustody(context.Background(), signer); err != nil {
			return managedKeyJournalResult{}, r.rejectManagedKey(ctx, provider, req, next, err)
		}
		return managedKeyResult(req.Provider, next, signer.Public(), "active"), nil
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE:
		var signer crypto.Signer
		var next crypto.KeyRef
		var err error
		if operationAware {
			signer, next, err = operationProvider.RotateKeyForOperation(ctx, req.OperationID, ref)
		} else {
			signer, next, err = provider.RotateKey(ctx, ref)
		}
		if err != nil {
			return managedKeyJournalResult{}, err
		}
		if err := proveManagedKeyCustody(context.Background(), signer); err != nil {
			return managedKeyJournalResult{}, r.rejectManagedKey(ctx, provider, req, next, err)
		}
		return managedKeyResult(req.Provider, next, signer.Public(), "active"), nil
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_REVOKE:
		var err error
		if operationAware {
			err = operationProvider.RevokeKeyForOperation(ctx, req.OperationID, ref)
		} else {
			err = provider.RevokeKey(ctx, ref)
		}
		if err != nil {
			return managedKeyJournalResult{}, err
		}
		owner := r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)]
		return managedKeyJournalResult{Provider: req.Provider, KeyID: req.KeyID, Algorithm: req.Algorithm, PublicDER: bytes.Clone(owner.PublicDER), State: "revoked"}, nil
	case signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ZEROIZE:
		var err error
		if operationAware {
			err = operationProvider.ZeroizeKeyForOperation(ctx, req.OperationID, ref)
		} else {
			err = provider.ZeroizeKey(ctx, ref)
		}
		if err != nil {
			return managedKeyJournalResult{}, err
		}
		owner := r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)]
		return managedKeyJournalResult{Provider: req.Provider, KeyID: req.KeyID, Algorithm: req.Algorithm, PublicDER: bytes.Clone(owner.PublicDER), State: managedkeystate.ZeroizeOutcome(req.Provider)}, nil
	default:
		return managedKeyJournalResult{}, fmt.Errorf("unsupported action")
	}
}

// A cloud provider can require a specific digest for each EC curve.
// Use the same pair for creation, rotation and later custody checks.
func managedKeyCustodyHash(alg crypto.Algorithm) crypto.Hash {
	switch alg {
	case crypto.ECDSAP384:
		return crypto.SHA384
	case crypto.ECDSAP521:
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

// proveManagedKeyCustody performs a real private-key operation before a newly
// created provider handle can become active. This runs inside the isolated
// signer process. It catches a read-only/misconfigured HSM slot and proves the
// returned public key matches the provider-held private key without exporting
// private material.
func proveManagedKeyCustody(ctx context.Context, signer crypto.Signer) error {
	if signer == nil || len(signer.Public().DER) == 0 {
		return errors.New("managed-key provider returned no usable signer/public key")
	}
	// eMudhra, Part 4: an HSM or KMS can hand back a weak key. Refuse it; the
	// caller zeroizes the unusable provider key.
	if err := crypto.RefuseWeakKey(signer.Public()); err != nil {
		return fmt.Errorf("%w: %v", errManagedKeyWeak, err)
	}
	// A fresh challenge every time, so a provider cannot answer with a
	// signature it made once and kept.
	nonce, err := crypto.RandomBytes(32)
	if err != nil {
		return fmt.Errorf("managed-key custody challenge: %w", err)
	}
	probe := append(append([]byte(nil), managedKeyCustodyProbe...), nonce...)
	if crypto.PureMessageSignatureAlgorithm(signer.Algorithm()) {
		// A post-quantum key signs the probe itself. Its public key must be a
		// well-formed key of the algorithm that was asked for.
		signature, err := crypto.SignContext(ctx, signer, probe, crypto.SignOptions{Hash: crypto.HashNone})
		if err != nil {
			return fmt.Errorf("managed-key custody self-test sign: %w", err)
		}
		if err := crypto.VerifyPureSignature(signer.Public(), probe, signature); err != nil {
			return fmt.Errorf("managed-key custody self-test verify: %w", err)
		}
		return nil
	}
	opts := crypto.SignOptions{Hash: managedKeyCustodyHash(signer.Algorithm())}
	signature, err := crypto.SignContext(ctx, signer, probe, opts)
	if err != nil {
		return fmt.Errorf("managed-key custody self-test sign: %w", err)
	}
	if err := crypto.Verify(signer.Public(), probe, signature, opts); err != nil {
		return fmt.Errorf("managed-key custody self-test verify: %w", err)
	}
	return nil
}

func managedKeyResult(provider string, ref crypto.KeyRef, pub crypto.PublicKey, state string) managedKeyJournalResult {
	return managedKeyJournalResult{Provider: provider, KeyID: ref.ID, Algorithm: ref.Algorithm, PublicDER: bytes.Clone(pub.DER), State: state}
}

func managedKeyOwnerKey(provider, keyID string) string { return provider + "\x00" + keyID }

func (r *managedKeyRuntime) recordOwner(req managedKeyJournalRequest, result managedKeyJournalResult) error {
	if signerpb.ManagedKeyAction(req.Action) == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_VERIFY_CUSTODY {
		return nil
	}
	if signerpb.ManagedKeyAction(req.Action) == signerpb.ManagedKeyAction_MANAGED_KEY_ACTION_ROTATE {
		prior := r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)]
		// A proven rotation can be replayed after the source was revoked
		// or deleted. Keep the stronger state if that happened.
		if prior.State == "active" {
			prior.State = "superseded"
		}
		r.owners[managedKeyOwnerKey(req.Provider, req.KeyID)] = prior
	}
	r.clearCloudReservation(req)
	var allocation *managedKeyAllocation
	if result.State == "active" {
		allocation = &managedKeyAllocation{Command: req, Created: result.ProviderCreated, Deletion: result.ProviderDeletion}
	}
	r.owners[managedKeyOwnerKey(result.Provider, result.KeyID)] = managedKeyOwner{
		Allocation: allocation,
		TenantID:   req.TenantID, Provider: result.Provider, KeyID: result.KeyID,
		Algorithm: result.Algorithm, PublicDER: bytes.Clone(result.PublicDER), State: result.State,
	}
	return r.saveOwners()
}

func (r *managedKeyRuntime) operationPath(operationID string) (string, error) {
	digest, err := crypto.Digest(crypto.SHA256, []byte(operationID))
	if err != nil {
		return "", err
	}
	return filepath.Join(r.root, "managed-key-operations", hex.EncodeToString(digest)+".json"), nil
}

func (r *managedKeyRuntime) loadOperation(operationID string) (managedKeyOperation, bool, error) {
	if r.root == "" {
		op, ok := r.volatile[operationID]
		return op, ok, nil
	}
	path, err := r.operationPath(operationID)
	if err != nil {
		return managedKeyOperation{}, false, err
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the signer's own keystore/journal directory from its config (CWE-22)
	if errors.Is(err, os.ErrNotExist) {
		return managedKeyOperation{}, false, nil
	}
	if err != nil {
		return managedKeyOperation{}, false, err
	}
	var op managedKeyOperation
	if err := json.Unmarshal(raw, &op); err != nil {
		return managedKeyOperation{}, false, err
	}
	return op, true, nil
}

func (r *managedKeyRuntime) saveOperation(op managedKeyOperation) error {
	if r.root == "" {
		r.volatile[op.Request.OperationID] = op
		return nil
	}
	path, err := r.operationPath(op.Request.OperationID)
	if err != nil {
		return err
	}
	return atomicJSONFile(path, op)
}

func (r *managedKeyRuntime) ownersPath() string {
	return filepath.Join(r.root, "managed-key-operations", "ownership.json")
}

func (r *managedKeyRuntime) loadOwners() error {
	if r.root == "" {
		return nil
	}
	raw, err := os.ReadFile(r.ownersPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var owners []managedKeyOwner
	if err := json.Unmarshal(raw, &owners); err != nil {
		return err
	}
	for _, owner := range owners {
		r.owners[managedKeyOwnerKey(owner.Provider, owner.KeyID)] = owner
	}
	return nil
}

func (r *managedKeyRuntime) saveOwners() error {
	if r.root == "" {
		return nil
	}
	owners := make([]managedKeyOwner, 0, len(r.owners))
	for _, owner := range r.owners {
		owner.PublicDER = bytes.Clone(owner.PublicDER)
		owners = append(owners, owner)
	}
	return atomicJSONFile(r.ownersPath(), owners)
}

func (r *managedKeyRuntime) signNoncesPath() string {
	return filepath.Join(r.root, "managed-key-operations", "sign-authorization-nonces.json")
}

func (r *managedKeyRuntime) loadSignNonces() error {
	if r.root == "" {
		return nil
	}
	raw, err := os.ReadFile(r.signNoncesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var nonces map[string]int64
	if err := json.Unmarshal(raw, &nonces); err != nil {
		return err
	}
	for nonceDigest, expiresUnix := range nonces {
		if len(nonceDigest) != 64 || expiresUnix <= 0 {
			return fmt.Errorf("invalid managed-key sign nonce journal entry")
		}
		r.usedNonces[nonceDigest] = expiresUnix
	}
	return nil
}

func (r *managedKeyRuntime) consumeSignNonce(nonce []byte, expiresUnix int64, now time.Time) error {
	nonceDigest := crypto.SHA256Hex(nonce)
	for priorDigest, priorExpiry := range r.usedNonces {
		if priorExpiry < now.Unix() {
			delete(r.usedNonces, priorDigest)
		}
	}
	if _, exists := r.usedNonces[nonceDigest]; exists {
		return errManagedKeySignAuthorizationReplay
	}
	r.usedNonces[nonceDigest] = expiresUnix
	if r.root == "" {
		return nil
	}
	// Persist before the private provider call. A signer crash or ambiguous
	// provider failure therefore cannot make the same authorization usable again.
	return atomicJSONFile(r.signNoncesPath(), r.usedNonces)
}

func atomicJSONFile(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".managed-key-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- the signer's own keystore/journal directory from its config (CWE-22)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// failWeakManagedKey records the final proof refusal independently of the
// provider cleanup outcome. Replaying it cannot issue or delete again.
func (r *managedKeyRuntime) failWeakManagedKey(op *managedKeyOperation) error {
	op.Status = "failed"
	op.Failure = managedKeyFailureWeakKey
	if err := r.saveOperation(*op); err != nil {
		return managedKeyClosedFailure(codes.Internal, managedKeyFailureJournal)
	}
	return managedKeyClosedFailure(codes.FailedPrecondition, managedKeyFailureWeakKey)
}

func closedManagedKeyFailureCode(in string) string {
	switch in {
	case managedKeyFailureProviderAction,
		managedKeyFailureProviderSign,
		managedKeyFailureProviderEmpty,
		managedKeyFailureJournal,
		managedKeyFailureWeakKey:
		return in
	default:
		// Old/corrupt journals may contain arbitrary text. Treat it as the only
		// replayable semantic fact we know: the provider action failed.
		return managedKeyFailureProviderAction
	}
}

func managedKeyClosedFailure(code codes.Code, failureCode string) error {
	return status.Error(code, "managed-key failure: "+closedManagedKeyFailureCode(failureCode))
}

func (r *managedKeyRuntime) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, provider := range r.providers {
		if destroyer, ok := provider.(interface{ Destroy() }); ok {
			destroyer.Destroy()
		}
		if closer, ok := provider.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
	r.providers = nil
	if r.unlock != nil {
		r.unlock()
		r.unlock = nil
	}
}
