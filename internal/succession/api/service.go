// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/signing"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/succession"
	pcasdelegation "trstctl.com/trstctl/internal/succession/delegation"
	pcasissuer "trstctl.com/trstctl/internal/succession/issuer"
	pcasrecovery "trstctl.com/trstctl/internal/succession/recovery"
	"trstctl.com/trstctl/internal/succession/retirement"
	pcasstaple "trstctl.com/trstctl/internal/succession/staple"
	pcasstore "trstctl.com/trstctl/internal/succession/store"
	"trstctl.com/trstctl/internal/tenantview"
)

// SuccessionRequestDestination is the outbox destination for an accepted succession
// request. The signer-side orchestrator (PCAS-08) consumes it and mints the
// successor; the IdempotencyKey renders redeliveries exactly-once (AN-5 ↔ AN-6).
const (
	GenesisRequestDestination           = "pcas.genesis-request"
	SuccessionRequestDestination        = "pcas.succession-request"
	RecoveryRequestDestination          = "pcas.recovery-request"
	RecoverySuccessorPrepareDestination = "pcas.recovery-successor-prepare"
	FederationImportDestination         = "pcas.federation-import"
	KEMRewrapDestination                = "pcas.kem-rewrap"
	DelegationScopeDestination          = "pcas.delegation-scope"
	DelegationFloorDestination          = "pcas.delegation-floor"
)

// service is the store/log/outbox-backed PCAS API Service. Request-succession
// enqueues an idempotent job through the core outbox; chain-fetch reads the
// RLS-scoped succession store; ack-record appends a signed nhi.rp.ack to the AN-2
// ledger. HTTP-level idempotency (api.Mutate) makes a replayed Idempotency-Key
// return the original result without re-invoking these methods (PCAS-claim-6).
type service struct {
	store      *corestore.Store
	repo       *pcasstore.Repo
	log        *events.Log
	outbox     *orchestrator.Outbox
	kem        editionseam.KEMCustody
	leafIssuer editionseam.PCASLeafIssuer
	// Breadth outbox topics, resolved from pcas.{recovery,federation,kem}.
	// outbox_topic (AUD-7: the config was validated and never read — an operator
	// who re-pointed a topic still enqueued to the hardcoded constant). Empty
	// falls back to the canonical constants; the dispatch side resolves the SAME
	// configuration, so both ends of the outbox always agree.
	recoveryTopic   string
	federationTopic string
	kemTopic        string
}

type ServiceOption func(*service)

func WithKEMCustody(kem editionseam.KEMCustody) ServiceOption {
	return func(s *service) { s.kem = kem }
}

func WithManagedLeafIssuer(issuer editionseam.PCASLeafIssuer) ServiceOption {
	return func(s *service) { s.leafIssuer = issuer }
}

// WithOutboxTopics resolves the breadth destinations from operator
// configuration (pcas.recovery/federation/kem.outbox_topic). Blank values keep
// the canonical defaults, so an unset config changes nothing.
func WithOutboxTopics(recovery, federation, kem string) ServiceOption {
	return func(s *service) {
		s.recoveryTopic = strings.TrimSpace(recovery)
		s.federationTopic = strings.TrimSpace(federation)
		s.kemTopic = strings.TrimSpace(kem)
	}
}

// topicOr returns configured when non-empty, else the canonical fallback.
func topicOr(configured, fallback string) string {
	if configured != "" {
		return configured
	}
	return fallback
}

var (
	ErrIssuerNotFound     = errors.New("pcas api: issuer authority not found")
	ErrSignerUnavailable  = errors.New("pcas api: signer custody unavailable")
	ErrCheckpointNotFound = errors.New("pcas api: checkpoint not found")
)

const defaultReporterHandle = "pcas-checkpoint-signer"

// NewService builds the store/log/outbox-backed PCAS API Service. It is exported so
// the attach seam and integration tests construct the concrete service directly.
func NewService(store *corestore.Store, log *events.Log, outbox *orchestrator.Outbox, opts ...ServiceOption) Service {
	s := &service{store: store, log: log, outbox: outbox}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if store != nil {
		s.repo = pcasstore.New(store)
	}
	return s
}

var _ Service = (*service)(nil)

// RegisterGenesis queues first-use signer custody and a trust-root-attested
// public anchor. No key generation occurs inside the API request process.
func (s *service) RegisterGenesis(ctx context.Context, tenantID string, req GenesisRegistrationRequest) (AsyncRequestResponse, error) {
	if s.store == nil || s.outbox == nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS genesis outbox is unavailable")
	}
	if _, err := succession.GenesisDigest(succession.GenesisRecord{Algorithm: crypto.Algorithm(req.Algorithm)}); err != nil {
		return AsyncRequestResponse{}, api.ErrWithStatus(http.StatusBadRequest, fmt.Errorf("unsupported PCAS genesis algorithm: %w", err))
	}
	switch strings.TrimSpace(req.PredecessorCustody) {
	case "", succession.PredecessorCustodySigner:
		if strings.TrimSpace(req.PublicKeyPEM) != "" || len(req.ProofOfPossession) != 0 {
			return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest, "public_key_pem is accepted only with predecessor_custody \"workload\"")
		}
	case succession.PredecessorCustodyWorkload:
		pub, err := crypto.ParsePublicKeyPEM([]byte(req.PublicKeyPEM))
		if err != nil {
			return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest, "predecessor_custody \"workload\" needs public_key_pem: the PEM public key of the agent's --workload-predecessor-key")
		}
		if pub.Algorithm != crypto.Algorithm(req.Algorithm) {
			return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest, "public_key_pem algorithm differs from the genesis algorithm")
		}
		const maxProofBytes = 16 << 10
		if len(req.ProofOfPossession) == 0 || len(req.ProofOfPossession) > maxProofBytes ||
			crypto.VerifyMessage(pub.DER, succession.GenesisPossessionMessage(tenantID, req.IdentityID, req.DeploymentScope,
				pub.Algorithm, pub.DER), req.ProofOfPossession) != nil {
			return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest,
				"predecessor_custody \"workload\" needs proof_of_possession: the workload key's signature binding this tenant, identity and deployment scope (trstctl-agent --workload-genesis-proof)")
		}
	default:
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest, "predecessor_custody must be \"signer\" or \"workload\"")
	}
	if s.repo != nil {
		if _, found, err := s.repo.GetGenesis(ctx, tenantID, req.IdentityID); err != nil {
			return AsyncRequestResponse{}, err
		} else if found {
			return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
				"PCAS identity already has an immutable genesis; read its signed chain before requesting a new epoch")
		}
	}
	requestID := events.NewID()
	queuedAt := time.Now().UTC()
	var actor *events.Actor
	if attributed, ok := events.ActorFromContext(ctx); ok {
		actor = &attributed
	}
	payload, err := json.Marshal(struct {
		RequestID string                     `json:"request_id"`
		QueuedAt  time.Time                  `json:"queued_at"`
		Request   GenesisRegistrationRequest `json:"request"`
		Actor     *events.Actor              `json:"actor,omitempty"`
	}{RequestID: requestID, QueuedAt: queuedAt, Request: req, Actor: actor})
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: GenesisRequestDestination, IdempotencyKey: requestID, Payload: payload,
		})
		return err
	}); err != nil {
		return AsyncRequestResponse{}, fmt.Errorf("pcas api: enqueue genesis: %w", err)
	}
	return AsyncRequestResponse{RequestID: requestID, IdentityID: req.IdentityID, Status: "queued",
		QueuedAt: queuedAt, StatusURL: "/api/v1/pcas/requests/" + requestID}, nil
}

// GetRequestStatus reads only this tenant's PCAS outbox destinations, including
// configured breadth topics and canonical rows left by an earlier config.
// Raw worker errors stay in the operator outbox ledger, outside this public
// response, because they may include upstream data.
func (s *service) GetRequestStatus(ctx context.Context, tenantID, requestID string) (RequestStatus, bool, error) {
	if s.store == nil {
		return RequestStatus{}, false, nil
	}
	var result RequestStatus
	var found bool
	recoveryTopic := topicOr(s.recoveryTopic, RecoveryRequestDestination)
	federationTopic := topicOr(s.federationTopic, FederationImportDestination)
	kemTopic := topicOr(s.kemTopic, KEMRewrapDestination)
	err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var destination string
		err := tx.QueryRow(ctx, `SELECT destination, status, attempts, created_at, delivered_at FROM outbox
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND idempotency_key = $1
			AND destination IN ($2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			requestID, GenesisRequestDestination, SuccessionRequestDestination,
			DelegationScopeDestination, DelegationFloorDestination,
			RecoveryRequestDestination, RecoverySuccessorPrepareDestination,
			FederationImportDestination, KEMRewrapDestination,
			recoveryTopic, federationTopic, kemTopic).
			Scan(&destination, &result.Status, &result.Attempts, &result.CreatedAt, &result.DeliveredAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		result.RequestID = requestID
		switch destination {
		case GenesisRequestDestination:
			result.Kind = "genesis"
		case SuccessionRequestDestination:
			result.Kind = "succession"
		case DelegationScopeDestination:
			result.Kind = "delegation_scope"
		case DelegationFloorDestination:
			result.Kind = "delegation_floor"
		case recoveryTopic, RecoveryRequestDestination:
			result.Kind = "recovery"
		case RecoverySuccessorPrepareDestination:
			result.Kind = "recovery_successor_prepare"
		case federationTopic, FederationImportDestination:
			result.Kind = "federation_import"
		case kemTopic, KEMRewrapDestination:
			result.Kind = "kem_rewrap"
		}
		return nil
	})
	return result, found, err
}

// RequestSuccession records an accepted succession request as an idempotent outbox
// job for the signer to mint (AN-4/AN-5/AN-6). It returns a request acknowledgment;
// the actual dual-signed record is produced asynchronously by the signer-side
// orchestrator.
func (s *service) RequestSuccession(ctx context.Context, tenantID string, req RequestSuccessionRequest) (RequestSuccessionResponse, error) {
	if s.repo != nil {
		anchor, found, err := s.repo.GetGenesis(ctx, tenantID, req.IdentityID)
		if err != nil {
			return RequestSuccessionResponse{}, err
		}
		if !found {
			return RequestSuccessionResponse{}, api.ErrStatus(http.StatusConflict,
				"PCAS identity has no registered genesis; register it at POST /api/v1/pcas/genesis and wait for delivery before requesting succession")
		}
		if anchor.Genesis.DeploymentScope != req.DeploymentScope {
			return RequestSuccessionResponse{}, api.ErrStatus(http.StatusConflict, "deployment_scope differs from the registered PCAS genesis")
		}
		if custody := strings.TrimSpace(req.PredecessorCustody); custody != "" {
			anchored := anchor.Genesis.PredecessorCustody
			if anchored == "" {
				anchored = succession.PredecessorCustodySigner
			}
			if custody != anchored {
				return RequestSuccessionResponse{}, api.ErrStatus(http.StatusConflict, "predecessor_custody differs from the registered PCAS genesis anchor")
			}
		}
		if err := succession.VerifyGenesis(anchor.TrustRootPublicDER, anchor.Genesis); err != nil {
			return RequestSuccessionResponse{}, fmt.Errorf("pcas api: stored genesis verification failed: %w", err)
		}
	}
	requestID := events.NewID()
	payload, err := json.Marshal(struct {
		RequestID string `json:"request_id"`
		RequestSuccessionRequest
	}{RequestID: requestID, RequestSuccessionRequest: req})
	if err != nil {
		return RequestSuccessionResponse{}, err
	}
	if s.store != nil && s.outbox != nil {
		if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenantID, Destination: SuccessionRequestDestination,
				IdempotencyKey: requestID, Payload: payload,
			})
			return err
		}); err != nil {
			return RequestSuccessionResponse{}, fmt.Errorf("pcas api: enqueue succession request: %w", err)
		}
	}
	return RequestSuccessionResponse{
		RequestID:       requestID,
		IdentityID:      req.IdentityID,
		CredentialType:  req.CredentialType,
		TargetAlgorithm: req.TargetAlgorithm,
		Status:          "queued",
		QueuedAt:        time.Now().UTC(),
		StatusURL:       "/api/v1/pcas/requests/" + requestID,
	}, nil
}

func (s *service) ConfigureDelegationScope(ctx context.Context, tenantID string, req DelegationScopeRequest) (DelegationScopeResponse, error) {
	return s.enqueueDelegation(ctx, tenantID, DelegationScopeDestination, pcasdelegation.Command{
		Kind: "scope", ScopeID: req.ScopeID, ParentScopeID: req.ParentScopeID, EpochFloor: req.EpochFloor,
	})
}

func (s *service) RaiseDelegationFloor(ctx context.Context, tenantID string, req DelegationFloorRequest) (DelegationScopeResponse, error) {
	return s.enqueueDelegation(ctx, tenantID, DelegationFloorDestination, pcasdelegation.Command{
		Kind: "floor", ScopeID: req.ScopeID, EpochFloor: req.EpochFloor,
	})
}

func (s *service) enqueueDelegation(ctx context.Context, tenantID, destination string, cmd pcasdelegation.Command) (DelegationScopeResponse, error) {
	if cmd.EpochFloor > pcasdelegation.MaxEpochFloor {
		return DelegationScopeResponse{}, api.ErrStatus(http.StatusBadRequest, "epoch_floor exceeds the supported maximum")
	}
	if err := pcasdelegation.ValidateScopeID(cmd.ScopeID); err != nil {
		return DelegationScopeResponse{}, api.ErrStatus(http.StatusBadRequest, "scope_id: "+err.Error())
	}
	if cmd.ParentScopeID != "" {
		if err := pcasdelegation.ValidateScopeID(cmd.ParentScopeID); err != nil {
			return DelegationScopeResponse{}, api.ErrStatus(http.StatusBadRequest, "parent_scope_id: "+err.Error())
		}
	}
	if s.store == nil || s.outbox == nil || s.kem == nil {
		return DelegationScopeResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "isolated PCAS signer outbox is unavailable")
	}
	if _, ok := s.kem.(interface {
		ApplyDelegation(context.Context, pcasdelegation.Command) (pcasdelegation.Receipt, error)
	}); !ok {
		return DelegationScopeResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "isolated PCAS delegation custody is unavailable")
	}
	if cmd.ScopeID == "" || cmd.ScopeID == cmd.ParentScopeID {
		return DelegationScopeResponse{}, api.ErrStatus(http.StatusBadRequest, "delegation scope and parent must differ")
	}
	cmd.TenantID, cmd.OperationID = tenantID, events.NewID()
	queuedAt := time.Now().UTC()
	var actor *events.Actor
	if attributed, ok := events.ActorFromContext(ctx); ok {
		actor = &attributed
	}
	payload, err := json.Marshal(struct {
		Command  pcasdelegation.Command `json:"command"`
		QueuedAt time.Time              `json:"queued_at"`
		Actor    *events.Actor          `json:"actor,omitempty"`
	}{Command: cmd, QueuedAt: queuedAt, Actor: actor})
	if err != nil {
		return DelegationScopeResponse{}, err
	}
	if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: destination, IdempotencyKey: cmd.OperationID, Payload: payload,
		})
		return err
	}); err != nil {
		return DelegationScopeResponse{}, err
	}
	return DelegationScopeResponse{RequestID: cmd.OperationID, ScopeID: cmd.ScopeID,
		ParentScopeID: cmd.ParentScopeID, EpochFloor: cmd.EpochFloor, Status: "queued",
		UpdatedAt: queuedAt, StatusURL: "/api/v1/pcas/requests/" + cmd.OperationID}, nil
}

func (s *service) ListDelegationScopes(ctx context.Context, tenantID string) (DelegationListResponse, error) {
	if s.repo == nil {
		return DelegationListResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS delegation store unavailable")
	}
	rows, err := s.repo.ListDelegationScopes(ctx, tenantID)
	if err != nil {
		return DelegationListResponse{}, err
	}
	resp := DelegationListResponse{Scopes: make([]DelegationScopeState, 0, len(rows)), Count: len(rows)}
	for _, row := range rows {
		state := DelegationScopeState{ScopeID: row.ScopeID, ParentScopeID: row.ParentScopeID,
			EpochFloor: row.EpochFloor, UpdatedAt: row.UpdatedAt}
		if len(row.SignerReceiptJSON) > 0 {
			var receipt pcasdelegation.Receipt
			if err := json.Unmarshal(row.SignerReceiptJSON, &receipt); err != nil {
				return DelegationListResponse{}, err
			}
			if receipt.TenantID != tenantID || receipt.ScopeID != row.ScopeID ||
				receipt.AppliedParentScopeID != row.ParentScopeID || receipt.AppliedFloor != row.EpochFloor {
				return DelegationListResponse{}, errors.New("pcas api: stored delegation receipt does not bind serving row")
			}
			if err := receipt.Verify(); err != nil {
				return DelegationListResponse{}, err
			}
			state.SignerConfirmed = true
			state.SignerReceipt = append(json.RawMessage(nil), row.SignerReceiptJSON...)
		}
		resp.Scopes = append(resp.Scopes, state)
	}
	return resp, nil
}

func (s *service) ConfigureRecoveryPolicy(ctx context.Context, tenantID string, req RecoveryPolicyRequest) (RecoveryPolicyResponse, error) {
	if err := validateRecoveryPolicyRequest(req); err != nil {
		return RecoveryPolicyResponse{}, err
	}
	if s.repo == nil || s.log == nil {
		return RecoveryPolicyResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS recovery policy event log or store unavailable")
	}
	if err := s.authorizeRecoveryPolicyChange(ctx, tenantID, req); err != nil {
		return RecoveryPolicyResponse{}, err
	}
	encoded, err := succession.Encode(succession.RecoveryPolicyConfiguredV1{
		TenantID: tenantID, IdentityID: req.IdentityID, Threshold: req.Threshold,
		Roster: req.Roster, TrustRootDER: req.TrustRootDER,
	})
	if err != nil {
		return RecoveryPolicyResponse{}, err
	}
	if req.OperationID != "" {
		encoded.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("pcas.recovery.policy.v1\x00"+tenantID+"\x00"+req.OperationID)).String()
		if prior, found, err := s.log.EventByID(ctx, encoded.ID); err != nil {
			return RecoveryPolicyResponse{}, err
		} else if found {
			if prior.TenantID != tenantID || prior.Type != encoded.Type ||
				prior.SchemaVersion != encoded.SchemaVersion || !bytes.Equal(prior.Data, encoded.Data) {
				return RecoveryPolicyResponse{}, api.ErrStatus(http.StatusConflict, "idempotency key belongs to another recovery policy command")
			}
			if err := s.repo.ApplyRecoveryPolicyEvent(ctx, prior); err != nil {
				return RecoveryPolicyResponse{}, err
			}
			return RecoveryPolicyResponse{IdentityID: req.IdentityID, Status: "configured", UpdatedAt: prior.Time}, nil
		}
	}
	recorded, err := s.log.Append(ctx, encoded)
	if err != nil {
		return RecoveryPolicyResponse{}, err
	}
	if recorded.TenantID != tenantID || recorded.Type != encoded.Type ||
		recorded.SchemaVersion != encoded.SchemaVersion || !bytes.Equal(recorded.Data, encoded.Data) {
		return RecoveryPolicyResponse{}, api.ErrStatus(http.StatusConflict, "idempotency key belongs to another recovery policy event")
	}
	if err := s.repo.ApplyRecoveryPolicyEvent(ctx, recorded); err != nil {
		return RecoveryPolicyResponse{}, err
	}
	return RecoveryPolicyResponse{IdentityID: req.IdentityID, Status: "configured", UpdatedAt: recorded.Time}, nil
}

// authorizeRecoveryPolicyChange lets a first policy, or the configured one
// again, through. Any other policy for an identity that already has one must
// carry the current trust root's signature over the exact change: the policy
// decides whose signatures authorize a recovery mint, so the permission to
// write it must not be enough to swap the custodians (C0185).
func (s *service) authorizeRecoveryPolicyChange(ctx context.Context, tenantID string, req RecoveryPolicyRequest) error {
	stored, found, err := s.repo.GetRecoveryPolicy(ctx, tenantID, req.IdentityID)
	if err != nil || !found {
		return err
	}
	var current, next pcasrecovery.Policy
	current.TrustRootDER, current.Threshold = stored.TrustRootDER, stored.Threshold
	if err := json.Unmarshal(stored.RosterJSON, &current.Roster); err != nil {
		return fmt.Errorf("pcas recovery: decode configured roster: %w", err)
	}
	next.TrustRootDER, next.Threshold = req.TrustRootDER, req.Threshold
	if err := json.Unmarshal(req.Roster, &next.Roster); err != nil {
		return api.ErrStatus(http.StatusBadRequest, "roster must be a nonempty array of approvers")
	}
	if pcasrecovery.SamePolicy(current, next) {
		return nil
	}
	if err := pcasrecovery.VerifyPolicyReplacement(req.IdentityID, current, next, req.ReplacementSignature); err != nil {
		return api.ErrStatus(http.StatusForbidden,
			"replacing a recovery policy requires replacement_signature from the current trust root over this exact change")
	}
	return nil
}

func (s *service) RecoveryPolicy(ctx context.Context, tenantID, identityID string) (RecoveryPolicyState, bool, error) {
	if s.repo == nil {
		return RecoveryPolicyState{}, false, api.ErrStatus(http.StatusServiceUnavailable, "PCAS recovery policy store unavailable")
	}
	policy, found, err := s.repo.GetRecoveryPolicy(ctx, tenantID, identityID)
	if err != nil || !found {
		return RecoveryPolicyState{}, found, err
	}
	return RecoveryPolicyState{
		IdentityID: policy.IdentityID, Threshold: policy.Threshold,
		Roster:       append(json.RawMessage(nil), policy.RosterJSON...),
		TrustRootDER: append([]byte(nil), policy.TrustRootDER...), UpdatedAt: policy.UpdatedAt,
	}, true, nil
}

func validateRecoveryPolicyRequest(req RecoveryPolicyRequest) error {
	if strings.TrimSpace(req.IdentityID) == "" || req.Threshold < 1 {
		return api.ErrStatus(http.StatusBadRequest, "identity_id and positive threshold are required")
	}
	var roster []pcasrecovery.Approver
	if err := json.Unmarshal(req.Roster, &roster); err != nil || len(roster) == 0 {
		return api.ErrStatus(http.StatusBadRequest, "roster must be a nonempty array of approvers")
	}
	if err := pcasrecovery.ValidatePolicy(pcasrecovery.Policy{
		TrustRootDER: req.TrustRootDER, Threshold: req.Threshold, Roster: roster,
	}); err != nil {
		return api.ErrWithStatus(http.StatusBadRequest, err)
	}
	return nil
}

// PrepareRecoverySuccessor sends signer key creation through the outbox. Its
// delivered result is a signed public event read by GetRecoverySuccessor;
// custodians must sign that exact key, never a caller-generated substitute.
func (s *service) PrepareRecoverySuccessor(ctx context.Context, tenantID string,
	req RecoverySuccessorPrepareRequest) (AsyncRequestResponse, error) {
	if s.repo == nil || s.log == nil || s.kem == nil || s.outbox == nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable,
			"PCAS recovery policy, event log, outbox or isolated signer is unavailable")
	}
	if req.IdentityID == "" || req.DeploymentScope == "" || req.Epoch == 0 || req.Algorithm == "" {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest,
			"identity_id, deployment_scope, positive epoch and algorithm are required")
	}
	classification, err := crypto.Classify(crypto.Algorithm(req.Algorithm))
	if err != nil {
		return AsyncRequestResponse{}, api.ErrWithStatus(http.StatusBadRequest, err)
	}
	// The isolated signer does not implement Ed25519 key generation, and a KEM
	// cannot sign the custody receipt. Refuse those before creating an outbox
	// command which would otherwise retry forever.
	if classification.Kind != "signature" || req.Algorithm == string(crypto.Ed25519) {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest,
			"recovery successor algorithm cannot sign in isolated custody")
	}
	anchor, found, err := s.repo.GetGenesis(ctx, tenantID, req.IdentityID)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if !found || anchor.Genesis.DeploymentScope != req.DeploymentScope {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery successor requires this tenant's registered genesis and exact deployment scope")
	}
	if _, found, err := s.repo.GetRecoveryPolicy(ctx, tenantID, req.IdentityID); err != nil {
		return AsyncRequestResponse{}, err
	} else if !found {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"configure this tenant identity's threshold recovery policy before preparing a successor")
	}
	current, err := s.recoveryCurrentEpoch(ctx, tenantID, req.IdentityID)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if req.Epoch != current+1 {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery successor epoch must immediately follow the current recorded epoch")
	}
	if prior, found, err := s.log.EventByID(ctx, succession.RecoverySuccessorEventID(tenantID, req.IdentityID, req.Epoch)); err != nil {
		return AsyncRequestResponse{}, err
	} else if found {
		decoded, err := succession.Decode(prior)
		if err != nil {
			return AsyncRequestResponse{}, err
		}
		prepared, ok := decoded.(succession.RecoverySuccessorPreparedV1)
		if !ok || prior.TenantID != tenantID || prepared.TenantID != tenantID ||
			prepared.IdentityID != req.IdentityID || prepared.Epoch != req.Epoch ||
			prepared.Algorithm != req.Algorithm || prepared.DeploymentScope != req.DeploymentScope {
			return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
				"this tenant identity epoch is already prepared with a different successor")
		}
		if _, err := s.GetRecoverySuccessor(ctx, tenantID, req.IdentityID, req.Epoch); err != nil {
			return AsyncRequestResponse{}, err
		}
	}
	return s.enqueue(ctx, tenantID, RecoverySuccessorPrepareDestination, req.IdentityID, req)
}

func (s *service) recoveryCurrentEpoch(ctx context.Context, tenantID, identityID string) (uint64, error) {
	var epoch uint64
	err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT epoch FROM identity_algorithm_epoch
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid AND identity_id = $1`,
			identityID).Scan(&epoch)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return epoch, err
}

// GetRecoverySuccessor reads one indexed immutable event and confirms that the
// separate signer still holds the same key after restart or storage loss.
func (s *service) GetRecoverySuccessor(ctx context.Context, tenantID, identityID string,
	epoch uint64) (RecoverySuccessorResponse, error) {
	if s.log == nil || s.kem == nil {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusServiceUnavailable,
			"PCAS recovery event log or isolated signer is unavailable")
	}
	if identityID == "" || epoch == 0 {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusBadRequest,
			"identity_id and positive epoch are required")
	}
	eventID := succession.RecoverySuccessorEventID(tenantID, identityID, epoch)
	ev, found, err := s.log.EventByID(ctx, eventID)
	if err != nil {
		return RecoverySuccessorResponse{}, err
	}
	if !found {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusNotFound,
			"recovery successor preparation has not completed")
	}
	if ev.TenantID != tenantID || ev.Type != succession.TypeRecoverySuccessorPrepared || ev.ID != eventID {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery successor event binding is inconsistent")
	}
	decoded, err := succession.Decode(ev)
	if err != nil {
		return RecoverySuccessorResponse{}, err
	}
	prepared, ok := decoded.(succession.RecoverySuccessorPreparedV1)
	if !ok || prepared.TenantID != tenantID || prepared.IdentityID != identityID || prepared.Epoch != epoch {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery successor event does not bind this tenant identity epoch")
	}
	if err := succession.VerifyRecoverySuccessorPrepared(prepared); err != nil {
		return RecoverySuccessorResponse{}, api.ErrWithStatus(http.StatusConflict, err)
	}
	remote, err := s.kem.SignerForHandle(ctx, prepared.Handle)
	if status.Code(err) == codes.NotFound {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusConflict,
			"prepared recovery successor is absent from isolated signer custody")
	}
	if status.Code(err) == codes.Unavailable {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusServiceUnavailable,
			"isolated recovery signer is unavailable")
	}
	if err != nil {
		return RecoverySuccessorResponse{}, err
	}
	if string(remote.Algorithm()) != prepared.Algorithm ||
		!bytes.Equal(remote.Public().DER, prepared.PublicKeyDER) {
		return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusConflict,
			"isolated signer key differs from prepared recovery receipt")
	}
	if len(prepared.AttestationSignature) == 0 {
		// A receipt recorded before the signer attested its receipts. The
		// signer reads the same key back and attests it now; the recorded
		// event is unchanged.
		encoded, err := s.kem.PrepareRecoverySuccessor(ctx, signing.RecoveryPrepareRequest{
			TenantID: tenantID, IdentityID: identityID, Epoch: epoch,
			Algorithm: crypto.Algorithm(prepared.Algorithm), DeploymentScope: prepared.DeploymentScope,
			RequestID:   prepared.RequestID,
			EpochHandle: prepared.Handle == succession.TenantKeyHandle(tenantID, identityID, epoch),
		})
		if err != nil {
			return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusServiceUnavailable,
				"isolated recovery signer could not attest the prepared successor")
		}
		var attested succession.RecoverySuccessorPreparedV1
		if err := json.Unmarshal(encoded, &attested); err != nil || attested.Handle != prepared.Handle ||
			!bytes.Equal(attested.PublicKeyDER, prepared.PublicKeyDER) || attested.Algorithm != prepared.Algorithm {
			return RecoverySuccessorResponse{}, api.ErrStatus(http.StatusConflict,
				"isolated signer key differs from prepared recovery receipt")
		}
		prepared.AttestationAlgorithm, prepared.AttestationPublicKeyDER, prepared.AttestationSignature =
			attested.AttestationAlgorithm, attested.AttestationPublicKeyDER, attested.AttestationSignature
	}
	return RecoverySuccessorResponse{
		TenantID: prepared.TenantID, IdentityID: prepared.IdentityID, DeploymentScope: prepared.DeploymentScope,
		Epoch: prepared.Epoch, Algorithm: prepared.Algorithm, Handle: prepared.Handle,
		PublicKeyDER: prepared.PublicKeyDER, RequestID: prepared.RequestID,
		SignerSignature: prepared.SignerSignature, EventID: eventID,
		AttestationAlgorithm: prepared.AttestationAlgorithm, AttestationPublicKeyDER: prepared.AttestationPublicKeyDER,
		AttestationSignature: prepared.AttestationSignature,
	}, nil
}

func (s *service) RequestRecovery(ctx context.Context, tenantID string, req RecoveryRequest) (AsyncRequestResponse, error) {
	if s.repo == nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS recovery policy store unavailable")
	}
	// The signed approval names one successor key. A caller-selected signer
	// handle would let a tenant ask the isolated signer to use another identity's
	// key, so derive the only accepted handle from authenticated tenancy here.
	if !succession.IsRecoverySuccessorHandle(req.SuccessorHandle, tenantID, req.IdentityID, req.Epoch) {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery successor handle must name this tenant, identity and epoch")
	}
	policy, found, err := s.repo.GetRecoveryPolicy(ctx, tenantID, req.IdentityID)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if !found {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict, "recovery policy is not configured for this identity")
	}
	if err := validateRecoveryRequestPolicy(tenantID, req, policy); err != nil {
		return AsyncRequestResponse{}, err
	}
	prepared, err := s.GetRecoverySuccessor(ctx, tenantID, req.IdentityID, req.Epoch)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if prepared.Handle != req.SuccessorHandle || prepared.Algorithm != req.TargetAlgorithm ||
		prepared.DeploymentScope != req.DeploymentScope {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery request differs from prepared signer key or deployment scope")
	}
	if err := s.validateRecoveryPredecessor(ctx, tenantID, req); err != nil {
		return AsyncRequestResponse{}, err
	}
	if s.kem == nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable,
			"isolated recovery signer is unavailable")
	}
	successor, err := s.kem.SignerForHandle(ctx, req.SuccessorHandle)
	if status.Code(err) == codes.NotFound {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery successor key is not prepared in isolated signer custody")
	}
	if status.Code(err) == codes.Unavailable {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable,
			"isolated recovery signer is unavailable")
	}
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	var auth pcasrecovery.RecoveryAuthorization
	if err := json.Unmarshal(req.Authorization, &auth); err != nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest, "recovery authorization must be valid JSON")
	}
	if string(successor.Algorithm()) != req.TargetAlgorithm ||
		!bytes.Equal(successor.Public().DER, auth.Statement.SuccessorPub) {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"recovery approvals do not name the prepared successor key")
	}
	return s.enqueue(ctx, tenantID, topicOr(s.recoveryTopic, RecoveryRequestDestination), req.IdentityID, req)
}

func (s *service) validateRecoveryPredecessor(ctx context.Context, tenantID string, req RecoveryRequest) error {
	anchor, found, err := s.repo.GetGenesis(ctx, tenantID, req.IdentityID)
	if err != nil {
		return err
	}
	if !found || anchor.Genesis.DeploymentScope != req.DeploymentScope {
		return api.ErrStatus(http.StatusConflict, "recovery request differs from tenant genesis or deployment scope")
	}
	current, err := s.recoveryCurrentEpoch(ctx, tenantID, req.IdentityID)
	if err != nil {
		return err
	}
	if req.PredecessorEpoch != current || req.Epoch != current+1 {
		return api.ErrStatus(http.StatusConflict,
			"recovery predecessor and successor epochs must follow the current tenant chain")
	}
	predecessorAlg, predecessorPub := string(anchor.Genesis.Algorithm), anchor.Genesis.PublicKey
	if current > 0 {
		rows, err := s.repo.FetchChain(ctx, tenantID, req.IdentityID)
		if err != nil {
			return err
		}
		if len(rows) == 0 || rows[len(rows)-1].Epoch != current {
			return api.ErrStatus(http.StatusConflict, "current recovery predecessor record is unavailable")
		}
		predecessorAlg, predecessorPub = rows[len(rows)-1].SuccessorAlg, rows[len(rows)-1].SuccessorPub
	}
	if req.PredecessorAlgorithm != predecessorAlg || !bytes.Equal(req.PredecessorPublicDER, predecessorPub) {
		return api.ErrStatus(http.StatusConflict, "claimed recovery predecessor differs from current tenant chain")
	}
	return nil
}

func validateRecoveryRequestPolicy(tenantID string, req RecoveryRequest, policy pcasstore.RecoveryPolicy) error {
	var configured []pcasrecovery.Approver
	if err := json.Unmarshal(policy.RosterJSON, &configured); err != nil {
		return fmt.Errorf("pcas recovery: decode configured roster: %w", err)
	}
	var auth pcasrecovery.RecoveryAuthorization
	if err := json.Unmarshal(req.Authorization, &auth); err != nil {
		return api.ErrStatus(http.StatusBadRequest, "recovery authorization must be valid JSON")
	}
	expected := pcasrecovery.Expected{IdentityID: req.IdentityID, TenantID: tenantID,
		Epoch: req.Epoch, SuccessorAlg: req.TargetAlgorithm, SuccessorPub: auth.Statement.SuccessorPub}
	err := pcasrecovery.VerifyConfiguredPolicy(pcasrecovery.Policy{
		TrustRootDER: policy.TrustRootDER, Threshold: policy.Threshold, Roster: configured,
	}, req.TrustRootDER, auth, expected, req.DeploymentScope)
	switch {
	case errors.Is(err, pcasrecovery.ErrPolicyRootMismatch):
		return api.ErrStatus(http.StatusConflict, "recovery request trust root does not match the configured policy")
	case errors.Is(err, pcasrecovery.ErrPolicyQuorumMismatch):
		return api.ErrStatus(http.StatusConflict, "recovery authorization does not match the configured quorum")
	case errors.Is(err, pcasrecovery.ErrPolicyRosterMismatch):
		return api.ErrStatus(http.StatusConflict, "recovery authorization does not match the configured roster")
	case errors.Is(err, pcasrecovery.ErrStatementMismatch):
		return api.ErrStatus(http.StatusBadRequest, "recovery authorization statement does not match the request")
	case err != nil:
		return api.ErrStatus(http.StatusBadRequest, "recovery authorization signatures are invalid for the configured policy")
	}
	return nil
}

func (s *service) RequestFederationImport(ctx context.Context, tenantID string, req FederationImportRequest) (AsyncRequestResponse, error) {
	if s.store == nil || s.outbox == nil || s.repo == nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS federation outbox is unavailable")
	}
	// Validate the foreign trust root BEFORE persisting it. The HTTP handler
	// checks that the field is non-empty; nothing checked that the bytes are a
	// certificate. This value is a TRUST ANCHOR — a bridge row records what a
	// foreign deployment's succession chain will later be verified against — so
	// persisting arbitrary bytes under that name means the failure surfaces in a
	// worker, long after the request that caused it, against a row that already
	// looks authoritative. Checked here rather than in the handler so no caller
	// path can reach the persist without it.
	if err := validateForeignTrustRoot(req.ForeignTrustRootDER); err != nil {
		return AsyncRequestResponse{}, err
	}
	localGenesis, found, err := s.repo.GetGenesis(ctx, tenantID, req.LocalDeploymentID)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if !found || localGenesis.Genesis.TenantID != tenantID ||
		localGenesis.Genesis.IdentityID != req.LocalDeploymentID {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict, "local federation authority has no tenant-bound PCAS genesis")
	}
	if err := succession.VerifyGenesis(localGenesis.TrustRootPublicDER, localGenesis.Genesis); err != nil {
		return AsyncRequestResponse{}, fmt.Errorf("pcas federation: local authority genesis is invalid: %w", err)
	}
	expectedHandle := succession.TenantKeyHandle(tenantID, req.LocalDeploymentID, 0)
	if req.LocalAuthorityHandle == "" {
		req.LocalAuthorityHandle = expectedHandle
	}
	if req.LocalAuthorityHandle != expectedHandle {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict, "local_authority_handle does not name this tenant's registered federation authority")
	}
	// A queued command has not verified the foreign chain. Only the worker may
	// publish a bridge after it has produced a signed import proof.
	return s.enqueue(ctx, tenantID, topicOr(s.federationTopic, FederationImportDestination), req.ForeignDeploymentID, req)
}

// validateForeignTrustRoot rejects bytes that cannot serve as a federation trust
// anchor.
//
// Despite the "DER" in its name this is a PKIX SubjectPublicKeyInfo, not a
// certificate — VerifyGenesis hands it straight to crypto.VerifyMessage. Checking
// it here means an unusable anchor is refused at the request that supplies it,
// rather than surfacing much later in a worker as a verification failure against
// a stored bridge row that already looks authoritative.
func validateForeignTrustRoot(der []byte) error {
	if len(der) == 0 {
		return api.ErrStatus(http.StatusBadRequest, "succession: federation import requires a foreign trust root")
	}
	if err := crypto.ValidatePublicKeyDER(der); err != nil {
		// 400, not 500: the caller supplied these bytes, so this is a bad request,
		// not a server fault.
		return api.ErrWithStatus(http.StatusBadRequest,
			fmt.Errorf("succession: foreign trust root is not a usable public key: %w", err))
	}
	return nil
}

func (s *service) RequestKEMRewrap(ctx context.Context, tenantID string, req KEMRewrapRequest) (AsyncRequestResponse, error) {
	if strings.TrimSpace(req.IdentityID) != req.IdentityID || req.IdentityID == "" ||
		req.PredecessorEpoch >= math.MaxInt64 {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest, "PCAS KEM identity or predecessor epoch is invalid")
	}
	if len(req.Stages) == 0 {
		req.Stages = []string{"default"}
	}
	if err := succession.ValidateKEMRewrapStages(req.Stages); err != nil {
		return AsyncRequestResponse{}, api.ErrWithStatus(http.StatusBadRequest, err)
	}
	pred := succession.TenantKeyHandle(tenantID, req.IdentityID, req.PredecessorEpoch)
	sign := succession.TenantKeyHandle(tenantID, req.IdentityID, req.PredecessorEpoch+1)
	kem := succession.TenantKEMKeyHandle(tenantID, req.IdentityID, req.PredecessorEpoch+1)
	if (req.PredecessorHandle != "" && req.PredecessorHandle != pred) ||
		(req.SuccessorSignHandle != "" && req.SuccessorSignHandle != sign) ||
		(req.SuccessorKEMHandle != "" && req.SuccessorKEMHandle != kem) {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"PCAS KEM signer handles must match this tenant, identity and epoch")
	}
	req.PredecessorHandle, req.SuccessorSignHandle, req.SuccessorKEMHandle = pred, sign, kem
	if s.repo == nil || s.log == nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS KEM event log or projection store is unavailable")
	}
	if len(req.Authorization) > 64<<10 || len(req.Authorization) != 0 && !jsonObject(req.Authorization) {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusBadRequest, "authorization must be a signed token object of at most 64 KiB")
	}
	// A paired mint moves the identity one epoch, so it is accepted only for an
	// identity with a verified genesis and only from the identity's current
	// epoch (N0012). One epoch behind is a retry of a rewrap already recorded;
	// the signer holds the floor either way.
	anchor, found, err := s.repo.GetGenesis(ctx, tenantID, req.IdentityID)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if !found || anchor.Genesis.TenantID != tenantID || anchor.Genesis.IdentityID != req.IdentityID {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			"PCAS identity has no registered genesis; register it at POST /api/v1/pcas/genesis and wait for delivery before a KEM rewrap")
	}
	if err := succession.VerifyGenesis(anchor.TrustRootPublicDER, anchor.Genesis); err != nil {
		return AsyncRequestResponse{}, fmt.Errorf("pcas api: stored genesis verification failed: %w", err)
	}
	head, _, err := s.repo.GetHighWater(ctx, tenantID, req.IdentityID)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if req.PredecessorEpoch != head && req.PredecessorEpoch+1 != head {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict,
			fmt.Sprintf("predecessor_epoch %d is not this identity's current epoch %d", req.PredecessorEpoch, head))
	}
	// The request moves exactly the envelopes registered so far: snapshot the
	// predecessor epoch's inventory into the request before it is digested.
	inventory, err := s.repo.KEMDataKeyInventorySequence(ctx, tenantID, req.IdentityID, req.PredecessorEpoch)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	// C0543: the snapshot is a position in the event stream every tenant shares,
	// and the tenant reads the request event and its digest. From schema version
	// 2 the request names the position by the tenant's keyed reference (in the
	// outbox payload, the digest input and the event alike); the worker resolves
	// it before it bounds a re-wrap. An empty inventory has no position to name:
	// the field is omitted and the request stays a version 1 event, identical to
	// what every earlier release wrote.
	requestVersion := succession.KEMRewrapRequestedSchemaV1
	req.InventorySequence = 0
	if inventory != 0 {
		ref := projections.EventSequenceRef(tenantID, inventory)
		if ref == 0 {
			return AsyncRequestResponse{}, fmt.Errorf("pcas api: KEM inventory snapshot cannot be referenced")
		}
		req.InventorySequence, requestVersion = ref, succession.KEMRewrapRequestedSchemaV2
	}
	requestID := ""
	if req.OperationID != "" {
		requestID = succession.KEMRewrapOperationRequestID(tenantID, req.OperationID)
	}
	resp, err := s.enqueueWithRequestID(ctx, tenantID, topicOr(s.kemTopic, KEMRewrapDestination), req.IdentityID, req, requestID)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	requestJSON, err := json.Marshal(req)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	var requested succession.Payload = succession.KEMRewrapRequestedV1{
		TenantID: tenantID, IdentityID: req.IdentityID, PredecessorEpoch: req.PredecessorEpoch,
		RequestID: resp.RequestID, RequestDigest: succession.KEMRewrapRequestDigest(requestVersion, requestJSON), Stages: req.Stages,
		EmptyInventoryAttested: req.EmptyInventoryAttested,
	}
	if requestVersion == succession.KEMRewrapRequestedSchemaV2 {
		requested = succession.KEMRewrapRequestedV2{
			TenantID: tenantID, IdentityID: req.IdentityID, PredecessorEpoch: req.PredecessorEpoch,
			RequestID: resp.RequestID, RequestDigest: succession.KEMRewrapRequestDigest(requestVersion, requestJSON), Stages: req.Stages,
			InventoryRef: req.InventorySequence, EmptyInventoryAttested: req.EmptyInventoryAttested,
		}
	}
	encoded, err := succession.Encode(requested)
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	encoded.ID = succession.KEMRewrapRequestEventID(tenantID, resp.RequestID)
	var recorded events.Event
	if prior, found, err := s.log.EventByID(ctx, encoded.ID); err != nil {
		return AsyncRequestResponse{}, err
	} else if found {
		recorded = prior
	} else {
		recorded, err = s.log.Append(ctx, encoded)
		if err != nil {
			return AsyncRequestResponse{}, err
		}
	}
	if recorded.TenantID != tenantID || recorded.Type != encoded.Type ||
		recorded.SchemaVersion != encoded.SchemaVersion || !bytes.Equal(recorded.Data, encoded.Data) {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusConflict, "PCAS KEM request ID belongs to another immutable event")
	}
	if err := s.repo.ApplyKEMRewrapRequestedEvent(ctx, recorded); err != nil {
		return AsyncRequestResponse{}, err
	}
	return resp, nil
}

func (s *service) RegisterIssuerAuthority(ctx context.Context, tenantID string, req IssuerAuthorityRequest) (IssuerAuthorityResponse, error) {
	if s.store == nil || s.repo == nil || s.kem == nil || s.log == nil {
		return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS issuer store, event log or isolated signer is unavailable")
	}
	if strings.TrimSpace(req.CAKeyHandle) == "" {
		return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusBadRequest, "ca_key_handle is required")
	}
	if err := s.verifyIssuerEpoch(ctx, tenantID, req.IdentityID, req.CurrentEpoch); err != nil {
		return IssuerAuthorityResponse{}, err
	}
	if err := s.requireManagedIssuerCA(ctx, tenantID, req.CAKeyHandle, req.CACertDER); err != nil {
		return IssuerAuthorityResponse{}, err
	}
	ca, err := s.caSigner(ctx, req.CAKeyHandle)
	if status.Code(err) == codes.NotFound {
		return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusConflict, "managed CA key is absent from isolated signer custody")
	}
	if status.Code(err) == codes.Unavailable {
		return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "isolated CA signer is unavailable")
	}
	if err != nil {
		return IssuerAuthorityResponse{}, err
	}
	if ca.RequiresAuthorization() && s.leafIssuer == nil {
		return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusConflict,
			"dual-control managed CA requires a separate approval path; select a CA authorized for direct PCAS leaf issuance")
	}
	if s.leafIssuer == nil {
		return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusServiceUnavailable,
			"managed CA issuance path is unavailable; PCAS issuer registration cannot promise leaf issuance")
	}
	if err := crypto.VerifyCertificateSigner(req.CACertDER, ca.Public()); err != nil {
		return IssuerAuthorityResponse{}, api.ErrWithStatus(http.StatusConflict, fmt.Errorf("issuer certificate and signer custody mismatch: %w", err))
	}
	encoded, err := succession.Encode(succession.IssuerAuthorityRegisteredV1{
		TenantID: tenantID, IssuerID: req.IssuerID, IdentityID: req.IdentityID,
		CurrentEpoch: req.CurrentEpoch, CAKeyHandle: req.CAKeyHandle, CACertDER: req.CACertDER,
	})
	if err != nil {
		return IssuerAuthorityResponse{}, err
	}
	if req.OperationID != "" {
		encoded.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("pcas.issuer.authority.v1\x00"+tenantID+"\x00"+req.OperationID)).String()
		if prior, found, err := s.log.EventByID(ctx, encoded.ID); err != nil {
			return IssuerAuthorityResponse{}, err
		} else if found {
			if prior.TenantID != tenantID || prior.Type != encoded.Type ||
				prior.SchemaVersion != encoded.SchemaVersion || !bytes.Equal(prior.Data, encoded.Data) {
				return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusConflict, "idempotency key belongs to another issuer authority command")
			}
			if err := s.repo.ApplyIssuerAuthorityEvent(ctx, prior); err != nil {
				return IssuerAuthorityResponse{}, err
			}
			return IssuerAuthorityResponse{IssuerID: req.IssuerID, IdentityID: req.IdentityID,
				CurrentEpoch: req.CurrentEpoch, CAKeyHandle: req.CAKeyHandle,
				Status: "registered", UpdatedAt: prior.Time}, nil
		}
	}
	recorded, err := s.log.Append(ctx, encoded)
	if err != nil {
		return IssuerAuthorityResponse{}, err
	}
	if recorded.TenantID != tenantID || recorded.Type != encoded.Type ||
		recorded.SchemaVersion != encoded.SchemaVersion || !bytes.Equal(recorded.Data, encoded.Data) {
		return IssuerAuthorityResponse{}, api.ErrStatus(http.StatusConflict, "idempotency key belongs to another issuer authority event")
	}
	if err := s.repo.ApplyIssuerAuthorityEvent(ctx, recorded); err != nil {
		return IssuerAuthorityResponse{}, err
	}
	return IssuerAuthorityResponse{
		IssuerID: req.IssuerID, IdentityID: req.IdentityID, CurrentEpoch: req.CurrentEpoch,
		CAKeyHandle: req.CAKeyHandle, Status: "registered", UpdatedAt: recorded.Time,
	}, nil
}

func (s *service) verifyIssuerEpoch(ctx context.Context, tenantID, identityID string, epoch uint64) error {
	genesis, found, err := s.repo.GetGenesis(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	if !found || genesis.Genesis.TenantID != tenantID || genesis.Genesis.IdentityID != identityID {
		return api.ErrStatus(http.StatusConflict, "PCAS issuer identity has no tenant-bound genesis")
	}
	if err := succession.VerifyGenesis(genesis.TrustRootPublicDER, genesis.Genesis); err != nil {
		return fmt.Errorf("pcas issuer: stored genesis is invalid: %w", err)
	}
	observedEpoch, hasEpoch, err := s.repo.GetHighWater(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	if (hasEpoch && observedEpoch != epoch) || (!hasEpoch && epoch != 0) {
		return api.ErrStatus(http.StatusConflict, "issuer epoch does not match this identity's recorded PCAS epoch")
	}
	return nil
}

func (s *service) requireManagedIssuerCA(ctx context.Context, tenantID, handle string, certDER []byte) error {
	managedCA, err := s.store.GetCAAuthorityBySignerHandle(ctx, tenantID, handle)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.ErrStatus(http.StatusConflict, "CA key handle is not a managed authority in this tenant")
	}
	if err != nil {
		return err
	}
	if managedCA.Status != "active" {
		return api.ErrStatus(http.StatusConflict, "CA authority is not active for issuer use")
	}
	// Managed authorities may retain a leaf-first public PEM chain. Parse the
	// whole bounded public-only envelope and require its first certificate to
	// match the exact requested CA DER; never select a later block as authority.
	if _, err := certinfo.ParsePublicPEMChain([]byte(managedCA.CertificatePEM), certDER); err != nil {
		return api.ErrStatus(http.StatusConflict, "issuer certificate does not match this tenant's managed CA public chain")
	}
	return nil
}

func (s *service) IssueIssuerLeaf(ctx context.Context, tenantID string, req IssueLeafRequest) (IssueLeafResponse, error) {
	authority, err := s.issuerAuthority(ctx, tenantID, req.IssuerID)
	if err != nil {
		return IssueLeafResponse{}, err
	}
	ttl := leafTTL(req.TTLSeconds)
	rotation := req.RotationVersion
	if rotation == 0 {
		rotation = 1
	}
	if s.leafIssuer == nil {
		return IssueLeafResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "managed CA issuance path is unavailable")
	}
	ext, err := pcasissuer.AuthorityEpochExtension(authority.IssuerID, authority.CurrentEpoch, rotation)
	if err != nil {
		return IssueLeafResponse{}, err
	}
	certDER, err := s.leafIssuer.IssuePCASLeaf(ctx, tenantID, authority.CAKeyHandle,
		authority.CACertDER, req.CSRDER, ttl, ext)
	if err != nil {
		return IssueLeafResponse{}, err
	}
	return IssueLeafResponse{
		IssuerID: authority.IssuerID, IdentityID: authority.IdentityID, Epoch: authority.CurrentEpoch,
		RotationVersion: rotation, CertDER: certDER, IssuedAt: time.Now().UTC(),
	}, nil
}

func (s *service) IssueStapledLeaf(ctx context.Context, tenantID string, req IssueStapledLeafRequest) (IssueLeafResponse, error) {
	authority, err := s.issuerAuthority(ctx, tenantID, req.IssuerID)
	if err != nil {
		return IssueLeafResponse{}, err
	}
	identityID := req.CheckpointIdentityID
	if identityID == "" {
		identityID = authority.IdentityID
	}
	cp, found, err := s.LatestCheckpoint(ctx, tenantID, identityID)
	if err != nil {
		return IssueLeafResponse{}, err
	}
	if !found {
		return IssueLeafResponse{}, ErrCheckpointNotFound
	}
	var signed succession.SignedEpochCheckpoint
	if len(cp.CheckpointJSON) > 0 {
		if err := json.Unmarshal(cp.CheckpointJSON, &signed); err != nil {
			return IssueLeafResponse{}, err
		}
	} else {
		signed = succession.SignedEpochCheckpoint{
			IdentityID: cp.IdentityID, TenantID: tenantID, Epoch: cp.Epoch, LogTreeSize: cp.LogTreeSize,
			LogRootHash: cp.LogRoot, Signature: cp.Signature,
		}
	}
	attachment := pcasstaple.Attachment{Checkpoint: &signed}
	if s.leafIssuer == nil {
		return IssueLeafResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "managed CA issuance path is unavailable")
	}
	ext, err := pcasstaple.AttachmentCertExtension(attachment)
	if err != nil {
		return IssueLeafResponse{}, err
	}
	certDER, err := s.leafIssuer.IssuePCASLeaf(ctx, tenantID, authority.CAKeyHandle,
		authority.CACertDER, req.CSRDER, leafTTL(req.TTLSeconds), ext)
	if err != nil {
		return IssueLeafResponse{}, err
	}
	return IssueLeafResponse{
		IssuerID: authority.IssuerID, IdentityID: authority.IdentityID, Epoch: authority.CurrentEpoch,
		CertDER: certDER, IssuedAt: time.Now().UTC(),
	}, nil
}

func (s *service) RewrapStatus(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64) (RewrapStatusResponse, error) {
	resp := RewrapStatusResponse{IdentityID: identityID, PredecessorEpoch: predecessorEpoch, Jobs: []RewrapJobState{}, CheckedAt: time.Now().UTC()}
	if s.repo == nil {
		return resp, nil
	}
	jobs, err := s.repo.ListRewrapJobs(ctx, tenantID, identityID, predecessorEpoch)
	if err != nil {
		return RewrapStatusResponse{}, err
	}
	for _, job := range jobs {
		resp.Jobs = append(resp.Jobs, RewrapJobState{
			JobID: job.JobID, Stage: job.Stage, TotalStages: job.TotalStages,
			CompletedStages: job.CompletedStages, Status: job.Status, UpdatedAt: job.UpdatedAt,
			DataKeys: job.DataKeys, DataKeysRewrapped: job.DataKeysRewrapped, DataReceiptSequence: tenantview.Mask(tenantID, tenantview.StreamPosition, job.DataReceiptSequence),
		})
	}
	if predecessorEpoch != 0 {
		resp.Complete, err = s.repo.RewrapComplete(ctx, tenantID, identityID, predecessorEpoch)
		if err != nil {
			return RewrapStatusResponse{}, err
		}
	} else {
		resp.Complete = len(resp.Jobs) > 0
		for _, job := range resp.Jobs {
			resp.Complete = resp.Complete && job.Status == "complete"
		}
	}
	return resp, nil
}

func (s *service) ConfigureRetirementPolicy(ctx context.Context, tenantID string, req RetirementPolicyRequest) (RetirementPolicyResponse, error) {
	if err := validateRetirementPolicyRequest(req); err != nil {
		return RetirementPolicyResponse{}, err
	}
	// Operator-registered PCAS keys live under a tenant-bound signer handle.
	// Never let a caller redirect a valid RP quorum to another key, and never
	// leave an empty handle for the worker to interpret as a legacy key.
	boundHandle := succession.TenantKeyHandle(tenantID, req.IdentityID, req.PredecessorEpoch)
	if req.PredecessorHandle != "" && req.PredecessorHandle != boundHandle {
		return RetirementPolicyResponse{}, fmt.Errorf("%w: predecessor_handle does not match the tenant-bound identity epoch", errInvalidRetirementPolicy)
	}
	req.PredecessorHandle = boundHandle
	updated := time.Now().UTC()
	if s.repo != nil {
		if err := s.repo.UpsertRetirementPolicy(ctx, tenantID, pcasstore.RetirementPolicy{
			IdentityID: req.IdentityID, PredecessorEpoch: req.PredecessorEpoch, Threshold: req.Threshold,
			RosterJSON: req.Roster, ValidityWindowSeconds: req.ValidityWindowSeconds,
			PredecessorHandle: req.PredecessorHandle, Status: "active",
		}); err != nil {
			return RetirementPolicyResponse{}, err
		}
	}
	complete := false
	if s.repo != nil {
		var err error
		complete, err = s.repo.RewrapComplete(ctx, tenantID, req.IdentityID, req.PredecessorEpoch)
		if err != nil {
			return RetirementPolicyResponse{}, err
		}
	}
	return RetirementPolicyResponse{
		IdentityID: req.IdentityID, PredecessorEpoch: req.PredecessorEpoch, Threshold: req.Threshold,
		Roster: req.Roster, ValidityWindowSeconds: req.ValidityWindowSeconds,
		PredecessorHandle: req.PredecessorHandle, Status: "active", UpdatedAt: updated, RewrapComplete: complete,
	}, nil
}

var errInvalidRetirementPolicy = errors.New("pcas retirement: invalid policy")

func validateRetirementPolicyRequest(req RetirementPolicyRequest) error {
	if strings.TrimSpace(req.IdentityID) == "" || req.Threshold <= 0 {
		return fmt.Errorf("%w: identity_id and positive threshold are required", errInvalidRetirementPolicy)
	}
	// The worker converts seconds to time.Duration. Reject overflow before a policy
	// can be saved as active, or every later evaluation would fail permanently.
	if req.ValidityWindowSeconds > uint64(math.MaxInt64/int64(time.Second)) {
		return fmt.Errorf("%w: validity window exceeds the representable duration", errInvalidRetirementPolicy)
	}
	var roster []struct {
		RelyingParty string `json:"relying_party"`
		PublicDER    []byte `json:"public_der"`
	}
	if err := json.Unmarshal(req.Roster, &roster); err != nil || len(roster) == 0 {
		return fmt.Errorf("%w: roster must be a nonempty array of relying-party public keys", errInvalidRetirementPolicy)
	}
	seen := make(map[string]struct{}, len(roster))
	for _, member := range roster {
		if member.RelyingParty == "" || strings.TrimSpace(member.RelyingParty) != member.RelyingParty {
			return fmt.Errorf("%w: each relying party needs a nonblank, trimmed name", errInvalidRetirementPolicy)
		}
		if _, duplicate := seen[member.RelyingParty]; duplicate {
			return fmt.Errorf("%w: duplicate relying party %q", errInvalidRetirementPolicy, member.RelyingParty)
		}
		seen[member.RelyingParty] = struct{}{}
		if err := crypto.ValidatePublicKeyDER(member.PublicDER); err != nil {
			return fmt.Errorf("%w: relying party %q has an unusable public key: %v", errInvalidRetirementPolicy, member.RelyingParty, err)
		}
	}
	if req.Threshold > len(seen) {
		return fmt.Errorf("%w: threshold %d exceeds the %d distinct relying parties", errInvalidRetirementPolicy, req.Threshold, len(seen))
	}
	return nil
}

func (s *service) RetirementStatus(ctx context.Context, tenantID, identityID string, predecessorEpoch uint64) (RetirementPolicyResponse, bool, error) {
	if s.repo == nil {
		return RetirementPolicyResponse{}, false, nil
	}
	policy, found, err := s.repo.GetRetirementPolicy(ctx, tenantID, identityID, predecessorEpoch)
	if err != nil || !found {
		return RetirementPolicyResponse{}, found, err
	}
	complete, err := s.repo.RewrapComplete(ctx, tenantID, identityID, predecessorEpoch)
	if err != nil {
		return RetirementPolicyResponse{}, false, err
	}
	return retirementPolicyResponse(policy, complete), true, nil
}

func (s *service) LatestCheckpoint(ctx context.Context, tenantID, identityID string) (CheckpointResponse, bool, error) {
	if s.repo == nil {
		return CheckpointResponse{}, false, nil
	}
	cp, found, err := s.repo.LatestCheckpoint(ctx, tenantID, identityID)
	if err != nil || !found {
		return CheckpointResponse{}, found, err
	}
	resp, err := checkpointResponse(cp)
	return resp, err == nil, err
}

func checkpointResponse(cp pcasstore.EpochCheckpoint) (CheckpointResponse, error) {
	var signed succession.SignedEpochCheckpoint
	if err := json.Unmarshal(cp.CheckpointJSON, &signed); err != nil {
		return CheckpointResponse{}, fmt.Errorf("decode stored PCAS checkpoint: %w", err)
	}
	if signed.IdentityID != cp.IdentityID || signed.Epoch != cp.Epoch ||
		signed.LogTreeSize != cp.LogTreeSize ||
		!bytes.Equal(signed.LogRootHash, cp.LogRoot) ||
		!bytes.Equal(signed.Signature, cp.Signature) {
		return CheckpointResponse{}, errors.New("stored PCAS checkpoint disagrees with its read model")
	}
	return CheckpointResponse{
		IdentityID: cp.IdentityID, Epoch: cp.Epoch, LogTreeSize: cp.LogTreeSize, LogRoot: cp.LogRoot,
		Signature: cp.Signature, SignerPublicDER: signed.SignerPublicDER,
		CheckpointJSON: cp.CheckpointJSON, IssuedAt: cp.IssuedAt,
	}, nil
}

func (s *service) PostureReport(ctx context.Context, tenantID, identityID string) (PostureReportResponse, bool, error) {
	if s.repo == nil {
		return PostureReportResponse{}, false, nil
	}
	rec, found, err := s.repo.LatestRecord(ctx, tenantID, identityID)
	if err != nil || !found {
		return PostureReportResponse{}, found, err
	}
	reporter, err := s.reporterSigner(ctx)
	if err != nil {
		return PostureReportResponse{}, false, err
	}
	digest := crypto.SHA256Sum(rec.Encoded)
	report := succession.BuildPostureReport(succession.IdentityPosture{
		IdentityID:       rec.IdentityID,
		TenantID:         tenantID,
		CurrentEpoch:     rec.Epoch,
		CurrentAlgorithm: rec.SuccessorAlg,
		CurrentPublicDER: rec.SuccessorPub,
		State:            succession.StateActive,
	}, digest)
	signed, err := succession.SignPostureReport(crypto.SignerFromDigestSigner(reporter), report)
	if err != nil {
		return PostureReportResponse{}, false, err
	}
	return PostureReportResponse{
		IdentityID: signed.IdentityID, TenantID: signed.TenantID, Algorithm: string(signed.Algorithm),
		Epoch: signed.Epoch, IntroducingRecordDigest: signed.IntroducingRecordDigest,
		Signature: signed.Signature, ReporterPublicDER: reporter.Public().DER, IssuedAt: time.Now().UTC(),
	}, true, nil
}

func (s *service) ListMisissuance(ctx context.Context, tenantID string) (MisissuanceListResponse, error) {
	resp := MisissuanceListResponse{Findings: []MisissuanceResponse{}}
	if s.repo == nil {
		return resp, nil
	}
	findings, err := s.repo.ListMisissuance(ctx, tenantID)
	if err != nil {
		return MisissuanceListResponse{}, err
	}
	for _, m := range findings {
		resp.Findings = append(resp.Findings, MisissuanceResponse{
			IdentityID: m.IdentityID, Epoch: m.Epoch, RecordADigest: m.RecordADigest, RecordBDigest: m.RecordBDigest,
			SignerA: m.SignerA, SignerB: m.SignerB, ProofJSON: m.ProofJSON, DetectedAt: m.DetectedAt,
		})
	}
	resp.Count = len(resp.Findings)
	return resp, nil
}

// ListFederationBridges serves the imported bridges with trust-root digests
// (AUD-9's missing read path). No repo means no bridges — an empty truthful
// answer, not an error.
func (s *service) ListFederationBridges(ctx context.Context, tenantID string) (FederationBridgeListResponse, error) {
	resp := FederationBridgeListResponse{Bridges: []FederationBridgeResponse{}}
	if s.repo == nil {
		return resp, nil
	}
	bridges, err := s.repo.ListFederationBridges(ctx, tenantID)
	if err != nil {
		return FederationBridgeListResponse{}, err
	}
	for _, b := range bridges {
		digest := ""
		if len(b.ForeignTrustRootDER) > 0 {
			digest = hex.EncodeToString(crypto.SHA256Sum(b.ForeignTrustRootDER))
		}
		resp.Bridges = append(resp.Bridges, FederationBridgeResponse{
			ForeignDeploymentID: b.ForeignDeploymentID,
			IdentityID:          b.IdentityID,
			LocalBaseEpoch:      b.LocalBaseEpoch,
			TrustRootSHA256:     digest,
			UpdatedAt:           b.UpdatedAt,
		})
	}
	resp.Count = len(resp.Bridges)
	return resp, nil
}

func (s *service) enqueue(ctx context.Context, tenantID, destination, target string, req any) (AsyncRequestResponse, error) {
	return s.enqueueWithRequestID(ctx, tenantID, destination, target, req, "")
}

func (s *service) enqueueWithRequestID(ctx context.Context, tenantID, destination, target string, req any, requestID string) (AsyncRequestResponse, error) {
	if s.store == nil || s.outbox == nil {
		return AsyncRequestResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS outbox is unavailable")
	}
	stableRequest := requestID != ""
	if !stableRequest {
		requestID = events.NewID()
	}
	payload, err := json.Marshal(struct {
		RequestID string `json:"request_id"`
		Request   any    `json:"request"`
	}{RequestID: requestID, Request: req})
	if err != nil {
		return AsyncRequestResponse{}, err
	}
	if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: destination, IdempotencyKey: requestID, Payload: payload,
		})
		return err
	}); err != nil {
		return AsyncRequestResponse{}, fmt.Errorf("pcas api: enqueue %s: %w", destination, err)
	}
	queuedAt := time.Now().UTC()
	if stableRequest {
		status, found, err := s.GetRequestStatus(ctx, tenantID, requestID)
		if err != nil {
			return AsyncRequestResponse{}, err
		}
		if !found {
			return AsyncRequestResponse{}, errors.New("pcas api: accepted KEM request has no tenant outbox receipt")
		}
		queuedAt = status.CreatedAt
	}
	return AsyncRequestResponse{RequestID: requestID, Status: "queued", QueuedAt: queuedAt,
		Target: target, StatusURL: "/api/v1/pcas/requests/" + requestID}, nil
}

func (s *service) issuerAuthority(ctx context.Context, tenantID, issuerID string) (pcasstore.IssuerAuthority, error) {
	if s.repo == nil || s.store == nil {
		return pcasstore.IssuerAuthority{}, ErrIssuerNotFound
	}
	authority, found, err := s.repo.GetIssuerAuthority(ctx, tenantID, issuerID)
	if err != nil {
		return pcasstore.IssuerAuthority{}, err
	}
	if !found {
		return pcasstore.IssuerAuthority{}, ErrIssuerNotFound
	}
	if authority.CAKeyHandle == "" || len(authority.CACertDER) == 0 {
		return pcasstore.IssuerAuthority{}, ErrIssuerNotFound
	}
	if err := s.requireManagedIssuerCA(ctx, tenantID, authority.CAKeyHandle, authority.CACertDER); err != nil {
		return pcasstore.IssuerAuthority{}, err
	}
	if err := s.verifyIssuerEpoch(ctx, tenantID, authority.IdentityID, authority.CurrentEpoch); err != nil {
		return pcasstore.IssuerAuthority{}, err
	}
	return authority, nil
}

func (s *service) caSigner(ctx context.Context, handle string) (*signing.RemoteSigner, error) {
	if s.kem == nil {
		return nil, ErrSignerUnavailable
	}
	return s.kem.SignerForHandleWithPurpose(ctx, handle, signing.PurposeCASign)
}

func (s *service) reporterSigner(ctx context.Context) (*signing.RemoteSigner, error) {
	if s.kem == nil {
		return nil, ErrSignerUnavailable
	}
	rs, err := s.kem.SignerForHandleWithPurpose(ctx, defaultReporterHandle, signing.PurposeGeneric)
	if err == nil {
		return rs, nil
	}
	rs, err = s.kem.GenerateKeyHandle(ctx, crypto.ECDSAP256, defaultReporterHandle)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignerUnavailable, err)
	}
	return rs, nil
}

func leafTTL(seconds int64) time.Duration {
	if seconds <= 0 {
		return time.Hour
	}
	return time.Duration(seconds) * time.Second
}

func retirementPolicyResponse(policy pcasstore.RetirementPolicy, rewrapComplete bool) RetirementPolicyResponse {
	return RetirementPolicyResponse{
		IdentityID: policy.IdentityID, PredecessorEpoch: policy.PredecessorEpoch,
		Threshold: policy.Threshold, Roster: policy.RosterJSON,
		ValidityWindowSeconds: policy.ValidityWindowSeconds,
		PredecessorHandle:     policy.PredecessorHandle, Status: policy.Status,
		UpdatedAt: policy.UpdatedAt, RewrapComplete: rewrapComplete,
	}
}

// FetchChain returns identityID's ordered, gapless succession records (opaque
// encoded, PCAS-04), RLS-scoped to tenantID. The response verifies offline with
// PCAS-07.
func (s *service) FetchChain(ctx context.Context, tenantID, identityID string) (ChainResponse, error) {
	resp := ChainResponse{IdentityID: identityID, Records: [][]byte{}}
	if s.repo == nil {
		return resp, nil
	}
	if anchor, found, err := s.repo.GetGenesis(ctx, tenantID, identityID); err != nil {
		return ChainResponse{}, err
	} else if found {
		if anchor.Genesis.TenantID != tenantID || anchor.Genesis.IdentityID != identityID {
			return ChainResponse{}, errors.New("pcas api: genesis scope does not match request")
		}
		if err := succession.VerifyGenesis(anchor.TrustRootPublicDER, anchor.Genesis); err != nil {
			return ChainResponse{}, fmt.Errorf("pcas api: stored genesis verification failed: %w", err)
		}
		resp.Genesis = &anchor.Genesis
		resp.TrustRootPublicDER = anchor.TrustRootPublicDER
	}
	recs, err := s.repo.FetchChain(ctx, tenantID, identityID)
	if err != nil {
		return ChainResponse{}, err
	}
	for _, r := range recs {
		resp.Records = append(resp.Records, r.Encoded)
	}
	resp.Count = len(resp.Records)
	return resp, nil
}

// RecordAck appends the relying party's signed acknowledgment as an nhi.rp.ack
// event on the AN-2 ledger, preserving the signature and identity/epoch binding so
// the PCAS-10 quorum can count it. The ledger stamps the recorded time (the quorum
// validity-window anchor).
func (s *service) RecordAck(ctx context.Context, tenantID string, req AckRequest) (AckResponse, error) {
	const maxSignatureBytes = 16 << 10
	if s.repo == nil || strings.TrimSpace(tenantID) == "" || strings.TrimSpace(req.IdentityID) == "" ||
		strings.TrimSpace(req.RelyingParty) == "" || len(req.Signature) == 0 ||
		len(req.Signature) > maxSignatureBytes || req.Epoch >= math.MaxInt64 {
		return AckResponse{}, errors.New("pcas api: acknowledgment requires a bounded signature and policy identity")
	}
	policy, found, err := s.repo.GetRetirementPolicy(ctx, tenantID, req.IdentityID, req.Epoch)
	if err != nil {
		return AckResponse{}, err
	}
	if !found || policy.Status != "active" {
		return AckResponse{}, errors.New("pcas api: no active retirement policy for acknowledgment")
	}
	roster, err := retirement.DecodeRoster(policy.RosterJSON)
	if err != nil {
		return AckResponse{}, err
	}
	publicKey := roster[req.RelyingParty]
	if len(publicKey) == 0 || crypto.VerifyMessage(publicKey,
		retirement.AckMessage(tenantID, req.IdentityID, req.Epoch, req.RelyingParty), req.Signature) != nil {
		return AckResponse{}, errors.New("pcas api: acknowledgment does not verify under the active roster")
	}
	ev, err := succession.Encode(succession.RPAckV1{
		IdentityID:   req.IdentityID,
		TenantID:     tenantID,
		Epoch:        req.Epoch,
		RelyingParty: req.RelyingParty,
		AckSignature: req.Signature,
	})
	if err != nil {
		return AckResponse{}, err
	}
	// N0269: one acknowledgment per roster member and admission slot. A slot
	// is half the policy's validity window, so a relying party can always
	// refresh an acknowledgment before it ages out, and a policy with no
	// window holds exactly one. Repeats inside a slot return the recorded
	// event instead of growing the ledger.
	slot := int64(0)
	if policy.ValidityWindowSeconds > 0 {
		width := int64(min(policy.ValidityWindowSeconds, uint64(math.MaxInt64)) / 2) // #nosec G115 -- bounded to MaxInt64 by min above (CWE-190)
		slot = time.Now().UTC().Unix() / max(width, 1)
	}
	ev.ID = succession.RPAckEventID(tenantID, req.IdentityID, req.Epoch, req.RelyingParty, publicKey, slot)
	recorded := ev
	if s.log != nil {
		if prior, found, err := s.log.EventByID(ctx, ev.ID); err != nil {
			return AckResponse{}, fmt.Errorf("pcas api: record ack: %w", err)
		} else if found {
			if prior.TenantID != tenantID || prior.Type != ev.Type {
				return AckResponse{}, errors.New("pcas api: acknowledgment slot is held by another record")
			}
			recorded = prior
		} else if recorded, err = s.log.Append(ctx, ev); err != nil {
			return AckResponse{}, fmt.Errorf("pcas api: record ack: %w", err)
		}
	} else {
		recorded.ID = events.NewID()
		recorded.Time = time.Now().UTC()
	}
	return AckResponse{
		AckID:        recorded.ID,
		IdentityID:   req.IdentityID,
		Epoch:        req.Epoch,
		RelyingParty: req.RelyingParty,
		RecordedAt:   recorded.Time,
	}, nil
}

// RegisterKEMDataKey records one envelope for an identity epoch (A16). The
// epoch must have a paired KEM public key, the envelope must be well formed,
// and the epoch's inventory must not yet be fenced by an accepted re-wrap
// request. The registration is an immutable event; identical replay returns
// the same row, different bytes at the same tuple conflict.
// maxKEMDataKeysPerEpoch caps the envelopes one identity epoch may hold (N0277).
var maxKEMDataKeysPerEpoch = 10000

func (s *service) RegisterKEMDataKey(ctx context.Context, tenantID string, req KEMDataKeyRequest) (KEMDataKeyResponse, error) {
	if strings.TrimSpace(req.IdentityID) != req.IdentityID || req.IdentityID == "" || req.Epoch == 0 || req.Epoch >= math.MaxInt64 {
		return KEMDataKeyResponse{}, api.ErrStatus(http.StatusBadRequest, "PCAS KEM identity or epoch is invalid")
	}
	stage := req.Stage
	if stage == "" {
		stage = "default"
	}
	if err := pcasstore.ValidateKEMDataKeyEnvelope(req.TargetRef, stage, req.KEMCiphertext, req.WrappedDEK, req.DEKSHA256); err != nil {
		return KEMDataKeyResponse{}, api.ErrWithStatus(http.StatusBadRequest, err)
	}
	if s.repo == nil || s.log == nil {
		return KEMDataKeyResponse{}, api.ErrStatus(http.StatusServiceUnavailable, "PCAS KEM event log or projection store is unavailable")
	}
	if _, _, _, found, err := s.repo.KEMPublicKey(ctx, tenantID, req.IdentityID, req.Epoch); err != nil {
		return KEMDataKeyResponse{}, err
	} else if !found {
		return KEMDataKeyResponse{}, api.ErrStatus(http.StatusConflict, "no KEM public key is recorded for this identity epoch; request a KEM re-wrap for the previous epoch first")
	}
	encoded, err := succession.Encode(succession.KEMDataKeyRegisteredV1{
		TenantID: tenantID, IdentityID: req.IdentityID, Epoch: req.Epoch, TargetRef: req.TargetRef, Stage: stage,
		KEMCiphertext: req.KEMCiphertext, WrappedDEK: req.WrappedDEK, DEKSHA256: req.DEKSHA256,
	})
	if err != nil {
		return KEMDataKeyResponse{}, err
	}
	encoded.ID = succession.KEMDataKeyEventID(tenantID, req.IdentityID, req.Epoch, req.TargetRef, false)
	var recorded events.Event
	if prior, found, err := s.log.EventByID(ctx, encoded.ID); err != nil {
		return KEMDataKeyResponse{}, err
	} else if found {
		if prior.TenantID != tenantID || prior.Type != encoded.Type || !bytes.Equal(prior.Data, encoded.Data) {
			return KEMDataKeyResponse{}, api.ErrStatus(http.StatusConflict, "a different envelope is already registered for this identity epoch and target_ref")
		}
		recorded = prior
	} else {
		// N0277: bound the per-identity-epoch inventory at admission so the
		// re-wrap stages never have to load an unbounded set.
		if n, err := s.repo.CountKEMDataKeys(ctx, tenantID, req.IdentityID, req.Epoch); err != nil {
			return KEMDataKeyResponse{}, err
		} else if n >= maxKEMDataKeysPerEpoch {
			return KEMDataKeyResponse{}, api.ErrStatus(http.StatusTooManyRequests, "this identity epoch already holds the maximum number of KEM data-key envelopes")
		}
		recorded, err = s.log.Append(ctx, encoded)
		if err != nil {
			return KEMDataKeyResponse{}, err
		}
	}
	if err := s.repo.ApplyKEMDataKeyEvent(ctx, recorded); err != nil {
		return KEMDataKeyResponse{}, api.ErrWithStatus(http.StatusConflict, err)
	}
	row, found, err := s.repo.GetKEMDataKey(ctx, tenantID, req.IdentityID, req.Epoch, req.TargetRef)
	if err != nil {
		return KEMDataKeyResponse{}, err
	}
	if !found {
		return KEMDataKeyResponse{}, errors.New("pcas KEM data key: registered envelope did not project")
	}
	return kemDataKeyResponse(tenantID, row), nil
}

func (s *service) ListKEMDataKeys(ctx context.Context, tenantID, identityID string, epoch uint64, stage, after string, limit int) (KEMDataKeyListResponse, error) {
	resp := KEMDataKeyListResponse{IdentityID: identityID, Epoch: epoch, Items: []KEMDataKeyResponse{}}
	if s.repo == nil {
		return resp, nil
	}
	if limit < 1 || limit > KEMDataKeyPageMax {
		limit = KEMDataKeyPageDefault
	}
	// One extra row tells whether another page follows.
	rows, err := s.repo.ListKEMDataKeysPage(ctx, tenantID, identityID, epoch, strings.TrimSpace(stage), after, limit+1)
	if err != nil {
		return KEMDataKeyListResponse{}, err
	}
	if len(rows) > limit {
		rows = rows[:limit]
		resp.NextAfter = rows[limit-1].TargetRef
	}
	for _, row := range rows {
		resp.Items = append(resp.Items, kemDataKeyResponse(tenantID, row))
	}
	return resp, nil
}

func (s *service) KEMPublicKey(ctx context.Context, tenantID, identityID string, epoch uint64) (KEMPublicKeyResponse, bool, error) {
	if s.repo == nil {
		return KEMPublicKeyResponse{}, false, nil
	}
	alg, pub, record, found, err := s.repo.KEMPublicKey(ctx, tenantID, identityID, epoch)
	if err != nil || !found {
		return KEMPublicKeyResponse{}, false, err
	}
	return KEMPublicKeyResponse{
		IdentityID: identityID, Epoch: epoch, KEMAlgorithm: alg, PublicKeyDER: pub, PairedRecord: record,
		AADTemplate: string(succession.KEMDataKeyAAD(identityID, epoch, "<target_ref>")),
	}, true, nil
}

func kemDataKeyResponse(tenantID string, row pcasstore.KEMDataKey) KEMDataKeyResponse {
	return KEMDataKeyResponse{
		IdentityID: row.IdentityID, Epoch: row.Epoch, TargetRef: row.TargetRef, Stage: row.Stage,
		KEMCiphertext: row.KEMCiphertext, WrappedDEK: row.WrappedDEK, DEKSHA256: row.DEKSHA256, CiphertextSHA256: row.CiphertextSHA256,
		RewrappedFromEpoch: row.RewrappedFromEpoch, RewrapRequestID: row.RewrapRequestID, ReadbackVerified: row.ReadbackVerified,
		SourceSequence: tenantview.Mask(tenantID, tenantview.StreamPosition, row.SourceSequence), CreatedAt: row.CreatedAt,
	}
}
