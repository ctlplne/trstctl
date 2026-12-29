// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agentid/delegation"
	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	corestore "trstctl.com/trstctl/internal/store"
)

// Outbox destinations for the AGID user journeys. These are plain destination strings
// on the feature-neutral AN-6 outbox — the orchestrator drains them and drives the
// mechanisms. They are duplicated as constants in internal/agentid/orchestrator (the
// consumer) with the SAME string value, exactly as PCAS duplicates
// SuccessionRequestDestination / RequestDestination, so the API package need not import
// the orchestrator (which imports the reach engine + broker + cascade) into the request
// path.
const (
	// IssuanceRequestDestination carries a staged chain-bound issuance request. The
	// orchestrator's issuance worker drains it, computes the reachability verdict
	// (reach.NewEngine), and drives broker.IssueChainBound.
	IssuanceRequestDestination = "agentid.issue-chain-bound"
	// RevocationDirectiveDestination carries a staged revocation directive. The
	// orchestrator's cascade drains it and drives revoke.NewCascade.
	RevocationDirectiveDestination = "agentid.revoke-directive"
)

// RootAnchorProvisioner reaches the isolated signer's public trust floor over
// its authenticated transport. Local filesystem state in the control-plane
// process is not evidence of what a separately mounted signer can read.
type RootAnchorProvisioner interface {
	ProvisionAgentRootAnchor(context.Context, string, string, []byte, string) error
	ReadAgentRootAnchor(context.Context, string, string) ([]byte, string, error)
}

var ErrRootAnchorSignerUnavailable = errors.New("agentid api: signer root-anchor floor is unavailable")
var ErrRootAnchorSignerReadback = errors.New("agentid api: signer root-anchor readback differs from registered authority")
var ErrInvalidRootAnchorRequest = errors.New("agentid api: invalid root-anchor request")
var ErrRootAnchorLogUnavailable = errors.New("agentid api: root-anchor event log is unavailable")
var ErrInvalidIssuanceChain = errors.New("agentid api: invalid delegation chain encoding")
var ErrChainTenantMismatch = errors.New("agentid api: delegation chain tenant differs from request tenant")

// service is the store/log/outbox-backed AGID API Service. IssueChainBound and Revoke
// enqueue an idempotent outbox job through the core outbox (the AGID mechanisms run
// asynchronously in the orchestrator worker); the read routes read the RLS-scoped AGID-02
// store. HTTP-level idempotency (api.Mutate) makes a replayed Idempotency-Key return the
// original result without re-invoking these methods (AN-5). This mirrors the PCAS API
// service exactly.
type service struct {
	store  *corestore.Store
	repo   *agidstore.Repo
	log    *events.Log
	outbox *orchestrator.Outbox

	anchorProvisioner   RootAnchorProvisioner
	attestorProvisioner AttestorProvisioner
	issuingCA           IssuingCAReader
	evidencePublicKey   []byte
}

// NewService builds the store/log/outbox-backed AGID API Service. It is exported so the
// attach seam and integration tests construct the concrete service directly (the PCAS
// pattern).
func NewService(store *corestore.Store, log *events.Log, outbox *orchestrator.Outbox) Service {
	s := &service{store: store, log: log, outbox: outbox}
	if store != nil {
		s.repo = agidstore.New(store)
	}
	return s
}

// SignerFloors are the isolated signer's public trust floors the AGID API
// confirms by exact readback. Production supplies the authenticated signer
// client; only the signer-local operator ceremony can add trust. A nil floor
// makes its registration routes answer unavailable.
type SignerFloors struct {
	RootAnchors       RootAnchorProvisioner
	Attestors         AttestorProvisioner
	IssuingCA         IssuingCAReader
	EvidencePublicKey []byte
}

// NewServiceWithSignerFloors builds the AGID API service with the signer's
// root-anchor and attestor floors.
func NewServiceWithSignerFloors(store *corestore.Store, log *events.Log, outbox *orchestrator.Outbox, floors SignerFloors) Service {
	svc := NewService(store, log, outbox)
	if s, ok := svc.(*service); ok {
		s.anchorProvisioner = floors.RootAnchors
		s.attestorProvisioner = floors.Attestors
		s.issuingCA = floors.IssuingCA
		s.evidencePublicKey = append([]byte(nil), floors.EvidencePublicKey...)
	}
	return svc
}

var _ Service = (*service)(nil)

// RegisterRootAnchor appends the immutable tenant/key trust tuple, projects its
// RLS serving copy, then confirms the independently provisioned signer floor.
// The deterministic event ID, projection and signer each enforce first writer.
// A lost response can be retried without replacing a different authority.
func (s *service) RegisterRootAnchor(ctx context.Context, tenantID string, req RootAnchorRequest) (RootAnchorResponse, error) {
	if s.anchorProvisioner == nil {
		return RootAnchorResponse{}, ErrRootAnchorSignerUnavailable
	}
	if len(req.PublicDER) != 0 && req.PublicPEM != "" {
		return RootAnchorResponse{}, fmt.Errorf("provide only one of public_der or public_pem: %w", ErrInvalidRootAnchorRequest)
	}
	publicDER := append([]byte(nil), req.PublicDER...)
	if req.PublicPEM != "" {
		decoded, err := delegation.DecodeRootAnchorPEM([]byte(req.PublicPEM))
		if err != nil {
			return RootAnchorResponse{}, fmt.Errorf("decode public_pem: %w", ErrInvalidRootAnchorRequest)
		}
		publicDER = decoded
	}
	if !delegation.ValidRootAnchorID(req.KeyID) {
		return RootAnchorResponse{}, fmt.Errorf("key_id contains an unsafe path character: %w", ErrInvalidRootAnchorRequest)
	}
	if len(publicDER) == 0 {
		return RootAnchorResponse{}, fmt.Errorf("root-anchor public key is required: %w", ErrInvalidRootAnchorRequest)
	}
	if req.AuthRef == "" {
		return RootAnchorResponse{}, fmt.Errorf("auth_ref is required: %w", ErrInvalidRootAnchorRequest)
	}
	if strings.TrimSpace(req.AuthRef) != req.AuthRef {
		return RootAnchorResponse{}, fmt.Errorf("auth_ref must be canonical: %w", ErrInvalidRootAnchorRequest)
	}
	if err := crypto.ValidatePublicKeyDER(publicDER); err != nil {
		return RootAnchorResponse{}, fmt.Errorf("root-anchor public key is invalid (%v): %w", err, ErrInvalidRootAnchorRequest)
	}
	// The date is the one of the event that registered the key, on a retry too.
	var registered time.Time
	if s.repo != nil {
		if err := s.repo.CheckRootAnchorFirstWriter(ctx, tenantID, agidstore.RootAnchor{
			KeyID: req.KeyID, PublicDER: publicDER, AuthRef: req.AuthRef,
		}); err != nil {
			return RootAnchorResponse{}, err
		}
		if s.log == nil {
			return RootAnchorResponse{}, ErrRootAnchorLogUnavailable
		}
		encoded, err := delegation.Encode(delegation.RootAnchorRegisteredV1{
			TenantID: tenantID, KeyID: req.KeyID, PublicDER: publicDER, AuthRef: req.AuthRef,
		})
		if err != nil {
			return RootAnchorResponse{}, err
		}
		encoded.ID = delegation.RootAnchorEventID(tenantID, req.KeyID)
		recorded, found, err := s.log.EventByID(ctx, encoded.ID)
		if err != nil {
			return RootAnchorResponse{}, err
		}
		if !found {
			recorded, err = s.log.Append(ctx, encoded)
			if err != nil {
				return RootAnchorResponse{}, err
			}
		}
		if recorded.TenantID != tenantID || recorded.Type != encoded.Type ||
			recorded.SchemaVersion != encoded.SchemaVersion || !bytes.Equal(recorded.Data, encoded.Data) {
			return RootAnchorResponse{}, fmt.Errorf("agentid api: root key ID already binds different trust material: %w", corestore.ErrIdempotencyConflict)
		}
		if err := s.repo.ApplyRootAnchorEvent(ctx, recorded); err != nil {
			return RootAnchorResponse{}, err
		}
		registered = recorded.Time.UTC()
	}
	if err := s.anchorProvisioner.ProvisionAgentRootAnchor(ctx, tenantID, req.KeyID, publicDER, req.AuthRef); err != nil {
		return RootAnchorResponse{}, fmt.Errorf("agentid api: provision signer root anchor: %w", err)
	}
	readDER, readAuthRef, err := s.anchorProvisioner.ReadAgentRootAnchor(ctx, tenantID, req.KeyID)
	if err != nil {
		return RootAnchorResponse{}, fmt.Errorf("agentid api: read signer root anchor: %w", err)
	}
	if !bytes.Equal(readDER, publicDER) || readAuthRef != req.AuthRef {
		return RootAnchorResponse{}, ErrRootAnchorSignerReadback
	}
	return RootAnchorResponse{
		KeyID:       req.KeyID,
		PublicDER:   publicDER,
		AuthRef:     req.AuthRef,
		CreatedAt:   registered,
		Provisioned: true,
	}, nil
}

// ListRootAnchors returns the tenant's registered root anchors. When no store is wired
// (as in some tests), it fails soft with an empty list.
func (s *service) ListRootAnchors(ctx context.Context, tenantID string) (RootAnchorsResponse, error) {
	resp := RootAnchorsResponse{Anchors: []RootAnchorResponse{}}
	if s.repo == nil {
		return resp, nil
	}
	if s.anchorProvisioner == nil {
		return RootAnchorsResponse{}, ErrRootAnchorSignerUnavailable
	}
	anchors, err := s.repo.ListRootAnchors(ctx, tenantID)
	if err != nil {
		return RootAnchorsResponse{}, err
	}
	for _, a := range anchors {
		readDER, readAuthRef, readErr := s.anchorProvisioner.ReadAgentRootAnchor(ctx, tenantID, a.KeyID)
		resp.Anchors = append(resp.Anchors, RootAnchorResponse{
			KeyID:       a.KeyID,
			PublicDER:   append([]byte(nil), a.PublicDER...),
			AuthRef:     a.AuthRef,
			CreatedAt:   a.CreatedAt,
			Provisioned: readErr == nil && bytes.Equal(readDER, a.PublicDER) && readAuthRef == a.AuthRef,
		})
	}
	resp.Count = len(resp.Anchors)
	return resp, nil
}

// issuanceJob is the durable outbox payload the orchestrator's issuance worker drains. It
// carries the issuance id plus the opaque bodies the mechanisms re-verify; no key material
// crosses the outbox.
type issuanceJob struct {
	IssuanceID string `json:"issuance_id"`
	IssueChainBoundRequest
}

// IssueChainBound records an accepted chain-bound issuance as an idempotent outbox job
// (agentid.issue-chain-bound) for the orchestrator to drive (AN-5/AN-6). It returns an
// issuance acknowledgment; the actual verify-before-keygen + broker mint happen
// asynchronously in the worker, exactly as PCAS RequestSuccession enqueues and the PCAS
// worker mints.
func (s *service) IssueChainBound(ctx context.Context, tenantID string, req IssueChainBoundRequest) (IssueChainBoundResponse, error) {
	if len(req.Chain) != 0 {
		var body delegation.PreconditionsBody
		if err := json.Unmarshal(req.Chain, &body); err != nil {
			return IssueChainBoundResponse{}, fmt.Errorf("decode delegation chain: %w", ErrInvalidIssuanceChain)
		}
		for _, env := range body.Chain {
			if env.Record.TenantID != tenantID {
				return IssueChainBoundResponse{}, ErrChainTenantMismatch
			}
		}
	}
	if s.store != nil {
		if err := orchestrator.RefuseTakenAgentID(ctx, s.store, tenantID, req.AgentID); err != nil {
			return IssueChainBoundResponse{}, err
		}
	}
	if err := s.precheck(ctx, tenantID, req); err != nil {
		return IssueChainBoundResponse{}, err
	}
	issuanceID := events.NewID()
	payload, err := json.Marshal(issuanceJob{IssuanceID: issuanceID, IssueChainBoundRequest: req})
	if err != nil {
		return IssueChainBoundResponse{}, err
	}
	if s.store != nil && s.outbox != nil {
		if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenantID, Destination: IssuanceRequestDestination,
				IdempotencyKey: issuanceID, Payload: payload,
			})
			return err
		}); err != nil {
			return IssueChainBoundResponse{}, fmt.Errorf("agentid api: enqueue issuance request: %w", err)
		}
	}
	return IssueChainBoundResponse{
		IssuanceID:     issuanceID,
		AgentID:        req.AgentID,
		TrustAnchorRef: req.TrustAnchorRef,
		Status:         "queued",
		StatusURL:      "/api/v1/agent-delegation/issuance?" + url.Values{"issuance_id": {issuanceID}}.Encode(),
		QueuedAt:       time.Now().UTC(),
	}, nil
}

// GetIssuance follows a receipt through its immutable first-writer result
// event. The outbox answers pending/failed requests; an issued result is
// reported only when its exact public credential is independently readable.
// Looking up a subject is deliberately insufficient: two requests can name
// the same agent, and a lost HTTP response must not return the wrong one.
func (s *service) GetIssuance(ctx context.Context, tenantID, issuanceID string) (IssuanceStatusResponse, error) {
	resp := IssuanceStatusResponse{IssuanceID: issuanceID, Status: "not_found"}
	if s.store == nil {
		return resp, nil
	}
	if s.log != nil {
		eventID := delegation.IssuanceReceiptEventID(tenantID, issuanceID)
		event, found, err := s.log.EventByID(ctx, eventID)
		if err != nil {
			return resp, fmt.Errorf("agentid api: read issuance source: %w", err)
		}
		if found {
			decoded, err := delegation.Decode(event)
			if err != nil {
				return resp, fmt.Errorf("agentid api: decode issuance source: %w", err)
			}
			issued, ok := decoded.(delegation.IssuanceRecordedV1)
			if !ok || event.TenantID != tenantID || issued.TenantID != tenantID ||
				issued.IssuanceID != issuanceID || issued.CredentialID == "" {
				return resp, fmt.Errorf("agentid api: issuance receipt source has a different binding")
			}
			credential, err := s.FetchCredential(ctx, tenantID, issued.CredentialID)
			if err != nil {
				return resp, err
			}
			resp.Found = true
			resp.CredentialID = issued.CredentialID
			if credential.Found {
				resp.Status = "issued"
			} else {
				resp.Status = "result_unavailable"
			}
			return resp, nil
		}
	}
	var delivery, refusal string
	err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status, attempts, refusal_reason FROM outbox
			WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			  AND destination = $1 AND idempotency_key = $2`,
			IssuanceRequestDestination, issuanceID).Scan(&delivery, &resp.Attempts, &refusal)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return resp, nil
	}
	if err != nil {
		return resp, fmt.Errorf("agentid api: read issuance delivery: %w", err)
	}
	resp.Found = true
	switch delivery {
	case "pending", "processing":
		resp.Status = "pending"
	case "failed":
		resp.Status = "failed"
		if refusal != "" {
			resp.Status, resp.Reason = IssuanceStatusRefused, refusal
		}
	case "delivered":
		// Historical rows may predate receipt-bound result events. Do not infer
		// a credential ID from a shared subject or call delivery an issuance.
		resp.Status = "result_unavailable"
	default:
		return resp, fmt.Errorf("agentid api: unknown issuance delivery status %q", delivery)
	}
	return resp, nil
}

// revocationJob is the durable outbox payload the orchestrator's cascade drains. It carries
// the directive id plus the subject + reason so the cascade determines descendants and
// commits the transactional per-descendant jobs.
type revocationJob struct {
	DirectiveID string `json:"directive_id"`
	RevokeRequest
}

// Revoke records an accepted revocation directive as an idempotent outbox job
// (agentid.revoke-directive) for the orchestrator's cascade to drive (AN-5/AN-6). It
// returns a directive acknowledgment; the descendant determination + transactional
// per-descendant job enqueue + terminal transition happen asynchronously in the worker.
func (s *service) Revoke(ctx context.Context, tenantID string, req RevokeRequest) (RevokeResponse, error) {
	directiveID := events.NewID()
	payload, err := json.Marshal(revocationJob{DirectiveID: directiveID, RevokeRequest: req})
	if err != nil {
		return RevokeResponse{}, err
	}
	if s.store != nil && s.outbox != nil {
		if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			// C0284: the pending marker commits with the outbox job, so the issuance
			// gate refuses this subject as soon as the API returns, not when the
			// cascade worker later writes its directive row.
			if s.repo != nil {
				if err := s.repo.InsertPendingRevocationTx(ctx, tx, directiveID, req.Subject, req.Reason); err != nil {
					return err
				}
			}
			_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenantID, Destination: RevocationDirectiveDestination,
				IdempotencyKey: directiveID, Payload: payload,
			})
			return err
		}); err != nil {
			return RevokeResponse{}, fmt.Errorf("agentid api: enqueue revocation directive: %w", err)
		}
	}
	return RevokeResponse{
		DirectiveID: directiveID,
		Subject:     req.Subject,
		Reason:      req.Reason,
		Status:      "queued",
		QueuedAt:    time.Now().UTC(),
	}, nil
}

// FetchChain returns the ordered opaque delegation records for an issued credential,
// RLS-scoped to tenantID. It reads the AGID-02 store's chain read (FetchChain),
// rendering each record's canonical bytes for a caller's offline chain walk.
// A relying party walking this chain must compare every signed
// record tenant to the tenant of its pinned issuing CA; the credential-only
// verifier does not consume these records.
func (s *service) FetchChain(ctx context.Context, tenantID, credentialID string) (ChainResponse, error) {
	resp := ChainResponse{CredentialID: credentialID, Records: [][]byte{}}
	if s.repo == nil {
		return resp, nil
	}
	recs, found, err := s.repo.FetchChain(ctx, tenantID, credentialID)
	if err != nil {
		return ChainResponse{}, err
	}
	if !found {
		return resp, nil
	}
	for _, r := range recs {
		resp.Records = append(resp.Records, append([]byte(nil), r.Encoded...))
	}
	resp.Count = len(resp.Records)
	return resp, nil
}

// FetchCredential returns the signer-minted public credential bytes for an issued AGID
// credential. It is RLS-scoped and serves only public material; private key bytes never
// leave the isolated signer.
func (s *service) FetchCredential(ctx context.Context, tenantID, credentialID string) (CredentialResponse, error) {
	resp := CredentialResponse{CredentialID: credentialID}
	if s.store == nil {
		return resp, nil
	}
	err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var (
			subjectID        string
			credentialDER    []byte
			chainHeadDigest  []byte
			chainDigest      []byte
			agentStackDigest []byte
			notBefore        int64
			notAfter         int64
		)
		err := tx.QueryRow(ctx,
			`SELECT subject_id, credential_der, chain_head_digest, chain_digest,
			        agent_stack_digest, not_before, not_after
			   FROM agent_issuances
			  WHERE tenant_id = current_setting('trstctl.tenant_id')::uuid
			    AND credential_id = $1`,
			credentialID).Scan(&subjectID, &credentialDER, &chainHeadDigest, &chainDigest, &agentStackDigest, &notBefore, &notAfter)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("agentid api: fetch credential: %w", err)
		}
		resp.SubjectID = subjectID
		resp.CredentialDER = append([]byte(nil), credentialDER...)
		resp.ChainHeadDigest = append([]byte(nil), chainHeadDigest...)
		resp.ChainDigest = append([]byte(nil), chainDigest...)
		resp.AgentStackDigest = append([]byte(nil), agentStackDigest...)
		resp.NotBefore = notBefore
		resp.NotAfter = notAfter
		resp.Found = true
		return nil
	})
	return resp, err
}

// IncompleteJobs returns a directive's still-open descendant jobs (AGID-11
// IncompleteJobs), RLS-scoped to tenantID. It reads the AGID-02 store's incomplete-jobs
// query and projects it to the API DTO.
func (s *service) IncompleteJobs(ctx context.Context, tenantID, directiveID string) (IncompleteJobsResponse, error) {
	resp := IncompleteJobsResponse{DirectiveID: directiveID, Jobs: []IncompleteJob{}}
	if s.repo == nil {
		return resp, nil
	}
	jobs, err := s.repo.IncompleteJobs(ctx, tenantID, directiveID)
	if err != nil {
		return IncompleteJobsResponse{}, err
	}
	for _, j := range jobs {
		resp.Jobs = append(resp.Jobs, IncompleteJob{CredentialID: j.CredentialID, FollowOn: j.FollowOn})
	}
	resp.Count = len(resp.Jobs)
	return resp, nil
}
