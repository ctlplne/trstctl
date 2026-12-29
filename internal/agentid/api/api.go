// SPDX-License-Identifier: BUSL-1.1

// Package api is the external AGID (Agent Identity Lifecycle Enforcement) surface: it
// is the production caller that DRIVES the two AGID user journeys the mechanisms were
// built for but nothing yet invoked from cmd/trstctl.
//
//  1. Chain-bound agent-credential issuance (the "chains of authority" feature):
//     a POST accepts a delegation chain + agent-stack representation + attestation
//     (+ optional task envelope) + validity, enqueues an agentid.issue-chain-bound
//     outbox message, and returns an issuance id. The orchestrator (internal/agentid/
//     orchestrator) drains that message, computes the reachability verdict with
//     reach.NewEngine, drives broker.IssueChainBound (which consults the AGID-04
//     in-signer gate via the precondition), and records the result.
//  2. Cascaded revocation (the "verifiable kill"): a POST accepts a subject + reason
//     class, enqueues an agentid.revoke-directive message, and returns a directive id.
//     The orchestrator drains it and drives revoke.NewCascade -> revoke.NewExecutor ->
//     revoke.NewTerminalTransition.
//
// It mirrors internal/succession/api (the PCAS precedent): it attaches through the feature-
// neutral api.Option route seam (WithLicensedRoutes/WithLicensedSchemas), no AGID
// route/handler/DTO lives in the static API package, and every mutation flows through the shared
// idempotency path (api.Mutate) so a replayed Idempotency-Key returns the original
// result (AN-5).
//
// This package holds NO issuance or revocation key: it only stages requests onto the
// AN-6 outbox and serves read models. The mechanisms it drives (verify-before-keygen,
// the cascade, the terminal transition) run in the orchestrator worker, exactly as the
// PCAS API only enqueues and the PCAS orchestrator mints.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/receiver"
	"trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// IssueChainBoundRequest asks to issue a chain-bound agent credential. The delegation
// chain, agent-stack representation, attestation, and optional task envelope are opaque
// encoded bodies (the same JSON the AGID-02 ledger and the AGID-04a seam carry); the API
// does not parse them — the orchestrator hands them to the mechanisms, which re-verify
// everything cryptographically (INV-A1). AgentID/Method/TrustAnchorRef are the public
// scalars the broker's generic issuance view carries.
type IssueChainBoundRequest struct {
	// AgentID is the requested agent identity's identifier (the broker subject).
	AgentID string `json:"agent_id"`
	// TrustAnchorRef is the asserted trust-anchor reference (a subject handle) forwarded
	// to the in-signer gate for refusal attribution.
	TrustAnchorRef string `json:"trust_anchor_ref"`
	// DesignatedClass names the authority class the chain head is designated as, keying
	// the min-attestation-class policy (AGID-claim-10) and the reachability requester class.
	DesignatedClass string `json:"designated_class"`
	// Chain is the opaque encoded delegation chain (root-first RecordEnvelopes) the
	// orchestrator decodes and the gate verifies hop-by-hop.
	Chain []byte `json:"chain"`
	// AgentStackRepr is the opaque encoded agent-stack representation to bind (AGID-03).
	AgentStackRepr []byte `json:"agent_stack_repr"`
	// Attestation is the opaque attestation-evidence body (type + payload).
	Attestation []byte `json:"attestation"`
	// AttestationMethod names the method that produced Attestation.
	AttestationMethod string `json:"attestation_method"`
	// TaskEnvelope is the optional opaque encoded task envelope (AGID-05).
	TaskEnvelope []byte `json:"task_envelope,omitempty"`
	// Scopes are the requested authority scopes (forwarded to the policy gate).
	Scopes []string `json:"scopes,omitempty"`
	// DeclaredTools is the complete agent-stack tool manifest. The signer checks
	// its digest against AgentStackRepr and confines it to the signed chain head.
	DeclaredTools []string `json:"declared_tools,omitempty"`
	// ResourceValues are the resource-selector values of the final record's authority,
	// which the reachability engine resolves to graph start nodes (AGID-06).
	ResourceValues []string `json:"resource_values,omitempty"`
	// TTLSeconds is the caller-requested credential lifetime. The precondition clamps it
	// strictly sub-hour and refuses an over-long request (INV-A7). Zero means "derive
	// from the chain".
	TTLSeconds int64 `json:"ttl_seconds,omitempty"`
}

// IssueChainBoundResponse acknowledges an accepted (idempotent) chain-bound issuance.
type IssueChainBoundResponse struct {
	IssuanceID     string    `json:"issuance_id"`
	AgentID        string    `json:"agent_id"`
	TrustAnchorRef string    `json:"trust_anchor_ref"`
	Status         string    `json:"status"`
	StatusURL      string    `json:"status_url"`
	QueuedAt       time.Time `json:"queued_at"`
}

// IssuanceStatusResponse follows a queued receipt to its signer-minted public
// credential. It never includes the credential bytes or the submitted chain.
type IssuanceStatusResponse struct {
	IssuanceID   string `json:"issuance_id"`
	Status       string `json:"status"`
	CredentialID string `json:"credential_id,omitempty"`
	Attempts     int    `json:"attempts"`
	Found        bool   `json:"found"`
	// Reason says why a refused request was refused.
	Reason string `json:"reason,omitempty"`
}

// RevokeRequest asks to revoke a subject (a delegation record, agent identity, or
// credential — an opaque subject id) with a reason class (AGID-claim-17). The cascade
// determines the descendant set for the subject and drives the verifiable kill.
type RevokeRequest struct {
	// Subject is the opaque subject id to revoke.
	Subject string `json:"subject"`
	// Reason is the directive reason class (compromise, task-completion, policy-change,
	// root-principal-request). An unrecognized class is rejected at ingestion.
	Reason string `json:"reason"`
	// PublishDownstream marks that every descendant job should also publish a downstream
	// trust-plane revocation entry (KRL/CRL) through the outbox (AGID-claim-19).
	PublishDownstream bool `json:"publish_downstream,omitempty"`
}

// RevokeResponse acknowledges an accepted (idempotent) revocation directive.
type RevokeResponse struct {
	DirectiveID string    `json:"directive_id"`
	Subject     string    `json:"subject"`
	Reason      string    `json:"reason"`
	Status      string    `json:"status"`
	QueuedAt    time.Time `json:"queued_at"`
}

// ChainResponse is an issued agent credential's delegation chain: the ordered opaque
// delegation records the AGID-09 relying-party verifier re-verifies offline.
type ChainResponse struct {
	CredentialID string   `json:"credential_id"`
	Records      [][]byte `json:"records"`
	Count        int      `json:"count"`
}

// CredentialResponse is the public issued credential read model. CredentialDER is the
// signer-minted public certificate/credential bytes a caller presents to relying parties;
// the digest fields let clients correlate it with the delegation chain and agent stack.
type CredentialResponse struct {
	CredentialID     string `json:"credential_id"`
	SubjectID        string `json:"subject_id,omitempty"`
	CredentialDER    []byte `json:"credential_der,omitempty"`
	ChainHeadDigest  []byte `json:"chain_head_digest,omitempty"`
	ChainDigest      []byte `json:"chain_digest,omitempty"`
	AgentStackDigest []byte `json:"agent_stack_digest,omitempty"`
	NotBefore        int64  `json:"not_before,omitempty"`
	NotAfter         int64  `json:"not_after,omitempty"`
	Found            bool   `json:"found"`
}

// IncompleteJob is one still-open descendant job of a directive (AGID-11 IncompleteJobs):
// its credential id and whether it is a follow-on job. An operator polls this to watch a
// verifiable kill drain to completion.
type IncompleteJob struct {
	CredentialID string `json:"credential_id"`
	FollowOn     bool   `json:"follow_on"`
}

// IncompleteJobsResponse is the incomplete-jobs query result for a directive (AGID-11).
type IncompleteJobsResponse struct {
	DirectiveID string          `json:"directive_id"`
	Jobs        []IncompleteJob `json:"jobs"`
	Count       int             `json:"count"`
}

// RevocationEvidenceResponse is the aggregate revocation-evidence artifact for a directive
// (AGID-11 aggregate.go): the signed, offline-verifiable proof that every enqueued and
// follow-on job completed, plus whether the directive has reached the terminal
// revoked-with-evidence state. Terminal=false with the artifact absent means the directive
// is still draining. The Artifact is the encoded AggregateEvidence a relying party verifies
// offline with VerifyAggregateOffline and the separately published evidence-key pin.
type RevocationEvidenceResponse struct {
	DirectiveID string `json:"directive_id"`
	Terminal    bool   `json:"terminal"`
	JobCount    int    `json:"job_count"`
	// NoMatch is true when the directive found no credential to revoke: its
	// subject matched no delegator, delegate, credential or record, so
	// "revoked" would be vacuous (C0054). Re-check the subject.
	NoMatch         bool     `json:"no_match,omitempty"`
	Missing         []string `json:"missing,omitempty"`
	EvidenceDigests [][]byte `json:"evidence_digests,omitempty"`
	Artifact        []byte   `json:"artifact,omitempty"`
}

// EvidenceVerificationKeyResponse publishes the signer-owned SPKI an operator
// pins independently before trusting a portable revocation artifact.
type EvidenceVerificationKeyResponse struct {
	PublicDER  []byte `json:"public_der"`
	SPKISHA256 string `json:"spki_sha256"`
}

// RootAnchorRequest registers one tenant-scoped AGID root anchor. Its key ID binds
// the first public key and auth reference; a changed binding needs a new key ID. public_der
// is base64 in JSON (Go's []byte encoding); public_pem is accepted as the operator-friendly
// form. Exactly one public-key form is required. auth_ref is a non-secret
// operator-supplied enrollment reference, not proof of a FIDO2/WebAuthn ceremony.
// The signer checks it against the independently installed root binding, but
// neither the API nor signer validates authentication by that device.
type RootAnchorRequest struct {
	KeyID     string `json:"key_id"`
	PublicDER []byte `json:"public_der,omitempty"`
	PublicPEM string `json:"public_pem,omitempty"`
	AuthRef   string `json:"auth_ref"`
}

// RootAnchorResponse is the public read model for one registered root anchor.
type RootAnchorResponse struct {
	KeyID       string    `json:"key_id"`
	PublicDER   []byte    `json:"public_der,omitempty"`
	AuthRef     string    `json:"auth_ref"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
	Provisioned bool      `json:"provisioned"`
}

// RootAnchorsResponse lists a tenant's registered root anchors.
type RootAnchorsResponse struct {
	Anchors []RootAnchorResponse `json:"anchors"`
	Count   int                  `json:"count"`
}

// AttestorRequest registers one tenant attestor: the public half of the key that
// signs the tenant's attestation evidence, and the attestation method that evidence
// is for. The key ID binds the first public key and method; a changed binding needs
// a new key ID. Exactly one public-key form is required.
type AttestorRequest struct {
	KeyID     string `json:"key_id"`
	Method    string `json:"method"`
	PublicDER []byte `json:"public_der,omitempty"`
	PublicPEM string `json:"public_pem,omitempty"`
}

// AttestorResponse is the public read model for one registered attestor. Class is
// the attestation class its method grants; evidence from this attestor cannot claim
// more. Provisioned is true only when the signer read back the exact binding.
type AttestorResponse struct {
	KeyID       string    `json:"key_id"`
	Method      string    `json:"method"`
	Class       string    `json:"class"`
	PublicDER   []byte    `json:"public_der,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
	Provisioned bool      `json:"provisioned"`
}

// AttestorsResponse lists a tenant's registered attestors.
type AttestorsResponse struct {
	Attestors []AttestorResponse `json:"attestors"`
	Count     int                `json:"count"`
}

// Service is the AGID API backend. The concrete implementation is store/log/outbox
// backed (service.go); handlers depend only on this interface (the PCAS pattern).
type Service interface {
	// RegisterRootAnchor persists and provisions a tenant-scoped delegation root anchor.
	RegisterRootAnchor(ctx context.Context, tenantID string, req RootAnchorRequest) (RootAnchorResponse, error)
	// ListRootAnchors returns the caller tenant's registered delegation root anchors.
	ListRootAnchors(ctx context.Context, tenantID string) (RootAnchorsResponse, error)
	// RegisterAttestor persists and provisions a tenant attestor in the signer.
	RegisterAttestor(ctx context.Context, tenantID string, req AttestorRequest) (AttestorResponse, error)
	// ListAttestors returns the caller tenant's registered attestors.
	ListAttestors(ctx context.Context, tenantID string) (AttestorsResponse, error)
	// IssueChainBound stages a chain-bound issuance as an idempotent outbox job
	// (agentid.issue-chain-bound) for the orchestrator to drive.
	IssueChainBound(ctx context.Context, tenantID string, req IssueChainBoundRequest) (IssueChainBoundResponse, error)
	// GetIssuance follows the receipt through the durable outbox and the exact
	// immutable issuance result event; it never guesses a credential from a subject.
	GetIssuance(ctx context.Context, tenantID, issuanceID string) (IssuanceStatusResponse, error)
	// CheckCall answers whether a service that received a delegated call may
	// act on it.
	CheckCall(ctx context.Context, tenantID string, req CallCheckRequest) (receiver.Answer, error)
	// Revoke stages a revocation directive as an idempotent outbox job
	// (agentid.revoke-directive) for the orchestrator's cascade to drive.
	Revoke(ctx context.Context, tenantID string, req RevokeRequest) (RevokeResponse, error)
	// FetchChain returns an issued credential's delegation chain (offline-verifiable).
	FetchChain(ctx context.Context, tenantID, credentialID string) (ChainResponse, error)
	// FetchCredential returns the public signer-minted credential bytes.
	FetchCredential(ctx context.Context, tenantID, credentialID string) (CredentialResponse, error)
	// IncompleteJobs returns a directive's still-open descendant jobs (AGID-11).
	IncompleteJobs(ctx context.Context, tenantID, directiveID string) (IncompleteJobsResponse, error)
	// RevocationEvidence returns a directive's aggregate revocation-evidence artifact and
	// terminal verdict (AGID-11).
	RevocationEvidence(ctx context.Context, tenantID, directiveID string) (RevocationEvidenceResponse, error)
	EvidenceVerificationKey(ctx context.Context, tenantID string) (EvidenceVerificationKeyResponse, error)
	// IssuingCA returns the tenant's agent issuing CA for relying services to pin.
	IssuingCA(ctx context.Context, tenantID string) (IssuingCAResponse, error)
	// CredentialStatus returns an issued credential's status for relying services.
	CredentialStatus(ctx context.Context, tenantID, credentialID string) (CredentialStatusResponse, error)
}

// NewAPIOptionsFactory returns the route factory that attaches the AGID API
// in every build. The concrete service is built from
// the server-provided store, event log, and outbox — exactly like PCAS
// NewAPIOptionsFactory.
func NewAPIOptionsFactory() editionseam.LicensedAPIOptionsFactory {
	return func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
		var evidencePublicKey []byte
		if d.AGIDEvidenceCustody != nil {
			signer, err := revoke.BindEvidenceSigner(context.Background(), d.AGIDEvidenceCustody)
			if err != nil {
				return nil, err
			}
			evidencePublicKey = signer.Public().DER
		}
		svc := NewServiceWithSignerFloors(d.Store, d.Log, d.Outbox, SignerFloors{
			RootAnchors: d.AGIDRootAnchors, Attestors: d.AGIDAttestors, IssuingCA: d.AGIDIssuingCA,
			EvidencePublicKey: evidencePublicKey,
		})
		return []api.Option{
			api.WithCoreRoutes(Routes(svc)...),
			api.WithLicensedSchemas(schemas()),
			// Q4-L4: the access graph shows chain-bound credentials and their
			// delegation chains.
			api.WithAgentChainGraphSource(NewGraphSource(d.Store)),
		}, nil
	}
}

// Routes declares the AGID REST surface. Mutating routes set Mutation:true and read the
// Idempotency-Key (AN-5); the shared machinery enforces idempotent replay and folds the
// routes into the served OpenAPI 3.1 document. It is exported so tests can drive the exact
// served routes against a test Service (the PCAS pattern).
func Routes(svc Service) []api.LicensedRoute {
	return []api.LicensedRoute{
		{
			Method: "POST", Path: "/api/v1/agent-delegation/root-anchors", OperationID: "registerAgentDelegationRootAnchor",
			Summary:       "Register a tenant-scoped AGID root after signer-local operator provisioning (idempotent)",
			Handler:       func(a *api.API) http.HandlerFunc { return registerRootAnchorHandler(a, svc) },
			RequestSchema: "AGIDRootAnchorRequest", ResponseSchema: "AGIDRootAnchor",
			SuccessCode: "200", Mutation: true, Permission: authz.AgentsTrustManage,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/root-anchors", OperationID: "listAgentDelegationRootAnchors",
			Summary:        "List tenant-scoped AGID delegation root anchors",
			Handler:        func(a *api.API) http.HandlerFunc { return listRootAnchorsHandler(a, svc) },
			ResponseSchema: "AGIDRootAnchors", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "POST", Path: "/api/v1/agent-delegation/attestors", OperationID: "registerAgentDelegationAttestor",
			Summary:       "Register a tenant attestor after signer-local operator provisioning (idempotent)",
			Handler:       func(a *api.API) http.HandlerFunc { return registerAttestorHandler(a, svc) },
			RequestSchema: "AGIDAttestorRequest", ResponseSchema: "AGIDAttestor",
			SuccessCode: "200", Mutation: true, Permission: authz.AgentsTrustManage,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/attestors", OperationID: "listAgentDelegationAttestors",
			Summary:        "List tenant attestors and whether the signer holds each",
			Handler:        func(a *api.API) http.HandlerFunc { return listAttestorsHandler(a, svc) },
			ResponseSchema: "AGIDAttestors", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "POST", Path: "/api/v1/agent-delegation/issuances", OperationID: "issueChainBoundCredential",
			Summary:       "Issue a chain-bound agent credential (idempotent)",
			Handler:       func(a *api.API) http.HandlerFunc { return issueHandler(a, svc) },
			RequestSchema: "AGIDIssuanceRequest", ResponseSchema: "AGIDIssuanceAck",
			SuccessCode: "202", Mutation: true, Permission: authz.AgentsWrite,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/issuance", OperationID: "getAgentDelegationIssuance",
			Summary:        "Follow an agent issuance receipt to its terminal result and public credential ID",
			Handler:        func(a *api.API) http.HandlerFunc { return issuanceStatusHandler(a, svc) },
			Query:          []api.RouteParam{{Name: "issuance_id", Type: "string", Description: "queued issuance receipt ID", Required: true}},
			ResponseSchema: "AGIDIssuanceStatus", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "POST", Path: "/api/v1/agent-delegation/revocations", OperationID: "revokeAgentDelegation",
			Summary:       "Revoke a subject and cascade the verifiable kill (idempotent)",
			Handler:       func(a *api.API) http.HandlerFunc { return revokeHandler(a, svc) },
			RequestSchema: "AGIDRevocationRequest", ResponseSchema: "AGIDRevocationAck",
			SuccessCode: "202", Mutation: true, Permission: authz.AgentsWrite,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/chain", OperationID: "getAgentDelegationChain",
			Summary: "Fetch an issued agent credential's delegation chain for offline relying-party verification",
			// credential_id is a query parameter because stable credential identifiers may
			// contain '/' and must not be split across path segments (the PCAS chain rule).
			Handler:        func(a *api.API) http.HandlerFunc { return chainHandler(a, svc) },
			Query:          []api.RouteParam{{Name: "credential_id", Type: "string", Description: "stable issued-credential identifier", Required: true}},
			ResponseSchema: "AGIDDelegationChain", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/credential", OperationID: "getAgentDelegationCredential",
			Summary:        "Fetch a signer-minted AGID credential for offline relying-party presentation",
			Handler:        func(a *api.API) http.HandlerFunc { return credentialHandler(a, svc) },
			Query:          []api.RouteParam{{Name: "credential_id", Type: "string", Description: "stable issued-credential identifier", Required: true}},
			ResponseSchema: "AGIDCredential", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/revocations/incomplete-jobs", OperationID: "getRevocationIncompleteJobs",
			Summary:        "Fetch a revocation directive's still-open descendant jobs (AGID-11 incomplete-jobs query)",
			Handler:        func(a *api.API) http.HandlerFunc { return incompleteJobsHandler(a, svc) },
			Query:          []api.RouteParam{{Name: "directive_id", Type: "string", Description: "revocation directive id", Required: true}},
			ResponseSchema: "AGIDIncompleteJobs", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/revocations/evidence", OperationID: "getRevocationEvidence",
			Summary:        "Fetch a revocation directive's aggregate evidence artifact and terminal verdict (AGID-11)",
			Handler:        func(a *api.API) http.HandlerFunc { return evidenceHandler(a, svc) },
			Query:          []api.RouteParam{{Name: "directive_id", Type: "string", Description: "revocation directive id", Required: true}},
			ResponseSchema: "AGIDRevocationEvidence", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/revocations/evidence-key", OperationID: "getRevocationEvidenceKey",
			Summary:        "Fetch the durable revocation-evidence SPKI for independent pinning",
			Handler:        func(a *api.API) http.HandlerFunc { return evidenceKeyHandler(a, svc) },
			ResponseSchema: "AGIDEvidenceVerificationKey", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/issuing-ca", OperationID: "getAgentDelegationIssuingCA",
			Summary:        "Fetch the tenant's agent issuing CA for relying services to pin",
			Handler:        func(a *api.API) http.HandlerFunc { return issuingCAHandler(a, svc) },
			ResponseSchema: "AGIDIssuingCA", SuccessCode: "200", Permission: authz.AgentsRead,
		},
		{
			Method: "POST", Path: "/api/v1/agent-delegation/verify", OperationID: "checkAgentDelegationCall",
			Summary:       "Check a delegated call that a service received: the chain behind the credential, its limits, audience, end and withdrawal",
			Handler:       func(a *api.API) http.HandlerFunc { return verifyHandler(a, svc) },
			RequestSchema: "AGIDCallCheckRequest", ResponseSchema: "AGIDCallCheck",
			SuccessCode: "200", Permission: authz.AgentsVerify,
		},
		{
			Method: "GET", Path: "/api/v1/agent-delegation/credential-status", OperationID: "getAgentDelegationCredentialStatus",
			Summary:        "Fetch an issued agent credential's status (active, revoked, expired or unknown) for relying services",
			Handler:        func(a *api.API) http.HandlerFunc { return credentialStatusHandler(a, svc) },
			Query:          []api.RouteParam{{Name: "credential_id", Type: "string", Description: "stable issued-credential identifier", Required: true}},
			ResponseSchema: "AGIDCredentialStatus", SuccessCode: "200", Permission: authz.AgentsRead,
		},
	}
}

// registerRootAnchorHandler records one tenant-scoped root and confirms its
// signer-local operator binding. It is a mutation because it appends an event;
// api.Mutate supplies the AN-5 idempotency envelope.
func registerRootAnchorHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idempotencyKey := r.Header.Get("Idempotency-Key")
		a.Mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
			var req RootAnchorRequest
			if err := api.DecodeJSON(r, &req); err != nil {
				return 0, nil, api.ErrWithStatus(http.StatusBadRequest, err)
			}
			if req.KeyID == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "key_id is required")
			}
			if req.AuthRef == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "auth_ref is required")
			}
			if len(req.PublicDER) == 0 && req.PublicPEM == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "public_der or public_pem is required")
			}
			if len(req.PublicDER) != 0 && req.PublicPEM != "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "provide only one of public_der or public_pem")
			}
			start := time.Now()
			var opErr error
			defer func() { a.ObserveFeature("agentid", "register-root-anchor", start, opErr) }()
			resp, err := svc.RegisterRootAnchor(ctx, tenantID, req)
			if err != nil {
				opErr = err
				if errors.Is(err, ErrInvalidRootAnchorRequest) {
					return 0, nil, api.ErrStatus(http.StatusBadRequest, "root-anchor key ID, public key or authentication reference is invalid")
				}
				if errors.Is(err, store.ErrIdempotencyConflict) {
					return 0, nil, api.ErrStatus(http.StatusConflict, "root-anchor key_id already binds different trust material; register a new key_id")
				}
				if status.Code(err) == codes.AlreadyExists || errors.Is(err, ErrRootAnchorSignerReadback) {
					return 0, nil, api.ErrStatus(http.StatusConflict, "signer root-anchor key_id already binds different trust material; inspect the signer floor before retrying")
				}
				if status.Code(err) == codes.InvalidArgument {
					return 0, nil, api.ErrStatus(http.StatusBadRequest, "root-anchor key_id or public key is invalid")
				}
				if status.Code(err) == codes.PermissionDenied {
					return 0, nil, api.ErrStatus(http.StatusConflict, "root anchor is absent from the signer trust floor; ask the signer operator to install this exact public binding before retrying")
				}
				if errors.Is(err, ErrRootAnchorLogUnavailable) || errors.Is(err, events.ErrEventIDIndexBehind) {
					return 0, nil, api.ErrStatus(http.StatusServiceUnavailable, "root-anchor event authority is unavailable; retry the same request after recovery")
				}
				if errors.Is(err, ErrRootAnchorSignerUnavailable) || status.Code(err) == codes.FailedPrecondition || status.Code(err) == codes.Unavailable {
					return 0, nil, api.ErrStatus(http.StatusServiceUnavailable, "signer root-anchor floor is unavailable; retry the same request after signer recovery")
				}
				return 0, nil, err
			}
			return http.StatusOK, resp, nil
		})
	}
}

func listRootAnchorsHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		start := time.Now()
		resp, err := svc.ListRootAnchors(r.Context(), tenantID)
		a.ObserveFeature("agentid", "root-anchors", start, err)
		if err != nil {
			if errors.Is(err, ErrRootAnchorSignerUnavailable) {
				writeProblem(w, http.StatusServiceUnavailable, "signer root-anchor floor is unavailable")
				return
			}
			writeProblem(w, http.StatusInternalServerError, "failed to list root anchors")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// registerAttestorHandler records one tenant attestor and confirms its
// signer-local operator binding; api.Mutate supplies the AN-5 envelope.
func registerAttestorHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idempotencyKey := r.Header.Get("Idempotency-Key")
		a.Mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
			var req AttestorRequest
			if err := api.DecodeJSON(r, &req); err != nil {
				return 0, nil, api.ErrWithStatus(http.StatusBadRequest, err)
			}
			if req.KeyID == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "key_id is required")
			}
			if req.Method == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "method is required")
			}
			if len(req.PublicDER) == 0 && req.PublicPEM == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "public_der or public_pem is required")
			}
			if len(req.PublicDER) != 0 && req.PublicPEM != "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "provide only one of public_der or public_pem")
			}
			start := time.Now()
			var opErr error
			defer func() { a.ObserveFeature("agentid", "register-attestor", start, opErr) }()
			resp, err := svc.RegisterAttestor(ctx, tenantID, req)
			if err != nil {
				opErr = err
				if errors.Is(err, ErrInvalidAttestorRequest) {
					return 0, nil, api.ErrStatus(http.StatusBadRequest, "attestor key ID, method or public key is invalid; method must be one of "+knownAttestationMethods)
				}
				if errors.Is(err, store.ErrIdempotencyConflict) {
					return 0, nil, api.ErrStatus(http.StatusConflict, "attestor key_id already binds a different key or method; register a new key_id")
				}
				if status.Code(err) == codes.AlreadyExists || errors.Is(err, ErrAttestorSignerReadback) {
					return 0, nil, api.ErrStatus(http.StatusConflict, "signer attestor key_id already binds a different key or method; inspect the signer floor before retrying")
				}
				if status.Code(err) == codes.InvalidArgument {
					return 0, nil, api.ErrStatus(http.StatusBadRequest, "signer refused the attestor key_id, method or public key")
				}
				if status.Code(err) == codes.PermissionDenied {
					return 0, nil, api.ErrStatus(http.StatusConflict, "attestor is absent from the signer trust floor; ask the signer operator to install this exact public binding before retrying")
				}
				if errors.Is(err, ErrAttestorLogUnavailable) || errors.Is(err, events.ErrEventIDIndexBehind) {
					return 0, nil, api.ErrStatus(http.StatusServiceUnavailable, "attestor event authority is unavailable; retry the same request after recovery")
				}
				if errors.Is(err, ErrAttestorSignerUnavailable) || status.Code(err) == codes.FailedPrecondition || status.Code(err) == codes.Unavailable {
					return 0, nil, api.ErrStatus(http.StatusServiceUnavailable, "signer attestor floor is unavailable; retry the same request after signer recovery")
				}
				return 0, nil, err
			}
			return http.StatusOK, resp, nil
		})
	}
}

func listAttestorsHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		start := time.Now()
		resp, err := svc.ListAttestors(r.Context(), tenantID)
		a.ObserveFeature("agentid", "attestors", start, err)
		if err != nil {
			if errors.Is(err, ErrAttestorSignerUnavailable) {
				writeProblem(w, http.StatusServiceUnavailable, "signer attestor floor is unavailable")
				return
			}
			writeProblem(w, http.StatusInternalServerError, "failed to list attestors")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// knownAttestationMethods names the methods an attestor can be registered for, in
// the order the error message shows them.
var knownAttestationMethods = strings.Join(delegation.AttestationMethods(), ", ")

// issueHandler stages a chain-bound issuance idempotently (the PCAS requestSuccessionHandler
// shape): decode, validate the public scalars, then enqueue via the service under the
// Idempotency-Key.
func issueHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idempotencyKey := r.Header.Get("Idempotency-Key")
		a.Mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
			var req IssueChainBoundRequest
			if err := api.DecodeJSON(r, &req); err != nil {
				return 0, nil, api.ErrWithStatus(http.StatusBadRequest, err)
			}
			if req.AgentID == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "agent_id is required")
			}
			if len(req.Chain) == 0 && len(req.Attestation) == 0 {
				// A chain-bound issuance needs at least a chain or (in the attestation-gated
				// fallback) an attestation; a request carrying neither can never verify, so
				// reject it at ingestion rather than staging a job that will always refuse.
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "at least one of chain or attestation is required for a chain-bound issuance")
			}
			start := time.Now()
			var opErr error
			defer func() { a.ObserveFeature("agentid", "issue-chain-bound", start, opErr) }()
			resp, err := svc.IssueChainBound(ctx, tenantID, req)
			if err != nil {
				opErr = err
				if errors.Is(err, ErrChainTenantMismatch) {
					return 0, nil, api.ErrStatus(http.StatusBadRequest, "delegation chain contains a record signed for another tenant")
				}
				if errors.Is(err, orchestrator.ErrAgentIDTaken) {
					return 0, nil, api.ErrStatus(http.StatusForbidden, err.Error())
				}
				if errors.Is(err, ErrDelegationRefused) {
					return 0, nil, api.ErrStatus(http.StatusUnprocessableEntity, strings.TrimPrefix(err.Error(), ErrDelegationRefused.Error()+": "))
				}
				if errors.Is(err, ErrInvalidIssuanceChain) {
					return 0, nil, api.ErrStatus(http.StatusBadRequest, "delegation chain encoding is invalid")
				}
				return 0, nil, err
			}
			return http.StatusAccepted, resp, nil
		})
	}
}

func issuanceStatusHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		issuanceID := r.URL.Query().Get("issuance_id")
		if issuanceID == "" {
			writeProblem(w, http.StatusBadRequest, "issuance_id query parameter is required")
			return
		}
		start := time.Now()
		resp, err := svc.GetIssuance(r.Context(), tenantID, issuanceID)
		a.ObserveFeature("agentid", "issuance-status", start, err)
		if err != nil {
			writeProblem(w, http.StatusServiceUnavailable, "issuance status is unavailable; retry the same receipt after recovery")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// revokeHandler stages a revocation directive idempotently. The reason class is validated
// at ingestion so a malformed reason never reaches the ledger (AGID-claim-17).
func revokeHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idempotencyKey := r.Header.Get("Idempotency-Key")
		a.Mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
			var req RevokeRequest
			if err := api.DecodeJSON(r, &req); err != nil {
				return 0, nil, api.ErrWithStatus(http.StatusBadRequest, err)
			}
			if req.Subject == "" {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "subject is required")
			}
			if !validReason(req.Reason) {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "reason must be one of: compromise, task-completion, policy-change, root-principal-request")
			}
			start := time.Now()
			var opErr error
			defer func() { a.ObserveFeature("agentid", "revoke-directive", start, opErr) }()
			resp, err := svc.Revoke(ctx, tenantID, req)
			if err != nil {
				opErr = err
				return 0, nil, err
			}
			return http.StatusAccepted, resp, nil
		})
	}
}

func chainHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		credentialID := r.URL.Query().Get("credential_id")
		if credentialID == "" {
			writeProblem(w, http.StatusBadRequest, "credential_id query parameter is required")
			return
		}
		start := time.Now()
		resp, err := svc.FetchChain(r.Context(), tenantID, credentialID)
		a.ObserveFeature("agentid", "chain", start, err)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "failed to fetch delegation chain")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func credentialHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		credentialID := r.URL.Query().Get("credential_id")
		if credentialID == "" {
			writeProblem(w, http.StatusBadRequest, "credential_id query parameter is required")
			return
		}
		start := time.Now()
		resp, err := svc.FetchCredential(r.Context(), tenantID, credentialID)
		a.ObserveFeature("agentid", "credential", start, err)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "failed to fetch credential")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func incompleteJobsHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		directiveID := r.URL.Query().Get("directive_id")
		if directiveID == "" {
			writeProblem(w, http.StatusBadRequest, "directive_id query parameter is required")
			return
		}
		start := time.Now()
		resp, err := svc.IncompleteJobs(r.Context(), tenantID, directiveID)
		a.ObserveFeature("agentid", "incomplete-jobs", start, err)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "failed to fetch incomplete jobs")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func evidenceHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		directiveID := r.URL.Query().Get("directive_id")
		if directiveID == "" {
			writeProblem(w, http.StatusBadRequest, "directive_id query parameter is required")
			return
		}
		start := time.Now()
		resp, err := svc.RevocationEvidence(r.Context(), tenantID, directiveID)
		a.ObserveFeature("agentid", "revocation-evidence", start, err)
		if err != nil {
			if errors.Is(err, ErrEvidenceUnverifiable) {
				writeProblem(w, http.StatusServiceUnavailable, "revocation proof is unverifiable; check signer key continuity and review historical evidence before relying on this terminal state")
				return
			}
			writeProblem(w, http.StatusInternalServerError, "failed to fetch revocation evidence")
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func evidenceKeyHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		resp, err := svc.EvidenceVerificationKey(r.Context(), tenantID)
		if err != nil {
			writeProblem(w, http.StatusServiceUnavailable, "revocation evidence key is unavailable")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, resp)
	}
}

// validReason mirrors revoke.ReasonClass.Valid without importing the control-plane revoke
// package into the request path (the PCAS plannableCredentialTypes pattern of keeping the
// accepted genus local to the API surface).
func validReason(r string) bool {
	switch r {
	case "compromise", "task-completion", "policy-change", "root-principal-request":
		return true
	default:
		return false
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProblem(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "detail": detail})
}

func schemas() map[string]*api.Schema {
	out := baseSchemas()
	for name, schema := range relyingPartySchemas() {
		out[name] = schema
	}
	for name, schema := range callCheckSchemas() {
		out[name] = schema
	}
	return out
}

func baseSchemas() map[string]*api.Schema {
	rootRequest := api.ObjectSchema(map[string]*api.Schema{
		"key_id":     api.StringSchema(),
		"public_der": {Type: "string", MinLength: 56, Description: "Base64-encoded PKIX SubjectPublicKeyInfo DER for the public delegation root; supply exactly one public key source."},
		"public_pem": {Type: "string", MinLength: 100, Description: "PEM-encoded PUBLIC KEY for the delegation root. Paste the real public key; never submit a private key. Supply exactly one public key source."},
		"auth_ref":   api.StringSchema(),
	}, "key_id", "auth_ref")
	rootRequest.OneOf = []*api.Schema{{Required: []string{"public_pem"}}, {Required: []string{"public_der"}}}
	attestorRequest := api.ObjectSchema(map[string]*api.Schema{
		"key_id":     api.StringSchema(),
		"method":     {Type: "string", Enum: delegation.AttestationMethods(), Description: "The attestation method this attestor's evidence is for; evidence for another method, or claiming a higher class than this method grants, is refused."},
		"public_der": {Type: "string", MinLength: 56, Description: "Base64-encoded PKIX SubjectPublicKeyInfo DER of the key that signs the attestation evidence; supply exactly one public key source."},
		"public_pem": {Type: "string", MinLength: 100, Description: "PEM-encoded PUBLIC KEY of the key that signs the attestation evidence. Never submit a private key. Supply exactly one public key source."},
	}, "key_id", "method")
	attestorRequest.OneOf = []*api.Schema{{Required: []string{"public_pem"}}, {Required: []string{"public_der"}}}
	attestor := api.ObjectSchema(map[string]*api.Schema{
		"key_id":      api.StringSchema(),
		"method":      api.StringSchema(),
		"class":       api.StringSchema(),
		"public_der":  api.StringSchema(), // base64-encoded PKIX SubjectPublicKeyInfo DER
		"created_at":  api.TimestampSchema(),
		"provisioned": api.BooleanSchema(),
	}, "key_id", "method", "class", "provisioned")
	return map[string]*api.Schema{
		"AGIDRootAnchorRequest": rootRequest,
		"AGIDRootAnchor": api.ObjectSchema(map[string]*api.Schema{
			"key_id":      api.StringSchema(),
			"public_der":  api.StringSchema(), // base64-encoded PKIX SubjectPublicKeyInfo DER
			"auth_ref":    api.StringSchema(),
			"created_at":  api.TimestampSchema(),
			"provisioned": api.BooleanSchema(),
		}, "key_id", "auth_ref"),
		"AGIDRootAnchors": api.ObjectSchema(map[string]*api.Schema{
			"anchors": api.ArraySchema(api.ObjectSchema(map[string]*api.Schema{
				"key_id":      api.StringSchema(),
				"public_der":  api.StringSchema(),
				"auth_ref":    api.StringSchema(),
				"created_at":  api.TimestampSchema(),
				"provisioned": api.BooleanSchema(),
			}, "key_id", "auth_ref")),
			"count": api.IntegerSchema(),
		}, "anchors", "count"),
		"AGIDAttestorRequest": attestorRequest,
		"AGIDAttestor":        attestor,
		"AGIDAttestors": api.ObjectSchema(map[string]*api.Schema{
			"attestors": api.ArraySchema(attestor),
			"count":     api.IntegerSchema(),
		}, "attestors", "count"),
		"AGIDIssuanceRequest": api.ObjectSchema(map[string]*api.Schema{
			"agent_id":           api.StringSchema(),
			"trust_anchor_ref":   api.StringSchema(),
			"designated_class":   api.StringSchema(),
			"chain":              api.StringSchema(), // base64-encoded opaque delegation chain
			"agent_stack_repr":   api.StringSchema(), // base64-encoded opaque agent-stack representation
			"attestation":        api.StringSchema(), // base64-encoded opaque attestation body
			"attestation_method": api.StringSchema(),
			"task_envelope":      api.StringSchema(), // base64-encoded opaque task envelope
			"scopes":             api.ArraySchema(api.StringSchema()),
			"declared_tools":     api.ArraySchema(api.StringSchema()),
			"resource_values":    api.ArraySchema(api.StringSchema()),
			"ttl_seconds":        api.IntegerSchema(),
		}, "agent_id"),
		"AGIDIssuanceAck": api.ObjectSchema(map[string]*api.Schema{
			"issuance_id":      api.StringSchema(),
			"agent_id":         api.StringSchema(),
			"trust_anchor_ref": api.StringSchema(),
			"status":           api.StringSchema(),
			"status_url":       api.StringSchema(),
			"queued_at":        api.TimestampSchema(),
		}, "issuance_id", "agent_id", "status"),
		"AGIDIssuanceStatus": api.ObjectSchema(map[string]*api.Schema{
			"issuance_id":   api.StringSchema(),
			"status":        api.StringSchema(),
			"credential_id": api.StringSchema(),
			"attempts":      api.IntegerSchema(),
			"found":         api.BooleanSchema(),
		}, "issuance_id", "status", "found"),
		"AGIDRevocationRequest": api.ObjectSchema(map[string]*api.Schema{
			"subject":            api.StringSchema(),
			"reason":             api.StringSchema(),
			"publish_downstream": api.BooleanSchema(),
		}, "subject", "reason"),
		"AGIDRevocationAck": api.ObjectSchema(map[string]*api.Schema{
			"directive_id": api.StringSchema(),
			"subject":      api.StringSchema(),
			"reason":       api.StringSchema(),
			"status":       api.StringSchema(),
			"queued_at":    api.TimestampSchema(),
		}, "directive_id", "subject", "status"),
		"AGIDDelegationChain": api.ObjectSchema(map[string]*api.Schema{
			"credential_id": api.StringSchema(),
			"records":       api.ArraySchema(api.StringSchema()), // base64-encoded opaque records
			"count":         api.IntegerSchema(),
		}, "credential_id", "records", "count"),
		"AGIDCredential": api.ObjectSchema(map[string]*api.Schema{
			"credential_id":      api.StringSchema(),
			"subject_id":         api.StringSchema(),
			"credential_der":     api.StringSchema(), // base64-encoded public credential DER
			"chain_head_digest":  api.StringSchema(),
			"chain_digest":       api.StringSchema(),
			"agent_stack_digest": api.StringSchema(),
			"not_before":         api.IntegerSchema(),
			"not_after":          api.IntegerSchema(),
			"found":              api.BooleanSchema(),
		}, "credential_id", "found"),
		"AGIDIncompleteJobs": api.ObjectSchema(map[string]*api.Schema{
			"directive_id": api.StringSchema(),
			"jobs": api.ArraySchema(api.ObjectSchema(map[string]*api.Schema{
				"credential_id": api.StringSchema(),
				"follow_on":     api.BooleanSchema(),
			}, "credential_id")),
			"count": api.IntegerSchema(),
		}, "directive_id", "jobs", "count"),
		"AGIDRevocationEvidence": api.ObjectSchema(map[string]*api.Schema{
			"directive_id":     api.StringSchema(),
			"terminal":         api.BooleanSchema(),
			"job_count":        api.IntegerSchema(),
			"no_match":         api.BooleanSchema(),
			"missing":          api.ArraySchema(api.StringSchema()),
			"evidence_digests": api.ArraySchema(api.StringSchema()),
			"artifact":         api.StringSchema(), // base64-encoded aggregate evidence artifact
		}, "directive_id", "terminal"),
		"AGIDEvidenceVerificationKey": api.ObjectSchema(map[string]*api.Schema{
			"public_der":  api.StringSchema(),
			"spki_sha256": api.StringSchema(),
		}, "public_der", "spki_sha256"),
	}
}
