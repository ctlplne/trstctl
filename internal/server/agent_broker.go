// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/config"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/broker"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/ephemeral"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/store"
)

const (
	defaultBrokerCredentialTTL = 10 * time.Minute
	maxBrokerCredentialTTL     = time.Hour
)

// AgentBrokerConfig turns on the served AI-agent / NHI broker (F61). It is
// explicit because it mints credentials: the operator/test harness supplies the
// attesters, trust domain, and policy module. Empty leaves the route fail-closed.
type AgentBrokerConfig struct {
	Enabled      bool
	TrustDomain  string
	DefaultTTL   time.Duration
	MaxTTL       time.Duration
	Attestors    []attest.Attestor
	PolicyModule string
	// RequireRegistration refuses agent IDs that no person registered. Nil means
	// yes under regulated governance and no otherwise.
	RequireRegistration *bool
}

type agentBrokerService struct {
	// The platform CA's revocation addresses go on every certificate.
	leafProfile crypto.LeafProfile
	trustDomain string
	defaultTTL  time.Duration
	maxTTL      time.Duration
	attestors   []attest.Attestor
	methods     map[string]struct{}
	policy      broker.PolicyGate
	// requireRegistration refuses IDs that no person registered.
	requireRegistration bool
	audit               auditsink.Auditor
	store               *store.Store
	log                 *events.Log
	orch                *orchestrator.Orchestrator
	caSigner            crypto.DigestSigner
	caCertDER           []byte
	caID                string
	// issuancePrecondition is the feature-neutral chain-bound issuance precondition
	// supplied by the core attach seam (Deps.BrokerIssuancePrecondition). It
	// is passed to broker.New via broker.WithIssuancePrecondition so the broker consults
	// it ONLY on its chain-bound issuance path (broker.IssueChainBound). Nil
	// leaves the seam inert and the free single-hop badge
	// (broker.Issue) unaffected (INV-A10 zero removal). The core names only the generic
	// seam type; what the precondition verifies lives entirely in the attached code.
	issuancePrecondition broker.IssuancePrecondition
	// taskEnvelopeGate is the feature-neutral AGID-05 task-envelope gate (B-7),
	// supplied by the core attach seam (AGID). Core never interprets envelope
	// bytes; it only enforces the rule that makes the binding meaningful — see
	// bindTaskEnvelope.
	taskEnvelopeGate BrokerTaskEnvelopeGate
}

type agentBrokerDeps struct {
	// The platform CA's revocation addresses go on every certificate.
	LeafProfile          crypto.LeafProfile
	Config               AgentBrokerConfig
	Store                *store.Store
	Log                  *events.Log
	Orch                 *orchestrator.Orchestrator
	CASigner             crypto.DigestSigner
	CACertDER            []byte
	CAID                 string
	Audit                auditsink.Auditor
	Policy               *policy.Engine
	IssuancePrecondition broker.IssuancePrecondition
	// RegulatedGovernance is ca.governance_mode: regulated.
	RegulatedGovernance bool
	// TaskEnvelopeGate is the AGID-05 task-envelope gate (B-7); when nil, an
	// envelope-bearing request is refused rather than downgraded.
	TaskEnvelopeGate BrokerTaskEnvelopeGate
}

func newAgentBrokerService(d agentBrokerDeps) (*agentBrokerService, error) {
	cfg := d.Config
	if !cfg.Enabled {
		return nil, nil
	}
	if strings.TrimSpace(cfg.TrustDomain) == "" {
		return nil, errors.New("server: agent broker enabled but trust domain is empty")
	}
	if d.Store == nil || d.Log == nil || d.Orch == nil {
		return nil, errors.New("server: agent broker enabled without the event-sourced mutation spine")
	}
	if d.CASigner == nil || len(d.CACertDER) == 0 {
		return nil, errors.New("server: agent broker enabled but no signer-backed issuing CA is available")
	}
	methods := map[string]struct{}{}
	for _, a := range cfg.Attestors {
		if a == nil || a.Method() == "" {
			return nil, errors.New("server: agent broker configured with an empty attestor")
		}
		if _, dup := methods[a.Method()]; dup {
			return nil, fmt.Errorf("server: agent broker configured duplicate attestor %q", a.Method())
		}
		methods[a.Method()] = struct{}{}
	}
	// Production tenants configure public verification trust through the shared
	// workload trust API. An empty process-level list is not a startup error;
	// every request still requires enabled trust belonging to its own tenant.
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = defaultBrokerCredentialTTL
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = maxBrokerCredentialTTL
	}
	if cfg.DefaultTTL > cfg.MaxTTL {
		cfg.DefaultTTL = cfg.MaxTTL
	}
	if d.Audit == nil {
		d.Audit = auditsink.Nop{}
	}
	pol := d.Policy
	if pol == nil {
		var err error
		pol, err = policy.New(policy.Config{Module: cfg.PolicyModule, Log: d.Log})
		if err != nil {
			return nil, err
		}
	}
	requireRegistration := d.RegulatedGovernance
	if cfg.RequireRegistration != nil {
		requireRegistration = *cfg.RequireRegistration
	}
	return &agentBrokerService{
		leafProfile:         d.LeafProfile,
		requireRegistration: requireRegistration,
		trustDomain:         strings.TrimSpace(cfg.TrustDomain),
		defaultTTL:          cfg.DefaultTTL,
		maxTTL:              cfg.MaxTTL,
		attestors:           append([]attest.Attestor(nil), cfg.Attestors...),
		methods:             methods,
		policy:              pol,
		audit:               d.Audit,
		store:               d.Store,
		log:                 d.Log,
		orch:                d.Orch,
		caSigner:            d.CASigner,
		caCertDER:           append([]byte(nil), d.CACertDER...),
		caID:                d.CAID,
		// Feature-neutral: nil unless the EE attach seam supplied a precondition. It is
		// consulted only on the chain-bound path, so a nil value leaves the free badge
		// unchanged (INV-A10).
		issuancePrecondition: d.IssuancePrecondition,
		taskEnvelopeGate:     d.TaskEnvelopeGate,
	}, nil
}

// BrokerIdentityAvailable reports process configuration after startup completes.
// Tenant trust and request authorization are still checked on preview/issuance.
func (s *Server) BrokerIdentityAvailable() bool { return s.agentBroker != nil }

func (s *Server) IssueBrokerAgentIdentity(ctx context.Context, tenantID, idempotencyKey string, req api.BrokerAgentIdentityRequest) (api.BrokerAgentIdentity, error) {
	if s.agentBroker == nil {
		return api.BrokerAgentIdentity{}, api.ErrBrokerUnavailable
	}
	identity, err := s.agentBroker.IssueBrokerAgentIdentity(ctx, tenantID, idempotencyKey, req)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	if err := s.ensureIssuedCredentialCRL(ctx, tenantID); err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	return identity, nil
}

// BrokerTaskEnvelopeGate verifies an AGID-05 task envelope as a precondition of
// broker issuance and returns the digest the credential should bind. It is the
// feature-neutral seam: the core names it and enforces when it must be
// consulted, while what a valid envelope IS lives entirely in the edition
// (internal/agentid/taskenv + the delegation gate's requester trust store).
type BrokerTaskEnvelopeGate func(ctx context.Context, tenantID string, envelope []byte, now time.Time) (digest []byte, err error)

// bindTaskEnvelope enforces the rule that makes a task binding worth anything:
// a caller who asks for a task-scoped credential must never receive an
// unscoped one. So an envelope present with no gate installed is REFUSED —
// silently ignoring it would hand back a broader credential than was asked
// for, which is the failure an attacker would engineer. No envelope means the
// ordinary single-hop badge, unchanged (INV-A10 zero removal).
func (s *agentBrokerService) bindTaskEnvelope(ctx context.Context, tenantID string, req api.BrokerAgentIdentityRequest) ([]byte, error) {
	if len(req.TaskEnvelope) == 0 {
		return nil, nil
	}
	if s.taskEnvelopeGate == nil {
		return nil, fmt.Errorf("%w: this server cannot verify task_envelope; send the request without it or check the server log for the agent delegation setup. No unscoped credential is issued in its place", api.ErrBrokerRejected)
	}
	digest, err := s.taskEnvelopeGate(ctx, tenantID, req.TaskEnvelope, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("%w: task envelope refused: %v", api.ErrBrokerRejected, err)
	}
	if len(digest) == 0 {
		return nil, fmt.Errorf("%w: task envelope gate returned no digest", api.ErrBrokerRejected)
	}
	return digest, nil
}

func (s *agentBrokerService) IssueBrokerAgentIdentity(ctx context.Context, tenantID, idempotencyKey string, req api.BrokerAgentIdentityRequest) (api.BrokerAgentIdentity, error) {
	if err := s.validate(tenantID, idempotencyKey, req); err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	binding, requester, err := brokerCommandBinding(ctx, tenantID, req)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	// Nothing else decides about this ID while this request does: not another
	// first use, and not a change, release or withdrawal of its binding.
	var out api.BrokerAgentIdentity
	err = s.store.WithBrokerAgent(ctx, tenantID, req.AgentID, func(ctx context.Context) error {
		out, err = s.issueForAgent(ctx, tenantID, idempotencyKey, requester, binding, req)
		return err
	})
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	return out, nil
}

func (s *agentBrokerService) issueForAgent(ctx context.Context, tenantID, idempotencyKey, requester, binding string, req api.BrokerAgentIdentityRequest) (api.BrokerAgentIdentity, error) {
	idemKey := "broker-issue:" + idempotencyKey
	recovered, err := recoverCertificatesByIssuanceKey(ctx, s.store, s.log, tenantID, idemKey)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	if len(recovered) > 1 {
		return api.BrokerAgentIdentity{}, fmt.Errorf("%w: more than one broker certificate is recorded for this command", orchestrator.ErrIdempotencyConflict)
	}
	if len(recovered) == 1 && (recovered[0].BrokerIssuance == nil ||
		!crypto.ConstantTimeEqual([]byte(recovered[0].IssuanceRequestBinding), []byte(binding))) {
		// The HTTP result cache is intentionally temporary. The certificate's
		// command binding is not: do not relabel an old certificate after cache
		// eviction, or guess missing legacy/privacy-retained-away issuance facts.
		return api.BrokerAgentIdentity{}, fmt.Errorf("%w: original broker command cannot be matched; inspect the existing certificate before starting a new command", orchestrator.ErrIdempotencyConflict)
	}
	attestors, err := resolveWorkloadAttestors(ctx, s.store, s.attestors, tenantID, strings.TrimSpace(req.Method))
	if err != nil {
		return api.BrokerAgentIdentity{}, fmt.Errorf("%w: resolve tenant attestation trust: %v", api.ErrBrokerInvalid, err)
	}
	attestors = withTPMRequest(attestors, s.store, tenantID, req.PublicKeyDER)
	if len(attestors) == 0 {
		return api.BrokerAgentIdentity{}, fmt.Errorf("%w: attestation method %q is not configured for this tenant", api.ErrBrokerInvalid, req.Method)
	}
	admission, err := s.admitAgent(ctx, tenantID, requester, req)
	if err != nil {
		if errors.Is(err, api.ErrBrokerRejected) {
			s.auditAgentRefusal(ctx, tenantID, requester, req, err)
		}
		return api.BrokerAgentIdentity{}, err
	}
	if err := s.recordAgentHistory(ctx, tenantID, admission); err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	taskDigest, err := s.bindTaskEnvelope(ctx, tenantID, req)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	if len(recovered) > 0 {
		if !admission.held {
			return api.BrokerAgentIdentity{}, agentBelongsElsewhere(req.AgentID)
		}
		return s.reverifyRecoveredBrokerIdentity(ctx, tenantID, req, admission, recovered[0], taskDigest)
	}
	ttl := s.lifetime(admission, req.TTLSeconds)

	ownerID := brokerOwnerID(tenantID, req.AgentID)
	bGraph := graph.New()
	// N0252: the issuer's signing step calls this, after the proof is verified
	// and before the key signs, so a policy denial on the attested subject,
	// selectors and requester mints nothing.
	var gate *broker.Broker
	var proofIssuer, proofSource string
	var refused error
	authorizeAttested := func(ctx context.Context, att attest.Attestation) error {
		proofIssuer, proofSource = attestedIssuer(att), att.TrustSource
		return gate.AuthorizeAttested(ctx, broker.IssueRequest{AgentID: req.AgentID, Method: req.Method,
			Scopes: append([]string(nil), req.Scopes...), Requester: requester}, att)
	}
	claim := func(ctx context.Context, att attest.Attestation) error {
		err := s.claimAgent(ctx, tenantID, req.AgentID, admission, att)
		if errors.Is(err, api.ErrBrokerRejected) {
			refused = err
			s.auditAgentRefusal(ctx, tenantID, requester, req, err)
		}
		return err
	}
	verifier, err := attest.NewVerifier(attest.Config{
		TenantID:  tenantID,
		Attestors: attestors,
		Audit:     s.audit,
		Graph:     bGraph,
	})
	if err != nil {
		return api.BrokerAgentIdentity{}, fmt.Errorf("%w: verifier is invalid: %v", api.ErrBrokerInvalid, err)
	}
	issuer, err := ephemeral.New(ephemeral.Config{
		TenantID: tenantID,
		Verifier: verifier,
		Sign:     s.sign(tenantID, req.AgentID, authorizeAttested, claim),
		// The signing step still refuses a proof that was used before.
		RecordAfterSigning: true,
		Policy: ephemeral.TTLPolicy{
			// This issuer is request-local. Carry the exact policy-bounded request
			// lifetime into its signing policy instead of silently using the default.
			Default: ttl,
			Max:     s.maxTTL,
		},
		Idem:  ephemeral.NewMemoryIdempotencer(),
		Audit: s.audit,
	})
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	// Attach the feature-neutral chain-bound issuance precondition when the attach seam
	// supplied one. WithIssuancePrecondition(nil) is a no-op, so servers without one
	// construct the exact single-hop broker they did before, and the served path
	// below (which calls b.Issue, the free single-hop path) never consults the
	// precondition regardless — only broker.IssueChainBound does (INV-A10 zero removal).
	b, err := broker.New(broker.Config{
		TenantID: tenantID,
		Issuer:   issuer,
		Policy:   s.policy,
		Graph:    bGraph,
		Audit:    s.audit,
		Revoker:  brokerDiscardRevoker{audit: s.audit},
		// The signing step below asks the policy, with everything it knows.
		AuthorizedAtSigning: true,
	}, broker.WithIssuancePrecondition(s.issuancePrecondition))
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	gate = b
	identity, err := b.Issue(ctx, broker.IssueRequest{
		AgentID:        req.AgentID,
		Method:         req.Method,
		Payload:        req.Payload,
		PublicKeyDER:   req.PublicKeyDER,
		Scopes:         append([]string(nil), req.Scopes...),
		IdempotencyKey: idemKey,
		Requester:      requester,
	})
	if err != nil {
		if refused != nil {
			return api.BrokerAgentIdentity{}, refused
		}
		if errors.Is(err, errAttestedProofBound) {
			reference := verifier.Refuse(ctx, req.Method, "the proof was already used for another key")
			return api.BrokerAgentIdentity{}, fmt.Errorf("%w: %s", api.ErrBrokerRejected,
				auditsink.RefusalSentence(brokerRefusalText(err), "", reference))
		}
		if strings.Contains(err.Error(), "verification failed") {
			// N0143: the verifier's text stays in the log, not the response.
			slog.WarnContext(ctx, "agent broker: proof verification failed",
				slog.String("tenant_id", tenantID), slog.String("method", req.Method), slog.String("error", err.Error()))
			return api.BrokerAgentIdentity{}, fmt.Errorf("%w: %s", api.ErrBrokerRejected, proofRefusal(err))
		}
		if strings.Contains(err.Error(), "policy denied") || strings.Contains(err.Error(), "refused") {
			return api.BrokerAgentIdentity{}, fmt.Errorf("%w: %s", api.ErrBrokerRejected, brokerRefusalText(err))
		}
		return api.BrokerAgentIdentity{}, err
	}
	owner, err := s.orch.EnsureOwner(ctx, tenantID, ownerID, store.OwnerWorkload, req.AgentID, "")
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	info, err := certinfo.Inspect(identity.CertDER)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	nb, na := info.NotBefore, info.NotAfter
	recorded, err := s.orch.RecordCertificate(ctx, tenantID, store.Certificate{
		CAID: s.caID, OwnerID: &owner.ID, Subject: info.Subject, SANs: sansOf(info),
		Issuer: info.Issuer, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
		KeyAlgorithm: info.KeyAlgorithm, NotBefore: &nb, NotAfter: &na,
		Source: "broker:" + identity.Attestation.Method, CertificateDER: append([]byte(nil), identity.CertDER...),
		IssuanceIdempotencyKey: idemKey, EnrollmentProtocol: "broker",
		IssuanceRequestBinding: binding,
		BrokerIssuance: &store.BrokerIssuance{
			AgentID: identity.AgentID, Subject: identity.Subject, Method: identity.Attestation.Method,
			OwnerID: owner.ID, Scopes: append([]string(nil), identity.Scopes...),
			TaskEnvelopeDigest: hex.EncodeToString(taskDigest), RequestedTTLSeconds: req.TTLSeconds,
			EffectiveTTLSeconds: int64(ttl / time.Second),
			RequestedBy:         requester,
			Issuer:              proofIssuer,
			TrustSource:         proofSource,
		},
		// The agent supplied only its public key. Do not invent a storage,
		// exportability, or hardware-security claim for the unseen private key.
		KeyOrigin: string(custody.OriginRequester),
	})
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	resp := brokerResponseFromIdentity(owner.ID, identity, recorded.ID)
	if len(taskDigest) > 0 {
		resp.TaskEnvelopeDigest = hex.EncodeToString(taskDigest)
		// The certificate.recorded event above is authoritative for this binding.
		// This additional audit notification is not the recovery source of truth.
		_ = auditsink.Emit(ctx, s.audit, nil, "broker.agent_identity.task_bound", tenantID,
			brokerAuditJSON(struct {
				AgentID            string `json:"agent_id"`
				CredentialID       string `json:"credential_id"`
				TaskEnvelopeDigest string `json:"task_envelope_digest"`
			}{req.AgentID, identity.CredentialID, resp.TaskEnvelopeDigest}))
	}
	return resp, nil
}

// The caller has already matched the durable authenticated-command binding and
// rechecked tenant trust and any task gate. This stage rechecks current proof and
// scope policy before returning the original public certificate; it never signs.
func (s *agentBrokerService) reverifyRecoveredBrokerIdentity(ctx context.Context, tenantID string, req api.BrokerAgentIdentityRequest, admission brokerAdmission, certificate store.Certificate, taskDigest []byte) (api.BrokerAgentIdentity, error) {
	facts := certificate.BrokerIssuance
	if facts == nil {
		return api.BrokerAgentIdentity{}, fmt.Errorf("%w: original broker issuance facts are unavailable", orchestrator.ErrIdempotencyConflict)
	}
	att, err := s.verifyAndAuthorize(ctx, tenantID, req)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	if att.Subject != facts.Subject || att.Method != facts.Method || hex.EncodeToString(taskDigest) != facts.TaskEnvelopeDigest {
		return api.BrokerAgentIdentity{}, fmt.Errorf("%w: current verification no longer matches the recorded broker identity or task", api.ErrBrokerRejected)
	}
	if !admission.agent.Admits(att.Method, att.Subject, attestedIssuer(att), att.TrustSource) {
		return api.BrokerAgentIdentity{}, agentBelongsElsewhere(req.AgentID)
	}
	resp, err := brokerResponseFromCertificate(facts.AgentID, facts.OwnerID, facts.Scopes, certificate, att)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	// The supplied task was reverified, so an expired envelope refuses rather
	// than silently returning the old credential with a guessed binding.
	resp.TaskEnvelopeDigest = facts.TaskEnvelopeDigest
	return resp, nil
}

// Only public command dimensions and one-way proof digests are serialized.
// The authenticated principal comes from the server context, never JSON input.
// This supplements (does not replace) the HTTP recorder's exact-body binding.
// The principal is returned too: it is the person or workload that delegated to
// the agent, recorded as the issuance's requester (Q4).
func brokerCommandBinding(ctx context.Context, tenantID string, req api.BrokerAgentIdentityRequest) (string, string, error) {
	principal, err := api.AuthenticatedPrincipalSubject(ctx)
	if err != nil {
		return "", "", err
	}
	canonical, err := json.Marshal(struct {
		Purpose            string   `json:"purpose"`
		TenantID           string   `json:"tenant_id"`
		Requester          string   `json:"requester"`
		AgentID            string   `json:"agent_id"`
		Method             string   `json:"method"`
		Scopes             []string `json:"scopes"`
		TTLSeconds         int64    `json:"ttl_seconds"`
		PayloadSHA256      string   `json:"payload_sha256"`
		PublicKeySHA256    string   `json:"public_key_sha256"`
		TaskEnvelopeSHA256 string   `json:"task_envelope_sha256"`
	}{
		Purpose: "trstctl.broker-issue.v1", TenantID: tenantID, Requester: principal,
		AgentID: req.AgentID, Method: req.Method, Scopes: req.Scopes, TTLSeconds: req.TTLSeconds,
		PayloadSHA256: crypto.SHA256Hex(req.Payload), PublicKeySHA256: crypto.SHA256Hex(req.PublicKeyDER),
		TaskEnvelopeSHA256: crypto.SHA256Hex(req.TaskEnvelope),
	})
	if err != nil {
		return "", "", err
	}
	return crypto.SHA256Hex(canonical), principal, nil
}

func (s *agentBrokerService) validate(tenantID, idempotencyKey string, req api.BrokerAgentIdentityRequest) error {
	if tenantID == "" {
		return fmt.Errorf("%w: tenant is required", api.ErrBrokerInvalid)
	}
	if idempotencyKey == "" {
		return fmt.Errorf("%w: idempotency key is required", api.ErrBrokerInvalid)
	}
	if strings.TrimSpace(req.AgentID) == "" {
		return fmt.Errorf("%w: agent_id is required", api.ErrBrokerInvalid)
	}
	if len(req.PublicKeyDER) == 0 {
		return fmt.Errorf("%w: public key is required", api.ErrBrokerInvalid)
	}
	method := strings.TrimSpace(req.Method)
	if _, ok := s.methods[method]; !ok && !supportedAttestedIssuanceMethod(method) {
		return fmt.Errorf("%w: unknown attestation method %q", api.ErrBrokerInvalid, method)
	}
	if len(req.Scopes) == 0 {
		return fmt.Errorf("%w: at least one scope is required", api.ErrBrokerInvalid)
	}
	return nil
}

func (s *agentBrokerService) ttl(seconds int64) time.Duration {
	if seconds <= 0 {
		return s.defaultTTL
	}
	// Clamp before multiplying: an untrusted int64 must never wrap a duration.
	if seconds > int64(s.maxTTL/time.Second) {
		return s.maxTTL
	}
	return time.Duration(seconds) * time.Second
}

func (s *agentBrokerService) verifyAndAuthorize(ctx context.Context, tenantID string, req api.BrokerAgentIdentityRequest) (attest.Attestation, error) {
	attestors, err := resolveWorkloadAttestors(ctx, s.store, s.attestors, tenantID, strings.TrimSpace(req.Method))
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("%w: resolve tenant trust: %v", api.ErrBrokerInvalid, err)
	}
	attestors = withTPMRequest(attestors, s.store, tenantID, req.PublicKeyDER)
	if len(attestors) == 0 {
		return attest.Attestation{}, fmt.Errorf("%w: no enabled attestation trust for this tenant", api.ErrBrokerInvalid)
	}
	verifier, err := attest.NewVerifier(attest.Config{
		TenantID:  tenantID,
		Attestors: attestors,
		Audit:     s.audit,
	})
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("%w: verifier is invalid: %v", api.ErrBrokerInvalid, err)
	}
	att, err := verifier.Verify(ctx, req.Method, req.Payload)
	if err != nil {
		// N0143: log the verifier's text; the caller gets a closed reason.
		slog.WarnContext(ctx, "agent broker: proof verification failed",
			slog.String("tenant_id", tenantID), slog.String("method", req.Method), slog.String("error", err.Error()))
		return attest.Attestation{}, fmt.Errorf("%w: %s", api.ErrBrokerRejected, proofRefusal(err))
	}
	// N0252: the policy decides with the verified attestation and the requester.
	requester, _ := api.AuthenticatedPrincipalSubject(ctx)
	attested, err := s.policy.Evaluate(ctx, policy.Input{
		Action: policy.ActionIssue, TenantID: tenantID, Subject: req.AgentID, Actor: requester,
		Attrs: map[string]any{
			"agent_id": req.AgentID, "scopes": req.Scopes, "attestation_method": att.Method,
			"attested_subject": att.Subject, "attested_selectors": append([]string(nil), att.Selectors...),
			"requester": requester, "attestation_checked": true,
		},
	})
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("%w: policy evaluation failed", api.ErrBrokerRejected)
	}
	if !attested.Allow {
		return attest.Attestation{}, fmt.Errorf("%w: policy denied agent %q: %s", api.ErrBrokerRejected, req.AgentID, attested.Reason)
	}
	return att, nil
}

// brokerDiscardRevoker is the broker's Revoker: an identity the attested policy
// refused after minting is never recorded or returned, so there is no
// certificate row to revoke; the refusal is audited against its credential id.
type brokerDiscardRevoker struct{ audit auditsink.Auditor }

func (r brokerDiscardRevoker) Revoke(ctx context.Context, tenantID, credentialID string) error {
	return auditsink.Emit(ctx, r.audit, nil, "agent.identity.refused", tenantID,
		brokerAuditJSON(struct {
			CredentialID string `json:"credential_id"`
			Reason       string `json:"reason"`
		}{credentialID, "discarded after attested policy denial"}))
}

func (s *agentBrokerService) sign(tenantID, agentID string, authorize, claim func(context.Context, attest.Attestation) error) ephemeral.SignFunc {
	return func(ctx context.Context, att attest.Attestation, pubDER []byte, ttl time.Duration) ([]byte, error) {
		if authorize != nil {
			if err := authorize(ctx, att); err != nil {
				return nil, err
			}
		}
		spiffeID, err := brokerSPIFFEID(s.trustDomain, tenantID, agentID, att.Method, att.Subject)
		if err != nil {
			return nil, err
		}
		if err := refuseProtectedWorkloadName(ctx, s.store, tenantID, spiffeID); err != nil {
			return nil, fmt.Errorf("%w: %w", api.ErrBrokerRejected, err)
		}
		if err := refuseCompromisedPublicKey(ctx, s.store, tenantID, pubDER); err != nil {
			return nil, err
		}
		// C0093: a static proof mints only for the key its workload first used.
		if err := bindStaticAttestedProof(ctx, s.store, tenantID, "broker", att, pubDER); err != nil {
			return nil, err
		}
		// Last, so that only a request that would otherwise be signed takes a
		// free ID.
		if err := claim(ctx, att); err != nil {
			return nil, err
		}
		return crypto.SignSVID(s.caCertDER, s.caSigner, pubDER, spiffeID, ttl,
			tenantBoundPlatformRevocationProfile(s.leafProfile, tenantID).Pointers())
	}
}

func brokerResponseFromIdentity(ownerID string, identity broker.AgentIdentity, certificateID string) api.BrokerAgentIdentity {
	return api.BrokerAgentIdentity{
		AgentID:        identity.AgentID,
		NodeID:         "wl:" + ownerID,
		Subject:        identity.Subject,
		CredentialID:   identity.CredentialID,
		CertificateID:  certificateID,
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertDER})),
		SPIFFEID:       certificateSPIFFEID(identity.CertDER),
		Scopes:         append([]string(nil), identity.Scopes...),
		NotAfter:       identity.NotAfter,
		Attestation:    identity.Attestation,
	}
}

func brokerResponseFromCertificate(agentID, ownerID string, scopes []string, cert store.Certificate, att attest.Attestation) (api.BrokerAgentIdentity, error) {
	if len(cert.CertificateDER) == 0 {
		return api.BrokerAgentIdentity{}, errors.New("server: broker recovered certificate without DER")
	}
	info, err := certinfo.Inspect(cert.CertificateDER)
	if err != nil {
		return api.BrokerAgentIdentity{}, err
	}
	return api.BrokerAgentIdentity{
		AgentID:        agentID,
		NodeID:         "wl:" + ownerID,
		Subject:        att.Subject,
		CredentialID:   "cred:" + crypto.SHA256Hex(cert.CertificateDER),
		CertificateID:  cert.ID,
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.CertificateDER})),
		SPIFFEID:       certificateSPIFFEID(cert.CertificateDER),
		Scopes:         append([]string(nil), scopes...),
		NotAfter:       info.NotAfter,
		Attestation:    att,
	}, nil
}

func brokerOwnerID(tenantID, agentID string) string {
	return orchestrator.BrokerAgentOwnerID(tenantID, agentID)
}

func brokerSPIFFEID(trustDomain, tenantID, agentID, method, subject string) (string, error) {
	return workloadSPIFFEID(trustDomain, workloadIdentityScope{TenantID: tenantID, Method: method, Kind: "broker", AgentID: agentID}, subject)
}

func brokerAuditor(log *events.Log) auditsink.Auditor {
	if log == nil {
		return auditsink.Nop{}
	}
	return audit.NewAuditor(log)
}

// agentBrokerFromConfig maps the operator's config onto the brokered mint.
//
// Attestors stay per-tenant from the workload attester-trust API rather than
// process-wide, for the reason AUD-10's fix gives: baking a process-wide
// attestor list into config makes one tenant's trust decision every tenant's.
func agentBrokerFromConfig(c config.AgentBroker) AgentBrokerConfig {
	out := AgentBrokerConfig{
		Enabled:             c.Enabled,
		TrustDomain:         strings.TrimSpace(c.TrustDomain),
		PolicyModule:        strings.TrimSpace(c.PolicyModule),
		RequireRegistration: c.RequireRegistration,
	}
	// A malformed duration leaves zero so the built-in bound applies. Silently
	// substituting a LONGER lifetime than the operator wrote is the dangerous
	// direction, and zero cannot do that.
	if d, err := time.ParseDuration(strings.TrimSpace(c.DefaultTTL)); err == nil {
		out.DefaultTTL = d
	}
	if d, err := time.ParseDuration(strings.TrimSpace(c.MaxTTL)); err == nil {
		out.MaxTTL = d
	}
	return out
}

// brokerAuditJSON encodes an audit payload with encoding/json so a caller-chosen
// control character in agent_id cannot make the payload invalid JSON, which the
// audit sink would replace with a digest stub (N0251).
func brokerAuditJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// brokerRefusalText is a refusal without the names of the packages it passed.
func brokerRefusalText(err error) string {
	text := err.Error()
	for _, prefix := range []string{"ephemeral: sign: ", "ephemeral: refused — ", "ephemeral: ", "broker: "} {
		text = strings.TrimPrefix(text, prefix)
	}
	return text
}

// proofRefusal is what the sender of a proof that did not verify reads.
func proofRefusal(err error) string {
	var rejected *attest.Rejected
	if !errors.As(err, &rejected) {
		return attestedRejectionReason
	}
	return auditsink.RefusalSentence(attestedRejectionReason, rejected.Class, rejected.Reference)
}
