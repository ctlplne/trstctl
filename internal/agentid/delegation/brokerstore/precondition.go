// SPDX-License-Identifier: BUSL-1.1

package brokerstore

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/broker"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/signing"
)

// precondition.go is the AGID-07b control-plane precondition: the REAL
// broker.IssuancePrecondition that AGID-07a's fail-closed placeholder is replaced by. It
// is consulted by the core broker ONLY on its chain-bound issuance path
// (broker.IssueChainBound), BEFORE any key op, and it approves (returns nil) only after
// every chain-bound precondition has passed. Any refusal returns a non-nil error and the
// broker mints NOTHING (INV-A1 ordering is the core seam's; this precondition is what
// makes the chain-bound path verify).
//
// It lives in the CONTROL-PLANE-ONLY brokerstore package (NOT the signer-linked
// delegation package) because it consults the S10.1 policy engine (internal/policy) and
// the datastore-backed recorder — both of which transitively link database/sql. Keeping it
// out of `delegation` is what preserves AN-4: the isolated signer imports
// delegation.NewSignerGate but never this package, so the signer's closure links no SQL
// driver and no message bus (TestSignerDependencyClosure).
//
// The ordering it enforces on a chain-bound request, ALL before the broker's mint:
//   1. Policy gate (S10.1 / AGID-claim-14): evaluate agent id + requested authority +
//      attestation method. A DENY performs NO key op and emits an audit event carrying
//      the denial reason.
//   2. In-signer verification (AGID-04, AGID-claim-1 / INV-A1): re-invoke the AGID-04 Gate's
//      VerifyIssuancePreconditions over the resolved chain + attestation. A non-approving
//      decision refuses (no key op). This guarantees the broker never issues a chain-bound
//      credential the signer did not verify.
//   3. Sub-hour TTL ceiling (AGID-claims-7/26 / INV-A7): derive the credential lifetime as the
//      minimum validity along the chain, clamped strictly sub-hour. An over-long request
//      is refused; validity is determinable from the credential alone (no revocation
//      status is queried).
//   4. Attestation binding + replay refusal (AGID-claim-9 / INV-A6): record the verified
//      attestation bound to the issuance it justifies; a second issuance presenting the
//      same attestation evidence is refused (the durable unique index rejects it).
//   5. Idempotency (AGID-claim-15 / AN-5): the whole record step runs under the idempotency
//      key, so N identical requests yield exactly one issuance event.
//
// This precondition holds NO issuance key and mints nothing itself. The AGID-04 gate it
// consults holds only a refusal-signing key; the actual keygen/certify is the broker's,
// after this returns nil. So INV-A1 is preserved by construction: the precondition
// verifies, the key op is the broker's.
//
// Zero removal (INV-A10): the free single-hop attested-ephemeral badge (broker.Issue)
// never routes through a precondition, so attaching this one neither gates, moves, nor
// degrades it. Only broker.IssueChainBound consults it.

// Precondition errors.
var (
	// ErrPolicyDenied is returned when the S10.1 policy gate denies the chain-bound
	// issuance. The audit event carrying the denial reason has already been emitted
	// (AGID-claim-14). No key op is performed.
	ErrPolicyDenied = errors.New("brokerstore: chain-bound issuance denied by policy")
	// ErrSignerRefused is returned when the AGID-04 in-signer gate refuses the chain +
	// attestation (INV-A1). No key op is performed. The "mints only on verified
	// attestation" refusal (AGID-claim-26 / INV-A6) surfaces as ErrSignerRefused too: the
	// AGID-04 gate refuses when a required attestation is absent or invalid, before any
	// key op.
	ErrSignerRefused = errors.New("brokerstore: in-signer verification refused the chain-bound issuance")
	// ErrNoRequestContext is returned when the precondition cannot resolve the
	// chain-bound request context (chain envelopes / attestation / policy attrs) for a
	// view. Fail-closed: an unresolved chain-bound request is refused, never minted on a
	// bare view.
	ErrNoRequestContext = errors.New("brokerstore: no chain-bound request context resolved for the issuance view")
	// ErrNoPolicyGate is returned when the precondition is asked to evaluate but no
	// policy gate is configured. Fail-closed.
	ErrNoPolicyGate = errors.New("brokerstore: no policy gate configured for the chain-bound precondition")
	// ErrNoSignerGate is returned when the precondition is asked to verify but no
	// AGID-04 gate is configured. Fail-closed: without in-signer verification the
	// chain-bound path must not mint.
	ErrNoSignerGate = errors.New("brokerstore: no in-signer gate configured for the chain-bound precondition")
)

// PolicyEvaluator is the narrow S10.1 policy decision seam the precondition consults
// (AGID-claim-14). policy.Engine (via broker.PolicyGate) satisfies it. It is an interface so
// the precondition is testable with a fake and does not force the policy engine into the
// test closure.
type PolicyEvaluator interface {
	Evaluate(ctx context.Context, in policy.Input) (policy.Decision, error)
}

// Compile-time proof that the S10.1 engine (through broker's gate) is a valid evaluator.
var _ PolicyEvaluator = (broker.PolicyGate)(nil)

// ChainBoundRequest is the resolved, AGID-private context for one chain-bound
// issuance: the self-describing delegation chain to verify, the attestation evidence, the
// agent-stack representation to bind, the designated authority class, and the requested
// TTL. The generic broker.IssuanceView the core forwards carries only public scalars
// (agent id, method, idempotency key); the AGID control plane resolves the rest out of band
// (the chain/attestation the caller shipped over its own API), which is exactly the split
// the AGID-04a seam already uses in the signer (the core forwards opaque bodies; the
// AGID code owns their meaning).
type ChainBoundRequest struct {
	// Chain is the self-describing delegation chain (root-first), each hop carrying its
	// delegator public key DER + signed Record.
	Chain []delegation.RecordEnvelope
	// DesignatedClass names the authority class the chain head is designated as, keying
	// the min-attestation-class policy (AGID-claim-10).
	DesignatedClass string
	// Attestation is the opaque attestation-evidence body (type + payload) presented with
	// the request. Required when a designated class demands a minimum attestation class or
	// in the attestation-gated fallback (AGID-claim-26).
	Attestation []byte
	// AttestationMethod names the method that produced Attestation.
	AttestationMethod string
	// SubjectRepr is the agent-stack representation to bind (AGID-03). Optional in the
	// chain-only fallback (AGID-claim-31).
	SubjectRepr []byte
	// DeclaredTools is the manifest represented by SubjectRepr. The signer
	// recomputes its digest and intersects it with the signed chain head.
	DeclaredTools []string
	// Envelope carries the encoded task envelope a chain head references (AGID-05).
	Envelope []byte
	// HeadKeyProof is the delegate's proof of the key the chain's final record
	// commits to (C0051), carried to the signer unchanged.
	HeadKeyProof []byte
	// ReachabilityVerdict carries the encoded signed reachability verdict (AGID-06).
	ReachabilityVerdict []byte
	// TrustAnchorRef is the asserted trust-anchor reference for the request (a subject
	// handle), forwarded to the signer gate for refusal attribution.
	TrustAnchorRef string
	// RequestedTTL is the caller-requested credential lifetime. Zero (or negative) means
	// "no explicit request": the precondition derives the lifetime from the chain,
	// clamped sub-hour (AGID-claim-7 / INV-A7). A positive value exceeding the chain ceiling
	// is refused.
	RequestedTTL time.Duration
	// PolicyAttrs are extra attributes merged into the policy input (beyond agent id,
	// scopes, attestation method the view already carries). Optional.
	PolicyAttrs map[string]any
}

// RequestResolver resolves the AGID-private ChainBoundRequest for a generic issuance
// view. The AGID control plane implements it (keyed by the request's idempotency key, which
// the view carries), staging the chain/attestation the caller shipped over the AGID API
// before invoking broker.IssueChainBound. found=false means no chain-bound context was
// staged for this view — the precondition then fails closed (ErrNoRequestContext),
// refusing rather than minting on a bare view.
type RequestResolver interface {
	Resolve(ctx context.Context, view broker.IssuanceView) (ChainBoundRequest, bool, error)
}

// RequestResolverFunc adapts a bare function to RequestResolver.
type RequestResolverFunc func(ctx context.Context, view broker.IssuanceView) (ChainBoundRequest, bool, error)

// Resolve implements RequestResolver.
func (f RequestResolverFunc) Resolve(ctx context.Context, view broker.IssuanceView) (ChainBoundRequest, bool, error) {
	return f(ctx, view)
}

// Config configures the real chain-bound precondition. Every field is optional at
// construction so the fail-closed default wiring (before AGID-INT-WIRE provisions the
// gate/policy/store) builds a precondition that refuses every chain-bound request —
// exactly the AGID-07a placeholder's stance — while being the real type that verifies once
// provisioned.
type Config struct {
	// Gate is the AGID-04 in-signer verify-before-keygen gate. The precondition
	// RE-INVOKES its VerifyIssuancePreconditions on every chain-bound request (and every
	// renewal) BEFORE any key op (INV-A1). Nil ⇒ every chain-bound request is refused
	// (ErrNoSignerGate), fail-closed.
	//
	// It is the generic signing.IssuanceGate interface, NOT the concrete *delegation.Gate,
	// so the SAME precondition drives EITHER an in-process gate (a *delegation.Gate, when
	// the signer is co-resident, as tests use) OR a REMOTE gate over the signer transport
	// (a control-plane adapter that calls the signer's GatedIssue RPC — the AGID-INT-WIRE
	// production path, so the chain/attestation is verified inside the isolated AN-4 signer
	// and the credential is minted there, with only public material returned). Both satisfy
	// signing.IssuanceGate; the precondition neither knows nor cares which it holds.
	Gate signing.IssuanceGate
	// Policy is the S10.1 decision gate (AGID-claim-14). Nil ⇒ every chain-bound request is
	// refused (ErrNoPolicyGate), fail-closed.
	Policy PolicyEvaluator
	// Resolver resolves the AGID-private chain-bound context for a view. Nil ⇒ every
	// chain-bound request is refused (ErrNoRequestContext), fail-closed.
	Resolver RequestResolver
	// Recorder persists the attestation binding + issuance + AN-6 outbox intent and
	// refuses replays (AGID-claim-9 / INV-A6). Nil ⇒ persistence is refused
	// (delegation.ErrNoBindingStore), fail-closed: the chain-bound path never mints
	// without a durable replay defense. The production *Recorder satisfies it.
	Recorder delegation.IssuanceBindingRecorder
	// Idem is the AN-5 idempotencer guarding the record step so N identical requests
	// yield exactly one issuance event (AGID-claim-15). Nil ⇒ an in-memory idempotencer is
	// used (single-node/test); production supplies the PostgreSQL-backed one.
	Idem Idempotencer
	// Audit is the AN-2 sink the policy-denial reason is emitted to (AGID-claim-14). Nil ⇒
	// no-op.
	Audit auditsink.Auditor
	// Clock supplies the current time for the TTL-ceiling derivation. Nil ⇒ time.Now.
	Clock func() time.Time
}

// Idempotencer records an idempotency key with its result so a replay returns the
// original result without re-executing (AN-5). It mirrors the ephemeral issuer's seam so
// the same PostgreSQL-backed orchestrator.Idempotency satisfies both.
type Idempotencer interface {
	Do(ctx context.Context, tenantID, key string, fn func(context.Context) ([]byte, error)) ([]byte, error)
}

// memoryIdempotencer is an in-memory Idempotencer for single-node deployments and tests:
// a successful result is recorded and replayed for the same (tenant,key); an error
// releases the claim so a later retry can succeed. Production supplies the
// PostgreSQL-backed orchestrator.Idempotency.
type memoryIdempotencer struct {
	mu   sync.Mutex
	done map[string][]byte
}

// NewMemoryIdempotencer constructs an in-memory Idempotencer (single-node / test). It
// satisfies Idempotencer so a Config with a nil Idem defaults to it.
func NewMemoryIdempotencer() Idempotencer {
	return &memoryIdempotencer{done: map[string][]byte{}}
}

// Do records a successful result for (tenantID,key) and replays it on a repeat; an error
// leaves nothing recorded so a retry re-executes. A concurrent duplicate is serialized by
// the mutex; the first to complete records, the second replays.
func (m *memoryIdempotencer) Do(ctx context.Context, tenantID, key string, fn func(context.Context) ([]byte, error)) ([]byte, error) {
	full := tenantID + "|" + key
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.done[full]; ok {
		return r, nil
	}
	res, err := fn(ctx)
	if err != nil {
		return nil, err
	}
	m.done[full] = res
	return res, nil
}

// BrokerPrecondition is the real chain-bound issuance precondition (AGID-claims-7/8/9/14/15/26).
// It satisfies broker.IssuancePrecondition. Construct it with NewBrokerPrecondition.
type BrokerPrecondition struct {
	cfg Config
}

// Compile-time assertions that the real precondition satisfies both core seams: the base
// precondition for in-process tests and the optional public-result seam for the production
// signer transport, where GatedIssue mints inside the isolated signer and returns public
// credential material.
var (
	_ broker.IssuancePrecondition           = (*BrokerPrecondition)(nil)
	_ broker.IssuancePreconditionWithResult = (*BrokerPrecondition)(nil)
)

// NewFailClosedBrokerPrecondition builds the REAL chain-bound precondition in its
// fail-closed default form (all dependencies nil), for the AGID activation block in
// cmd/trstctl/attach_families.go. It REPLACES the AGID-07a placeholder: it is the production
// *BrokerPrecondition type, so once AGID-INT-WIRE provisions the gate, policy, resolver,
// and store the SAME type verifies for real — but until then every chain-bound request is
// refused (no gate ⇒ ErrNoSignerGate, no policy ⇒ ErrNoPolicyGate, no resolver ⇒
// ErrNoRequestContext), exactly the placeholder's fail-closed stance. A deployment
// whose substrate is not wired gets a refusal, never an unverified
// chain-bound credential (INV-A1). The free single-hop badge is untouched: this hook is
// consulted ONLY on broker.IssueChainBound (INV-A10).
func NewFailClosedBrokerPrecondition() *BrokerPrecondition {
	return NewBrokerPrecondition(Config{})
}

// NewBrokerPrecondition builds the real chain-bound precondition. It fails closed by
// construction: a precondition built with any of gate/policy/resolver/recorder nil
// refuses the corresponding step, so a deployment without the
// provisioned dependencies gets a refusal, never an unverified chain-bound credential.
func NewBrokerPrecondition(cfg Config) *BrokerPrecondition {
	if cfg.Audit == nil {
		cfg.Audit = auditsink.Nop{}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Idem == nil {
		cfg.Idem = NewMemoryIdempotencer()
	}
	return &BrokerPrecondition{cfg: cfg}
}

// CheckIssuancePrecondition is the broker.IssuancePrecondition entry point. It runs the
// full chain-bound gauntlet (policy → in-signer verify → TTL ceiling → attestation
// bind/replay under idempotency) and returns nil ONLY when every step approves. Any
// refusal returns a non-nil error and the broker mints nothing. It performs no key
// operation.
func (p *BrokerPrecondition) CheckIssuancePrecondition(ctx context.Context, view broker.IssuanceView) error {
	_, err := p.evaluate(ctx, view, false)
	return err
}

// CheckIssuancePreconditionResult runs the same gauntlet as CheckIssuancePrecondition and
// returns a public credential result when the configured gate is the production signer
// transport (GatedIssue), because that RPC verifies and mints inside the AN-4 signer. When
// the configured gate is an in-process verifier that approves without minting, the result is
// empty and the core broker falls back to its ordinary local issuer after the approval.
func (p *BrokerPrecondition) CheckIssuancePreconditionResult(ctx context.Context, view broker.IssuanceView) (broker.IssuancePreconditionResult, error) {
	result, err := p.evaluate(ctx, view, false)
	if err != nil {
		return broker.IssuancePreconditionResult{}, err
	}
	if len(result.decision.EncodedRecord) == 0 {
		return broker.IssuancePreconditionResult{}, nil
	}
	return broker.IssuancePreconditionResult{
		CredentialID: result.credentialID,
		Subject:      view.AgentID,
		CertDER:      append([]byte(nil), result.decision.EncodedRecord...),
		NotAfter:     result.notAfter,
	}, nil
}

// evaluate is the shared gauntlet for both issuance and renewal (CheckRenewalPrecondition
// calls it with renewal=true, which is identical here in effect — a renewal re-invokes the
// SAME policy + in-signer verification before any key op, AGID-claim-8 — the flag exists only to
// tag the audit trail and to document that no step is skipped on renewal).
func (p *BrokerPrecondition) evaluate(ctx context.Context, view broker.IssuanceView, renewal bool) (evaluationResult, error) {
	// Resolve the AGID-private chain-bound context. Fail closed if none staged.
	if p.cfg.Resolver == nil {
		return evaluationResult{}, ErrNoRequestContext
	}
	req, ok, err := p.cfg.Resolver.Resolve(ctx, view)
	if err != nil {
		return evaluationResult{}, fmt.Errorf("brokerstore: resolve chain-bound request: %w", err)
	}
	if !ok {
		return evaluationResult{}, ErrNoRequestContext
	}

	// (1) Policy gate (AGID-claim-14): a DENY performs NO key op and emits an audit event with
	// the denial reason. This runs FIRST so a denied request never reaches the signer or a
	// key op.
	if err := p.checkPolicy(ctx, view, req); err != nil {
		return evaluationResult{}, err
	}

	// (2) Sub-hour TTL ceiling (AGID-claims-7/26 / INV-A7): derive the exact validity window
	// before the signer RPC so the in-signer key op certifies only this bounded lifetime.
	// No revocation status is queried — validity is determinable from the credential alone.
	now := p.cfg.Clock()
	ttl, err := delegation.SubHourCeiling(req.Chain, now, req.RequestedTTL)
	if err != nil {
		return evaluationResult{}, err
	}

	// (2a) Reservation (C0278, C0279): the issuance and a digest of what the
	// signer is about to verify are written down before the signer can mint,
	// so a mint whose record step then fails is not missing from the log.
	if reserver, ok := p.cfg.Recorder.(delegation.IssuanceReserver); ok {
		digest, err := reservationDigest(req)
		if err != nil {
			return evaluationResult{}, err
		}
		if err := reserver.ReserveIssuance(ctx, view.TenantID, view.IdempotencyKey, view.AgentID, digest); err != nil {
			return evaluationResult{}, fmt.Errorf("brokerstore: reserve issuance before the signer: %w", err)
		}
	}

	// (3) In-signer verification + signer-held key op (AGID-04, AGID-claim-1 / INV-A1):
	// re-invoke the AGID-04 gate over the resolved chain + attestation, carrying the exact
	// sub-hour validity bounds. A non-approving decision refuses. On a renewal this is the
	// SAME full verification (AGID-claim-8) — nothing is trusted from a prior issuance.
	decision, err := p.verifyInSigner(ctx, view.TenantID, req, now.Unix(), now.Add(ttl).Unix())
	if err != nil {
		return evaluationResult{}, err
	}

	// (4)+(5) Attestation binding + replay refusal (AGID-claim-9 / INV-A6) under the
	// idempotency key (AGID-claim-15 / AN-5): record the verified attestation bound to the
	// issuance it justifies; a replay is refused; a retried request collapses to one
	// issuance event.
	binding, err := p.recordBinding(ctx, view, req, decision, renewal, now, ttl)
	if err != nil {
		return evaluationResult{}, err
	}
	return evaluationResult{
		decision:     decision,
		credentialID: binding.CredentialID,
		notAfter:     time.Unix(binding.NotAfter, 0).UTC(),
	}, nil
}

type evaluationResult struct {
	decision     signing.IssuanceDecision
	credentialID string
	notAfter     time.Time
}

// checkPolicy evaluates the S10.1 policy gate and, on a deny, emits the AN-2 audit event
// carrying the denial reason (AGID-claim-14) and returns ErrPolicyDenied. It runs before any
// signer consult or key op, so a policy-denied request performs no key op.
func (p *BrokerPrecondition) checkPolicy(ctx context.Context, view broker.IssuanceView, req ChainBoundRequest) error {
	if p.cfg.Policy == nil {
		return ErrNoPolicyGate
	}
	attrs := map[string]any{
		"agent_id":           view.AgentID,
		"scopes":             view.Scopes,
		"attestation_method": view.AttestationMethod,
		"chain_bound":        true,
		"designated_class":   req.DesignatedClass,
	}
	for k, v := range req.PolicyAttrs {
		attrs[k] = v
	}
	dec, err := p.cfg.Policy.Evaluate(ctx, policy.Input{
		Action:   policy.ActionIssue,
		TenantID: view.TenantID,
		Profile:  "agent-delegation",
		Subject:  view.AgentID,
		Attrs:    attrs,
	})
	if err != nil {
		return fmt.Errorf("brokerstore: policy evaluation failed: %w", err)
	}
	if !dec.Allow {
		// Emit the denial reason (AGID-claim-14). Emit (not a bare _ = Audit) so a failed
		// audit write surfaces rather than silently dropping the record.
		_ = auditsink.Emit(ctx, p.cfg.Audit, nil, "agent.identity.refused", view.TenantID,
			[]byte(fmt.Sprintf(`{"agent_id":%q,"reason":%q,"chain_bound":true}`, view.AgentID, dec.Reason)))
		return fmt.Errorf("%w: %s", ErrPolicyDenied, dec.Reason)
	}
	return nil
}

// reservationDigest is a digest of what the signer verifies and binds for a
// request: its preconditions (chain, class, tools, envelope, verdict), the
// trust anchor, the agent-stack representation and the attestation, each
// length-prefixed. The validity window is left out: a retry derives it again.
func reservationDigest(req ChainBoundRequest) ([]byte, error) {
	preBytes, err := delegation.EncodePreconditionsBody(delegation.PreconditionsBody{
		Chain:               req.Chain,
		DesignatedClass:     req.DesignatedClass,
		DeclaredTools:       req.DeclaredTools,
		Envelope:            req.Envelope,
		ReachabilityVerdict: req.ReachabilityVerdict,
		HeadKeyProof:        req.HeadKeyProof,
	})
	if err != nil {
		return nil, fmt.Errorf("brokerstore: encode preconditions: %w", err)
	}
	var buf []byte
	for _, part := range [][]byte{[]byte("trstctl.agentid.issuance-reservation.v1"), preBytes, []byte(req.TrustAnchorRef),
		req.SubjectRepr, req.Attestation, []byte(req.AttestationMethod)} {
		buf = binary.BigEndian.AppendUint64(buf, uint64(len(part)))
		buf = append(buf, part...)
	}
	return crypto.SHA256Sum(buf), nil
}

// SignerRefusal is the signer's signed answer that a request is not allowed: the
// check that failed, the hop (-1 for none) and what it found. A signer that did
// not answer is not one.
type SignerRefusal struct {
	Check    string
	HopIndex int
	Detail   string
}

func (r *SignerRefusal) Error() string {
	if r.Detail == "" {
		return ErrSignerRefused.Error()
	}
	if r.HopIndex < 0 {
		return ErrSignerRefused.Error() + ": " + r.Detail
	}
	return fmt.Sprintf("%v: hop %d: %s", ErrSignerRefused, r.HopIndex+1, r.Detail)
}

// Is makes every signed refusal an ErrSignerRefused.
func (r *SignerRefusal) Is(target error) bool { return target == ErrSignerRefused }

// verifyInSigner re-invokes the AGID-04 in-signer gate over the resolved chain +
// attestation and returns the approving decision. A non-approving decision (the signer
// refused) is turned into ErrSignerRefused with no key op (INV-A1). It NEVER performs a
// key op: it only consults the gate, exactly as the signer's gatedIssue consults it
// before the keyOp.
func (p *BrokerPrecondition) verifyInSigner(ctx context.Context, tenantID string, req ChainBoundRequest, notBefore, notAfter int64) (signing.IssuanceDecision, error) {
	if p.cfg.Gate == nil {
		return signing.IssuanceDecision{}, ErrNoSignerGate
	}
	preBytes, err := delegation.EncodePreconditionsBody(delegation.PreconditionsBody{
		Chain:               req.Chain,
		DesignatedClass:     req.DesignatedClass,
		DeclaredTools:       req.DeclaredTools,
		Envelope:            req.Envelope,
		ReachabilityVerdict: req.ReachabilityVerdict,
		HeadKeyProof:        req.HeadKeyProof,
	})
	if err != nil {
		return signing.IssuanceDecision{}, fmt.Errorf("brokerstore: encode preconditions: %w", err)
	}
	gateReq := signing.IssuancePreconditions{
		TenantID:          tenantID,
		TrustAnchorRef:    req.TrustAnchorRef,
		NotBefore:         notBefore,
		NotAfter:          notAfter,
		Preconditions:     preBytes,
		SubjectRepr:       req.SubjectRepr,
		Attestation:       req.Attestation,
		AttestationMethod: req.AttestationMethod,
	}
	decision, err := p.cfg.Gate.VerifyIssuancePreconditions(ctx, gateReq)
	if err != nil {
		// A hard gate error is fail-closed too (the gate is designed to return a refusal
		// decision rather than error, but any error refuses).
		return signing.IssuanceDecision{}, fmt.Errorf("%w: %v", ErrSignerRefused, err)
	}
	if !decision.Approved {
		// The gate minted a SIGNED refusal naming the failed check (INV-A1's
		// refusal substrate). Record it durably before surfacing the refusal —
		// dropping it here was AUD-4: the artifact existed for milliseconds and
		// the operator could never distinguish a refused issuance from any other
		// error. A failed recording joins the refusal error rather than replacing
		// it: the refusal stands either way, and losing the record must be loud.
		if recErr := p.recordRefusal(ctx, tenantID, decision.RefusalRecord); recErr != nil {
			return signing.IssuanceDecision{}, errors.Join(ErrSignerRefused, recErr)
		}
		refused := &SignerRefusal{HopIndex: -1}
		if art, err := delegation.DecodeRefusal(decision.RefusalRecord); err == nil {
			refused.Check, refused.HopIndex, refused.Detail = art.FailedCheck, art.HopIndex, art.Detail
		}
		return signing.IssuanceDecision{}, refused
	}
	return decision, nil
}

// RefusalRecorder is the OPTIONAL refusal-persistence seam: a recorder that can
// durably keep the gate's signed refusal artifact and append the
// agent.refusal.recorded fact. The production *Recorder implements it; the
// in-memory test recorders need not. The seam is optional (a type assertion, not
// a Config field) so every existing IssuanceBindingRecorder keeps compiling and
// the fail-closed default wiring is unchanged.
type RefusalRecorder interface {
	RecordRefusal(ctx context.Context, tenantID string, refusalRecord []byte) error
}

// recordRefusal hands the signed refusal artifact to the recorder when one is
// held and offers the seam. An empty artifact or a recorder without the seam
// records nothing — the refusal itself still stands with ErrSignerRefused.
func (p *BrokerPrecondition) recordRefusal(ctx context.Context, tenantID string, raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	rec, ok := p.cfg.Recorder.(RefusalRecorder)
	if !ok {
		return nil
	}
	if err := rec.RecordRefusal(ctx, tenantID, raw); err != nil {
		return fmt.Errorf("brokerstore: record signed refusal: %w", err)
	}
	return nil
}

// recordBinding records the verified attestation bound to the issuance it justifies and
// enqueues the AN-6 outbox intent, under the idempotency key so N identical requests yield
// exactly one issuance event (AGID-claims-9/15 / INV-A6 / AN-5). A replay (same attestation,
// different key) is refused by the durable unique index (delegation.ErrAttestationReplay).
// The credential id is derived from the approved binding material so the binding row keys
// to the credential the broker will mint.
func (p *BrokerPrecondition) recordBinding(ctx context.Context, view broker.IssuanceView, req ChainBoundRequest, decision signing.IssuanceDecision, renewal bool, now time.Time, ttl time.Duration) (delegation.IssuanceBinding, error) {
	if p.cfg.Recorder == nil {
		return delegation.IssuanceBinding{}, delegation.ErrNoBindingStore
	}
	bm, err := delegation.DecodeBindingMaterial(decision.BindingMaterial)
	if err != nil {
		return delegation.IssuanceBinding{}, fmt.Errorf("brokerstore: decode approved binding material: %w", err)
	}
	chainDigest, err := bm.Digest()
	if err != nil {
		return delegation.IssuanceBinding{}, fmt.Errorf("brokerstore: binding digest: %w", err)
	}
	binding := delegation.IssuanceBinding{
		TenantID:           view.TenantID,
		IdempotencyKey:     view.IdempotencyKey,
		CredentialID:       credentialIDFor(view, chainDigest, renewal),
		CredentialDER:      append([]byte(nil), decision.EncodedRecord...),
		SubjectID:          view.AgentID,
		ChainHeadDigest:    bm.ChainHeadDigest,
		ChainDigest:        chainDigest,
		AgentStackDigest:   bm.AgentStackDigest,
		TaskEnvelopeDigest: bm.TaskEnvelopeDigest,
		EvidenceDigest:     bm.AttestationDigest,
		AttestationClass:   req.DesignatedClass,
		NotBefore:          now.Unix(),
		NotAfter:           now.Add(ttl).Unix(),
		Chain:              append([]delegation.RecordEnvelope(nil), req.Chain...),
	}
	// Under the idempotency key: a retried request replays the recorded result without
	// re-inserting, so exactly one issuance event exists per key (AGID-claim-15 / AN-5). The
	// recorder itself is transactional (issuance + binding + outbox in one tx); the
	// idempotencer collapses retries in front of it.
	_, err = p.cfg.Idem.Do(ctx, view.TenantID, view.IdempotencyKey, func(ctx context.Context) ([]byte, error) {
		if err := p.cfg.Recorder.RecordIssuanceBinding(ctx, binding); err != nil {
			return nil, err
		}
		return []byte(binding.CredentialID), nil
	})
	if err != nil {
		return delegation.IssuanceBinding{}, err
	}
	return binding, nil
}

// credentialIDFor derives a stable id from tenant, agent, verified binding and
// issuance receipt. Retrying the same receipt keeps one credential; a separate
// authorized request for the same chain gets a distinct credential instead of
// silently reusing a prior key. Attestation evidence still cannot justify two
// issuances (the evidence-digest unique index rejects reuse, AGID-claim-9).
func credentialIDFor(view broker.IssuanceView, chainDigest []byte, renewal bool) string {
	kind := "cred"
	if renewal {
		kind = "renew"
	}
	receiptDigest := crypto.SHA256Sum([]byte(view.IdempotencyKey))
	return kind + ":" + view.TenantID + ":" + view.AgentID + ":" + shortHex(chainDigest) + ":" + shortHex(receiptDigest)
}

// shortHex renders up to the first 16 bytes of a digest as hex, enough to make the
// derived credential id collision-resistant per (tenant, agent) without carrying the full
// digest in the id. An empty digest yields the empty string.
func shortHex(b []byte) string {
	if len(b) > 16 {
		b = b[:16]
	}
	return hex.EncodeToString(b)
}
