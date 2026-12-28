// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agentid/agentstack"
	agidapi "trstctl.com/trstctl/internal/agentid/api"
	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/delegation/brokerstore"
	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/agentid/reach"
	reachengine "trstctl.com/trstctl/internal/agentid/reach/engine"
	"trstctl.com/trstctl/internal/agentid/revoke"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/broker"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	coreorch "trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/signing"
	corestore "trstctl.com/trstctl/internal/store"
)

// issuance.go is the PRODUCTION CALLER for the chain-bound issuance path — the
// "chains of authority" feature. It turns an agentid.issue-chain-bound outbox message
// into a real drive of the two mechanisms the AGID design attached but nothing invoked:
//
//  1. reach.NewEngine — the reachability engine. The worker builds it over the
//     production StoreGraphSource (tenant graph under RLS) and calls ProduceVerdict to
//     compute the SIGNED reachability verdict for the final record's authority against a
//     ceiling policy (reach.NewCeilingPolicy), exactly the AGID-06 pre-issuance bound.
//     This verdict is carried into the in-signer gate as a precondition of the key op.
//  2. broker.IssueChainBound — the core chain-bound issuance path, which consults the
//     brokerstore precondition (policy gate -> AGID-04 in-signer verify -> sub-hour TTL
//     ceiling -> attestation bind/replay) BEFORE any key op, then hands off to the
//     unchanged single-hop Issue. The worker constructs the precondition with the reach
//     engine, the agent-stack tool sets (agentstack.NewRegisteredToolSet /
//     delegation.NewToolRegistry), and the directive-backed revocation reader
//     (revoke.NewDirectiveRevocationReader), and calls IssueChainBound.
//
// INT-WIRE behavior. With a configured out-of-process signer, IssueChainBound mints over
// the signer's GatedIssue RPC: the precondition computes a signed reachability verdict,
// the signer verifies the chain/verdict inside the boundary, and the signer returns public
// credential material for the broker to record. If no signer is configured, or if the
// signer cannot verify the root anchor / verdict key / request, the path fails closed with
// no local fallback mint (INV-A1). The free single-hop badge (broker.Issue) is never
// touched — this worker only ever calls IssueChainBound (INV-A10).

// issuanceWorker drives chain-bound issuances. It holds the live store/log/outbox/repo and
// the pieces the mechanisms need; per-request state (the staged chain/attestation) is
// resolved from the outbox payload.
type issuanceWorker struct {
	core   *corestore.Store
	repo   *agidstore.Repo
	engine *reachengine.Engine
	policy *reach.CeilingPolicy
	// toolRegistry canonicalizes tool identifiers when comparing a declared tool manifest
	// against the registered tool set (AGID-03). Built once here so delegation.NewToolRegistry
	// and agentstack.NewRegisteredToolSet gain a non-test caller on the issuance path.
	toolRegistry *delegation.ToolRegistry
	// registeredTools is the deployment's registered tool set the agent-stack tool
	// manifest is compared against (AGID-03). Constructed here (NewRegisteredToolSet
	// caller); a real deployment provisions the concrete set in AGID-INT-WIRE.
	registeredTools agentstack.RegisteredToolSet
	// policyEngine is the S10.1 decision gate the chain-bound precondition consults
	// (AGID-claim-14). The conservative BaseModule (deny-by-default) is the safe default.
	policyEngine issuancePolicy
	// recorder persists the issuance binding + AN-6 outbox intent and refuses attestation
	// replays (AGID-claim-9 / INV-A6).
	recorder *brokerstore.Recorder
	// signerGate is the AGID-04 in-signer gate the chain-bound precondition consults,
	// driven over the out-of-process signer transport (AGID-INT-WIRE): the control-plane
	// adapter that calls the signer's GatedIssue RPC so the chain/attestation is verified
	// INSIDE the isolated AN-4 signer before any key op and the credential is minted there.
	// Nil when no signer is configured, in which case the precondition fails closed
	// (brokerstore.ErrNoSignerGate) and mints nothing (INV-A1).
	signerGate signing.IssuanceGate
	// verdictSigner is the stable control-plane key used to sign reachability verdicts
	// outside the signer. Its public key is provisioned to the signer floor at handler
	// construction; only this signer handle stays in the control plane.
	verdictSigner crypto.Signer
	verdictKey    reach.VerdictKeyRef
	// followOn runs the cascade's late-descendant pass for a directive, and
	// directiveIDs lists the directives naming a set of subjects. Together they let
	// an issuance that straddled a revocation's watermark get a revocation job
	// instead of waiting for a job delivery that may never come (C0284).
	auditor      auditsink.Auditor
	followOn     func(ctx context.Context, tenantID, directiveID string) error
	directiveIDs func(ctx context.Context, tenantID string, subjects []string) ([]string, error)
}

// newIssuanceWorker constructs the issuance worker and, in doing so, every previously
// test-only reachability/agent-stack constructor gains a non-test caller:
// reach.NewEngine, reach.NewCeilingPolicy, delegation.NewToolRegistry,
// agentstack.NewToolManifest/NewRegisteredToolSet. Each delivery constructs its
// own deadline-bound revoke.NewDirectiveRevocationReader.
// issuancePolicy is the lifecycle policy gate (S10.1) for chain-bound issuance:
// the served live engine when wired, else the conservative base engine.
type issuancePolicy interface {
	Evaluate(ctx context.Context, in policy.Input) (policy.Decision, error)
}

func newIssuanceWorker(core *corestore.Store, repo *agidstore.Repo, log *events.Log, policyEngine issuancePolicy, signerGate signing.IssuanceGate, verdictSigner crypto.Signer, verdictKey reach.VerdictKeyRef) *issuanceWorker {
	// The production reachability engine over the tenant credential graph built under RLS
	// (StoreGraphSource). The watermark binds the verdict's freshness to a real ledger
	// position. StoreGraphSource watermarks each build with a digest of the graph's own
	// content (C0282), so a changed inventory is always a new generation; the signer
	// verifies that the verdict carries a non-empty watermark and can be given a stricter
	// signer-held freshness policy later without changing the wire shape.
	engine := reachengine.NewEngine(reachengine.StoreGraphSource{Store: core})

	// A fail-closed ceiling policy: a requester class with no explicit ceiling is refused
	// (NewCeilingPolicy's documented default), and a conservative fallback bounds an
	// otherwise-unconfigured class to a single tenant with no prohibited labels. A real
	// deployment provisions per-class ceilings in AGID-INT-WIRE.
	ceilingPolicy := reach.NewCeilingPolicy(map[string]reach.Ceiling{}).
		WithFallbackCeiling(reach.Ceiling{MaxTenantSpan: 1})

	// The tool registry + registered tool set for AGID-03 manifest comparison. Empty by
	// default (a real deployment provisions the registered tools in AGID-INT-WIRE); the
	// constructors are called here so they are on the production path.
	toolRegistry := delegation.NewToolRegistry(map[string]string{})
	registeredTools := agentstack.NewRegisteredToolSet()

	return &issuanceWorker{
		core:            core,
		repo:            repo,
		engine:          engine,
		policy:          ceilingPolicy,
		toolRegistry:    toolRegistry,
		registeredTools: registeredTools,
		policyEngine:    policyEngine,
		recorder:        brokerstore.New(core).WithEventLog(log),
		auditor:         audit.NewAuditor(log),
		signerGate:      signerGate,
		verdictSigner:   verdictSigner,
		verdictKey:      verdictKey,
	}
}

// stagedIssuance mirrors the outbox payload internal/agentid/api enqueues (the issuance id plus
// the IssueChainBoundRequest fields carried opaquely).
type stagedIssuance struct {
	IssuanceID string `json:"issuance_id"`
	agidapi.IssueChainBoundRequest
}

// deliver turns one agentid.issue-chain-bound message into a chain-bound issuance drive.
// It decodes the staged request, computes the reachability verdict with the reach engine,
// stages the chain-bound context for the broker precondition, and calls
// broker.IssueChainBound. It is idempotent on the issuance id (the outbox row key), so
// at-least-once delivery yields at-most-once mint.
func (w *issuanceWorker) deliver(ctx context.Context, m coreorch.Message) error {
	if m.Destination != IssuanceRequestDestination {
		return fmt.Errorf("agentid issuance worker: unexpected destination %q", m.Destination)
	}
	var s stagedIssuance
	if err := json.Unmarshal(m.Payload, &s); err != nil {
		return fmt.Errorf("agentid issuance worker: decode staged issuance: %w", err)
	}
	if s.AgentID == "" {
		return fmt.Errorf("agentid issuance worker: staged issuance missing agent id")
	}
	tenantID := m.TenantID

	// Decode the self-describing delegation chain the caller shipped (opaque over the API,
	// re-verified cryptographically by the mechanisms). A chain-only fallback may carry an
	// empty chain with an attestation; the gate decides acceptability, not this worker.
	preBody, err := decodeChain(s.Chain)
	if err != nil {
		return w.refused(ctx, tenantID, s.AgentID, "the delegation chain cannot be read",
			fmt.Errorf("agentid issuance worker: decode chain: %w", err))
	}

	// C0051/C0053: the request is bound to the verified chain head before any verdict or
	// key operation. A chain-bound credential is issued for the head's delegate, and its
	// reachability start set is the head's own resource selectors, never free request text.
	if err := bindRequestToChainHead(&s, preBody); err != nil {
		return w.refused(ctx, tenantID, s.AgentID, plainReason(err), err)
	}

	// (1) Compute the SIGNED reachability verdict for the final record's authority against
	// the ceiling policy (AGID-06). This is the production caller for reach.NewEngine: the
	// engine resolves the requested resource values to graph start nodes under RLS, walks
	// the bounded closure, and ProduceVerdict signs the determination. The verdict is
	// carried into the in-signer gate as a precondition of the key op. A control-plane
	// software signer (AN-3) signs the verdict here (the verdict is produced OUTSIDE the
	// isolated signer, exactly the AGID-06 split).
	verdict, err := w.computeReachabilityVerdict(ctx, tenantID, s, preBody)
	if err != nil {
		// A reachability computation failure is fail-closed: no verdict, no mint. Surface
		// it so the outbox retries (a transient graph read) rather than minting blind.
		return fmt.Errorf("agentid issuance worker: reachability verdict: %w", err)
	}

	// (2) Stage the chain-bound context for the broker precondition and drive
	// broker.IssueChainBound. The precondition resolves this context by the issuance id
	// (the view's idempotency key), runs the policy -> in-signer verify -> TTL ceiling ->
	// attestation bind/replay gauntlet, and only then does the broker mint.
	// Pre-issuance AGID-03 tool-manifest bound: the declared tools are compared
	// against the deployment's registered tool set
	// (agentstack.Compare). This is the production caller for agentstack.NewToolManifest;
	// on a real deployment the registered set is provisioned (AGID-INT-WIRE) so a request
	// naming a tool outside the registered set is refused before any key op. With the
	// default empty registered set the check is inert (skipped) so it never spuriously
	// refuses before the set is provisioned; once provisioned it is authoritative.
	if manifestVerdict := w.compareToolManifest(s.DeclaredTools); !manifestVerdict.Accepted && len(w.registeredTools.Tools) > 0 {
		err := fmt.Errorf("agentid issuance worker: tool manifest exceeds registered set: %s", manifestVerdict.Reason)
		return w.refused(ctx, tenantID, s.AgentID, plainReason(err), err)
	}

	// Every outbox retry rechecks the full signed chain and the requested agent.
	// A head-only lookup misses a revoked ancestor; a digest-only lookup misses a
	// freshly signed descendant that has no projection row. Terminal directives
	// remain revocations after their already-issued cascade finishes.
	checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := checkRevocation(revoke.NewDirectiveRevocationReader(w.repo, checkCtx), tenantID, s.AgentID, preBody); err != nil {
		if errors.Is(err, errWithdrawn) {
			return w.refused(ctx, tenantID, s.AgentID, plainReason(err), err)
		}
		return err
	}

	staged := brokerstore.ChainBoundRequest{
		Chain:               preBody.Chain,
		DesignatedClass:     s.DesignatedClass,
		Attestation:         s.Attestation,
		AttestationMethod:   s.AttestationMethod,
		SubjectRepr:         s.AgentStackRepr,
		DeclaredTools:       append([]string(nil), s.DeclaredTools...),
		Envelope:            s.TaskEnvelope,
		ReachabilityVerdict: verdict,
		HeadKeyProof:        preBody.HeadKeyProof,
		TrustAnchorRef:      s.TrustAnchorRef,
		RequestedTTL:        time.Duration(s.TTLSeconds) * time.Second,
		PolicyAttrs:         map[string]any{"designated_class": s.DesignatedClass},
	}
	// The ID's fence is the broker's: neither path can take the ID while the
	// other is issuing under it.
	if err := w.core.WithBrokerAgent(ctx, tenantID, s.AgentID, func(ctx context.Context) error {
		if err := coreorch.RefuseTakenAgentID(ctx, w.core, tenantID, s.AgentID); err != nil {
			return fmt.Errorf("agentid issuance worker: %w", err)
		}
		return w.driveChainBoundIssuance(ctx, tenantID, s, staged)
	}); err != nil {
		return w.settle(ctx, tenantID, s.AgentID, err)
	}
	return w.chaseLateRevocation(ctx, tenantID, s.AgentID, preBody)
}

// settle ends a request that was refused for itself and leaves every other
// failure to be tried again.
func (w *issuanceWorker) settle(ctx context.Context, tenantID, agentID string, err error) error {
	var signed *brokerstore.SignerRefusal
	switch {
	case errors.As(err, &signed):
		// A refused revocation proof is about the way, not the request: the
		// next attempt brings a new one. The signer has recorded its refusal.
		if signed.Check == delegation.CheckRevocation && signed.HopIndex < 0 {
			return err
		}
		return coreorch.EndRefused(err, strings.TrimPrefix(signed.Error(), brokerstore.ErrSignerRefused.Error()+": "))
	case errors.Is(err, coreorch.ErrAgentIDTaken):
		return w.refused(ctx, tenantID, agentID, err.Error(), err)
	case errors.Is(err, brokerstore.ErrPolicyDenied):
		// The policy step has recorded its own refusal.
		return coreorch.EndRefused(err, "the issuance policy denied this agent")
	case errors.Is(err, delegation.ErrTTLCeilingExceeded):
		return w.refused(ctx, tenantID, agentID, "a delegation has ended, or the requested lifetime is longer than it allows", err)
	case errors.Is(err, delegation.ErrAttestationReplay):
		return w.refused(ctx, tenantID, agentID, "the attestation was already used", err)
	default:
		return err
	}
}

// refused records why a queued request ends and ends it.
func (w *issuanceWorker) refused(ctx context.Context, tenantID, agentID, reason string, cause error) error {
	if auditsink.AdmitRefusal(tenantID, "agent.identity.refused", time.Now()) {
		if err := auditsink.Emit(ctx, w.auditor, nil, "agent.identity.refused", tenantID,
			auditsink.Object("agent_id", agentID, "reason", reason)); err != nil {
			return fmt.Errorf("agentid issuance worker: record the refusal: %w", err)
		}
	}
	return coreorch.EndRefused(cause, reason)
}

// plainReason is an error's text without the names of the packages it passed.
func plainReason(err error) string {
	return strings.TrimPrefix(err.Error(), "agentid issuance worker: ")
}

// errWithdrawn is a subject, key or delegation that a revocation directive names.
var errWithdrawn = errors.New("withdrawn")

// chaseLateRevocation closes the issuance side of the revocation race (C0284):
// once the credential's events are recorded, any directive that now names the
// agent or a chain party gets its late-descendant pass, so a credential that was
// in flight when the cascade read its watermark still receives a revocation job.
// A failure is returned so the outbox retries; the issuance itself is idempotent
// on the issuance id.
func (w *issuanceWorker) chaseLateRevocation(ctx context.Context, tenantID, agentID string, body delegation.PreconditionsBody) error {
	if w.followOn == nil || w.directiveIDs == nil {
		return nil
	}
	subjects := []string{agentID}
	for _, hop := range body.Chain {
		subjects = append(subjects, hop.Record.DelegatorID, hop.Record.DelegateID)
	}
	slices.Sort(subjects)
	subjects = slices.Compact(subjects)
	ids, err := w.directiveIDs(ctx, tenantID, subjects)
	if err != nil {
		return fmt.Errorf("agentid issuance worker: list revocation directives: %w", err)
	}
	for _, id := range ids {
		if err := w.followOn(ctx, tenantID, id); err != nil {
			return fmt.Errorf("agentid issuance worker: late revocation follow-on %s: %w", id, err)
		}
	}
	return nil
}

// bindRequestToChainHead refuses a chain-bound request whose agent_id is not the head
// record's delegate (C0051: a stored chain is not replayable for another identity) or
// whose resource_values differ from the head authority's resource selectors (C0053),
// and replaces the request's resource values with the head's. A chainless
// (attestation-only) request has no head to bind to and is left to the gate.
func bindRequestToChainHead(s *stagedIssuance, body delegation.PreconditionsBody) error {
	if len(body.Chain) == 0 {
		return nil
	}
	head := body.Chain[len(body.Chain)-1].Record
	if s.AgentID != head.DelegateID {
		return fmt.Errorf("agentid issuance worker: agent_id %q is not the delegate of the chain head; refusing chain-bound issuance", s.AgentID)
	}
	headValues := make([]string, 0, len(head.Authority.Resources))
	for _, r := range head.Authority.Resources {
		headValues = append(headValues, r.Value)
	}
	if len(headValues) == 0 {
		// C0053: an authority with no resource selectors has nothing to walk, so the
		// reachability bound would be vacuous. Refuse rather than approve an empty set.
		return fmt.Errorf("agentid issuance worker: chain head authority names no resource selectors; refusing chain-bound issuance")
	}
	if len(s.ResourceValues) != 0 {
		given := append([]string(nil), s.ResourceValues...)
		want := append([]string(nil), headValues...)
		sort.Strings(given)
		sort.Strings(want)
		if !slices.Equal(given, want) {
			return fmt.Errorf("agentid issuance worker: resource_values differ from the chain head authority; refusing chain-bound issuance")
		}
	}
	s.ResourceValues = headValues
	return nil
}

type revocationChecks interface {
	delegation.RevocationReader
	delegation.SubjectRevocationReader
	delegation.KeyRevocationReader
}

func checkRevocation(reader revocationChecks, tenantID, agentID string, body delegation.PreconditionsBody) error {
	if reader == nil {
		return fmt.Errorf("agentid issuance worker: no revocation reader")
	}
	seen := map[string]bool{}
	checkSubject := func(subjectID string) error {
		if subjectID == "" || seen[subjectID] {
			return nil
		}
		seen[subjectID] = true
		revoked, err := reader.IsSubjectRevoked(tenantID, subjectID)
		if err != nil {
			return fmt.Errorf("agentid issuance worker: subject revocation check failed closed: %w", err)
		}
		if revoked {
			return withdrawn("subject %q has a revocation directive; refusing chain-bound issuance", subjectID)
		}
		return nil
	}
	if err := checkSubject(agentID); err != nil {
		return err
	}
	for _, hop := range body.Chain {
		if err := checkSubject(hop.Record.DelegatorID); err != nil {
			return err
		}
		if err := checkSubject(hop.Record.DelegateID); err != nil {
			return err
		}
		if len(hop.DelegatorPublicDER) > 0 {
			revoked, err := reader.IsKeyRevoked(tenantID, delegation.DelegateKeyThumbprintOf(hop.DelegatorPublicDER))
			if err != nil {
				return fmt.Errorf("agentid issuance worker: delegator key revocation check failed closed: %w", err)
			}
			if revoked {
				return withdrawn("delegator key has a revocation directive; refusing chain-bound issuance")
			}
		}
		digest, err := hop.Record.Digest(nil)
		if err != nil {
			return fmt.Errorf("agentid issuance worker: delegation digest: %w", err)
		}
		revoked, err := reader.IsRevoked(tenantID, digest)
		if err != nil {
			return fmt.Errorf("agentid issuance worker: hop revocation check failed closed: %w", err)
		}
		if revoked {
			return withdrawn("delegation hop has a revocation directive; refusing chain-bound issuance")
		}
	}
	return nil
}

// withdrawnError is a finding of checkRevocation: it is errWithdrawn.
type withdrawnError struct{ text string }

func (e withdrawnError) Error() string        { return "agentid issuance worker: " + e.text }
func (e withdrawnError) Is(target error) bool { return target == errWithdrawn }

func withdrawn(format string, args ...any) error {
	return withdrawnError{text: fmt.Sprintf(format, args...)}
}

// computeReachabilityVerdict calls the reach engine to produce a signed verdict for the
// requested authority (the AGID-06 production caller path). The requester class is the
// designated authority class; the subject digest binds the verdict to this issuance. When
// no resource values are supplied the reachable set is empty (the closure has no start
// nodes), which the ceiling policy evaluates against the class ceiling fail-closed.
func (w *issuanceWorker) computeReachabilityVerdict(ctx context.Context, tenantID string, s stagedIssuance, preBody delegation.PreconditionsBody) ([]byte, error) {
	if w.verdictSigner == nil {
		return nil, fmt.Errorf("no reachability verdict signer provisioned")
	}
	req := reachengine.AuthorityRequest{
		TenantID:       tenantID,
		ResourceValues: append([]string(nil), s.ResourceValues...),
	}
	class := s.DesignatedClass
	subjectDigest := headAuthorityDigest(preBody, w.toolRegistry)
	v, err := w.engine.ProduceVerdict(ctx, req, class, w.policy, subjectDigest, time.Now().Unix(), w.verdictKey, w.verdictSigner)
	if err != nil {
		return nil, err
	}
	return reach.EncodeVerdict(v)
}

// driveChainBoundIssuance constructs the broker precondition (with the resolver that
// serves the staged context by issuance id) and the broker, and calls IssueChainBound.
// This is the production caller for the chain-bound path. With a signer transport,
// w.signerGate drives GatedIssue in the isolated signer and the precondition returns the
// public credential result. Without a signer transport, the call refuses fail-closed with
// brokerstore.ErrNoSignerGate rather than minting locally.
func (w *issuanceWorker) driveChainBoundIssuance(ctx context.Context, tenantID string, s stagedIssuance, staged brokerstore.ChainBoundRequest) error {
	// The resolver serves the staged chain-bound context for the matching issuance view
	// (keyed by the issuance id the API used as the idempotency key). A non-matching view
	// resolves not-found, so the precondition fails closed (never mints on a bare view).
	resolver := brokerstore.RequestResolverFunc(func(_ context.Context, view broker.IssuanceView) (brokerstore.ChainBoundRequest, bool, error) {
		if view.IdempotencyKey != s.IssuanceID {
			return brokerstore.ChainBoundRequest{}, false, nil
		}
		return staged, true, nil
	})

	precondition := brokerstore.NewBrokerPrecondition(brokerstore.Config{
		// The AGID-04 in-signer gate, driven over the out-of-process signer transport
		// (AGID-INT-WIRE): w.signerGate calls the signer's GatedIssue RPC, so the
		// chain/attestation is verified INSIDE the isolated AN-4 signer BEFORE any key op and
		// the credential is minted there (INV-A1). When no signer is configured w.signerGate
		// is nil, so the precondition fails closed (ErrNoSignerGate) and mints nothing.
		Gate:     w.signerGate,
		Policy:   w.policyEngine,
		Resolver: resolver,
		Recorder: w.recorder,
	})

	brk, err := buildFailClosedBroker(tenantID, w.policyEngine, precondition)
	if err != nil {
		return fmt.Errorf("agentid issuance worker: build broker: %w", err)
	}

	// The production caller for broker.IssueChainBound. It consults the precondition
	// (policy -> AGID-04 verify -> TTL ceiling -> attestation bind) and mints ONLY on
	// approval. The idempotency key is the issuance id so retries collapse.
	_, err = brk.IssueChainBound(ctx, broker.IssueRequest{
		AgentID:        s.AgentID,
		Method:         s.AttestationMethod,
		Payload:        s.Attestation,
		Scopes:         append([]string(nil), s.Scopes...),
		IdempotencyKey: s.IssuanceID,
	})
	if err != nil {
		if isDeferredRefusal(err) {
			// The chain-bound path is installed but lacks the signer transport or request
			// context required to mint. Ack the deterministic wiring refusal so the outbox
			// does not spin; cryptographic verification refusals with a configured signer
			// still surface as errors for the caller/operator path to observe.
			return nil
		}
		return fmt.Errorf("agentid issuance worker: chain-bound issuance: %w", err)
	}
	return nil
}

// compareToolManifest checks the declared AGID-03 tool manifest
// (agentstack.NewToolManifest) and compares it against the deployment's registered tool
// set (agentstack.Compare), resolving tool aliases through the tool registry. It is the
// production caller for agentstack.NewToolManifest; the verdict names any excess capability
// (a tool outside the registered set), which a provisioned deployment refuses before any
// key op (AGID-claim-12).
func (w *issuanceWorker) compareToolManifest(tools []string) agentstack.ManifestVerdict {
	declared := agentstack.NewToolManifest(tools...)
	return agentstack.Compare(declared, w.registeredTools, toolResolver{reg: w.toolRegistry})
}

// toolResolver adapts the delegation ToolRegistry to the agentstack.Resolver seam so the
// manifest comparison canonicalizes tool identifiers the same way the AGID-04 gate does.
type toolResolver struct{ reg *delegation.ToolRegistry }

// ResolveTool resolves a tool alias to its canonical identity. The registry always
// resolves (an unregistered alias maps to its normalized self), so known is reported true;
// membership in the registered set is what the comparison enforces.
func (t toolResolver) ResolveTool(id string) (canonical string, known bool) {
	if t.reg == nil {
		return id, true
	}
	return t.reg.Resolve(id), true
}

// decodeChain decodes the opaque delegation-precondition body the API carried. An empty
// body is a valid chain-less body (the attestation-gated fallback); the gate decides
// acceptability.
func decodeChain(b []byte) (delegation.PreconditionsBody, error) {
	if len(b) == 0 {
		return delegation.PreconditionsBody{}, nil
	}
	var body delegation.PreconditionsBody
	if err := json.Unmarshal(b, &body); err != nil {
		return delegation.PreconditionsBody{}, err
	}
	return body, nil
}

// headRecordDigest returns the digest of the chain head record itself, or nil for a
// chain-less body. Revocation uses this digest because directives target delegation
// records, not only authority values.
func headRecordDigest(body delegation.PreconditionsBody, reg *delegation.ToolRegistry) []byte {
	if len(body.Chain) == 0 {
		return nil
	}
	head := body.Chain[len(body.Chain)-1]
	d, err := head.Record.Digest(reg)
	if err != nil {
		return nil
	}
	return d
}

// headAuthorityDigest returns the digest of the chain head record's authority (the subject
// the reachability verdict binds to), or nil for a chain-less body. It uses the tool
// registry so the digest matches the canonicalization the signer gate uses.
func headAuthorityDigest(body delegation.PreconditionsBody, reg *delegation.ToolRegistry) []byte {
	if len(body.Chain) == 0 {
		return nil
	}
	head := body.Chain[len(body.Chain)-1]
	d, err := delegation.CanonicalDigest(head.Record.Authority, reg)
	if err != nil {
		return nil
	}
	return d
}

// isDeferredRefusal reports whether err is one of the deterministic wiring refusals that
// arise when a deployment has enabled the API without a signer transport or request
// context. These are acknowledged so the outbox does not spin retrying an absent
// dependency. Cryptographic verification failures are not treated as deferred wiring.
func isDeferredRefusal(err error) bool {
	switch {
	case errors.Is(err, brokerstore.ErrNoSignerGate),
		errors.Is(err, brokerstore.ErrNoRequestContext),
		errors.Is(err, broker.ErrNoIssuancePrecondition):
		return true
	default:
		return false
	}
}

// buildFailClosedBroker constructs a core broker with the chain-bound issuance
// precondition attached. The broker's local issuer remains fail-closed because the
// chain-bound production path expects the precondition to return the public signer-minted
// result. If that result is absent, the fallback issuer refuses rather than minting
// locally. The single-hop broker.Issue path served by internal/server is unchanged and
// never consults this precondition (INV-A10).
func buildFailClosedBroker(tenantID string, pol broker.PolicyGate, precondition broker.IssuancePrecondition) (*broker.Broker, error) {
	return broker.New(broker.Config{
		TenantID: tenantID,
		Issuer:   failClosedIssuer(tenantID),
		Policy:   pol,
	}, broker.WithIssuancePrecondition(precondition))
}
