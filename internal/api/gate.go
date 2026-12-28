// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/store"
)

// EXC-WIRE-03 — the served mutation gate. Until now the OPA/Rego default-deny
// policy engine (internal/policy), the RA separation (certs:request ≠ certs:issue,
// internal/authz), and dual-control approval (internal/approval) were library-only:
// modeled and unit-tested but enforced on no served route (SEC-002, SEC-005,
// CORRECT-003). RED-004 — "the loaded gun" — is precisely that the served mint was
// reachable without these checks. This gate wires them onto the served
// issue/deploy/revoke lifecycle transition so the running binary, not just a test,
// enforces them.
//
// The gate runs in the synchronous request handler (transitionIdentity), BEFORE the
// orchestrator records the lifecycle event and enqueues the outbox mint/revoke
// effect. That is the only seam where the authenticated principal is in context
// (the async outbox dispatcher has none), which the RA scope split and the
// distinct-approver check both require. It is tenant-scoped (AN-1): the policy
// input, the audit event, and the approval lookup all carry the request's tenant.

// PolicyEvaluator is the default-deny decision the gate consults on every served
// mutating lifecycle transition. *policy.Engine satisfies it. It is fail-closed,
// audited (AN-2), and runs under its own bulkhead (AN-7) — the engine owns those
// concerns, so a saturated policy pool or an evaluation error denies rather than
// blocking issuance.
type PolicyEvaluator interface {
	Evaluate(ctx context.Context, in policy.Input) (policy.Decision, error)
}

// PosturePolicyEvaluator is the optional posture seam of a live policy engine
// (A42): the rogue-certificate listing evaluates the tenant's active module's
// certificate_posture rules through it and names that module in its evidence.
type PosturePolicyEvaluator interface {
	EvaluatePosture(ctx context.Context, in policy.Input) ([]policy.PostureViolation, error)
	ActiveModule(ctx context.Context, tenantID string) (string, policy.ModuleInfo, error)
}

// ABACDenyEvaluator is the deny-only attribute overlay. It can veto a request
// that RBAC and the primary policy gate otherwise allow, but it never grants a
// permission by itself.
type ABACDenyEvaluator interface {
	EvaluateDeny(ctx context.Context, in policy.ABACInput) (policy.ABACDecision, error)
}

// ApprovalChecker is the retired resource/action-only compatibility seam. It cannot
// identify one immutable request, intent digest, target version, or evidence set, so
// production implementations must fail closed. New mutation paths use
// ExactApprovalChecker. It remains here only so older edition adapters fail safely
// instead of silently treating a standing boolean as reusable authority.
type ApprovalChecker interface {
	// IsApproved must not authorize a mutation. The production implementation always
	// returns false and directs callers to the exact one-shot authority contract.
	IsApproved(ctx context.Context, tenantID, resource, action, requester string) (approved bool, reason string)
}

// ApprovalIntent is the complete immutable context for one reviewer decision.
// TargetVersion is the current event-projected revision, not a caller-controlled
// counter. EvidenceRefs contain identifiers/digests only, never secret values.
type ApprovalIntent struct {
	TenantID      string
	ResourceKind  string
	ResourceID    string
	ResourceName  string
	Action        string
	Requester     string
	FromState     string
	ToState       string
	TargetVersion uint64
	Reason        string
	EvidenceRefs  []string
	// Facts is what a reviewer reads beside the request; no part of its digest.
	Facts             []string
	RequiredApprovals int
	TTL               time.Duration
	// Admit is asked before a new request is recorded, and refuses it with its error. No
	// part of the request's digest.
	Admit func(context.Context) error
}

type ApprovalAuthority struct {
	// Failure is a storage or transport failure while obtaining an exact authority.
	// It carries no grant; callers must propagate it instead of reporting a
	// permanent approval denial. The API maps datastore backpressure to 503.
	Failure           error
	RequestID         string
	IntentDigest      string
	Requester         string
	ResourceKind      string
	ResourceID        string
	Action            string
	FromState         string
	ToState           string
	TargetVersion     uint64
	RequiredApprovals int
	Reason            string
	EvidenceRefs      []string
	Issuance          *store.OperationApprovalIssuanceBinding
	Disposition       ApprovalDisposition
	// DeniedBy and DenialReason say who denied the request and why, for the
	// requester of a denied authority. They are empty for any other state.
	DeniedBy     string
	DenialReason string
	// Withdrawn says that the requester took a superseded request back.
	Withdrawn bool
}

// ApprovalDeniedCode is the problem code of every refusal that answers a
// denied approval request, whichever command asked for it. A waiting request
// answers with the command's own approval-required code instead.
const ApprovalDeniedCode = "approval_denied"

// ApprovalDeniedError is a command refused because a reviewer denied its exact
// approval request. The detail already names the request, the reviewer when
// known, and their reason.
type ApprovalDeniedError struct {
	RequestID, DeniedBy, Reason, Detail string
}

func (e *ApprovalDeniedError) Error() string { return ApprovalDeniedCode + ": " + e.Detail }

// problem renders the 403 a pipeline reads by its code.
func (e *ApprovalDeniedError) problem() *apiError {
	refusal := errStatusFrom(http.StatusForbidden, e)
	refusal.ext = approvalRefusalExtension(ApprovalDeniedCode, &ApprovalAuthority{
		RequestID: e.RequestID, Disposition: ApprovalDispositionDenied, DeniedBy: e.DeniedBy, DenialReason: e.Reason,
	}, nil)
	return refusal
}

// CodeSigningApprovalCode is the problem code of a code-signing command that waits for a second
// member's approval.
const CodeSigningApprovalCode = "codesign_approval_required"

// ApprovalRequiredError is a code-signing command that waits for the exact approval of a second
// member. Its text keeps the form that clients of the signing route read.
type ApprovalRequiredError struct {
	Resource, RequestID, IntentDigest, Reason string
	Disposition                               ApprovalDisposition
	// Withdrawn says that the requester took the request back.
	Withdrawn bool
}

// The codes of an approval request that nobody can approve any more. A pipeline stops
// waiting on them; the same command under a new idempotency key asks again.
const (
	ApprovalWithdrawnCode = "approval_withdrawn"
	ApprovalExpiredCode   = "approval_expired"
	ApprovalEndedCode     = "approval_ended"
)

// code is the problem code of the refusal.
func (e *ApprovalRequiredError) code() string {
	switch {
	case e.Withdrawn:
		return ApprovalWithdrawnCode
	case e.Disposition == ApprovalDispositionExpired:
		return ApprovalExpiredCode
	case e.Disposition.Terminal():
		return ApprovalEndedCode
	}
	return CodeSigningApprovalCode
}

func (e *ApprovalRequiredError) Error() string {
	if e.code() != CodeSigningApprovalCode {
		return fmt.Sprintf("codesign: request_id=%s: %s. Nobody can approve this request any more; to ask again, send the command with a new idempotency key", e.RequestID, e.Reason)
	}
	return fmt.Sprintf("codesign: approval_required:%s request_id=%s intent_digest=%s: %s", e.Resource, e.RequestID, e.IntentDigest, e.Reason)
}

// problem renders the 403 with the members that name the waiting request.
func (e *ApprovalRequiredError) problem() *apiError {
	refusal := errStatusFrom(http.StatusForbidden, e)
	refusal.ext = approvalRefusalExtension(e.code(),
		&ApprovalAuthority{RequestID: e.RequestID, Disposition: e.Disposition}, map[string]any{"intent_digest": e.IntentDigest})
	return refusal
}

// approvalRefusalExtension is the problem extension of a refusal that carries
// an approval authority. A denied authority has its own code, so a pipeline
// stops instead of waiting for a reviewer who has already answered.
func approvalRefusalExtension(waitingCode string, authority *ApprovalAuthority, extra map[string]any) map[string]any {
	if authority == nil || authority.RequestID == "" {
		return nil
	}
	ext := map[string]any{"code": waitingCode,
		"approval_request_id": authority.RequestID, "approval_status": authority.Disposition}
	for k, v := range extra {
		ext[k] = v
	}
	if authority.Disposition == ApprovalDispositionDenied {
		ext["code"] = ApprovalDeniedCode
		if authority.DeniedBy != "" {
			ext["denied_by"] = authority.DeniedBy
		}
		if authority.DenialReason != "" {
			ext["denial_reason"] = authority.DenialReason
		}
	}
	return ext
}

// ApprovalDisposition is the closed-set requester-side state of an exact
// approval authority. Callers use it to distinguish an approval that can still
// make progress from a terminal authority that requires a new command identity.
type ApprovalDisposition string

const (
	ApprovalDispositionPending    ApprovalDisposition = "pending"
	ApprovalDispositionApproved   ApprovalDisposition = "approved"
	ApprovalDispositionDenied     ApprovalDisposition = "denied"
	ApprovalDispositionExpired    ApprovalDisposition = "expired"
	ApprovalDispositionSuperseded ApprovalDisposition = "superseded"
	ApprovalDispositionConsumed   ApprovalDisposition = "consumed"
	ApprovalDispositionDrifted    ApprovalDisposition = "drifted"
)

func (d ApprovalDisposition) Terminal() bool {
	switch d {
	case ApprovalDispositionDenied, ApprovalDispositionExpired,
		ApprovalDispositionSuperseded, ApprovalDispositionConsumed,
		ApprovalDispositionDrifted:
		return true
	default:
		return false
	}
}

// ExactApprovalChecker is the production event-sourced request/digest/version-bound
// contract. Returning approved only permits the caller to attempt the command; the
// command event projector must atomically consume the returned authority.
type ExactApprovalChecker interface {
	AuthorizeApproval(context.Context, ApprovalIntent) (ApprovalAuthority, bool, string)
}

// MutationGate enforces the served policy + RA-separation + dual-control checks on
// a mutating lifecycle transition. The zero value is a permissive no-op (used when
// nothing is wired, preserving the prior served behavior); a configured gate is
// fail-closed.
type MutationGate struct {
	// Policy is the default-deny engine. When set, every gated transition must be
	// explicitly allowed by policy or it is denied (fail closed). When nil, the
	// policy check is skipped (RA + dual-control still apply).
	Policy PolicyEvaluator
	// ABAC is the deny overlay layered over RBAC and the primary policy gate. When
	// set, a matching deny policy vetoes the transition. Evaluation errors fail
	// closed.
	ABAC ABACDenyEvaluator
	// ABACEnvironment carries operator-provided deployment state (for example
	// change_window=true). It is copied into each ABAC input as input.env.
	ABACEnvironment map[string]string
	// ABACNow optionally supplies deterministic time for tests. Nil uses time.Now.
	ABACNow func() time.Time
	// Profile is the certificate-profile name bound to the served issuance path, fed
	// into the policy input so a Rego rule can require a bound profile (the base
	// policy denies issue/deploy with an empty profile). Empty leaves input.profile
	// empty.
	Profile string
	// RequireApproval turns on dual control for privileged transitions (issue and
	// revoke). When true a Checker MUST be set, and the transition is denied unless a
	// distinct-approver approval is on record.
	RequireApproval bool
	// Checker backs the dual-control distinct-approver requirement. Required when
	// RequireApproval is true.
	Checker ApprovalChecker
}

// missingProfileGuidance follows a policy refusal of a request that carries no
// certificate profile: the default policy refuses exactly that, and the refusal
// alone named no way forward (B8-03).
const missingProfileGuidance = ". This request has no certificate profile: set profile_name in the identity's attributes when you create it, " +
	"or ask an administrator to set ca.default_profile (TRSTCTL_CA_DEFAULT_PROFILE) for every request without one"

// CheckProtocolIssue applies the same issuance permission, ABAC, policy and
// approval decision used by served API mutations to an authenticated protocol
// principal and the certificate request's selected profile and issuer.
func (g MutationGate) CheckProtocolIssue(ctx context.Context, principal authz.Principal,
	tenantID, subject, issuerID, profileName string, profileRequiresApproval bool,
) error {
	g.Profile = profileName
	if profileRequiresApproval {
		g.RequireApproval = true
	}
	_, err := g.checkWithApprovalScope(ctx, principal, tenantID, subject, orchestrator.StateIssued,
		map[string]string{"issuer": issuerID, "profile": profileName, "protocol": "est"}, nil,
		authz.Scope{TenantID: tenantID, Issuer: issuerID, Profile: profileName})
	return err
}

// privilegedActionFor reports the policy action a lifecycle transition maps to and
// whether it is privileged (an issuance or a revocation — the credential-minting /
// trust-affecting operations the RA split and dual control protect). A transition
// that is neither an issue, a deploy, nor a revoke (e.g. requested→requested is not
// even valid; renew/retire are internal lifecycle moves) returns ok=false and the
// gate lets it through to the orchestrator's own state-machine validation.
//
// The mapping mirrors the orchestrator's side-effect edges (lifecycle.go):
//   - *→issued     → ActionIssue   (privileged: mints a credential — RED-004)
//   - *→renewing   → ActionIssue   (privileged: the CA signs a successor — C0085)
//   - issued→deployed → ActionDeploy (a deploy/push of the credential)
//   - *→revoked    → ActionRevoke  (privileged: a trust-affecting revocation)
func privilegedActionFor(to orchestrator.State) (action policy.Action, privileged, ok bool) {
	switch to {
	case orchestrator.StateIssued:
		return policy.ActionIssue, true, true
	case orchestrator.StateRenewing:
		// An operator-initiated renewal makes the CA sign a successor, so it is
		// an issuance for the RA check, ABAC overlay, policy and dual control
		// (C0085). Scheduler and remediation renewals call the orchestrator
		// directly and never pass through this gate.
		return policy.ActionIssue, true, true
	case orchestrator.StateRevoked:
		return policy.ActionRevoke, true, true
	case orchestrator.StateDeployed:
		return policy.ActionDeploy, false, true
	default:
		return "", false, false
	}
}

// gateError carries the HTTP status a gate denial maps to so the handler renders
// the right problem+json (403 for an authz/policy/approval denial, 503 for a shed
// policy pool).
type gateError struct {
	status   int
	detail   string
	approval *ApprovalAuthority
	// exactApprovalRequired marks the dual-control refusal of a caller that
	// carries no exact approval intent (a batch or playbook action).
	exactApprovalRequired bool
}

func (e *gateError) Error() string { return e.detail }

// check runs the gate for a served mutating transition. It returns nil to allow,
// or a *gateError to deny (mapped to a problem+json status by the caller). It is
// fail-closed: a policy evaluation error, a saturated policy pool, an absent
// required approval, or a self-approval all deny.
//
// Order of checks (cheapest/most-specific first, but all fail-closed):
//  1. RA separation — a privileged transition (issue/revoke) requires the principal
//     to hold certs:issue in the target scope. A certs:request-only requester (the
//     ra-officer) therefore cannot self-issue: this is the served half of the RED-004
//     defense (the bootstrap token already withholds certs:issue; now the served mint
//     enforces it too).
//  2. Policy — the default-deny OPA/Rego gate must explicitly allow the action.
//  3. Dual control — when enabled, a distinct-approver approval must be on record.
func (g MutationGate) check(ctx context.Context, p authz.Principal, tenantID, identityID string, to orchestrator.State, resource map[string]string) error {
	_, err := g.checkWithApproval(ctx, p, tenantID, identityID, to, resource, nil)
	return err
}

func (g MutationGate) checkWithApproval(ctx context.Context, p authz.Principal, tenantID, identityID string, to orchestrator.State, resource map[string]string, intent *ApprovalIntent) (*ApprovalAuthority, error) {
	return g.checkWithApprovalScope(ctx, p, tenantID, identityID, to, resource, intent, authz.Scope{TenantID: tenantID})
}

func (g MutationGate) checkWithApprovalScope(ctx context.Context, p authz.Principal, tenantID, identityID string, to orchestrator.State, resource map[string]string, intent *ApprovalIntent, target authz.Scope) (*ApprovalAuthority, error) {
	return g.checkWithApprovalScopeAttrs(ctx, p, tenantID, identityID, to, resource, intent, target, nil)
}

// policyRequestContext says who asks and through which way (input.request.requester_roles and
// .source). Every check of this gate passes through it.
func policyRequestContext(ctx context.Context, p authz.Principal, resource map[string]string) context.Context {
	facts := policy.RequestFrom(ctx)
	facts.Requester = principalRoles(p)
	if facts.Source == "" {
		facts.Source = resource["protocol"]
	}
	if facts.Source == "" {
		facts.Source, _ = ctx.Value(requestSourceKey).(string)
	}
	return policy.WithRequest(ctx, facts)
}

// contextWithCSR puts the names and key of the CSR in a call into the policy input. A CSR that
// does not parse says nothing; the command that signs it refuses it.
func contextWithCSR(ctx context.Context, csr []byte) context.Context {
	if block, _ := pem.Decode(csr); block != nil {
		csr = block.Bytes
	}
	info, err := crypto.InspectCSR(csr)
	if err != nil {
		return ctx
	}
	facts := policy.RequestFrom(ctx)
	facts.SetCSR(info)
	return policy.WithRequest(ctx, facts)
}

// csrFacts names the key of a request that was read without regard to its algorithm, which
// that reading leaves unknown: a rule on the key has to see it on every way in. A key that
// cannot be read stays unknown.
func csrFacts(der []byte, opaque crypto.CSRInfo) crypto.CSRInfo {
	if info, err := crypto.InspectCSR(der); err == nil {
		opaque.KeyAlgorithm, opaque.KeyBits = info.KeyAlgorithm, info.KeyBits
	}
	return opaque
}

// separationRefusal is the RA separation check: certs:issue is required to issue and
// certs:revoke (which certs:issue includes) to revoke. The requester scope (certs:request) is
// deliberately insufficient — a requester cannot self-issue (SEC-002, RED-004).
func separationRefusal(p authz.Principal, to orchestrator.State, target authz.Scope) *gateError {
	action, privileged, ok := privilegedActionFor(to)
	if !ok {
		return nil
	}
	if required := privilegedPermission(action); privileged && !p.Can(required, target) {
		return &gateError{status: http.StatusForbidden,
			detail: "forbidden: a privileged " + string(action) + " requires the " + string(required) + " authority (the requester scope cannot self-issue)"}
	}
	return nil
}

func (g MutationGate) checkWithApprovalScopeAttrs(ctx context.Context, p authz.Principal, tenantID, identityID string, to orchestrator.State, resource map[string]string, intent *ApprovalIntent, target authz.Scope, attrs map[string]any) (*ApprovalAuthority, error) {
	action, privileged, ok := privilegedActionFor(to)
	if !ok {
		// Not an issue/deploy/revoke transition — out of this gate's scope; the
		// orchestrator's state machine still validates the edge.
		return nil, nil
	}

	permission := permissionForPolicyAction(action)

	// (1) RA separation.
	if refusal := separationRefusal(p, to, target); refusal != nil {
		return nil, refusal
	}

	// (2) ABAC deny overlay. RBAC has allowed the principal; ABAC can only narrow
	// that decision, never widen it.
	if g.ABAC != nil {
		in := g.abacInput(p, tenantID, identityID, action, permission, resource)
		d, err := evaluateDeny(ctx, g.ABAC, in, permission)
		switch {
		case errors.Is(err, bulkhead.ErrRejected), errors.Is(err, policy.ErrPolicyEvaluationBusy), errors.Is(err, context.DeadlineExceeded):
			return nil, &gateError{status: http.StatusServiceUnavailable, detail: "ABAC engine busy; retry"}
		case errors.Is(err, policy.ErrDecisionAuditUnavailable):
			return nil, &gateError{status: http.StatusServiceUnavailable, detail: "ABAC decision audit unavailable; retry"}
		case err != nil:
			return nil, &gateError{status: http.StatusForbidden, detail: "denied by ABAC (evaluation error)"}
		case d.Deny:
			reason := d.Reason
			if reason == "" {
				reason = "denied by ABAC"
			}
			return nil, &gateError{status: http.StatusForbidden, detail: "denied by ABAC: " + reason}
		}
	}

	// (3) Policy default-deny. The engine is fail-closed, audited (AN-2), and
	// bulkheaded (AN-7) internally; we translate its outcome to allow/deny here.
	if g.Policy != nil {
		ctx = policyRequestContext(ctx, p, resource)
		in := policy.Input{
			Action:   action,
			TenantID: tenantID,
			Profile:  g.Profile,
			Subject:  identityID,
			Actor:    p.Subject,
			Attrs:    attrs,
		}
		d, err := g.Policy.Evaluate(ctx, in)
		switch {
		case errors.Is(err, bulkhead.ErrRejected), errors.Is(err, policy.ErrPolicyEvaluationBusy), errors.Is(err, context.DeadlineExceeded):
			// AN-7: the policy pool shed — fail closed with a retryable status.
			return nil, &gateError{status: http.StatusServiceUnavailable, detail: "policy engine busy; retry"}
		case errors.Is(err, policy.ErrDecisionAuditUnavailable):
			return nil, &gateError{status: http.StatusServiceUnavailable, detail: "policy decision audit unavailable; retry"}
		case err != nil:
			// Any evaluation error denies (fail closed); the engine already audited it.
			return nil, &gateError{status: http.StatusForbidden, detail: "denied by policy (evaluation error)"}
		case !d.Allow:
			reason := d.Reason
			if reason == "" {
				reason = "denied by policy"
			}
			if g.Profile == "" && action != policy.ActionRevoke {
				reason += missingProfileGuidance
			}
			return nil, &gateError{status: http.StatusForbidden, detail: "denied by policy: " + reason}
		}
	}

	// (4) Dual control (distinct approver) for privileged actions, when enabled.
	if privileged && g.RequireApproval {
		return g.requireApproval(ctx, p, tenantID, identityID, action, intent)
	}

	return nil, nil
}

// requireApproval is the dual-control step alone: it asks for the exact approval of
// intent, which the command then spends. It does not run the other checks.
func (g MutationGate) requireApproval(ctx context.Context, p authz.Principal, tenantID, resourceID string, action policy.Action, intent *ApprovalIntent) (*ApprovalAuthority, error) {
	if g.Checker == nil {
		// Misconfiguration must fail closed, never silently allow a privileged mint.
		return nil, &gateError{status: http.StatusForbidden, detail: "dual control required but no approval store is configured"}
	}
	exact, ok := g.Checker.(ExactApprovalChecker)
	if !ok || intent == nil {
		return nil, &gateError{status: http.StatusForbidden, exactApprovalRequired: true,
			detail: "dual control: exact request ID, intent digest, target version, and evidence are required"}
	}
	bound := *intent
	bound.TenantID = tenantID
	bound.ResourceID = resourceID
	bound.Action = string(action)
	bound.Requester = p.Subject
	authority, approved, reason := exact.AuthorizeApproval(ctx, bound)
	if authority.Failure != nil {
		return nil, authority.Failure
	}
	if !approved {
		if reason == "" {
			reason = "a distinct approver must approve this " + string(action) + " (dual control)"
		}
		return nil, &gateError{status: http.StatusForbidden, detail: "dual control: " + reason, approval: &authority}
	}
	return &authority, nil
}

func gateWithProfileApproval(g MutationGate, req orchestrator.ProfileApprovalRequirement) MutationGate {
	if req.ProfileName != "" {
		g.Profile = req.ProfileName
	}
	if req.RequiresApproval {
		g.RequireApproval = true
	}
	return g
}

// privilegedPermission is the RBAC permission a privileged transition needs:
// revoking needs certs:revoke alone (N0083), issuing needs certs:issue.
func privilegedPermission(action policy.Action) authz.Permission {
	if action == policy.ActionRevoke {
		return authz.CertsRevoke
	}
	return authz.CertsIssue
}

// permissionForPolicyAction is the permission that the deny rules are asked
// about for a lifecycle action; evaluateDeny adds those that include it.
func permissionForPolicyAction(action policy.Action) authz.Permission {
	if action == policy.ActionDeploy {
		return authz.IdentitiesWrite
	}
	return privilegedPermission(action)
}

func (g MutationGate) abacInput(p authz.Principal, tenantID, identityID string, action policy.Action, perm authz.Permission, resource map[string]string) policy.ABACInput {
	now := time.Now().UTC()
	if g.ABACNow != nil {
		now = g.ABACNow().UTC()
	}
	actorAttrs := map[string]string{
		"subject": p.Subject,
		"roles":   strings.Join(principalRoles(p), ","),
	}
	return policy.ABACInput{
		Permission: string(perm),
		Action:     action,
		TenantID:   tenantID,
		Profile:    g.Profile,
		Subject:    identityID,
		Actor:      p.Subject,
		ActorAttrs: actorAttrs,
		Resource:   copyStringMap(resource),
		Env:        copyStringMap(g.ABACEnvironment),
		Now:        now.Format(time.RFC3339),
		NowUnix:    now.Unix(),
		NowHourUTC: now.Hour(),
		NowWeekday: now.Weekday().String(),
	}
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
