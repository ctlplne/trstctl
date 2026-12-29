// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/events"
)

// S10.1 — Policy engine GA. An embedded OPA/Rego gate over the issue, deploy, and revoke
// lifecycle operations. Decisions are default-deny, evaluated on a bounded pool so a
// policy storm cannot starve issuance (AN-7), and every decision is an audited event
// (AN-2). The Rego policy document is the source of truth; this engine just compiles it
// once and evaluates it per request. It composes on top of certificate profiles (S8.1):
// profiles say what a credential may contain, policy says who may do what, when.

// Action is the lifecycle operation a decision gates.
type Action string

const (
	ActionIssue    Action = "issue"
	ActionDeploy   Action = "deploy"
	ActionRevoke   Action = "revoke"
	ActionCodeSign Action = "code_sign"
	// ActionCertificatePosture evaluates a tenant's certificate_posture rules
	// over one inventory certificate (A42). It is not a lifecycle gate: the
	// module's allow/reason are ignored and only the opt-in
	// `certificate_posture` set of violations is read, so a module that
	// declares no posture rules reports nothing rather than denying everything.
	ActionCertificatePosture Action = "certificate_posture"
	// ActionNHIPosture evaluates a tenant's nhi_posture rules over one NHI
	// inventory row's posture (A100). Like certificate_posture it is not a
	// lifecycle gate: only the opt-in `nhi_posture` set of violations is read.
	ActionNHIPosture Action = "nhi_posture"
)

// ErrDecisionAuditUnavailable identifies a decision whose required audit append
// did not complete. Callers must deny the action and may offer a retryable status.
var ErrDecisionAuditUnavailable = errors.New("policy: decision audit unavailable")

// Input is the decision input. It is marshaled to the Rego document `input`, so policies
// reference `input.action`, `input.profile`, etc.
type Input struct {
	Action   Action         `json:"action"`
	TenantID string         `json:"tenant_id"`
	Profile  string         `json:"profile,omitempty"`
	Subject  string         `json:"subject,omitempty"`
	Actor    string         `json:"actor,omitempty"`
	Attrs    map[string]any `json:"attrs,omitempty"`
	// Certificate carries the inventory facts a certificate_posture rule may
	// inspect; public metadata only, never PEM or key material.
	Certificate *CertificateFacts `json:"certificate,omitempty"`
	// NHI carries one NHI inventory row's posture for an nhi_posture rule;
	// metadata only, never a credential value.
	NHI *NHIFacts `json:"nhi,omitempty"`
	// Request is what a certificate request holds (input.request).
	Request *RequestFacts `json:"request,omitempty"`
}

// CertificateFacts is the input.certificate object posture rules see.
type CertificateFacts struct {
	ID                 string     `json:"id,omitempty"`
	Subject            string     `json:"subject"`
	Issuer             string     `json:"issuer,omitempty"`
	Serial             string     `json:"serial,omitempty"`
	Fingerprint        string     `json:"fingerprint,omitempty"`
	DNSNames           []string   `json:"dns_names,omitempty"`
	KeyAlgorithm       string     `json:"key_algorithm,omitempty"`
	NotBefore          *time.Time `json:"not_before,omitempty"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	LifetimeDays       int        `json:"lifetime_days"`
	DaysUntilExpiry    int        `json:"days_until_expiry"`
	Status             string     `json:"status,omitempty"`
	Source             string     `json:"source,omitempty"`
	OwnerID            string     `json:"owner_id,omitempty"`
	CAID               string     `json:"ca_id,omitempty"`
	DeploymentLocation string     `json:"deployment_location,omitempty"`
}

// NHIFacts is the input.nhi object nhi_posture rules see: one NHI inventory
// row and the posture families that fired for it, merged.
type NHIFacts struct {
	InventoryID string `json:"inventory_id"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	DisplayName string `json:"display_name,omitempty"`
	OwnerID     string `json:"owner_id,omitempty"`
	OwnerStatus string `json:"owner_status,omitempty"`
	Status      string `json:"status,omitempty"`
	// Managed is true for a managed identity row (inventory_id identity/<id>),
	// the only rows an automatic revoke may act on.
	Managed bool `json:"managed"`
	// Posture names the families that fired: overprivilege, stale,
	// static_credentials, exposure, oauth_abuse (a discovered OAuth grant
	// detected as abusive, A170-L3).
	Posture []string `json:"posture"`
	// FindingTypes is the union of the families' finding types.
	FindingTypes      []string `json:"finding_types"`
	Severity          string   `json:"severity,omitempty"`
	RiskScore         int      `json:"risk_score"`
	ActivityAgeDays   int      `json:"activity_age_days,omitempty"`
	CredentialAgeDays int      `json:"credential_age_days,omitempty"`
	RotationAgeDays   int      `json:"rotation_age_days,omitempty"`
	GrantedScopes     []string `json:"granted_scopes,omitempty"`
	UnusedScopes      []string `json:"unused_scopes,omitempty"`
	RecommendedScopes []string `json:"recommended_scopes,omitempty"`
	// Provider is the identity or SaaS provider a discovered OAuth grant row
	// names (okta, microsoft, google, ...), so a rule can act on one
	// provider's grants only (A170-L3).
	Provider string `json:"provider,omitempty"`
}

// PostureViolation is one posture rule (certificate_posture or nhi_posture)
// a certificate or an NHI violates.
type PostureViolation struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Remediation is what the tenant rule asks the scheduler to do. A
	// certificate_posture rule may ask "renew" for a managed identity whose
	// served certificate fires it (A47); an nhi_posture rule may ask "revoke"
	// for a managed identity or "right_size" for usage-backed unused grants
	// (A100), or "revoke_oauth_grant" / "block_oauth_app" for a discovered
	// OAuth grant (A170-L3). Any other value is dropped, so a typo never
	// queues work.
	Remediation string `json:"remediation,omitempty"`
}

// The remediations a posture rule may ask for.
const (
	// PostureRemediationRenew asks the scheduler to renew the identity whose
	// served certificate violates the rule.
	PostureRemediationRenew = "renew"
	// PostureRemediationRevoke asks the scheduler to revoke the managed
	// identity behind an NHI row, through the lifecycle gate.
	PostureRemediationRevoke = "revoke"
	// PostureRemediationRightSize asks the scheduler to queue the right-size
	// playbook's connector intent for the row's usage-backed unused grants.
	PostureRemediationRightSize = "right_size"
	// PostureRemediationRevokeOAuthGrant asks the scheduler to revoke at the
	// identity or SaaS provider the OAuth grant a discovery finding row
	// names, as the operator's revoke does (A170-L3).
	PostureRemediationRevokeOAuthGrant = "revoke_oauth_grant"
	// PostureRemediationBlockOAuthApp asks the scheduler to block at the
	// provider the application a discovery finding row's OAuth grant names,
	// as the operator's block does (A170-L3).
	PostureRemediationBlockOAuthApp = "block_oauth_app"
)

var (
	certificatePostureRemediations = map[string]bool{PostureRemediationRenew: true}
	nhiPostureRemediations         = map[string]bool{PostureRemediationRevoke: true, PostureRemediationRightSize: true,
		PostureRemediationRevokeOAuthGrant: true, PostureRemediationBlockOAuthApp: true}
)

// Decision is the policy outcome.
type Decision struct {
	Allow  bool
	Reason string
}

// Engine evaluates a compiled Rego policy. It is safe for concurrent use.
type Engine struct {
	query rego.PreparedEvalQuery
	pool  *bulkhead.Pool
	log   *events.Log
}

// Config wires an Engine.
type Config struct {
	// Module is the Rego policy source. It must declare `package trstctl.policy` and a
	// boolean `allow` (default false); it may define a string `reason`.
	Module string
	Pool   *bulkhead.Pool // AN-7; nil runs inline.
	Log    *events.Log    // AN-2; nil disables the decision audit.
}

// ModuleInfo is the non-secret identity of a compiled policy module.
type ModuleInfo struct {
	Kind         DryRunKind `json:"kind"`
	ModuleSHA256 string     `json:"module_sha256"`
	Package      string     `json:"package"`
	Query        string     `json:"query"`
}

// BaseModule is a conservative default policy: deny by default, permit revocation, and
// permit issuance/deployment only when a certificate profile is bound (S8.1). Operators
// replace or extend it; it exists so a fresh deployment is safe-by-default, not open.
const BaseModule = `package trstctl.policy

default allow := false
default reason := ""

allow if {
	input.action == "issue"
	object.get(input, "profile", "") != ""
}

allow if {
	input.action == "deploy"
	object.get(input, "profile", "") != ""
}

allow if {
	input.action == "revoke"
}

# A code-signing command is gated by the signing permission, the key's own
# state and the approval it needs; a certificate profile does not apply to it.
allow if {
	input.action == "code_sign"
}

reason := "issuance and deployment require a bound certificate profile" if {
	input.action in {"issue", "deploy"}
	object.get(input, "profile", "") == ""
}
`

// New compiles the policy module and returns an Engine. A module that does not compile is
// a hard error — the caller must not run without an enforceable policy.
func New(cfg Config) (*Engine, error) {
	eng, _, err := compileLifecycleEngine(context.Background(), cfg.Module, cfg.Pool, cfg.Log)
	return eng, err
}

func compileLifecycleEngine(ctx context.Context, module string, pool *bulkhead.Pool, log *events.Log) (*Engine, ModuleInfo, error) {
	module = moduleOrBase(module, BaseModule)
	if len(module) > policyModuleMaxBytes {
		return nil, ModuleInfo{}, errors.New("policy: module exceeds the size limit")
	}
	q, err := restrictedRego("data.trstctl.policy", "trstctl.policy.rego", module).PrepareForEval(ctx)
	if err != nil {
		return nil, ModuleInfo{}, fmt.Errorf("policy: compile module: %w", err)
	}
	info := moduleInfo(DryRunKindLifecycle, module, "trstctl.policy", "data.trstctl.policy")
	return &Engine{query: q, pool: pool, log: log}, info, nil
}

func moduleInfo(kind DryRunKind, module, pkg, query string) ModuleInfo {
	base := baseDryRunResult(kind, module, pkg, query)
	return ModuleInfo{Kind: kind, ModuleSHA256: base.ModuleSHA256, Package: base.Package, Query: base.Query}
}

// ModuleResolver reads the tenant's authoritative, event-derived active version.
// An error must deny the operation, never fall back to the boot policy.
type ModuleResolver func(context.Context, string) (string, ModuleInfo, error)

type compiledModule struct {
	module string
	info   ModuleInfo
	engine *Engine
}

// LiveEngine resolves each decision against its tenant's durable active version.
// Compiled engines are immutable; the cache is an optimization, not authority.
// The boot module applies only when the resolver proves no custom rule is active.
type LiveEngine struct {
	mu       sync.RWMutex
	pool     *bulkhead.Pool
	log      *events.Log
	boot     compiledModule
	resolve  ModuleResolver
	complete InputCompleter
	byTenant map[string]compiledModule
}

// InputCompleter adds to a decision input what the store knows about the request. Every
// decision of the engine passes through it, so every caller gives a rule the same input. An
// error denies.
type InputCompleter func(context.Context, *Input) error

// SetInputCompleter binds the completer during server construction.
func (l *LiveEngine) SetInputCompleter(complete InputCompleter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.complete = complete
}

// Complete returns in as a rule reads it.
func (l *LiveEngine) Complete(ctx context.Context, in Input) (Input, error) {
	l.mu.RLock()
	complete := l.complete
	l.mu.RUnlock()
	if complete == nil {
		return in, nil
	}
	err := complete(ctx, &in)
	return in, err
}

// NewLive compiles the boot policy. The served API binds the event-derived tenant
// resolver before exposing any routes; plain library callers retain the boot rule.
func NewLive(cfg Config) (*LiveEngine, error) {
	eng, info, err := compileLifecycleEngine(context.Background(), cfg.Module, cfg.Pool, cfg.Log)
	if err != nil {
		return nil, err
	}
	return &LiveEngine{pool: cfg.Pool, log: cfg.Log, boot: compiledModule{moduleOrBase(cfg.Module, BaseModule), info, eng}, byTenant: map[string]compiledModule{}}, nil
}

// SetModuleResolver binds the durable projection during server construction.
func (l *LiveEngine) SetModuleResolver(resolve ModuleResolver) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.resolve = resolve
	l.byTenant = map[string]compiledModule{}
}

// BootModule identifies the configured fallback, not a claim about tenant state.
func (l *LiveEngine) BootModule() (string, ModuleInfo) { return l.boot.module, l.boot.info }

func (l *LiveEngine) active(ctx context.Context, tenantID string) (compiledModule, error) {
	if strings.TrimSpace(tenantID) == "" {
		return compiledModule{}, fmt.Errorf("policy: tenant is required")
	}
	l.mu.RLock()
	resolve := l.resolve
	l.mu.RUnlock()
	if resolve == nil {
		return l.boot, nil
	}
	module, info, err := resolve(ctx, tenantID)
	if err != nil {
		return compiledModule{}, fmt.Errorf("policy: resolve active tenant policy: %w", err)
	}
	if module == l.boot.module && info == l.boot.info {
		return l.boot, nil
	}
	l.mu.RLock()
	cached, ok := l.byTenant[tenantID]
	l.mu.RUnlock()
	if ok && cached.module == module && cached.info == info {
		return cached, nil
	}
	eng, compiledInfo, normalized, err := l.PrepareModuleContext(ctx, module)
	if err != nil {
		return compiledModule{}, err
	}
	if info != compiledInfo {
		return compiledModule{}, fmt.Errorf("policy: active module identity does not match its source")
	}
	compiled := compiledModule{normalized, compiledInfo, eng}
	l.mu.Lock()
	l.byTenant[tenantID] = compiled
	l.mu.Unlock()
	return compiled, nil
}

// Evaluate uses only this request's resolved tenant policy. A slower compile can
// replace a cache entry, but cannot replace another request's selected authority.
func (l *LiveEngine) Evaluate(ctx context.Context, in Input) (Decision, error) {
	in, err := l.Complete(ctx, in)
	var active compiledModule
	if err == nil {
		active, err = l.active(ctx, in.TenantID)
	}
	if err != nil {
		denied := Decision{Allow: false, Reason: "active tenant policy unavailable"}
		if auditErr := l.boot.engine.audit(ctx, in, denied, err); auditErr != nil {
			return denied, errors.Join(err, fmt.Errorf("%w: %w", ErrDecisionAuditUnavailable, auditErr))
		}
		return denied, err
	}
	return active.engine.Evaluate(ctx, in)
}

// Preview is Evaluate without a record of the decision: the same input and the
// tenant's active rules, for a page that says beforehand what would be refused.
func (l *LiveEngine) Preview(ctx context.Context, in Input) (Decision, error) {
	in, err := l.Complete(ctx, in)
	if err != nil {
		return Decision{Reason: "active tenant policy unavailable"}, err
	}
	active, err := l.active(ctx, in.TenantID)
	if err != nil {
		return Decision{Reason: "active tenant policy unavailable"}, err
	}
	return active.engine.Preview(ctx, in)
}

// PrepareModule validates authoring and activation without changing authority.
// EvaluatePosture evaluates the tenant's active module's certificate_posture
// rules over in.Certificate (A42). Unlike Evaluate it is not a gate decision
// and is not audited per call: a listing of hundreds of certificates would
// otherwise append hundreds of policy.decision events for one read.
func (l *LiveEngine) EvaluatePosture(ctx context.Context, in Input) ([]PostureViolation, error) {
	active, err := l.active(ctx, in.TenantID)
	if err != nil {
		return nil, err
	}
	return active.engine.EvaluatePosture(ctx, in)
}

// EvaluateNHIPosture evaluates the tenant's active module's nhi_posture rules
// over in.NHI (A100), unaudited per call for the same reason as
// EvaluatePosture.
func (l *LiveEngine) EvaluateNHIPosture(ctx context.Context, in Input) ([]PostureViolation, error) {
	active, err := l.active(ctx, in.TenantID)
	if err != nil {
		return nil, err
	}
	return active.engine.EvaluateNHIPosture(ctx, in)
}

func (l *LiveEngine) PrepareModule(module string) (*Engine, ModuleInfo, string, error) {
	eng, info, err := compileLifecycleEngine(context.Background(), module, l.pool, l.log)
	if err != nil {
		return nil, ModuleInfo{}, "", err
	}
	return eng, info, moduleOrBase(module, BaseModule), nil
}

var policyCompileSlots = make(chan struct{}, 4)

// PrepareModuleContext bounds concurrent request-time compilation and observes
// the caller's deadline. Compilation is kept out of policy version lock sessions.
func (l *LiveEngine) PrepareModuleContext(ctx context.Context, module string) (*Engine, ModuleInfo, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case policyCompileSlots <- struct{}{}:
		defer func() { <-policyCompileSlots }()
	case <-ctx.Done():
		return nil, ModuleInfo{}, "", ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, ModuleInfo{}, "", err
	}
	eng, info, err := compileLifecycleEngine(ctx, module, l.pool, l.log)
	if err != nil {
		return nil, ModuleInfo{}, "", err
	}
	return eng, info, moduleOrBase(module, BaseModule), nil
}

// ActiveModule reads the same durable tenant selection used by Evaluate.
func (l *LiveEngine) ActiveModule(ctx context.Context, tenantID string) (string, ModuleInfo, error) {
	active, err := l.active(ctx, tenantID)
	return active.module, active.info, err
}

// Evaluate returns the policy decision for in. It fails closed: any evaluation error, a
// saturated pool, or an ambiguous result yields a deny. Every call is audited (AN-2).
func (e *Engine) Evaluate(ctx context.Context, in Input) (Decision, error) {
	d, err := e.run(ctx, in)
	if auditErr := e.audit(ctx, in, d, err); auditErr != nil {
		return Decision{Reason: "policy decision audit unavailable"}, errors.Join(err, fmt.Errorf("%w: %w", ErrDecisionAuditUnavailable, auditErr))
	}
	return d, err
}

// Preview answers what Evaluate would decide and records no decision. It is for
// a review that must change nothing; a command that acts uses Evaluate.
func (e *Engine) Preview(ctx context.Context, in Input) (Decision, error) {
	return e.run(ctx, in)
}

func (e *Engine) run(ctx context.Context, in Input) (Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, policyDecisionTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Decision{Allow: false, Reason: "policy evaluation canceled"}, err
	}
	release, err := decisionBudget.acquireContext(ctx, in.TenantID)
	if err != nil {
		return Decision{Allow: false, Reason: "policy engine busy"}, err
	}
	// Convert through JSON so Rego sees the json-tagged field names (input.action, ...).
	raw, err := json.Marshal(in)
	if err != nil {
		release()
		return Decision{Reason: "policy: bad input"}, err
	}
	var input map[string]any
	if err := json.Unmarshal(raw, &input); err != nil {
		release()
		return Decision{Reason: "policy: bad input"}, err
	}

	eval := func() (Decision, error) {
		rs, err := e.query.Eval(ctx, rego.EvalInput(input), rego.EvalHTTPRoundTripper(denyPolicyHTTP))
		if err != nil {
			return Decision{Allow: false, Reason: "policy evaluation error"}, fmt.Errorf("policy: eval: %w", err)
		}
		return decisionFrom(rs), nil
	}

	if e.pool == nil {
		defer release()
		return eval()
	}
	// AN-7: evaluate on the bounded pool; a saturated pool sheds fast (fail closed).
	type result struct {
		d   Decision
		err error
	}
	done := make(chan result, 1)
	if err := e.pool.Submit(func() { defer release(); d, err := eval(); done <- result{d, err} }); err != nil {
		release()
		return Decision{Allow: false, Reason: "policy engine busy"}, bulkhead.ErrRejected
	}
	select {
	case r := <-done:
		if err := ctx.Err(); err != nil {
			return Decision{Allow: false, Reason: "policy evaluation canceled"}, err
		}
		return r.d, r.err
	case <-ctx.Done():
		return Decision{Allow: false, Reason: "policy evaluation canceled"}, ctx.Err()
	}
}

// EvaluatePosture runs the module and reads its certificate_posture set for
// one certificate (A42). A module that declares no such rule yields no
// violations; the lifecycle allow/reason are not consulted.
func (e *Engine) EvaluatePosture(ctx context.Context, in Input) ([]PostureViolation, error) {
	if in.Action != ActionCertificatePosture || in.Certificate == nil {
		return nil, errors.New("policy: posture evaluation requires action certificate_posture and certificate facts")
	}
	return e.evaluatePostureSet(ctx, in, "certificate_posture", certificatePostureRemediations)
}

// EvaluateNHIPosture runs the module and reads its nhi_posture set for one
// NHI inventory row (A100). A module that declares no such rule yields no
// violations; the lifecycle allow/reason are not consulted.
func (e *Engine) EvaluateNHIPosture(ctx context.Context, in Input) ([]PostureViolation, error) {
	if in.Action != ActionNHIPosture || in.NHI == nil {
		return nil, errors.New("policy: NHI posture evaluation requires action nhi_posture and NHI facts")
	}
	return e.evaluatePostureSet(ctx, in, "nhi_posture", nhiPostureRemediations)
}

func (e *Engine) evaluatePostureSet(ctx context.Context, in Input, set string, remediations map[string]bool) ([]PostureViolation, error) {
	ctx, cancel := context.WithTimeout(ctx, policyDecisionTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	release, err := decisionBudget.acquireContext(ctx, in.TenantID)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(in)
	if err != nil {
		release()
		return nil, err
	}
	var input map[string]any
	if err := json.Unmarshal(raw, &input); err != nil {
		release()
		return nil, err
	}
	eval := func() ([]PostureViolation, error) {
		rs, err := e.query.Eval(ctx, rego.EvalInput(input), rego.EvalHTTPRoundTripper(denyPolicyHTTP))
		if err != nil {
			return nil, fmt.Errorf("policy: eval: %w", err)
		}
		return postureFrom(rs, set, remediations), nil
	}
	if e.pool == nil {
		defer release()
		return eval()
	}
	type result struct {
		v   []PostureViolation
		err error
	}
	done := make(chan result, 1)
	if err := e.pool.Submit(func() { defer release(); v, err := eval(); done <- result{v, err} }); err != nil {
		release()
		return nil, bulkhead.ErrRejected
	}
	select {
	case r := <-done:
		return r.v, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// postureFrom reads a posture set (or array) of rule objects from the package
// result. Entries without a rule name are dropped, a remediation outside the
// set's own closed list is dropped, and the rest are sorted by rule so the
// same facts always read the same way.
func postureFrom(rs rego.ResultSet, set string, remediations map[string]bool) []PostureViolation {
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil
	}
	m, ok := rs[0].Expressions[0].Value.(map[string]interface{})
	if !ok {
		return nil
	}
	items, ok := m[set].([]interface{})
	if !ok {
		return nil
	}
	out := make([]PostureViolation, 0, len(items))
	for _, item := range items {
		fields, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		rule, _ := fields["rule"].(string)
		if rule == "" {
			continue
		}
		severity, _ := fields["severity"].(string)
		reason, _ := fields["reason"].(string)
		remediation, _ := fields["remediation"].(string)
		if !remediations[remediation] {
			remediation = ""
		}
		out = append(out, PostureViolation{Rule: rule, Severity: severity, Reason: reason, Remediation: remediation})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}

func decisionFrom(rs rego.ResultSet) Decision {
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return Decision{Allow: false, Reason: "default deny (no policy decision)"}
	}
	m, ok := rs[0].Expressions[0].Value.(map[string]interface{})
	if !ok {
		return Decision{Allow: false, Reason: "default deny (malformed policy result)"}
	}
	allow, _ := m["allow"].(bool)
	reason, _ := m["reason"].(string)
	if !allow && reason == "" {
		reason = "denied by policy"
	}
	return Decision{Allow: allow, Reason: reason}
}

func (e *Engine) audit(ctx context.Context, in Input, d Decision, evalErr error) error {
	if e.log == nil {
		return nil
	}
	payload, err := json.Marshal(DecisionRecord{Action: in.Action, Profile: in.Profile, Actor: in.Actor, Allow: d.Allow,
		Reason: d.Reason, Error: errString(evalErr), Subject: in.Subject, Request: in.Request})
	if err != nil {
		return err
	}
	return appendDecisionAudit(ctx, e.log, "policy.decision", in.TenantID, payload)
}

// DecisionRecord is the policy.decision event. Subject and Request are what a rule read, so
// that a later rule can be tried on the same request; decisions recorded without them say less.
type DecisionRecord struct {
	Action  Action        `json:"action"`
	Profile string        `json:"profile,omitempty"`
	Actor   string        `json:"actor,omitempty"`
	Allow   bool          `json:"allow"`
	Reason  string        `json:"reason,omitempty"`
	Error   string        `json:"error,omitempty"`
	Subject string        `json:"subject,omitempty"`
	Request *RequestFacts `json:"request,omitempty"`
}

func appendDecisionAudit(ctx context.Context, log *events.Log, eventType, tenantID string, payload []byte) error {
	return auditsink.Emit(ctx, auditsink.AuditorFunc(func(appendCtx context.Context, kind, tenant string, data []byte) error {
		_, err := log.Append(appendCtx, events.Event{Type: kind, TenantID: tenant, Data: data})
		return err
	}), nil, eventType, tenantID, payload)
}

func errString(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}
