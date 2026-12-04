// SPDX-License-Identifier: BUSL-1.1

package intgate

// This file is the single source of truth for the AGID-INT-CALL gate: the in-scope
// packages, the DEFERRED allow-list, the sanctioned production seams, and the tier of
// every exported internal/agentid constructor. The floor check enumerates the live AST and
// cross-checks it against Inventory (TestConstructorInventory_MatchesSource), so a NEW
// exported constructor added without either wiring it or classifying it here fails the
// drift guard. Adding a package to the family means extending InScopePackages and, if
// its constructor is intentionally external-consumer-only, DeferredPackages.

// modulePath is the Go module path; import paths below are module-relative.
const modulePath = "trstctl.com/trstctl"

// InScopePackages is the AGID family's package set whose exported constructors this
// gate governs, expressed as import paths relative to the module root. It mirrors the
// AGID-INT-CALL card's enumeration (internal/agentid + delegation (+ store, carriage,
// brokerstore) + agentstack + taskenv + reach (+ engine) + revoke + verify + api +
// orchestrator). A package with no exported constructor (e.g. carriage, taskenv today)
// is still listed so the floor NOTICES if one later grows a constructor.
var InScopePackages = []string{
	"internal/agentid",
	"internal/agentid/agentstack",
	"internal/agentid/api",
	"internal/agentid/orchestrator",
	"internal/agentid/delegation",
	"internal/agentid/delegation/store",
	"internal/agentid/delegation/carriage",
	"internal/agentid/delegation/brokerstore",
	"internal/agentid/reach",
	"internal/agentid/reach/engine",
	"internal/agentid/revoke",
	"internal/agentid/taskenv",
	"internal/agentid/verify",
}

// DeferredPackages is the allow-list: in-scope packages whose exported constructors are
// EXEMPT from the "must have a non-test caller / must be RTA-reachable" bar because
// they are external-consumer-only by construction. internal/agentid/verify (and its ./wasm
// build) is the proprietary OFFLINE relying-party verifier SDK (AGID-claim-28) consumed
// OUTSIDE this repo; a control-plane caller would be a contrived, meaningless
// invocation. This mirrors the PCAS gate's DEFERRED tier (the offline PCAS-07 verifier
// is likewise external-consumer-only). Rationale: internal/agentid/verify/doc.go.
//
// A package is deferred by import-path PREFIX so internal/agentid/verify/wasm is covered too.
var DeferredPackages = []string{
	"internal/agentid/verify",
}

// DeferredSymbols is the SYMBOL-level DEFERRED allow-list: individual exported
// constructors that are external-consumer-only even though their PACKAGE is not wholly
// deferred (the package also holds REQUIRED, control-plane-wired mechanism
// constructors). Keyed by "pkg\x00Name".
//
// internal/agentid/agentstack.New is the AGID-03 agent-stack representation BUILDER: it
// ingests a RAW, secret-class system prompt into an internal/crypto locked buffer,
// digests it (AN-3), and returns the canonical Representation. By construction its
// caller is the party that HOLDS THE PROMPT -- the AGENT OPERATOR / ISSUER, outside this
// repo -- who then submits only the OPAQUE canonical bytes. The control plane MUST NOT
// call it: (a) AN-8 forbids the control plane ever holding the raw plaintext prompt, so
// a cmd/trstctl caller would be an architectural violation, not a wiring fix; and (b)
// AN-4 keeps the in-signer gate from even linking the agentstack package (it verifies
// the representation from opaque bytes, see internal/agentid/delegation/subject.go). Its only
// non-agentstack-test consumer today is the DEFERRED internal/agentid/verify package's
// differential test -- i.e. the external RP SDK's own conformance. It is therefore in
// the SAME external-consumer tier as verify, deferred for the same reason and flagged as
// such. The package's MECHANISM constructors that the control plane genuinely drives
// (NewToolManifest / NewRegisteredToolSet, compared via agentstack.Compare in the
// orchestrator issuance worker) stay REQUIRED and are wired.
//
// NOTE for reviewers: this is a symbol-level extension of the card's DEFERRED tier
// beyond internal/agentid/verify. It is justified by the AN-8/AN-4 boundary (a control-plane
// caller would be an AN-8 violation) and by the fact that the representation BUILDER is
// issuer-side by design, exactly as the card exempts the RP-side verifier. If a future
// card wires an issuer flow through the control plane that legitimately builds a
// Representation, PROMOTE this to TierRequired.
var DeferredSymbols = map[string]bool{
	"internal/agentid/agentstack\x00New": true,
}

// hasPathPrefix reports whether p is prefix or a subpackage path of prefix (prefix +
// "/..."). It is a plain string check on the '/'-delimited import path.
func hasPathPrefix(p, prefix string) bool {
	return len(p) > len(prefix) && p[:len(prefix)] == prefix && p[len(prefix)] == '/'
}

// SanctionedSeams are the ONLY production roots through which an internal/agentid constructor
// may become reachable (the ee_attach seam). Files, relative to the module root, all
// carrying //go:build !trstctl_core. The seam assertion (TestProdCaller_
// SeamIsOnlySanctionedRoot) verifies each REQUIRED constructor's non-test caller chain
// roots here and that a purely test-helper caller does not satisfy the gate.
var SanctionedSeams = []string{
	"cmd/trstctl/attach_families.go",        // control-plane: AGID API + orchestrator worker attach
	"cmd/trstctl-signer/attach_families.go", // signer: in-signer delegation gate attach
}

// Tier classifies an in-scope exported constructor.
type Tier int

const (
	// TierRequired: on the shipped AGID critical path; MUST have a non-test caller and
	// (strong check) be RTA-reachable from an in-scope cmd/* main built without
	// -tags trstctl_core. A regression to test-only fails the gate.
	TierRequired Tier = iota
	// TierDeferred: external-consumer-only (the internal/agentid/verify RP SDK); EXEMPT from
	// the caller/reachability bar, mirroring the PCAS DEFERRED tier.
	TierDeferred
)

func (t Tier) String() string {
	switch t {
	case TierRequired:
		return "REQUIRED"
	case TierDeferred:
		return "DEFERRED"
	default:
		return "UNKNOWN"
	}
}

// Constructor is one exported internal/agentid constructor / factory / Attach* the gate
// governs. Pkg is the module-relative import path; Name is the function identifier;
// File is the defining file relative to the module root; Tier is its classification;
// SeededVia documents the sanctioned seam (or driving package) through which its
// non-test caller chain roots, for the seam assertion's human-readable output.
type Constructor struct {
	Pkg       string
	Name      string
	File      string
	Tier      Tier
	SeededVia string
}

// Qualified returns "pkgbase.Name" for messages, e.g. "reach/engine.NewEngine".
func (c Constructor) Qualified() string {
	return lastPathSegment(c.Pkg) + "." + c.Name
}

func lastPathSegment(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}

// Inventory is the canonical list of every exported internal/agentid constructor the gate
// governs, with its tier and the seam its production-caller chain roots at. It is the
// SPEC: the floor enumerates the live AST and asserts this list matches (no missing
// entry, no stale entry) so the gate can never silently drift as the family grows.
//
// The REQUIRED entries were verified (2026-07-07, wiring landed on AGID-INT-CALL) to
// each have a non-test caller on the cmd/trstctl attach -> internal/agentid/api ->
// internal/agentid/orchestrator worker path (or the cmd/trstctl-signer attach for the
// in-signer gate). The DEFERRED entry (verify.NewLocalPolicy) is the external RP SDK.
var Inventory = []Constructor{
	// ---- agentstack (AGID-03): tool manifest / registered tool set ---------------
	{Pkg: "internal/agentid/agentstack", Name: "NewToolManifest", File: "internal/agentid/agentstack/manifest.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (declared tool manifest)"},
	{Pkg: "internal/agentid/agentstack", Name: "NewRegisteredToolSet", File: "internal/agentid/agentstack/manifest.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (registered tool set)"},
	// agentstack.New is the issuer-side representation BUILDER (ingests the raw secret
	// prompt). DEFERRED external-consumer tier: a control-plane caller would violate AN-8
	// (control plane must never hold the raw prompt) and AN-4 (signer doesn't link
	// agentstack). See DeferredSymbols for the full rationale. Flagged for reviewers.
	{Pkg: "internal/agentid/agentstack", Name: "New", File: "internal/agentid/agentstack/representation.go", Tier: TierDeferred, SeededVia: "issuer-side builder / external consumer (AN-8: no control-plane caller)"},

	// ---- api (external AGID surface) ---------------------------------------------
	{Pkg: "internal/agentid/api", Name: "NewAPIOptionsFactory", File: "internal/agentid/api/api.go", Tier: TierRequired, SeededVia: "cmd/trstctl ee_attach (FeatureAgentDelegation API attach)"},
	{Pkg: "internal/agentid/api", Name: "NewService", File: "internal/agentid/api/service.go", Tier: TierRequired, SeededVia: "api.NewAPIOptionsFactory (built by the attach seam)"},
	{Pkg: "internal/agentid/api", Name: "NewServiceWithSignerFloors", File: "internal/agentid/api/service.go", Tier: TierRequired, SeededVia: "api.NewAPIOptionsFactory (AGID root-anchor and attestor provisioning)"},
	{Pkg: "internal/agentid/api", Name: "NewGraphSource", File: "internal/agentid/api/graphsource.go", Tier: TierRequired, SeededVia: "api.NewAPIOptionsFactory (the access graph's reader of AGID delegation chains)"},

	// ---- orchestrator (licensed-outbox worker: the production caller) ------------
	{Pkg: "internal/agentid/orchestrator", Name: "NewLicensedOutboxFactory", File: "internal/agentid/orchestrator/orchestrator.go", Tier: TierRequired, SeededVia: "cmd/trstctl ee_attach (FeatureAgentDelegation outbox attach)"},
	{Pkg: "internal/agentid/orchestrator", Name: "NewSignerIssuanceGateWithRevocationProof", File: "internal/agentid/orchestrator/signergate.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (signer GatedIssue adapter with tenant non-revocation proof, CR-053)"},

	// ---- delegation (AGID-01/03/04): registry, binding, signer gate, verifier ----
	{Pkg: "internal/agentid/delegation", Name: "NewToolRegistry", File: "internal/agentid/delegation/authority.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (tool canonicalization)"},
	{Pkg: "internal/agentid/delegation", Name: "NewBindingMaterial", File: "internal/agentid/delegation/bind.go", Tier: TierRequired, SeededVia: "delegation verifier (credential binding on the gate path)"},
	{Pkg: "internal/agentid/delegation", Name: "NewSignerGate", File: "internal/agentid/delegation/signerwiring.go", Tier: TierRequired, SeededVia: "cmd/trstctl-signer ee_attach (WithIssuanceGate)"},
	{Pkg: "internal/agentid/delegation", Name: "NewSignerIssuanceKeyOp", File: "internal/agentid/delegation/signerwiring.go", Tier: TierRequired, SeededVia: "cmd/trstctl-signer ee_attach (WithIssuanceKeyOp)"},
	{Pkg: "internal/agentid/delegation", Name: "NewIssuanceKeyOp", File: "internal/agentid/delegation/issuancekeyop.go", Tier: TierRequired, SeededVia: "delegation.NewSignerIssuanceKeyOp (builds the AGID-INT-WIRE in-signer issuance key op)"},
	{Pkg: "internal/agentid/delegation", Name: "NewGate", File: "internal/agentid/delegation/verifier.go", Tier: TierRequired, SeededVia: "delegation.NewSignerGate (builds the AGID-04b verifier gate)"},
	{Pkg: "internal/agentid/delegation", Name: "NewTrustStore", File: "internal/agentid/delegation/verifier.go", Tier: TierRequired, SeededVia: "delegation.NewSignerGate (builds the root-anchor trust store)"},
	{Pkg: "internal/agentid/delegation", Name: "NewTenantTrustStore", File: "internal/agentid/delegation/verifier.go", Tier: TierRequired, SeededVia: "delegation.NewSignerGate (builds tenant-scoped root-anchor trust)"},
	{Pkg: "internal/agentid/delegation", Name: "NewDurableAnchorStore", File: "internal/agentid/delegation/anchorstore.go", Tier: TierRequired, SeededVia: "cmd/trstctl-signer ee_attach + api.NewAPIOptionsFactory (durable signer root-anchor floor)"},
	{Pkg: "internal/agentid/delegation", Name: "NewDurableReachabilityTrustStore", File: "internal/agentid/delegation/reachtruststore.go", Tier: TierRequired, SeededVia: "cmd/trstctl-signer ee_attach + orchestrator.NewLicensedOutboxFactory (durable signer reachability-verdict trust floor)"},
	{Pkg: "internal/agentid/delegation", Name: "NewDurableProofConsumer", File: "internal/agentid/delegation/revocation_proof_store.go", Tier: TierRequired, SeededVia: "cmd/trstctl-signer attach_families (durable one-use non-revocation proof replay floor, CR-053)"},
	{Pkg: "internal/agentid/delegation", Name: "NewDurableAttestationTrustStore", File: "internal/agentid/delegation/attestorstore.go", Tier: TierRequired, SeededVia: "cmd/trstctl-signer attach_families (durable signer attestor trust: operator floor, tenant floor provisioned over the signer transport, spent-evidence floor)"},
	{Pkg: "internal/agentid/delegation", Name: "NewTenantBrokerTaskEnvelopeGate", File: "internal/agentid/delegation/brokertaskgate.go", Tier: TierRequired, SeededVia: "cmd/trstctl ee_attach (broker task-envelope verification seam)"},
	{Pkg: "internal/agentid/delegation", Name: "NewBrokerTaskEnvelopeGate", File: "internal/agentid/delegation/brokertaskgate.go", Tier: TierDeferred, SeededVia: "single-trust-lookup form of the tenant-scoped gate the control plane attaches (C0056)"},
	{Pkg: "internal/agentid/delegation", Name: "NewDurableTaskEnvelopeTrustStore", File: "internal/agentid/delegation/brokertaskgate.go", Tier: TierRequired, SeededVia: "cmd/trstctl ee_attach (operator-provisioned requester trust floor)"},

	// ---- delegation/store (AGID-02 projection-backed repo) -----------------------
	{Pkg: "internal/agentid/delegation/store", Name: "New", File: "internal/agentid/delegation/store/store.go", Tier: TierRequired, SeededVia: "api.NewService + orchestrator handler (AGID-02 repo)"},
	{Pkg: "internal/agentid/delegation/store", Name: "NewRootAnchorProjection", File: "internal/agentid/delegation/store/root_anchor_projection.go", Tier: TierRequired, SeededVia: "cmd/trstctl attach_families (AGID root-anchor rebuild and tail projection)"},
	{Pkg: "internal/agentid/delegation/store", Name: "NewAttestorProjection", File: "internal/agentid/delegation/store/attestor_projection.go", Tier: TierRequired, SeededVia: "cmd/trstctl attach_families (AGID attestor rebuild and tail projection)"},

	// ---- delegation/brokerstore (AGID-07b chain-bound issuance precondition) ------
	{Pkg: "internal/agentid/delegation/brokerstore", Name: "NewMemoryIdempotencer", File: "internal/agentid/delegation/brokerstore/precondition.go", Tier: TierRequired, SeededVia: "brokerstore.NewBrokerPrecondition (default Idem)"},
	{Pkg: "internal/agentid/delegation/brokerstore", Name: "NewFailClosedBrokerPrecondition", File: "internal/agentid/delegation/brokerstore/precondition.go", Tier: TierRequired, SeededVia: "cmd/trstctl ee_attach (BrokerIssuancePrecondition)"},
	{Pkg: "internal/agentid/delegation/brokerstore", Name: "NewBrokerPrecondition", File: "internal/agentid/delegation/brokerstore/precondition.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (per-request precondition)"},
	{Pkg: "internal/agentid/delegation/brokerstore", Name: "New", File: "internal/agentid/delegation/brokerstore/recorder.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (issuance recorder)"},

	// ---- reach (AGID-06 pre-issuance reachability bound) -------------------------
	{Pkg: "internal/agentid/reach", Name: "NewCeilingPolicy", File: "internal/agentid/reach/ceiling.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (ceiling policy)"},
	{Pkg: "internal/agentid/reach", Name: "NewVerdict", File: "internal/agentid/reach/verdict.go", Tier: TierRequired, SeededVia: "reach/engine.ProduceVerdict (signed reachability verdict)"},
	{Pkg: "internal/agentid/reach/engine", Name: "NewEngine", File: "internal/agentid/reach/engine/engine.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (reachability engine)"},

	// ---- revoke (AGID-10/11 cascaded + terminal revocation) ----------------------
	{Pkg: "internal/agentid/revoke", Name: "NewCascade", File: "internal/agentid/revoke/cascade.go", Tier: TierRequired, SeededVia: "orchestrator revocation worker (directive cascade)"},
	{Pkg: "internal/agentid/revoke", Name: "NewExecutor", File: "internal/agentid/revoke/executor.go", Tier: TierRequired, SeededVia: "orchestrator revocation worker (per-job executor)"},
	{Pkg: "internal/agentid/revoke", Name: "NewIntervalMonitor", File: "internal/agentid/revoke/interval.go", Tier: TierRequired, SeededVia: "orchestrator revocation worker (interval exceedance)"},
	{Pkg: "internal/agentid/revoke", Name: "NewDirectiveRevocationReader", File: "internal/agentid/revoke/refuse_active.go", Tier: TierRequired, SeededVia: "orchestrator issuance worker (per-hop non-revocation reader)"},
	{Pkg: "internal/agentid/revoke", Name: "NewTerminalTransition", File: "internal/agentid/revoke/terminal.go", Tier: TierRequired, SeededVia: "orchestrator revocation worker (terminal transition)"},

	{Pkg: "internal/agentid/orchestrator", Name: "NewFollowOnSweeper", File: "internal/agentid/orchestrator/sweep.go", Tier: TierRequired, SeededVia: "cmd/trstctl attachAgentDelegation (periodic follow-on sweep background worker)"},

	// ---- verify (AGID-09): DEFERRED external RP SDK (AGID-claim-28) --------------------
	{Pkg: "internal/agentid/verify", Name: "NewLocalPolicy", File: "internal/agentid/verify/helpers.go", Tier: TierDeferred, SeededVia: "external relying-party SDK (no in-repo control-plane caller by design)"},
}

// requiredConstructors returns the REQUIRED-tier inventory entries.
func requiredConstructors() []Constructor {
	out := make([]Constructor, 0, len(Inventory))
	for _, c := range Inventory {
		if c.Tier == TierRequired {
			out = append(out, c)
		}
	}
	return out
}
