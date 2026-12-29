// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"errors"
	"sort"
	"strings"
)

// Rollback as an executable operation (epic D4).
//
// The obvious design is to re-deploy the previous certificate, and it is not
// available to us. After B1 the control plane never holds a subject private
// key, so there is nothing to push back — a "rollback" that re-uploaded would
// need the key, and the whole point of CSR-first issuance is that we do not
// have it. Storing keys to make rollback easy would trade the strongest
// property in the product for an operator convenience.
//
// The executable form is a re-BIND. The predecessor certificate is already
// installed on the appliance; what changed at deploy time was which installed
// object the listener points at. Rollback points it back. No key moves, nothing
// is uploaded, and the operation is available precisely because the control
// plane holds nothing.
//
// That only works if the predecessor SURVIVES the deploy, and it did not: every
// appliance connector installed under a name derived from the target, so each
// deploy overwrote the object before it. Hence DeployedObjectName below —
// deployments install under a name carrying the certificate's fingerprint, so
// two deployments are two objects and the earlier one is still there to bind
// back to.

// Rollback names a re-bind to an already-installed predecessor.
//
// It carries no certificate and no key, deliberately. A rollback that needed
// either would be a redeploy wearing a different name, and would reintroduce
// the requirement to hold key material that B1 removed.
type Rollback struct {
	// Target is the listener, profile, or virtual service to re-point.
	Target string
	// PredecessorFingerprint identifies the installed object to bind back to.
	// It is the same fingerprint the earlier deployment carried, which is what
	// makes the object addressable without the control plane storing anything
	// about the appliance's internal naming.
	PredecessorFingerprint string
	// PredecessorKeyObject names the appliance object holding the predecessor's
	// key when the appliance generated it (A122). That key exists before its
	// certificate, so its name carries the job that created it rather than
	// the fingerprint; empty means the key was installed by a deploy under the
	// fingerprint-derived name.
	PredecessorKeyObject string
	// SoftwareKeyAllowed is as in Deployment.
	SoftwareKeyAllowed bool `json:",omitempty"`
	// Reason is operator-facing context recorded with the transcript. It never
	// reaches the appliance.
	Reason string
	// AllowLegacyObject lets a re-bind fall back to the object a pre-fingerprint
	// deploy installed under the target-derived name (A45) when no
	// fingerprint-named predecessor object exists. The legacy object's contents
	// are not re-read, so the caller must report that the re-bind was to the
	// legacy object and verify the listener independently.
	AllowLegacyObject bool
}

// LegacyObjectName is the name a deploy installed under before objects carried
// a fingerprint: the base itself. It is the same derivation with an empty
// fingerprint, so the two can never disagree.
func LegacyObjectName(base string) string { return DeployedObjectName(base, "") }

// LegacyRollbacker is the optional capability to re-bind to the legacy,
// target-named object (A45). Only families whose Rollback addresses an object
// by name implement it; the census for it is the rollback census.
type LegacyRollbacker interface {
	Rollbacker
	// RollbackLegacy re-binds the target to the object installed under the
	// target-derived name. It must fail when that object is not present.
	RollbackLegacy(ctx context.Context, sb Sandbox, rb Rollback) error
}

// RollbackResult says which object a re-bind used.
type RollbackResult struct {
	// LegacyObject reports that no fingerprint-named predecessor existed and
	// the re-bind went to the legacy target-named object instead.
	LegacyObject bool
}

// Rollbacker is the optional re-bind capability of a Connector.
//
// Optional on purpose. A connector whose API cannot address an installed object
// separately from uploading one cannot roll back this way, and the honest
// outcome is that it does not implement this interface and the census says so —
// rather than a Rollback method that returns nil and lets an operator believe a
// listener was re-pointed when nothing happened.
type Rollbacker interface {
	Connector
	// Rollback re-binds the target to the named predecessor object.
	//
	// It must fail — not silently succeed — when the predecessor object is not
	// present on the appliance. A rollback that cannot find what it is rolling
	// back to has not rolled anything back, and reporting success would leave a
	// bad certificate serving traffic behind a receipt that says otherwise.
	Rollback(ctx context.Context, sb Sandbox, rb Rollback) error
}

// ErrNoPredecessorInstalled is returned when the object a rollback names is not
// on the target. It is a distinct error because the operator response differs
// from a network or auth failure: there is nothing to roll back to, and no
// amount of retrying will produce one.
var ErrNoPredecessorInstalled = errors.New("connector: the predecessor object is not installed on the target")

// ErrRollbackUnsupported is returned when a connector cannot re-bind.
var ErrRollbackUnsupported = errors.New("connector: this connector cannot roll back by re-binding")

// ErrRollbackNotConfigured is returned by a re-bind-capable family whose target
// configuration names no binding to move (A44): the deploy installed in place
// under the target name, so no predecessor object survived to bind back to.
var ErrRollbackNotConfigured = errors.New("connector: this target is not configured for re-bind rollback; set the binding the deploy should point at a fingerprint-named object")

// objectNameFingerprintLen is how much of the fingerprint goes in an object
// name. Twelve hex characters is 48 bits — far beyond collision risk for the
// handful of certificates one target sees.
//
// It does NOT guarantee the result fits an appliance's object-name limit;
// nothing here measures that, and the base is operator-supplied. Callers own
// their limits. Truncating the base to make room would be worse than a rejected
// deploy: two targets sharing a prefix would collide into one object, and the
// second deploy would silently overwrite the first — destroying exactly the
// predecessor this naming exists to preserve.
const objectNameFingerprintLen = 12

// DeployedObjectName is the name a deployment installs its certificate under.
//
// Deriving it from the fingerprint is what makes rollback possible at all: two
// deployments produce two objects, so the predecessor is still there when the
// successor turns out to be wrong. It also keeps deploys idempotent for free —
// the same certificate computes the same name, so a retried deploy overwrites
// itself rather than accumulating.
//
// base is the connector's per-target object base (a profile name, a virtual
// service name). An empty fingerprint returns base unchanged, which is the
// pre-D4 behavior: a connector that has no fingerprint to work with should
// deploy the way it always did rather than inventing a name.
func DeployedObjectName(base, fingerprint string) string {
	fp := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(fingerprint), "sha256:"))
	fp = strings.ReplaceAll(fp, ":", "")
	if fp == "" || base == "" {
		return base
	}
	if len(fp) > objectNameFingerprintLen {
		fp = fp[:objectNameFingerprintLen]
	}
	return base + "-" + fp
}

// RollbackObjectName is the object a rollback binds back to. It is
// DeployedObjectName for the predecessor's fingerprint — the same function, so
// the two can never disagree about how a name is built, which is the failure
// that would make every rollback report "not installed" for objects that are.
func RollbackObjectName(base, predecessorFingerprint string) string {
	return DeployedObjectName(base, predecessorFingerprint)
}

// rollbackCapableFamilies is the census of connectors that can execute a
// re-bind (the C1a discipline: advertise only what ships).
//
// A static list rather than a type assertion over the registry, because an
// assertion passes for a stub — and a stub returning nil is precisely the thing
// that would let an operator believe a listener was re-pointed when nothing
// happened. A test cross-checks this list against the interface in both
// directions: everything named here must implement Rollbacker, and nothing that
// implements Rollbacker may be missing from here.
var rollbackCapableFamilies = []string{
	// Each of these has an API that addresses an INSTALLED object separately
	// from uploading one — a bind/patch call naming a crypto object, a certkey,
	// a certificate name — which is the property a re-bind needs.
	"f5",
	"kemp",
	"netscaler",
	"a10",
	// fortigate and paloalto re-bind only when the target names the binding to
	// move (bind_to, ssl_tls_profile); a target without one deploys in place
	// under the target name as before and its Rollback answers
	// ErrRollbackNotConfigured rather than success (A44).
	"fortigate",
	"paloalto",
	// cisco re-binds only when the target names its ISE node and certificate
	// roles (node_hostname, certificate_roles): deploys then import
	// fingerprint-named system certificates and rollback moves the roles back.
	// A target without a node keeps the legacy import, which addresses no
	// installed object, and its Rollback answers ErrRollbackNotConfigured
	// (A122, owner decision 2026-10-26).
	"cisco",
	// gcp-certificate-manager re-binds only when the target names a
	// certificate map entry (certificate_map_entry): deploys then create
	// fingerprint-named Certificate resources and point the entry at them, so
	// the predecessor stays in the project. A target without one patches the
	// target-named certificate in place and its Rollback answers
	// ErrRollbackNotConfigured (A58). Its work executes in the control plane,
	// the family's shipped vantage, never on a relay.
	"gcp-certificate-manager",
	// aws-acm re-binds only when the target names the Elastic Load Balancing
	// listener that serves it (listener_arn): each deploy then imports a new
	// certificate tagged with its fingerprint and points the listener at it,
	// so the predecessor stays in the account. An in-place target re-imports
	// under one ARN and its Rollback answers ErrRollbackNotConfigured
	// (A166-L2).
	"aws-acm",
	// azure-keyvault keeps every imported version but serves the newest, so
	// its Rollback makes the predecessor current again by importing that
	// version's own retained secret as the newest version (A166-L1): the key
	// comes from the vault, never from trstctl, and only an exportable key
	// can be re-imported. Its work executes in the control plane or on the
	// tenant's network relay, wherever the family's deploy runs.
	"azure-keyvault",
}

// RollbackReimports reports whether a family rolls back by importing the
// provider's own retained copy of the predecessor as its newest version,
// rather than re-pointing a binding at an object that is still installed
// (A166-L1). A receipt says which happened: the first re-imports a key the
// provider kept; the second uploads nothing.
func RollbackReimports(name string) bool {
	return name == "azure-keyvault"
}

// RollbackUnsupportedReason explains, per family, why a connector that is in
// neither census can roll back: the honest answer is a property of the
// target's API, not an unfinished feature, and an operator refused during an
// incident deserves the reason rather than a bare status (A58).
func RollbackUnsupportedReason(name string) string {
	if CanExecuteRollback(name) {
		return ""
	}
	if _, shipped := ShippedTargetVantage(name); !shipped {
		return "signed WASM connector plugins export deploy only; the plugin ABI has no rollback entrypoint, so the control plane cannot ask a plugin to re-bind or restore"
	}
	return "this family's API cannot address an installed object separately from uploading one"
}

// hostRollbackCapableFamilies is the generated/cross-checked census of native
// host connectors whose enrolled agent retains one encrypted predecessor
// bundle and can restore/reload/reverify it locally. It is separate from the
// re-bind census above: appliances restore by naming an object already on the
// device; hosts restore bytes that never went back to the control plane.
var hostRollbackCapableFamilies = []string{
	"apache", "caddy", "elasticsearch", "envoy", "files", "haproxy", "iis", "java-keystore",
	"k8s_secret", "mysql", "nginx", "postfix", "postgresql", "rabbitmq", "tomcat", "traefik",
}

// RollbackCapableConnectors reports which connector families can roll back by
// re-binding, sorted.
func RollbackCapableConnectors() []string {
	out := append([]string(nil), rollbackCapableFamilies...)
	sort.Strings(out)
	return out
}

// HostRollbackCapableConnectors reports the host families with an agent-local
// predecessor restore runner, sorted.
func HostRollbackCapableConnectors() []string {
	out := append([]string(nil), hostRollbackCapableFamilies...)
	sort.Strings(out)
	return out
}

// CanRollbackOnHost reports whether a host connector restores from the
// enrolled agent's encrypted predecessor ledger.
func CanRollbackOnHost(name string) bool {
	for _, n := range hostRollbackCapableFamilies {
		if n == name {
			return true
		}
	}
	return false
}

// CanExecuteRollback is the operator-facing truth: either the network relay
// can re-bind an installed appliance object, or the exact host agent can
// restore its locally retained predecessor bundle.
func CanExecuteRollback(name string) bool {
	return CanRollback(name) || CanRollbackOnHost(name)
}

// CanRollback reports whether a connector family can execute a re-bind.
func CanRollback(name string) bool {
	for _, n := range rollbackCapableFamilies {
		if n == name {
			return true
		}
	}
	return false
}

// RunRollback executes a re-bind through connector c, enforcing c's declared
// capabilities over ops exactly as Run does for a deploy.
//
// Rollback runs under the SAME grant as deploy, not a wider one. It is tempting
// to give an emergency path more room — it runs when something is already
// broken — but a rollback that could reach further than the deploy it undoes
// would be a capability escalation available to anyone who can cause a deploy
// to fail.
//
// A connector that cannot re-bind returns ErrRollbackUnsupported rather than
// nil. The difference is the whole point: an operator staring at a failing
// listener needs to know that nothing happened.
func RunRollback(ctx context.Context, c Connector, ops Ops, rb Rollback) (Stats, error) {
	stats, _, err := RunRollbackWithResult(ctx, c, ops, rb)
	return stats, err
}

// RunRollbackWithResult is RunRollback plus which object the re-bind used. The
// fingerprint-named predecessor is always tried first; the legacy object only
// when rb.AllowLegacyObject is set and the family can address it.
func RunRollbackWithResult(ctx context.Context, c Connector, ops Ops, rb Rollback) (Stats, RollbackResult, error) {
	r, ok := c.(Rollbacker)
	if !ok {
		return Stats{}, RollbackResult{}, ErrRollbackUnsupported
	}
	sb := &sandbox{ctx: ctx, grant: c.Capabilities(), ops: ops}
	err := r.Rollback(ctx, sb, rb)
	if !errors.Is(err, ErrNoPredecessorInstalled) || !rb.AllowLegacyObject {
		return Stats{Denied: sb.denied}, RollbackResult{}, err
	}
	legacy, ok := c.(LegacyRollbacker)
	if !ok {
		return Stats{Denied: sb.denied}, RollbackResult{}, err
	}
	if legacyErr := legacy.RollbackLegacy(ctx, sb, rb); legacyErr != nil {
		return Stats{Denied: sb.denied}, RollbackResult{}, legacyErr
	}
	return Stats{Denied: sb.denied}, RollbackResult{LegacyObject: true}, nil
}

// FingerprintFromObjectName recovers the fingerprint prefix an object name
// carries (epic E2).
//
// The inverse of DeployedObjectName, and it lives beside it so the two cannot
// drift: a readback that parsed names by a rule the deploy did not follow would
// report every correctly-bound listener as diverged, which during an incident is
// worse than reporting nothing.
//
// Returns the PREFIX, not a full fingerprint — the name only ever carried a
// prefix. Callers compare with strings.HasPrefix, and ClassifyReadback does.
//
// A deployed object often carries a file extension: the F5 deploy binds the
// profile to <base>-<fp>.crt, so a readback reading that back must strip the
// extension before the fingerprint is visible. A 12-hex-char fingerprint can
// never itself end in ".crt"/".key" (those letters are not hex), so stripping a
// known extension cannot swallow a real fingerprint.
func FingerprintFromObjectName(name string) string {
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".crt"), ".key")
	idx := strings.LastIndex(name, "-")
	if idx < 0 || idx+1 >= len(name) {
		return ""
	}
	candidate := strings.ToLower(name[idx+1:])
	if len(candidate) != objectNameFingerprintLen {
		return ""
	}
	for _, r := range candidate {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	return candidate
}
