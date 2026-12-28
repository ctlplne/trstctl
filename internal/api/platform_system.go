// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"runtime"
	"time"
)

// B-5: /admin/system rendered edition, support, and scale POSTURE — the things
// the product claims — but not the readout an operator actually wants when
// something looks wrong: which build is running, how long it has been up, and
// whether the spine (database, event log, signer) is reachable right now. That
// answer existed only on /healthz and /readyz, which are unauthenticated
// infrastructure probes shaped for a load balancer, not for a console.
//
// Everything here is process identity and liveness. No tenant data, no
// configuration values, and deliberately no addresses or DSNs: a component is
// reachable or it is not, and an operator with a console session may know
// that much without learning where the dependency lives.

// SystemDependency is one spine component's live reachability.
type SystemDependency struct {
	Name string `json:"name"`
	// Ready is the probe result. Error carries the failure reason, already
	// sanitized by the probe (never a DSN or address).
	Ready bool   `json:"ready"`
	Error string `json:"error,omitempty"`
	// State is ok, degraded or failed. Only failed takes the server out of rotation.
	State string     `json:"state,omitempty"`
	Since *time.Time `json:"since,omitempty"`
	// Title, Stops, Advice and Guide say in plain words what the check is, what
	// stops working when it is not ok, what to do, and where the guide says more.
	Title  string `json:"title,omitempty"`
	Stops  string `json:"stops,omitempty"`
	Advice string `json:"advice,omitempty"`
	Guide  string `json:"guide,omitempty"`
	// InReadiness is true for a check of the answer that the load balancer reads.
	InReadiness bool `json:"in_readiness"`
	// Shared marks a detail that describes the whole installation. OthersOnly marks
	// a check that is not ok only because of other organizations than the reader's
	// own, as far as the server can tell before it knows the reader.
	Shared     bool `json:"-"`
	OthersOnly bool `json:"-"`
}

// SystemReadoutProvider is the server-side seam: internal/server owns the
// build stamp, start time, and the readiness checks, and hands this API a
// closure rather than its internals.
type SystemReadoutProvider func() SystemReadout

// IdempotencyResultProtectionProvider reads counts for the authenticated
// tenant plus the fleet-wide codec ratchet. Result bytes never enter this seam.
type IdempotencyResultProtectionProvider func(context.Context, string) (IdempotencyResultProtectionReadout, error)

// IdempotencyResultProtectionReadout is the operator-facing custody posture for
// cached mutation responses. Failure and recovery are deliberately bounded,
// pre-written guidance: raw database errors can contain deployment details.
type IdempotencyResultProtectionReadout struct {
	State                  string `json:"state"`
	FleetReady             bool   `json:"fleet_ready"`
	SealedOnlyFloor        bool   `json:"sealed_only_floor"`
	RawV0Remaining         int64  `json:"raw_v0_remaining"`
	LegacyDynamicRemaining int64  `json:"legacy_dynamic_remaining"`
	SealedResults          int64  `json:"sealed_results"`
	PendingResults         int64  `json:"pending_results"`
	IndeterminateResults   int64  `json:"indeterminate_results"`
	Failure                string `json:"failure,omitempty"`
	Recovery               string `json:"recovery"`
}

// SystemReadout is the served answer to "what is running, and is it healthy".
type SystemReadout struct {
	// RecordingNotices says which privileged sessions cannot be recorded.
	RecordingNotices []string `json:"recording_notices,omitempty"`
	Version          string   `json:"version"`
	Commit           string   `json:"commit"`
	BuildDate        string   `json:"build_date"`
	GoVersion        string   `json:"go_version"`
	// StartedAt and UptimeSeconds answer "did this just restart?" — the first
	// question after unexplained behavior.
	StartedAt     time.Time `json:"started_at"`
	UptimeSeconds int64     `json:"uptime_seconds"`
	// SignerMode is "child", "external", or "none": AN-4 says the signer is a
	// separate process, and an operator should be able to confirm which
	// topology is live without reading the config.
	SignerMode string `json:"signer_mode"`
	// Ready is what GET /readyz answers now: whether a load balancer sends requests
	// here. It is absent when that could not be found out.
	Ready *bool `json:"ready,omitempty"`
	// OwnOrganizationOnly is true when the installation serves others too, whose
	// state this answer leaves out.
	OwnOrganizationOnly bool `json:"own_organization_only,omitempty"`
	// Region is the installations that this one copies records from.
	Region []SystemRegionPeer `json:"region,omitempty"`
	// Extensions are the modules that this server admitted at its start.
	Extensions []SystemExtension `json:"extensions,omitempty"`
	// DeploymentKeyLoaded reports whether this process opened a deployment
	// wrapper. Attestation that a separate copy exists is a tenant setup fact.
	DeploymentKeyLoaded *bool `json:"deployment_key_loaded,omitempty"`
	// FIPSModuleActive reports whether the Go FIPS 140-3 module is routing
	// crypto/* in this process (artifact-gated by `make fips-build`).
	FIPSModuleActive   bool                               `json:"fips_module_active"`
	Dependencies       []SystemDependency                 `json:"dependencies"`
	IdempotencyResults IdempotencyResultProtectionReadout `json:"idempotency_results"`
	// Deployment is the issued/delivered/verified roll-up (epic D3).
	//
	// It sits on the health readout deliberately. Every other health number
	// here describes this process; this one describes the estate, and it is the
	// only one sourced from observations of the outside world rather than from
	// trstctl's own records.
	Deployment DeploymentTriState `json:"deployment"`
	// Replica is the control plane that answered, among the replicas of this
	// deployment. It is absent until the background workers have started.
	Replica *SystemReplica `json:"replica,omitempty"`
	// Connections are the control plane's own encrypted connections and their ends.
	Connections []SystemConnection `json:"connections,omitempty"`
	// UnboundedLogins are the tenant's login methods without subject or claim
	// bounds.
	UnboundedLogins []UnboundedLoginMethod `json:"unbounded_logins,omitempty"`
	// ApproverGaps says for which requests the organization has too few people.
	ApproverGaps []string `json:"approver_gaps,omitempty"`
	// SilentSignIns are the tenant's open sessions whose sign-in source gives no
	// answer, and since when. Absent while every source answers.
	SilentSignIns *SilentSignIns `json:"silent_sign_ins,omitempty"`
}

// SilentSignIns counts sessions that wait for their sign-in source.
type SilentSignIns struct {
	Sessions int       `json:"sessions"`
	Since    time.Time `json:"since"`
}

// The connections of the control plane and how each is protected.
const (
	ConnectionAPI    = "api"
	ConnectionAgents = "agents"
	ConnectionSigner = "signer"

	ProtectionTLS         = "tls"
	ProtectionMutualTLS   = "mutual_tls"
	ProtectionLocalSocket = "local_socket"
	ProtectionNone        = "none"
	ProtectionOff         = "off"

	CertificateBuiltIn   = "built_in"
	CertificateFromFiles = "operator_files"
)

// SystemConnection is one of the control plane's own connections: browsers and API
// callers, agents, and the signer. It carries no address and no file name.
type SystemConnection struct {
	Name       string `json:"name"`
	Protection string `json:"protection"`
	// MinimumVersion is the lowest TLS version the web and API listener accepts.
	MinimumVersion    string `json:"minimum_version,omitempty"`
	CertificateSource string `json:"certificate_source,omitempty"`
	// Issuer is the name on the certificate authority behind the connection.
	Issuer               string     `json:"issuer,omitempty"`
	CertificateExpiresAt *time.Time `json:"certificate_expires_at,omitempty"`
	IssuerExpiresAt      *time.Time `json:"issuer_expires_at,omitempty"`
}

// SystemReplica says which replica answered and which one leads. Every replica
// serves requests; the leader also runs the scheduled and background work.
type SystemReplica struct {
	Name  string `json:"name"`
	Leads bool   `json:"leads"`
	// LeaderElection is false on a deployment configured for a single replica.
	LeaderElection bool `json:"leader_election"`
	// Leader is empty while no replica leads, which lasts a few seconds after the
	// leader stopped.
	Leader      string     `json:"leader,omitempty"`
	LeaderSince *time.Time `json:"leader_since,omitempty"`
}

// DeploymentTriState is how many targets are delivered, verified, failing
// verification, and unverified (epic D3).
//
// Delivered and verified are counted separately because they are different
// claims. A connector applying a credential is the pipeline's account of what
// it did; an endpoint serving that credential is what a client actually gets,
// and only a handshake establishes the second. A health surface that counted
// deliveries would be reporting intentions.
type DeploymentTriState struct {
	Delivered    int `json:"delivered"`
	Verified     int `json:"verified"`
	VerifyFailed int `json:"verify_failed"`
	// Unverified is delivered targets nobody has probed. Neither a failure nor
	// a pass — and on a fresh install every target is here, which is the
	// correct starting picture rather than a discouraging one.
	Unverified int `json:"unverified"`
	// VerifiedPercent is of DELIVERED targets, so it answers "of what we have
	// deployed, how much is confirmed live". Zero delivered targets yields zero
	// rather than 100: a percentage over nothing is the most misleading number
	// a health surface can print.
	VerifiedPercent int `json:"verified_percent"`
}

// UnboundedLoginMethod is a machine login method that accepts every subject of
// its issuer.
type UnboundedLoginMethod struct {
	Method string `json:"method"`
	Issuer string `json:"issuer"`
	// TenantID is empty for a method that reaches every tenant.
	TenantID string `json:"-"`
}

// getPlatformSystem returns the readout, or served=false shaped data when no
// provider is wired — the same discipline as the bulkhead route: answer
// truthfully rather than 404 on an assembly that does not carry it.
func (a *API) getPlatformSystem(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	protection := IdempotencyResultProtectionReadout{
		State:    "unavailable",
		Failure:  "Idempotency result protection status is not wired.",
		Recovery: "Run the default control-plane binary with its PostgreSQL store and tenant result protector configured.",
	}
	if a.idemProtection != nil {
		var err error
		protection, err = a.idemProtection(r.Context(), tenantID)
		if err != nil {
			protection = IdempotencyResultProtectionReadout{
				State:    "failed",
				Failure:  "Idempotency result protection status could not be read.",
				Recovery: "Check PostgreSQL readiness and the tenant seal wrapper, then retry this status read.",
			}
		}
	}
	if a.systemReadout == nil {
		a.writeJSON(w, http.StatusOK, SystemReadout{RecordingNotices: a.recordingNotices, GoVersion: runtime.Version(), Dependencies: []SystemDependency{}, IdempotencyResults: protection})
		return
	}
	readout := a.systemReadout()
	readout.IdempotencyResults = protection
	readout.RecordingNotices = a.recordingNotices
	all := readout.UnboundedLogins
	readout.UnboundedLogins = nil
	for _, method := range all {
		if method.TenantID == "" || method.TenantID == tenantID {
			readout.UnboundedLogins = append(readout.UnboundedLogins, method)
		}
	}
	if readout.GoVersion == "" {
		readout.GoVersion = runtime.Version()
	}
	if readout.Dependencies == nil {
		readout.Dependencies = []SystemDependency{}
	}
	if a.store != nil && tenantID != "" {
		if n, since, err := a.store.SilentSignInSessions(r.Context(), tenantID); err == nil && n > 0 && since != nil {
			readout.SilentSignIns = &SilentSignIns{Sessions: n, Since: since.UTC()}
		}
	}
	// D3: the estate's deployment truth, counted by what was VERIFIED rather
	// than by what was delivered. A read failure leaves the zero value rather
	// than omitting the block: zeroes read as "nothing confirmed", which is the
	// honest reading when the count could not be taken.
	if a.store != nil && tenantID != "" {
		if tri, err := a.store.SummarizeDeploymentTriState(r.Context(), tenantID); err == nil {
			readout.Deployment = DeploymentTriState{
				Delivered: tri.Delivered, Verified: tri.Verified,
				VerifyFailed: tri.VerifyFailed, Unverified: tri.Unverified,
			}
			if tri.Delivered > 0 {
				readout.Deployment.VerifiedPercent = tri.Verified * 100 / tri.Delivered
			}
		}
	}
	if gaps, err := a.approverGaps(r.Context(), tenantID); err != nil {
		a.logInternalError(w, err)
	} else {
		readout.ApproverGaps = gaps
	}
	readout.forTenant(tenantID, a.deploymentPostureVisible(r.Context(), tenantID))
	a.writeJSON(w, http.StatusOK, readout)
}
