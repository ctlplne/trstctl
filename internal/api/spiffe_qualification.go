// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// SPIFFERuntimePosture is the credential-free state the composition root can
// prove about the SPIFFE Workload API for one authenticated tenant. It never
// carries SVIDs, key material, bundle bytes, audience values, or selector values.
type SPIFFERuntimePosture struct {
	Configured             bool
	Served                 bool
	Activated              bool
	TenantBound            bool
	TrustDomain            string
	SocketURI              string
	SocketReady            bool
	SocketOwnerOnly        bool
	SocketMode             string
	RegistrationEntryCount int
	IssuingPathReady       bool
	BulkheadReady          bool
	LocalSocketDeprecated  bool
	// LocalWorkloadsServed (A85): whether this control-plane socket still issues
	// SVIDs to local workloads (protocols.spiffe.serve_local_workloads).
	LocalWorkloadsServed bool
	HybridSVIDs          bool
	SupportedOperations  []string
	// HostEntries are the entries that host agents deliver, each with whether
	// its agent serves the Workload API now and the newest certificate that
	// was fetched for it.
	HostEntries []SPIFFEHostEntry
}

// SPIFFEHostEntry is one registration entry that a named host agent delivers.
type SPIFFEHostEntry struct {
	SPIFFEID     string `json:"spiffe_id"`
	Agent        string `json:"agent"`
	AgentServing bool   `json:"agent_serving"`
	// Last is the newest certificate fetched for the entry since the control
	// plane started. Nil when none was.
	Last *SPIFFEHostCertificate `json:"last_certificate,omitempty"`
}

// SPIFFEHostCertificate names a certificate without its key or chain.
type SPIFFEHostCertificate struct {
	Serial   string `json:"serial"`
	NotAfter string `json:"not_after"`
	Agent    string `json:"agent"`
	IssuedAt string `json:"issued_at"`
}

// SPIFFEQualificationPosture reads served process and socket metadata and the
// names and state of the host agents that entries name. It must not call the
// Workload API, signer, event log, outbox, or network, and it writes nothing.
type SPIFFEQualificationPosture func(context.Context, string) SPIFFERuntimePosture

// SPIFFEQualificationCheck is one exact readiness gate and its safe recovery.
type SPIFFEQualificationCheck struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Passed   bool   `json:"passed"`
	Detail   string `json:"detail"`
	Recovery string `json:"recovery,omitempty"`
}

// SPIFFEQualification is an effect-free operator review of the running Workload
// API. A stock workload client remains the final proof that credential delivery
// works; this response contains no workload credential material.
type SPIFFEQualification struct {
	CheckedAt              string   `json:"checked_at"`
	Ready                  bool     `json:"ready"`
	EffectFree             bool     `json:"effect_free"`
	TrustDomain            string   `json:"trust_domain"`
	SocketURI              string   `json:"socket_uri"`
	Transport              string   `json:"transport"`
	SocketMode             string   `json:"socket_mode"`
	RegistrationEntryCount int      `json:"registration_entry_count"`
	LocalSocketDeprecated  bool     `json:"local_socket_deprecated"`
	LocalWorkloadsServed   bool     `json:"local_workloads_served"`
	HybridSVIDs            bool     `json:"hybrid_svids"`
	SupportedOperations    []string `json:"supported_operations"`
	// HostAgentsServing counts the host agents that serve entries and answer
	// workloads now; HostEntries lists each entry with its newest certificate.
	HostAgentsServing      int                        `json:"host_agents_serving"`
	HostEntries            []SPIFFEHostEntry          `json:"host_entries"`
	Checks                 []SPIFFEQualificationCheck `json:"checks"`
	PreviewWrites          []string                   `json:"preview_writes"`
	PreviewExternalEffects []string                   `json:"preview_external_effects"`
	PreviewSignerCalls     []string                   `json:"preview_signer_calls"`
	Proof                  []string                   `json:"proof"`
	Blockers               []string                   `json:"blockers"`
	ClientBoundary         string                     `json:"client_boundary"`
}

// WithSPIFFEQualificationPosture attaches the tenant-scoped, credential-free
// source. The API calls it only after authentication and tenant resolution.
func WithSPIFFEQualificationPosture(read SPIFFEQualificationPosture) Option {
	return func(c *config) { c.spiffeQualificationPosture = read }
}

func (a *API) qualifySPIFFE(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var posture SPIFFERuntimePosture
	if a.spiffeQualificationPosture != nil {
		posture = a.spiffeQualificationPosture(r.Context(), tenantID)
	}
	// An incomplete or unbound source may not expose another tenant's settings.
	if !posture.TenantBound {
		posture = SPIFFERuntimePosture{}
	}
	posture.TrustDomain = strings.TrimSpace(posture.TrustDomain)
	posture.SocketURI = strings.TrimSpace(posture.SocketURI)
	a.writeJSON(w, http.StatusOK, buildSPIFFEQualification(posture, time.Now().UTC()))
}

// SPIFFEHosts names the host agents that serve workloads. Unlike the qualification it checks
// nothing: the console reads it when the page opens.
type SPIFFEHosts struct {
	HostAgentsServing int               `json:"host_agents_serving"`
	HostEntries       []SPIFFEHostEntry `json:"host_entries"`
}

func (a *API) listSPIFFEHosts(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	entries := []SPIFFEHostEntry{}
	if a.spiffeQualificationPosture != nil {
		// A source that is not bound to this tenant may not name another tenant's hosts.
		if posture := a.spiffeQualificationPosture(r.Context(), tenantID); posture.TenantBound {
			entries = append(entries, posture.HostEntries...)
		}
	}
	a.writeJSON(w, http.StatusOK, SPIFFEHosts{HostAgentsServing: hostAgentsServing(entries), HostEntries: entries})
}

func buildSPIFFEQualification(posture SPIFFERuntimePosture, checkedAt time.Time) SPIFFEQualification {
	clientBoundary := "Check the tenant binding and listener before connecting a client."
	if posture.TenantBound && posture.Served {
		clientBoundary = "This socket serves trust bundles and JWT validation. For workload credentials, use the host agent socket configured with --workload-api-socket."
		if posture.LocalWorkloadsServed {
			clientBoundary = "Local issuance is enabled on this socket. Migrate workloads to their host agent socket."
		}
	}
	if posture.HybridSVIDs {
		clientBoundary += " Hybrid X.509-SVIDs are enabled: clients must parse both the classical and ML-DSA-65 key entries; stock go-spiffe v2.8.1 rejects this response."
	}
	checks := []SPIFFEQualificationCheck{
		spiffeCheck("configured", "SPIFFE enabled", posture.Configured,
			"SPIFFE is enabled in startup configuration.",
			"Enable protocols.spiffe.enabled, set one tenant and trust domain, then restart the reviewed candidate."),
		spiffeCheck("workload-api-built", "Workload API built", posture.Served,
			"The running control plane assembled the SPIFFE Workload API.",
			"Repair the issuing CA, isolated signer, or SPIFFE startup error; do not substitute an unreviewed identity service."),
		spiffeCheck("activation", "Protocol profile active", posture.Activated,
			"The configured protocol profile allows the Workload API to serve.",
			"Activate the reviewed protocol profile, then re-run this check before starting a workload client."),
		spiffeCheck("tenant-binding", "Tenant binding", posture.TenantBound,
			"The Workload API is bound to this authenticated tenant.",
			"Set protocols.spiffe.tenant_id to this tenant and restart; never reuse another tenant's workload identity socket."),
		spiffeCheck("socket-listening", "Unix socket listening", posture.SocketReady,
			"The configured path is a live Unix domain socket.",
			"Repair the socket directory, mount, permissions, or server lifecycle, then confirm the exact path again."),
		spiffeCheck("socket-permissions", "Socket owner-only", posture.SocketOwnerOnly,
			"The socket denies group and other access.",
			"Restore owner-only socket permissions and workload-specific mount boundaries before allowing clients."),
		spiffeCheck("registration-policy", "Registration policy attached", posture.RegistrationEntryCount > 0,
			"At least one registration entry can bind an approved workload to a SPIFFE ID.",
			"Add an explicit registration entry with the narrowest selectors and node scope; never make an unmatched workload eligible."),
		spiffeCheck("issuing-path", "Isolated issuing path", posture.IssuingPathReady,
			"X.509 and JWT issuance route through the served CA and isolated signer boundary.",
			"Repair signer health, issuing CA material, or the workload issuer before retrying a client."),
		spiffeCheck("bounded-capacity", "Bounded workload capacity", posture.BulkheadReady,
			"Workload requests use the bounded protocol worker pool.",
			"Restore the protocol bulkhead before retrying so workload traffic cannot starve the control plane API."),
	}
	blockers := make([]string, 0)
	ready := true
	for _, check := range checks {
		if !check.Passed {
			ready = false
			blockers = append(blockers, check.Label+": "+check.Recovery)
		}
	}
	return SPIFFEQualification{
		CheckedAt: checkedAt.Format(time.RFC3339), Ready: ready, EffectFree: true,
		TrustDomain: posture.TrustDomain, SocketURI: posture.SocketURI, Transport: "unix", SocketMode: posture.SocketMode,
		RegistrationEntryCount: posture.RegistrationEntryCount, LocalSocketDeprecated: posture.LocalSocketDeprecated,
		LocalWorkloadsServed: posture.LocalWorkloadsServed,
		HybridSVIDs:          posture.HybridSVIDs,
		SupportedOperations:  append([]string{}, posture.SupportedOperations...), Checks: checks,
		HostAgentsServing: hostAgentsServing(posture.HostEntries), HostEntries: append([]SPIFFEHostEntry{}, posture.HostEntries...),
		PreviewWrites: []string{}, PreviewExternalEffects: []string{}, PreviewSignerCalls: []string{},
		Proof: []string{
			"This qualification reads only in-memory served posture and Unix socket file metadata for the authenticated tenant.",
			"It does not dial the Workload API or request, mint, validate, return, or store an SVID, key, certificate, or trust bundle.",
			"It does not call the signer, event log, outbox, database, or network; a stock workload client supplies the final wire proof.",
		},
		Blockers:       blockers,
		ClientBoundary: clientBoundary,
	}
}

func spiffeCheck(id, label string, passed bool, success, recovery string) SPIFFEQualificationCheck {
	detail := success
	recoveryText := ""
	if !passed {
		detail = "This gate is not ready in the running process."
		recoveryText = recovery
	}
	return SPIFFEQualificationCheck{ID: id, Label: label, Passed: passed, Detail: detail, Recovery: recoveryText}
}

// hostAgentsServing counts the distinct agents that serve entries now.
func hostAgentsServing(entries []SPIFFEHostEntry) int {
	serving := map[string]bool{}
	for _, entry := range entries {
		if entry.AgentServing {
			serving[entry.Agent] = true
		}
	}
	return len(serving)
}
