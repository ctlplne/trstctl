// SPDX-License-Identifier: BUSL-1.1

package bulkhead

import "sort"

// Subsystem names for the parts of the control plane that own a bulkhead today.
// New subsystems register their own pool as they land.
const (
	SubsystemAPI         = "api"
	SubsystemProjections = "projections"
	// SubsystemOutbox is the compatibility/default lane for outbox destinations
	// that do not belong to one of the external-effect families below. Existing
	// deployment configuration continues to tune this lane and is also the
	// fallback limit for family-specific pools when no override is supplied.
	SubsystemOutbox = "outbox"
	// W1 external effects have independent bounded pools. A slow connector must
	// not consume the workers that issue through an external CA, synchronize a
	// secret, write transparency evidence, or page an operator (AN-7).
	SubsystemOutboxExternalCA          = "outbox.external_ca"
	SubsystemOutboxExternalCAIssue     = "outbox.external_ca_issue"
	SubsystemOutboxConnectors          = "outbox.connectors"
	SubsystemOutboxCloudMachine        = "outbox.cloud_machine"
	SubsystemOutboxPAMDiscovery        = "outbox.pam_discovery"
	SubsystemOutboxDiscovery           = "outbox.discovery"
	SubsystemOutboxSecrets             = "outbox.secrets" // dynamic-secret provider calls
	SubsystemOutboxSecretSync          = "outbox.secret_sync"
	SubsystemOutboxManagedKeys         = "outbox.managed_keys"
	SubsystemOutboxTransparency        = "outbox.transparency"
	SubsystemOutboxCodeSigning         = "outbox.code_signing"
	SubsystemOutboxNotifications       = "outbox.notifications"
	SubsystemOutboxTenantSeal          = "outbox.tenant_seal"
	SubsystemOutboxFleet               = "outbox.fleet_reissuance"
	SubsystemOutboxAuditFeeds          = "outbox.audit_feeds"
	SubsystemOutboxCMDBExports         = "outbox.cmdb_exports"
	SubsystemOutboxEventKeyPreparation = "outbox.event_key_preparation"
	SubsystemOutboxEventKeyDestruction = "outbox.event_key_destruction"
	SubsystemSigning                   = "signing"
	// SubsystemQuery is the bounded pool for heavy, per-request O(inventory) read
	// families — the credential-graph and risk-scoring endpoints (SPINE-005). Routing
	// them to their own pool keeps a burst of expensive graph/risk builds from
	// occupying the API workers and starving cheap CRUD (and /auth, /enroll) on the
	// shared SubsystemAPI pool (AN-7 fairness within the served surface).
	SubsystemQuery = "query"
	// SubsystemPolicy is the bounded pool the OPA/Rego policy engine evaluates on
	// (AN-7), so a policy-evaluation storm on the served issue/deploy/revoke gate
	// (EXC-WIRE-03) cannot starve the API workers — and a saturated policy pool sheds
	// fast and fails closed (a shed decision is a deny) rather than blocking issuance.
	SubsystemPolicy = "policy"
	// SubsystemProtocols is the bounded pool the served issuance protocols (ACME,
	// EST, SCEP, CMP, SPIFFE, SSH; EXC-WIRE-02) run their enrollment work on (AN-7),
	// so an enrollment burst from a fleet of devices/workloads sheds fast and can
	// never starve the API workers, liveness/readiness, or the signer. A saturated
	// protocols pool returns a structured "busy" (HTTP 503 / gRPC Unavailable).
	SubsystemProtocols = "protocols"
	// SubsystemProtocolHTTP bounds parsing and authentication on the public HTTP
	// protocol mounts. Enrollment then uses SubsystemProtocols; keeping the two
	// pools distinct avoids a worker waiting on a task in its own full pool.
	SubsystemProtocolHTTP = "protocol_http"
	// Public credential exchange and revocation reads have separate request
	// capacity. A slow unauthenticated body cannot consume REST/API or OCSP/CRL
	// workers, and a busy REST tenant cannot delay revocation status.
	SubsystemPublicHTTP     = "public_http"
	SubsystemRevocationHTTP = "revocation_http"
	// SubsystemAgentDownloads bounds the agent builds sent out at once. One
	// download holds a place for as long as its line takes.
	SubsystemAgentDownloads = "agent_downloads"

	// SubsystemKMIP owns the connection workers after a bounded pre-auth TLS
	// stage. Long-lived KMIP sessions stay separate from other protocols.
	SubsystemKMIP = "kmip"
	// SubsystemAgent is the bounded pool for the served agent steady-state gRPC
	// channel. Heartbeat and renewal fan-in from large fleets can touch PostgreSQL,
	// the event log, projections, and the signer; keeping that work behind its own
	// pool prevents reconnect storms or synchronized renewal waves from consuming API,
	// protocol, outbox, query, policy, or signing workers.
	SubsystemAgent = "agent"
	// Gateway decisions have their own bounded workers so a slow audit spine
	// cannot occupy heartbeat, renewal or session-lease extension workers.
	SubsystemGatewayCommands = "gateway_commands"
	// SubsystemCBOM is the bounded pool for served cryptographic inventory scans.
	// A tenant scanning a large estate can perform network handshakes and file reads,
	// so CBOM work stays isolated from API CRUD, heavy graph/risk reads, protocols,
	// agent heartbeats, and outbox delivery (AN-7).
	SubsystemCBOM = "cbom"
)

// Set is a collection of named, isolated pools — one per subsystem. Submitting to
// one subsystem can never consume another's capacity (AN-7).
type Set struct {
	pools map[string]*Pool
}

// NewSet starts a pool for each config, keyed by config Name.
func NewSet(cfgs ...Config) *Set {
	s := &Set{pools: make(map[string]*Pool, len(cfgs))}
	for _, c := range cfgs {
		s.pools[c.Name] = New(c)
	}
	return s
}

// DefaultConfigs returns the conservative starting capacity for each isolated
// subsystem pool. Deployment config may override these values, but this list stays
// the canonical set of registered subsystem bulkheads.
func DefaultConfigs() []Config {
	return []Config{
		{Name: SubsystemAPI, Workers: 8, Queue: 256},
		{Name: SubsystemProjections, Workers: 2, Queue: 128},
		{Name: SubsystemOutbox, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxExternalCA, Workers: 4, Queue: 256},
		// An order waits here for DNS before its CA is asked, so this pool is
		// sized for waiting work, not for work in progress.
		{Name: SubsystemOutboxExternalCAIssue, Workers: 32, Queue: 256},
		{Name: SubsystemOutboxConnectors, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxSecrets, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxCloudMachine, Workers: 2, Queue: 64},
		{Name: SubsystemOutboxPAMDiscovery, Workers: 2, Queue: 64},
		{Name: SubsystemOutboxDiscovery, Workers: 2, Queue: 64},
		{Name: SubsystemOutboxSecretSync, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxManagedKeys, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxTransparency, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxCodeSigning, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxNotifications, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxTenantSeal, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxFleet, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxAuditFeeds, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxCMDBExports, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxEventKeyPreparation, Workers: 4, Queue: 256},
		{Name: SubsystemOutboxEventKeyDestruction, Workers: 4, Queue: 256},
		{Name: SubsystemSigning, Workers: 4, Queue: 64},
		// The heavy read pool (SPINE-005) is sized smaller than the CRUD pool: it caps
		// how many concurrent O(inventory) graph/risk builds run, so they shed fast
		// under load instead of monopolizing capacity — while the cheap CRUD pool stays
		// free. A modest queue absorbs short bursts.
		{Name: SubsystemQuery, Workers: 4, Queue: 64},
		// The policy-engine pool (EXC-WIRE-03/AN-7): served issue/deploy/revoke gate
		// evaluations run here, isolated from the API workers, and shed fast (fail
		// closed) when saturated. Rego evaluation is CPU-bound and short, so a few
		// workers with a small queue suffice.
		{Name: SubsystemPolicy, Workers: 4, Queue: 64},
		// The served issuance-protocols pool (EXC-WIRE-02/AN-7): ACME/EST/SCEP/CMP/
		// SPIFFE/SSH enrollment work runs here, isolated from the API workers, so a
		// device/workload enrollment burst sheds rather than starving the rest of the
		// control plane. Sized like the CRUD pool's heavier siblings — enrollment is a
		// signer round-trip, so a generous queue absorbs bursts while workers bound
		// concurrency against the signer.
		{Name: SubsystemProtocols, Workers: 8, Queue: 256},
		{Name: SubsystemProtocolHTTP, Workers: 8, Queue: 64},
		{Name: SubsystemPublicHTTP, Workers: 8, Queue: 64},
		{Name: SubsystemRevocationHTTP, Workers: 4, Queue: 64},
		// A short queue: an agent told to come back waits better than a held
		// connection.
		{Name: SubsystemAgentDownloads, Workers: 32, Queue: 1},
		// Connection-scoped, so workers here are held far longer than a request.
		{Name: SubsystemKMIP, Workers: 8, Queue: 128},
		// The agent steady-state pool (SPINE-001/AN-7): heartbeat is cheap but can fan
		// in from every host; renewal is signer-backed. The queue absorbs short fleet
		// jitter while workers cap database/event/signer pressure.
		{Name: SubsystemAgent, Workers: 16, Queue: 1024},
		{Name: SubsystemGatewayCommands, Workers: 4, Queue: 16},
		// The CBOM scan pool (AN-7): TLS handshakes and host-config walks can be
		// slower than normal API work, so a few workers with a bounded queue keep scan
		// bursts from starving risk/graph/API traffic.
		{Name: SubsystemCBOM, Workers: 4, Queue: 64},
	}
}

// Default returns a Set with a conservatively sized, isolated pool for each
// subsystem that exists so far. The sizes are starting points, tunable per
// deployment.
func Default() *Set {
	return NewSet(DefaultConfigs()...)
}

// Pool returns the named pool, or nil if no such subsystem is registered.
func (s *Set) Pool(name string) *Pool { return s.pools[name] }

// Submit runs task on the named subsystem's pool. It returns *Rejected if the
// subsystem is unknown or its pool is saturated.
func (s *Set) Submit(name string, task func()) error {
	p, ok := s.pools[name]
	if !ok {
		return &Rejected{Pool: name, Reason: ReasonUnknown}
	}
	return p.Submit(task)
}

// Close shuts down every pool, draining queued work.
func (s *Set) Close() {
	for _, p := range s.pools {
		p.Close()
	}
}

// Stats returns a snapshot of every pool's stats, ordered by subsystem name.
func (s *Set) Stats() []Stats {
	out := make([]Stats, 0, len(s.pools))
	for _, p := range s.pools {
		out = append(out, p.Stats())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
