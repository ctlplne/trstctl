// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/projections"

	"net"
	"net/http"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/store"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboundcred"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/tenantseal"
)

// WithDriftRoots supplies the operator-approved local trees for served drift
// discovery. Empty refuses every tenant-declared host path.
func WithDriftRoots(roots []string) Option {
	return func(c *config) { c.driftRoots = append([]string(nil), roots...) }
}

// WithAudit wires the audit-log service that backs the /api/v1/audit endpoints.
func WithAudit(svc *audit.Service) Option {
	return func(c *config) { c.audit = svc }
}

// AuditAnchorFunc is the optional externally anchored evidence capability.
// The licensed composition root supplies it; ordinary history export remains core.
type AuditAnchorFunc func(context.Context, string) (auditanchor.Anchor, error)

// WithAuditAnchor supplies the audit anchoring capability. Its absence never
// blocks an export and reports the missing Enterprise entitlement explicitly.
func WithAuditAnchor(anchor AuditAnchorFunc) Option {
	return func(c *config) { c.auditAnchor = anchor }
}

// WithRetirementChecklist wires the VDEC source for the CA-key
// retirement checklist (epic H4).
//
// Optional, and its absence FAILS CLOSED at the route rather than yielding an
// empty checklist — see RetirementChecklistSource for why that direction is the
// only safe one for an irreversible operation.
func WithRetirementChecklist(src RetirementChecklistSource) Option {
	return func(c *config) { c.retirementChecklist = src }
}

// WithRoles registers custom (tenant-defined) roles alongside the built-ins.
func WithRoles(roles ...authz.Role) Option {
	return func(c *config) { c.customRoles = append(c.customRoles, roles...) }
}

// WithEventLog wires the source-of-truth event log for REST mutations that own a
// small projection directly (for example notification read receipts). Mutations
// still run through the idempotency wrapper; this option only gives them the
// append-only log required by AN-2.
func WithEventLog(log *events.Log) Option {
	return func(c *config) { c.eventLog = log }
}

// WithTenantCrypto keeps every authenticated tenant data route behind the
// tenant-domain shared fence. Lifecycle/status recovery routes are the explicit
// exception so an operator can inspect and unseal a closed tenant.
func WithTenantCrypto(access tenantseal.Access) Option {
	return func(c *config) { c.tenantCrypto = access }
}

func tenantCryptoExemptOperation(operationID string) bool {
	switch operationID {
	case "getPlatformSystem", "listCapabilities",
		"getTenantKeyDomain", "migrateTenantKeyDomain", "sealTenantKeyDomain", "unsealTenantKeyDomain",
		// Rotation takes the tenant's exclusive key-domain fence and the history
		// rewrite fences itself; under the route's shared fence it would wait on
		// its own request until PostgreSQL killed the outer transaction.
		"rotateTenantKeyDomain",
		// These two privacy mutations do not read or return secret values. They
		// acquire their own deployment history/recovery fences and may run longer
		// than PostgreSQL's idle-transaction bound. Holding the route-wide shared
		// tenant-key transaction around either operation inverts those locks: the
		// history rewrite waits for the route fence, then the database kills that
		// outer transaction and a successful 201 is followed by a spurious 500.
		// Cached mutation results remain tenant-sealed: ResultProtector acquires a
		// fresh, short tenant-key fence after the durable receiver completes, and
		// an unavailable/sealed domain leaves the key safely retryable.
		"erasePrivacySubject", "enforcePrivacyRetention":
		return true
	default:
		return false
	}
}

// WithPQCCampaignClosureSigner wires the persistent core audit key used to make
// campaign closure evidence independently verifiable offline.
func WithPQCCampaignClosureSigner(signer PQCCampaignClosureSigner) Option {
	return func(c *config) { c.pqcCampaignSigner = signer }
}

// WithAgentChainGraphSource lets the access graph read AGID chain-bound
// credentials and their delegation chains (Q4-L4). The AGID family attaches
// it; without it the graph leaves them out.
func WithAgentChainGraphSource(source graph.AgentChainSource) Option {
	return func(c *config) { c.agentChains = source }
}

// WithAgentEnrollment wires the agent bootstrap-token issuer that backs
// POST /api/v1/agents/enrollment-tokens (the web wizard's "install an agent"
// step). When unset, that endpoint reports the capability is unavailable.
func WithAgentEnrollment(issuer BootstrapTokenIssuer) Option {
	return func(c *config) { c.agentTokens = issuer }
}

// WithAgentEnrollmentConnection publishes the exact endpoint a newly enrolled
// agent should dial. The listen address is deliberately not used: container
// ports, Services, load balancers, and tunnels routinely publish another port.
// An empty public address remains empty so the console can block instead of
// inventing a command that might send a one-time token to another deployment.
func WithAgentEnrollmentConnection(server, serverName string) Option {
	return func(c *config) {
		server = strings.TrimSpace(server)
		serverName = strings.TrimSpace(serverName)
		if serverName == "" {
			if host, _, err := net.SplitHostPort(server); err == nil {
				serverName = strings.Trim(host, "[]")
			}
		}
		c.agentConnection = agentEnrollmentConnection{Server: server, ServerName: serverName}
	}
}

// WithAgentEnrollmentRenewal publishes whether this exact running process has
// attached the dedicated agent-CA mTLS renewal listener. A configured public
// dial address alone is not lifecycle readiness: minting a first certificate
// without a trusted rotation path would strand an agent when that certificate
// expires. The server passes true only after the agent CA is available behind
// the isolated signer and startup has selected the renewal surface.
func WithAgentEnrollmentRenewal(ready bool) Option {
	return func(c *config) { c.agentRenewalReady = ready }
}

// WithAgentHeartbeatInterval gives the REST read model the same next-beat
// interval used by the served agent channel and fleet-health alert. Agent
// presence is derived on the server from two missed intervals; the browser must
// not maintain a competing stale threshold.
func WithAgentHeartbeatInterval(interval time.Duration) Option {
	return func(c *config) { c.agentHeartbeatInterval = interval }
}

// WithAgentClockSkewWarning gives the REST read model the clock drift past
// which an agent is flagged (A194), so the Agents page names the same warning
// the fleet gauge counts.
func WithAgentClockSkewWarning(d time.Duration) Option {
	return func(c *config) { c.agentClockSkewWarning = d }
}

// WithAgentClaimQuota gives the REST read model the per-agent lease quota the
// channel enforces (A66), so the Agents page can say "holding N of M" and why a
// claim is withheld. Zero means no quota.
func WithAgentClaimQuota(quota int) Option {
	return func(c *config) { c.agentClaimQuota = quota }
}

// WithAgentReleases names the folder of official agent releases that the
// control plane serves and campaigns may roll out.
func WithAgentReleases(releases fleet.Releases) Option {
	return func(c *config) { c.agentReleases = releases }
}

// WithAgentUpgradePublisherKey pins the Ed25519 public key (PKIX DER) every
// staged-upgrade artifact must be signed with (A68). Nil accepts the sha256 pin
// alone.
func WithAgentUpgradePublisherKey(der []byte) Option {
	return func(c *config) { c.agentUpgradePublisherKey = der }
}

// WithAgentEnrollmentObserver records aggregate bootstrap-enrollment outcomes for
// fleet rollout observability. The observer receives a low-cardinality result
// label ("success" or "failed") and must not depend on per-agent identifiers.
func WithAgentEnrollmentObserver(fn func(result string)) Option {
	return func(c *config) { c.agentEnrollmentObserver = fn }
}

// WithOutboxCircuitStatus wires the operator-visible outbox destination circuit
// snapshot provider. The route filters snapshots to the authenticated tenant.
func WithOutboxCircuitStatus(fn func() []orchestrator.CircuitSnapshot) Option {
	return func(c *config) { c.outboxCircuits = fn }
}

// WithBulkheadStats wires the bounded worker-pool snapshot provider (B-1), so
// AN-7 backpressure is readable from the served API instead of only from the
// metrics endpoint. The snapshots carry subsystem names and counters, never
// tenant or credential data.
func WithBulkheadStats(fn func() []bulkhead.Stats) Option {
	return func(c *config) { c.bulkheadStats = fn }
}

// WithSystemReadout wires the running-build and spine-reachability readout
// (B-5). The provider is owned by internal/server, which holds the build
// stamp, the process start time, and the readiness probes.
func WithSystemReadout(fn SystemReadoutProvider) Option {
	return func(c *config) { c.systemReadout = fn }
}

// WithIdempotencyResultProtection wires tenant-scoped counts and the global
// sealed-only database ratchet into the existing Platform system readout.
func WithIdempotencyResultProtection(fn IdempotencyResultProtectionProvider) Option {
	return func(c *config) { c.idemProtection = fn }
}

// WithTenantKeyDomainLifecycle wires the CORE tenant-scoped cryptographic
// custody status and lifecycle. A nil service remains an honest unavailable
// status; it never mounts an edition or license gate.
func WithTenantKeyDomainLifecycle(service TenantKeyDomainLifecycle) Option {
	return func(c *config) { c.tenantKeyDomains = service }
}

// WithTenantKeyDomainPolicy sets who may migrate or rotate a tenant key domain
// and how often.
func WithTenantKeyDomainPolicy(policy TenantKeyDomainPolicy) Option {
	return func(c *config) { c.tenantKeyDomainPolicy = policy }
}

// WithCommandMAC wires the deployment-wide, crypto-boundary keyed digest used
// to bind an effect-free review to one authenticated command. It is independent
// of the optional native secret store and never exposes the underlying key.
func WithCommandMAC(fn func(domain, material []byte) ([]byte, error)) Option {
	return func(c *config) { c.commandMAC = fn }
}

// WithProjector wires the deployment's projector, the one built with the
// protected receipt key. An event with sealed values that the event ingress
// staged under that key is recorded only by a projector that has it, so a
// handler that records one asks eventProjector, never projections.New.
func WithProjector(p *projections.Projector) Option {
	return func(c *config) { c.projector = p }
}

// WithRateLimiter wires a per-tenant rate limiter onto the guarded routes. When
// unset, no rate limiting is applied.
func WithRateLimiter(rl RateLimiter) Option {
	return func(c *config) { c.rateLimiter = rl }
}

// WithConnectorRegistry wires the native connector registry so the catalog can
// report each connector's live sandbox grant and replay contract (B-6) instead
// of a description that could drift from what the process enforces.
func WithConnectorRegistry(registry *connector.Registry) Option {
	return func(c *config) { c.connectorRegistry = registry }
}

// WithConnectorGrantCensus supplies the per-family sandbox grant census the
// catalog serves for families this process does not run itself (A74/A75): a
// host family is executed by the enrolled host agent with the same connector
// code, so its grant is known here even when the control plane never enables
// it. nil for a family the binary does not ship.
func WithConnectorGrantCensus(census func(name string) []string) Option {
	return func(c *config) { c.connectorGrantCensus = census }
}

// WithCALeafValidity sets the reference leaf lifetime the CA calendar (H5)
// measures each authority's remaining horizon against, so the console can serve a
// "renew/re-key by" date and flag an authority that is already truncating the
// leaves issued under it. Zero falls back to lifecycle.DefaultLeafValidity. It is
// a yardstick for horizon reporting, never a cap on what any profile issues.
func WithCALeafValidity(d time.Duration) Option {
	return func(c *config) { c.caLeafValidity = d }
}

// WithOwnershipAttestationCadence keeps the owner read model and the lifecycle
// admission wall on the same clock. A non-positive value uses the core default.
// WithPublicOrigin tells the API the address people reach the console at (server.public_origin),
// so the pages can say whether the links in mails and chat messages lead anywhere.
func WithPublicOrigin(origin string) Option {
	return func(c *config) { c.consoleOrigin = strings.TrimSpace(origin) }
}

func WithOwnershipAttestationCadence(d time.Duration) Option {
	return func(c *config) { c.ownershipAttestationCadence = d }
}

// WithOwnershipLapseStopsRenewal tells Home which of the two happens when an owner record's
// confirmation ends: nothing of its sites renews, or they renew and a person is asked again.
func WithOwnershipLapseStopsRenewal(stops bool) Option {
	return func(c *config) { c.ownershipLapseStopsRenewal = stops }
}

// WithSSHFleet wires the standing-SSH-key fleet inventory (B-2): the hosts
// whose access does not run through the SSH CA.
func WithSSHFleet(fn SSHFleetProvider) Option {
	return func(c *config) { c.sshFleet = fn }
}

// WithSSHHostTrust wires the judged sshd trust posture of each reporting host
// (A115) into the SSH fleet view.
func WithSSHHostTrust(fn SSHHostTrustProvider) Option {
	return func(c *config) { c.sshHostTrust = fn }
}

// WithCodeSigningIdentities wires the signing-operation + transparency-state
// view (B-4).
func WithCodeSigningIdentities(fn CodeSigningIdentityProvider) Option {
	return func(c *config) { c.codeSigningIdentities = fn }
}

// WithCodeSigningCounts wires the counts of every signing operation, so the
// list's totals do not stop at the newest rows it returns.
func WithCodeSigningCounts(fn CodeSigningCountsProvider) Option {
	return func(c *config) { c.codeSigningCounts = fn }
}

// WithFeatureObserver wires per-feature telemetry (COVER-009). The hook is called
// once per served high-risk feature operation (issuance, revocation, deployment,
// discovery, certificate ingest) with closed-set, non-sensitive labels — the feature
// and action names, an outcome of "success" or "error", and the operation duration in
// seconds. It must never receive tenant or credential data (AN-1, AN-8); the server
// passes observ.FeatureMetrics.Hook(), which records on the metrics registry.
func WithFeatureObserver(fn func(feature, action, outcome string, seconds float64)) Option {
	return func(c *config) { c.featureObserver = fn }
}

// LicensedRoute lets attached packages mount their own guarded API routes
// without this package importing them. They are licensed features and, through
// WithCoreRoutes, free ones. The route metadata is still fed
// through the shared OpenAPI/RBAC/idempotency machinery.
type LicensedRoute struct {
	Method            string
	Path              string
	OperationID       string
	Summary           string
	Handler           func(*API) http.HandlerFunc
	PathParams        []RouteParam
	Query             []RouteParam
	RequestSchema     string
	RequestOptional   bool
	ResponseSchema    string
	SuccessCode       string
	Mutation          bool
	ReadOnly          bool // effect-free POST whose request body is a reviewed query
	SensitiveResponse bool
	Permission        authz.Permission
}

// RouteParam is the exported form of the small OpenAPI parameter descriptor used
// by licensed route metadata.
type RouteParam struct {
	Name        string
	Type        string
	Format      string
	Description string
	Required    bool
}

// PathStringParam describes a string path parameter for a licensed route.
func PathStringParam(name, desc string) RouteParam {
	return RouteParam{Name: name, Type: "string", Description: desc}
}

// WithLicensedRoutes appends attached routes to this API instance. A lapsed
// commercial license turns them read-only; free features use WithCoreRoutes.
func WithLicensedRoutes(routes ...LicensedRoute) Option {
	return func(c *config) { c.licensedRoutes = append(c.licensedRoutes, routes...) }
}

// WithCoreRoutes mounts routes from Core feature packages through the shared
// OpenAPI, authorization and mutation machinery. Commercial license expiry does
// not disable these routes. Proprietary packages must use WithLicensedRoutes.
func WithCoreRoutes(routes ...LicensedRoute) Option {
	return func(c *config) { c.coreRoutes = append(c.coreRoutes, routes...) }
}

// WithLicensedSchemas appends proprietary edition OpenAPI component schemas to
// this API instance. Names must be unique across core and licensed components.
func WithLicensedSchemas(schemas map[string]*Schema) Option {
	return func(c *config) {
		if len(schemas) == 0 {
			return
		}
		if c.licensedSchemas == nil {
			c.licensedSchemas = map[string]*Schema{}
		}
		for name, schema := range schemas {
			c.licensedSchemas[name] = schema
		}
	}
}

// WithLicense wires the offline license manager that backs GET /v1/editions.
// nil keeps the default Community posture.
func WithLicense(m *license.Manager) Option {
	return func(c *config) { c.license = m }
}

// WithRegulatedGovernance reports that the deployment runs
// ca.governance_mode: regulated. The single-operator setting is not available
// there: the mode requires distinct approvers.
func WithRegulatedGovernance(regulated bool) Option {
	return func(c *config) { c.regulatedGovernance = regulated }
}

// WithApprovalsRequired reports how many people besides the requester decide a request.
func WithApprovalsRequired(required int) Option {
	return func(c *config) { c.approvalsRequired = required }
}

// WithFIPSRequired reports the assertion that already passed the startup POST.
// The editions route still rechecks the live module on each request.
func WithFIPSRequired(required bool) Option {
	return func(c *config) { c.fipsRequired = required }
}

// WithRemediation mounts the Core remediation HTTP surface. Production server
// assembly installs it unconditionally. Bare API instances may omit the routes;
// mounting them does not bypass authentication, RBAC, policy or idempotency.
func WithRemediation() Option {
	return func(c *config) { c.remediation = true }
}

// WithNotificationChannels wires the read-only channel catalog with the channel
// names registered in the running process. It does not expose secrets or make
// tenant-side authoring claims.
func WithNotificationChannels(names ...string) Option {
	return func(c *config) { c.notificationChannels = append([]string(nil), names...) }
}

// WithNotificationOutbox wires the served outbox used to queue operator-requested
// notification channel tests. Delivery still happens only in the outbox worker.
func WithNotificationOutbox(outbox *orchestrator.Outbox) Option {
	return func(c *config) { c.notificationOutbox = outbox }
}

// WithServiceNowBindings wires the operator-approved ServiceNow destinations and
// credential references. The served ITSM route fails closed unless a request matches
// one of these bindings exactly after URL normalization.
func WithServiceNowBindings(bindings ...ServiceNowBinding) Option {
	return func(c *config) { c.serviceNowBindings = append([]ServiceNowBinding(nil), bindings...) }
}

// WithOutboundEnvCredentialBindings wires the operator's bindings for the env:NAME
// credential references API-authored discovery sources, cloud machine changes,
// audit feeds and response integrations may name: each is bound to one tenant,
// its integration kinds and exact destination origins (CR-008). ServiceNow keeps
// its own endpoint+token binding above. Without bindings every env reference is
// refused.
func WithOutboundEnvCredentialBindings(bindings *outboundcred.Bindings) Option {
	return func(c *config) { c.outboundCredentials = bindings }
}

// WithACMEDNS01Providers appends signed, served DNS-provider plugins to the
// built-in ACME DNS-01 provider catalog and provider-config admission allowlist.
func WithACMEDNS01Providers(items ...ACMEDNS01ProviderCatalogItem) Option {
	return func(c *config) {
		c.acmeDNS01Providers = append(c.acmeDNS01Providers, items...)
	}
}

// WithACMEDNS01CAAResolver wires the authoritative live CAA resolver used by
// DNS-01 preflight. Production passes acme.DefaultCAAResolver; tests pass a
// deterministic resolver.
func WithACMEDNS01CAAResolver(resolver acmesrv.CAAResolver) Option {
	return func(c *config) { c.acmeCAAResolver = resolver }
}

// WithACMEDNS01TXTResolver supplies the live TXT resolver the DNS-01 preflight
// uses when the caller supplies no observed values (A57). Without it the
// preflight can only compare caller-supplied observations.
func WithACMEDNS01TXTResolver(resolver acmesrv.Resolver) Option {
	return func(c *config) { c.acmeTXTResolver = resolver }
}

// ConnectorTestEnqueuer queues a relay-executed dry-run for one deployment
// target (epic D5) and returns the pending receipt, or (nil, nil) when no relay
// can take it — in which case the route falls back to the local, honest
// config-validated answer rather than claiming a test happened.
type ConnectorTestEnqueuer func(ctx context.Context, tenantID string, target store.DeploymentTarget, idempotencyKey string) (*store.ConnectorDeliveryReceipt, error)

// WithConnectorTestEnqueuer wires the served dry-run path into
// POST /api/v1/connectors/targets/{id}/test.
func WithConnectorTestEnqueuer(enqueue ConnectorTestEnqueuer) Option {
	return func(c *config) { c.enqueueConnectorTest = enqueue }
}

// WithAPITokenMaxLifetime bounds bearer tokens minted through the served API
// (F267, auth.api_tokens.max_lifetime): a request without expires_at gets this
// lifetime and a later expiry is refused. 0 means unlimited, an explicit
// operator opt-out. Without this option the product default applies.
func WithAPITokenMaxLifetime(d time.Duration) Option {
	return func(c *config) { c.apiTokenMaxLifetime = &d }
}

func apiTokenMaxLifetimeFrom(configured *time.Duration) time.Duration {
	if configured == nil {
		return defaultAPITokenMaxLifetime
	}
	if *configured < 0 {
		return 0
	}
	return *configured
}

// defaultAPITokenMaxLifetime matches config.DefaultAPITokenMaxLifetime: 90 days.
const defaultAPITokenMaxLifetime = 90 * 24 * time.Hour

// WithACMEDNS01CNAMEResolver wires the resolver the DNS-01 preflight reads a
// delegation's CNAME from.
func WithACMEDNS01CNAMEResolver(resolver acmesrv.CNAMEResolver) Option {
	return func(c *config) { c.acmeCNAMEResolver = resolver }
}
