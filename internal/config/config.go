// SPDX-License-Identifier: BUSL-1.1

// Package config loads, merges, and validates trstctl's configuration from a
// JSON file and the environment, with precedence defaults < file < environment.
// It includes the bundled-vs-external datastore switches for PostgreSQL and
// NATS and carries no business logic.
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/trust"
	"trstctl.com/trstctl/internal/crypto/weakkey"
	"trstctl.com/trstctl/internal/enterpriseoid"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/safefile"
	"trstctl.com/trstctl/internal/secretscan/validity"
	"trstctl.com/trstctl/internal/tenantnames"
	"trstctl.com/trstctl/internal/unixsock"
)

// Datastore mode values.
const (
	PostgresBundled  = "bundled"
	PostgresExternal = "external"
	NATSEmbedded     = "embedded"
	NATSExternal     = "external"
)

// Event-stream durability/replication defaults (RESIL-001 / SPINE-004).
const (
	// DefaultEmbeddedSyncInterval is the embedded JetStream fsync cadence trstctl
	// applies when NATS.SyncInterval is unset (RESIL-001). nats-server's own default
	// is ~2 minutes; trstctl tightens it to one second so a single-node power loss
	// can lose at most ~1s of acked events instead of ~2 minutes, while avoiding the
	// throughput cost of fsync-on-every-append (NATS.SyncAlways, opt-in). It bounds
	// the single-node RPO for un-backed-up events; production still steers to an
	// external replicated cluster.
	DefaultEmbeddedSyncInterval = time.Second
	// DefaultExternalReplicas is the JetStream replication factor for the event
	// stream in external (clustered) mode when NATS.Replicas is unset (SPINE-004): a
	// three-way replicated source-of-truth log survives a single NATS node loss
	// without losing an acked event or going offline. Embedded single-node mode
	// always runs with one replica regardless.
	DefaultExternalReplicas = 3
)

// Control-plane TLS modes. The default is internal (TLS on with a self-signed
// certificate); plaintext (disabled) is an explicit, dev-only opt-in.
const (
	// TLSInternal serves TLS with a self-signed, internally-issued certificate —
	// the default, so the control plane is never plaintext out of the box. Clients
	// trust the trstctl-generated CA (suitable for evaluation / internal use).
	TLSInternal = "internal"
	// TLSFile serves TLS with an operator-provided certificate and key (PEM).
	TLSFile = "file"
	// TLSDisabled serves plaintext HTTP. It is for local development only and is
	// loudly warned: credentials and sessions travel in the clear.
	TLSDisabled = "disabled"
)

// AI model serving modes. The default is "off": the AI/RCA/MCP surface can still
// answer from grounded citations, but no prompt leaves the process.
const (
	AIModelOff   = "off"
	AIModelLocal = "local"
	AIModelCloud = "cloud"

	AIModelRuntimeOllama = "ollama"
	AIModelRuntimeVLLM   = "vllm"
)

// Config is the top-level configuration.
type Config struct {
	// RuntimeFIPSRequired is the resolved startup assertion from the CLI, environment,
	// and regulated CA configuration. It is process state, never a config-file key.
	RuntimeFIPSRequired bool `json:"-"`
	// UnknownSettings are the names in the settings file that no setting has.
	UnknownSettings []UnknownSetting `json:"-"`
	// Production declares a production installation: the start is refused
	// while any evaluation setting remains.
	Production         bool                     `json:"production,omitempty"`
	CBOM               CBOM                     `json:"cbom"`
	Server             Server                   `json:"server"`
	Postgres           Postgres                 `json:"postgres"`
	NATS               NATS                     `json:"nats"`
	Log                Log                      `json:"log"`
	Lifecycle          Lifecycle                `json:"lifecycle"`
	Connectors         Connectors               `json:"connectors"`
	ExternalCAs        []ExternalCAConfig       `json:"external_cas,omitempty"`
	SecretIntegrations SecretIntegrationsConfig `json:"secret_integrations,omitempty"`
	// SlackApp (N8) is trstctl's Slack app: installs, the approval channel,
	// and Approve and Deny buttons. Empty disables it.
	SlackApp                  SlackAppConfig    `json:"slack_app,omitempty"`
	Notifications             Notifications     `json:"notifications"`
	CodeSigning               CodeSigning       `json:"code_signing"`
	ITSM                      ITSM              `json:"itsm"`
	AirGap                    AirGap            `json:"air_gap"`
	Trust                     Trust             `json:"trust"`
	OutboundEnvCredentialRefs []string          `json:"outbound_env_credential_refs,omitempty"` // retired (CR-008): approves nothing; see OutboundEnvCredentialBindings
	Telemetry                 Telemetry         `json:"telemetry"`
	OTLP                      OTLP              `json:"otlp"`
	Audit                     Audit             `json:"audit"`
	Breakglass                Breakglass        `json:"breakglass"`
	Privacy                   Privacy           `json:"privacy"`
	AttestedIssuance          AttestedIssuance  `json:"attested_issuance"`
	EphemeralIssuance         EphemeralIssuance `json:"ephemeral_issuance"`
	Provider                  Provider          `json:"provider"`
	Reconcile                 Reconcile         `json:"reconcile"`
	AgentBroker               AgentBroker       `json:"agent_broker"`
	AgentDelegation           AgentDelegation   `json:"agent_delegation"`
	PAM                       PAM               `json:"pam"`
	Backup                    Backup            `json:"backup"`
	ObjectStore               ObjectStore       `json:"object_store"`
	License                   License           `json:"license"`
	RateLimit                 RateLimit         `json:"rate_limit"`
	Bulkheads                 Bulkheads         `json:"bulkheads"`
	Migrate                   Migrate           `json:"migrate"`
	Secrets                   Secrets           `json:"secrets"`
	Transit                   Transit           `json:"transit"`
	ManagedKeys               ManagedKeys       `json:"managed_keys"`
	Signer                    Signer            `json:"signer"`
	Setup                     Setup             `json:"setup"`
	RehearsalCopy             RehearsalCopy     `json:"rehearsal_copy,omitempty"`
	CA                        CA                `json:"ca"`
	Protocols                 Protocols         `json:"protocols"`
	Auth                      Auth              `json:"auth"`
	Plugins                   Plugins           `json:"plugins"`
	HA                        HA                `json:"ha"`
	Federation                Federation        `json:"federation"`
	PCAS                      PCAS              `json:"pcas"`
	AI                        AI                `json:"ai"`
	// AgentChannel configures the served agent steady-state mTLS gRPC channel
	// (WIRE-004 / OPS-005). Off by default.
	AgentChannel AgentChannel `json:"agent_channel"`
	// OutboundEnvCredentialBindings are the env:NAME credential references
	// tenant-authored integrations may name, each bound to one tenant, the
	// integration kinds that may use it and the exact origins it may be sent to
	// (CR-008). They replace OutboundEnvCredentialRefs, the retired process-wide
	// list, which approves nothing any more; startup warns about its entries.
	OutboundEnvCredentialBindings []OutboundEnvCredentialBinding `json:"outbound_env_credential_bindings,omitempty"`
	// outboundEnvCredentialBindingsErr keeps a malformed
	// TRSTCTL_OUTBOUND_ENV_CREDENTIAL_BINDINGS value for Validate to report.
	outboundEnvCredentialBindingsErr error
}

// CBOM configures local cryptographic inventory. Tenant requests never select executables.
type CBOM struct {
	TLSProbeOpenSSL    string   `json:"tls_probe_openssl,omitempty"`
	PrivateEgressCIDRs []string `json:"private_egress_cidrs,omitempty"`
	HostRoots          []string `json:"host_roots,omitempty"`
}

// License configures the offline license file. Empty means Community.
type License struct {
	File string `json:"file,omitempty"`
	// DeploymentID is retired (C0432): the installation's ID is minted at the
	// first start and kept in the database, so an operator cannot choose it.
	// A configured value is refused with a pointer to the replacement.
	DeploymentID string `json:"deployment_id,omitempty"`
	// Environment is optional. The license slot the installation's ID matches
	// decides the environment; a value here must agree with it.
	Environment string `json:"environment,omitempty"`
	// InstallID and ClockFloor are not configuration. Startup fills them from
	// the database for the child signer's arguments.
	InstallID  string    `json:"-"`
	ClockFloor time.Time `json:"-"`
}

// HA configures the multi-replica high-availability behavior of the control plane
// (RESIL-002 / RESIL-004 / EXC-RESIL-01). It is SAFE on every deployment: with the
// default values a single replica behaves exactly as before. When >1 control-plane
// replica runs against one PostgreSQL + NATS, leader election ensures only ONE replica
// runs the continuous background workers (the projector tailer, outbox dispatcher,
// GC sweeps, CRL scheduler, audit-retention, snapshot worker) while every replica
// serves reads — so N replicas never double-apply (RESIL-004). Snapshots make a cold
// boot / DR restore O(events-since-snapshot) rather than a full-log replay (SPINE-007).
type HA struct {
	// LeaderElection gates the continuous background workers behind a PostgreSQL
	// session-scoped advisory lock so exactly one replica runs them at a time
	// (RESIL-004). It defaults ON: it is correct and cheap on a single replica (that
	// replica simply always wins the lock), and it is REQUIRED for multi-replica
	// safety. Disabling it on a multi-replica deployment reintroduces the
	// double-projection hazard, so leave it on unless you run exactly one replica and
	// want to skip the lock. The leader frees the lock automatically on crash, so a
	// follower takes over (failover) with no lease tuning.
	LeaderElection *bool `json:"leader_election,omitempty"`
	// LeaderCampaignInterval is how often a follower retries to acquire leadership and
	// how often the leader re-checks it still holds the lock (a Go duration, e.g. "3s").
	// Empty uses the package default (leader.DefaultCampaignInterval). Shorter gives
	// faster failover at the cost of more try-lock probes.
	LeaderCampaignInterval string `json:"leader_campaign_interval,omitempty"`
	// SnapshotInterval is how often the leader persists a read-model snapshot at the
	// current projection checkpoint (SPINE-007 / EXC-SCALE-01), so a later cold boot /
	// DR restore rehydrates from it and replays only the tail. A Go duration (e.g.
	// "5m"); empty uses DefaultSnapshotInterval. Set "0" to disable periodic snapshots
	// entirely (boot then always does a full checkpoint catch-up; the log stays truth).
	SnapshotInterval string `json:"snapshot_interval,omitempty"`
}

// Federation configures cross-cluster read-state federation (FED-01). It is OFF
// by default. When enabled, the leader imports peer event logs into the local
// event log and projects them locally; no new datastore is introduced.
type Federation struct {
	Enabled   bool             `json:"enabled,omitempty"`
	ClusterID string           `json:"cluster_id,omitempty"`
	Region    string           `json:"region,omitempty"`
	Interval  string           `json:"interval,omitempty"`
	RPO       string           `json:"rpo,omitempty"`
	RTO       string           `json:"rto,omitempty"`
	Peers     []FederationPeer `json:"peers,omitempty"`
}

// FederationPeer is one source cluster this cluster imports from.
type FederationPeer struct {
	ID                   string `json:"id,omitempty"`
	Region               string `json:"region,omitempty"`
	NATSURL              string `json:"nats_url,omitempty"`
	NATSTLSCAFile        string `json:"nats_tls_ca_file,omitempty"`
	NATSCredentialsFile  string `json:"nats_credentials_file,omitempty"`
	NATSNKeySeedFile     string `json:"nats_nkey_seed_file,omitempty"`
	NATSEventAuthKeyFile string `json:"nats_event_auth_key_file,omitempty"`
	NATSTLSCertFile      string `json:"nats_tls_cert_file,omitempty"`
	NATSTLSKeyFile       string `json:"nats_tls_key_file,omitempty"`
	AllowPlaintextDev    bool   `json:"allow_plaintext_dev,omitempty"`
	// Tenants, when set, is the list of tenant ids this peer may supply
	// events for (C0124). An event for any other tenant is not imported.
	// Empty means every tenant the peer serves.
	Tenants []string `json:"tenants,omitempty"`
}

// PCAS configures optional workers for core credential algorithm succession.
// The PCAS API and signer transport attach in every build; individual scheduled
// workers retain their own explicit startup settings.
type PCAS struct {
	// WorkloadCoSigners names the workload agents that hold predecessor keys
	// and serve the co-sign RPC (trstctl-agent --workload-cosign-listen). A
	// succession for an identity whose genesis anchors workload custody dials
	// its entry: a unix socket for a co-located agent, or host:port with the
	// pinned mutual TLS the agent requires (A17).
	WorkloadCoSigners []PCASWorkloadCoSigner `json:"workload_cosigners,omitempty"`
	Recovery          PCASRecovery           `json:"recovery"`
	Federation        PCASFederation         `json:"federation"`
	KEM               PCASKEM                `json:"kem"`
	Checkpoints       PCASCheckpoints        `json:"checkpoints"`
	Monitors          PCASMonitors           `json:"monitors"`
	Retirement        PCASRetirement         `json:"retirement"`
	Issuer            PCASIssuer             `json:"issuer"`
	Staple            PCASStaple             `json:"staple"`
}

// PCASRecovery configures the threshold-recovery breadth surface. OutboxTopic is
// the outbox destination recovery mints are enqueued under AND drained from —
// both sides resolve it from here, defaulting to "pcas.recovery-request".
// (A worker_concurrency knob existed here once, validated and never read by any
// worker — AUD-7; per-family outbox concurrency is governed by the
// bulkheads.outbox.* pools, so the fictional field is gone rather than kept.)
type PCASRecovery struct {
	Enabled     bool   `json:"enabled,omitempty"`
	OutboxTopic string `json:"outbox_topic,omitempty"`
}

// PCASWorkloadCoSigner is one workload agent's co-sign endpoint for one identity.
type PCASWorkloadCoSigner struct {
	TenantID   string `json:"tenant_id"`
	IdentityID string `json:"identity_id"`
	// Address is "unix:/path" or "host:port". A host:port endpoint needs the
	// control plane's client certificate and key, the CA that anchors the
	// agent's listener certificate, the agent's SPKI pin and the server name
	// on its certificate: the same pinned mTLS the isolated signer uses.
	Address     string `json:"address"`
	TLSCertFile string `json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `json:"tls_key_file,omitempty"`
	PeerCAFile  string `json:"peer_ca_file,omitempty"`
	PeerPinHex  string `json:"peer_pin_hex,omitempty"`
	ServerName  string `json:"server_name,omitempty"`
}

type PCASFederation struct {
	Enabled     bool   `json:"enabled,omitempty"`
	OutboxTopic string `json:"outbox_topic,omitempty"`
}

type PCASKEM struct {
	Enabled     bool   `json:"enabled,omitempty"`
	OutboxTopic string `json:"outbox_topic,omitempty"`
}

type PCASCheckpoints struct {
	Enabled          bool   `json:"enabled,omitempty"`
	Interval         string `json:"interval,omitempty"`
	SigningKeyHandle string `json:"signing_key_handle,omitempty"`
	SigningAlgorithm string `json:"signing_algorithm,omitempty"`
}

type PCASMonitors struct {
	Enabled  bool   `json:"enabled,omitempty"`
	Interval string `json:"interval,omitempty"`
}

type PCASRetirement struct {
	Enabled        bool   `json:"enabled,omitempty"`
	Interval       string `json:"interval,omitempty"`
	ValidityWindow string `json:"validity_window,omitempty"`
}

type PCASIssuer struct {
	Enabled bool `json:"enabled,omitempty"`
}

type PCASStaple struct {
	Enabled bool `json:"enabled,omitempty"`
}

func (f Federation) IntervalDuration() (time.Duration, error) {
	if f.Interval == "" {
		return time.Second, nil
	}
	return time.ParseDuration(f.Interval)
}

func (f Federation) RPODuration() (time.Duration, error) {
	if f.RPO == "" {
		return 5 * time.Second, nil
	}
	return time.ParseDuration(f.RPO)
}

func (f Federation) RTODuration() (time.Duration, error) {
	if f.RTO == "" {
		return 30 * time.Second, nil
	}
	return time.ParseDuration(f.RTO)
}

// DefaultSnapshotInterval is how often the leader writes a read-model snapshot when
// HA.SnapshotInterval is unset (SPINE-007). Five minutes keeps the per-snapshot work
// modest while bounding a cold boot / DR restore to at most ~five minutes of tail
// replay, regardless of how large the lifetime event log is.
const DefaultSnapshotInterval = 5 * time.Minute

// LeaderElectionEnabled reports whether leader election is on, defaulting to ON when
// unset (RESIL-004): the pointer lets an operator explicitly turn it off (a
// single-replica deployment that wants to skip the lock) while a nil/unset value is
// the safe multi-replica default.
func (h HA) LeaderElectionEnabled() bool {
	return h.LeaderElection == nil || *h.LeaderElection
}

// SnapshotIntervalDuration parses HA.SnapshotInterval (SPINE-007). Empty uses
// DefaultSnapshotInterval; "0" (or any non-positive duration) disables periodic
// snapshots and returns a zero duration. A malformed value is an error.
func (h HA) SnapshotIntervalDuration() (time.Duration, error) {
	if h.SnapshotInterval == "" {
		return DefaultSnapshotInterval, nil
	}
	d, err := time.ParseDuration(h.SnapshotInterval)
	if err != nil {
		return 0, fmt.Errorf("ha.snapshot_interval %q: %w", h.SnapshotInterval, err)
	}
	if d < 0 {
		return 0, nil
	}
	return d, nil
}

// LeaderCampaignIntervalDuration parses HA.LeaderCampaignInterval (RESIL-004). Empty
// returns a zero duration so the caller applies the package default; a malformed or
// non-positive value is an error (a zero/negative campaign interval would busy-loop).
func (h HA) LeaderCampaignIntervalDuration() (time.Duration, error) {
	if h.LeaderCampaignInterval == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(h.LeaderCampaignInterval)
	if err != nil {
		return 0, fmt.Errorf("ha.leader_campaign_interval %q: %w", h.LeaderCampaignInterval, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("ha.leader_campaign_interval must be positive, got %q", h.LeaderCampaignInterval)
	}
	return d, nil
}

// Plugins configures the served WASM-plugin surface (EXC-WIRE-05, closing
// ARCH-007/SUPPLY-004): the running control plane loads operator-supplied CA,
// connector, and DNS-provider plugins from directories and runs them capability-sandboxed through
// the wazero plugin host. It is OFF by default (Enabled=false): an otherwise
// unowned connector.deploy fails closed, and no WASM CA appears in the external-CA registry.
// When Enabled, a plugin is admitted ONLY after its detached Ed25519 signature
// verifies against TrustedKeyFiles (SUPPLY-004); an unsigned, wrong-key,
// tampered, or unpinned module makes the binary fail closed at startup — it
// never serves an unverified plugin.
type Plugins struct {
	// Enabled turns on the served plugin surface. Off by default.
	Enabled bool `json:"enabled,omitempty"`
	// Dir is the legacy connector-plugin directory scanned for `<name>.wasm` +
	// detached `<name>.wasm.sig` pairs. ConnectorDir takes precedence when set.
	Dir string `json:"dir,omitempty"`
	// CADir is scanned for signed CA plugins. Each module becomes a
	// `/api/v1/external-cas/{name}/issue` authority of type `wasm-ca`.
	CADir string `json:"ca_dir,omitempty"`
	// CABindings are deployment-owned tenant and DNS namespace grants for CA
	// modules. A signed module without one cannot issue certificates.
	CABindings map[string]PluginCABinding `json:"ca_bindings,omitempty"`
	// DNSDir is scanned for signed DNS-provider plugins. Each module becomes a
	// served ACME DNS-01 provider that can be selected by tenant provider configs.
	DNSDir string `json:"dns_dir,omitempty"`
	// ConnectorDir is scanned for signed deployment connector plugins.
	ConnectorDir string `json:"connector_dir,omitempty"`
	// TrustedKeyFiles are paths to PEM Ed25519 public keys that admit a signed
	// module (SUPPLY-004). At least one is required when Enabled.
	TrustedKeyFiles []string `json:"trusted_key_files,omitempty"`
	// PinnedDigests optionally restricts admitted modules to an exact-content
	// allowlist (lowercase-hex SHA-256 of the `.wasm`).
	PinnedDigests []string `json:"pinned_digests,omitempty"`
	// HighWaterFile is the operator-owned file where the control plane records
	// the newest version and digest it admitted for each plugin role and name,
	// so a signed older module (rollback) or another build at an admitted
	// version is refused (C0444). Required when Enabled; keep it outside the
	// plugin directories.
	HighWaterFile string `json:"high_water_file,omitempty"`
	// Capabilities are the capability names every loaded plugin runs
	// under (a subset of fs.read, fs.write, net.dial, process.exec). Empty grants
	// nothing privileged — operators widen it deliberately. A plugin can never
	// exceed this grant at runtime.
	Capabilities []string `json:"capabilities,omitempty"`
	// PathPrefixes constrains fs.read / fs.write to resources under these prefixes
	// (defense-in-depth alongside the capability grant). Empty means the granted
	// filesystem capability is unconstrained by prefix.
	PathPrefixes []string `json:"path_prefixes,omitempty"`
}

type PluginCABinding struct {
	TenantID    string   `json:"tenant_id"`
	AuthorityID string   `json:"authority_id"`
	DNSSuffixes []string `json:"dns_suffixes"`
}

// Auth configures interactive authentication for the served control plane. It
// carries the OIDC and SAML browser-login + session bridges; scoped API tokens
// always authenticate the binary regardless of this block.
type Auth struct {
	OIDC      OIDC      `json:"oidc"`
	SAML      SAML      `json:"saml"`
	LDAP      LDAP      `json:"ldap"`
	Kerberos  Kerberos  `json:"kerberos"`
	NTLM      NTLM      `json:"ntlm"`
	SCIM      SCIM      `json:"scim"`
	ABAC      ABAC      `json:"abac"`
	APITokens APITokens `json:"api_tokens,omitempty"`
	// SessionSecretFile is the HMAC secret that signs the browser session
	// cookie when no identity provider is configured: the local sign-in's
	// sessions. It is created 0600 on first start and must be shared by every
	// replica. An identity provider keeps signing with its own
	// session_secret_file; point that at this file to keep local sessions valid
	// across the day an identity provider is added.
	SessionSecretFile string `json:"session_secret_file,omitempty"`
	// Local configures the local passphrase sign-in of the first administrator.
	Local AuthLocal `json:"local"`
}

// DefaultAPITokenMaxLifetime is the longest a served API token lives when the
// operator sets no auth.api_tokens.max_lifetime (F267).
const DefaultAPITokenMaxLifetime = 90 * 24 * time.Hour

// DefaultExchangeRequestsPerMinute is each client address's token exchange
// requests a minute when protocols.spiffe.exchange_requests_per_minute is
// unset (M4-L6).
const DefaultExchangeRequestsPerMinute = 120

// DefaultMachineAuthSingleUseLimit is each tenant's limit of live single-use
// machine-login records when secrets.machine_auth_single_use_limit is unset
// (M4-L2).
const DefaultMachineAuthSingleUseLimit = 100000

// APITokens bounds bearer tokens minted through the served API (F267). Tokens a
// deployment administrator creates with `trstctl token create` stay inside that
// custody boundary and are not limited here.
type APITokens struct {
	// MaxLifetime is the longest lifetime a served API token may have, and the
	// expiry a token gets when its request names none. Go duration syntax (for
	// example "720h"). Empty means 90 days; "0" means unlimited, an explicit
	// opt-out.
	MaxLifetime string `json:"max_lifetime,omitempty"`
}

// MaxLifetimeValue returns the served API token lifetime limit; 0 means unlimited.
func (t APITokens) MaxLifetimeValue() (time.Duration, error) {
	raw := strings.TrimSpace(t.MaxLifetime)
	if raw == "" {
		return DefaultAPITokenMaxLifetime, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("auth.api_tokens.max_lifetime %q is invalid: %w", t.MaxLifetime, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("auth.api_tokens.max_lifetime %q must not be negative; use 0 for unlimited", t.MaxLifetime)
	}
	return d, nil
}

// OIDC configures the served browser single-sign-on flow (EXC-WIRE-01, closing
// SEC-001/WIRE-001/SURFACE-002/TENANT-004): the authorization-code login, id_token
// verification (signature/issuer/audience/nonce/exp/nbf/iat via the AN-3 JOSE
// boundary), the HttpOnly+SameSite session cookie, and per-user → tenant mapping.
// It is OFF by default; when Enabled the served binary mounts /auth/login,
// /auth/callback, /auth/me, /auth/logout, and a session cookie authorizes API calls
// under the SAME RBAC + tenant scoping (RLS, AN-1) as an API token. A misconfigured
// enabled block fails closed at startup (Validate), so the binary never serves a
// half-wired login.
type OIDC struct {
	// Enabled mounts the served OIDC login on the running binary. Off by default
	// (only scoped API tokens authenticate until an operator turns SSO on).
	Enabled bool `json:"enabled,omitempty"`
	// Issuer is the IdP's issuer identifier (the `iss` claim it stamps). Required.
	Issuer string `json:"issuer,omitempty"`
	// AuthorizationResponseIssParamSupported requires the callback's `iss` parameter
	// (RFC 9207). A discovery document that announces it turns this on by itself.
	AuthorizationResponseIssParamSupported bool `json:"authorization_response_iss_parameter_supported,omitempty"`
	// ClientID is trstctl's registered OAuth client id (the expected `aud`). Required.
	ClientID string `json:"client_id,omitempty"`
	// ClientSecret authenticates the code→token exchange at the token endpoint.
	// Confidential clients require it; a public/PKCE client may leave it empty.
	//
	// AN-8: this is live credential material, so it is held in wipeable byte
	// memory and never in a Go string — an immutable string cannot be zeroed and
	// the garbage collector may copy it freely, so a string-typed client secret
	// persists in the heap (and in any core dump) for the whole process lifetime.
	// That is not academic here: internal/server wipes the buffer it derives from
	// this field after each token exchange, which is pointless while the original
	// is an unwipeable string.
	//
	// secret.JSONBytes decodes from and encodes to a PLAIN JSON string, so the
	// on-disk config form and TRSTCTL_AUTH_OIDC_CLIENT_SECRET are unchanged; a
	// bare []byte would have silently switched this field to base64.
	//
	// Prefer ClientSecretRef below: it keeps the secret encrypted in a tenant's
	// secret store, or in a private file, instead of in the config file.
	ClientSecret secret.JSONBytes `json:"client_secret,omitempty"`
	// ClientSecretRef names where a confidential client's secret is read from at
	// each token exchange: secret://name in ClientSecretTenant's secret store
	// (written with `trstctl-cli secrets store put` or in the console), or
	// file:/path for a private file, which needs no tenant. A plain name is the
	// older sealed entry (tenant, auth.oidc, ref, client_secret).
	ClientSecretTenant string `json:"client_secret_tenant,omitempty"`
	ClientSecretRef    string `json:"client_secret_ref,omitempty"`
	// AuthEndpoint is the IdP authorization endpoint the browser is redirected to.
	// This, TokenEndpoint and the signing keys are read from the discovery document
	// at the issuer when they are left out.
	AuthEndpoint string `json:"auth_endpoint,omitempty"`
	// TokenEndpoint is the IdP token endpoint the callback exchanges the code at.
	TokenEndpoint string `json:"token_endpoint,omitempty"`
	// RedirectURI is this server's /auth/callback URL, registered with the IdP.
	// Required.
	RedirectURI string `json:"redirect_uri,omitempty"`
	// JWKSFile is a path to the IdP's JWKS document (its signing public keys). It
	// pins the keys: they are never fetched, and stay the same until this changes.
	JWKSFile string `json:"jwks_file,omitempty"`
	// JWKSJSON is the IdP's JWKS document inline (an alternative to JWKSFile).
	JWKSJSON string `json:"jwks_json,omitempty"`
	// JWKSURL is where the IdP publishes that document (its jwks_uri), for a provider
	// without discovery. Its keys, like discovered ones, are read at the first
	// sign-in and again when the IdP replaces them.
	JWKSURL string `json:"jwks_url,omitempty"`
	// CAFile is a PEM bundle of the CA certificates that issue the IdP's server
	// certificate, for a private CA. Empty uses the system's.
	CAFile string `json:"ca_file,omitempty"`
	// SessionSecretFile persists the HMAC secret that signs session cookies, so a
	// restart does not invalidate live sessions. Created (0600) on first boot if
	// absent. Loading the configuration defaults it to auth.session_secret_file.
	SessionSecretFile string `json:"session_secret_file,omitempty"`
	// SessionTTL is the lifetime of a session cookie (a Go duration). Empty defaults
	// to 12h.
	SessionTTL string `json:"session_ttl,omitempty"`
	// LoginRedirect is where the browser lands after a successful login. Empty -> "/".
	LoginRedirect string `json:"login_redirect,omitempty"`

	// --- Per-user → tenant mapping (TENANT-004 / RED-004) ---

	// TenantClaim names the id_token claim whose value identifies the user's tenant
	// (e.g. "tenant", "org_id"). Read out of the verified token at login.
	TenantClaim string `json:"tenant_claim,omitempty"`
	// GroupsClaim names the id_token claim carrying the user's group memberships, for
	// an IdP-group → tenant/role mapping. Optional.
	GroupsClaim string `json:"groups_claim,omitempty"`
	// Scopes are asked for at sign-in besides openid, email and profile. Some providers put
	// the groups into the token only for a scope of its own, usually "groups".
	Scopes []string `json:"scopes,omitempty"`
	// ClaimIsTenant, when true, uses the TenantClaim value directly as the trstctl
	// tenant id (the IdP stamps the real tenant id into the token). Otherwise the
	// claim is matched against TenantMappings.
	ClaimIsTenant bool `json:"claim_is_tenant,omitempty"`
	// TenantMappings is the table that binds a subject / tenant-claim value / IdP
	// group to a tenant and the RBAC roles the session receives.
	TenantMappings []TenantMapping `json:"tenant_mappings,omitempty"`
	// DefaultRoles are the RBAC roles a session receives when its mapping names none.
	DefaultRoles []string `json:"default_roles,omitempty"`
	// DefaultTenant is the LEGACY single-tenant fallback for an unmapped user, applied
	// ONLY when AllowDefaultTenant is true. With AllowDefaultTenant false (the
	// multi-tenant posture) an unmapped login fails closed instead of leaking into a
	// default tenant.
	DefaultTenant string `json:"default_tenant,omitempty"`
	// AllowDefaultTenant opts into the DefaultTenant fallback. Off by default so a
	// multi-tenant deployment that forgets a mapping rejects the login rather than
	// silently mis-attributing the user.
	AllowDefaultTenant bool `json:"allow_default_tenant,omitempty"`
}

// SAML configures the served SAML 2.0 Service Provider (IAM-02): SP-initiated
// login, IdP-initiated login, signed assertion verification, the shared browser
// session cookie, and the same per-user → tenant mapping table the OIDC path uses.
// It is OFF by default. When enabled, the binary mounts /auth/saml/login,
// /auth/saml/acs, and /auth/saml/metadata. Misconfiguration fails closed at
// startup, so the binary never exposes a half-wired SAML ACS endpoint.
type SAML struct {
	Enabled bool `json:"enabled,omitempty"`
	// EntityID is this service provider's stable SAML entity ID.
	EntityID string `json:"entity_id,omitempty"`
	// MetadataURL is the externally reachable /auth/saml/metadata URL.
	MetadataURL string `json:"metadata_url,omitempty"`
	// ACSURL is the externally reachable /auth/saml/acs URL registered with the IdP.
	ACSURL string `json:"acs_url,omitempty"`
	// IDPMetadataFile points at the IdP metadata XML. One of IDPMetadataFile or
	// IDPMetadataXML is required so IdP certificates verify offline.
	IDPMetadataFile string `json:"idp_metadata_file,omitempty"`
	// IDPMetadataXML is inline IdP metadata XML.
	IDPMetadataXML string `json:"idp_metadata_xml,omitempty"`
	// ResponseBinding is how the IdP returns the assertion: "post" (default) or
	// "artifact", where the browser carries only an opaque artifact and the SP
	// resolves it over a back-channel SOAP call to the IdP's artifact
	// resolution service declared in its metadata (A76). That endpoint must be
	// https, or plain http on a loopback host.
	ResponseBinding string `json:"response_binding,omitempty"`
	// SPKeyFile is the sealed-at-rest RSA identity this service provider
	// advertises for assertion encryption (A77): its metadata then carries an
	// encryption KeyDescriptor, an IdP that honors it sends EncryptedAssertion
	// elements, and the SP decrypts them inside the cryptography boundary. It is
	// generated on first start when the file is absent, sealed with the
	// deployment KEK (secrets.kek_file is required), and shared by replicas.
	// Unset, assertions are accepted in plaintext as before.
	SPKeyFile string `json:"sp_key_file,omitempty"`
	// SingleLogout enables SAML single logout (A78): a sign-out from trstctl
	// sends a LogoutRequest to the IdP's SingleLogoutService (which its
	// metadata must declare with the HTTP-Redirect binding) and consumes its
	// LogoutResponse at SLOURL; an IdP-initiated LogoutRequest at SLOURL ends
	// this user's sessions in the tenant the SAML mapping resolves and is
	// answered with a LogoutResponse. SLOURL is the externally reachable
	// /auth/saml/slo URL registered with the IdP.
	SingleLogout bool   `json:"single_logout,omitempty"`
	SLOURL       string `json:"slo_url,omitempty"`
	// RequireRequestCorrelation accepts only responses that answer an
	// AuthnRequest this browser started, refusing IdP-initiated (unsolicited)
	// responses and the login CSRF they allow (C0292). Off by default, since
	// IdP-initiated sign-in from the IdP's app portal is a documented flow. A
	// response that names an AuthnRequest is matched to this browser's request
	// either way.
	RequireRequestCorrelation bool `json:"require_request_correlation,omitempty"`
	// SessionSecretFile persists the HMAC secret that signs browser sessions.
	SessionSecretFile string `json:"session_secret_file,omitempty"`
	// SessionTTL is the lifetime of a session cookie. Empty defaults to 12h.
	SessionTTL string `json:"session_ttl,omitempty"`
	// LoginRedirect is where the browser lands after a successful login. Empty -> "/".
	LoginRedirect string `json:"login_redirect,omitempty"`

	// SubjectAttribute optionally overrides the assertion NameID as the session
	// subject. It is useful for IdPs that keep the stable user id in an attribute.
	SubjectAttribute string `json:"subject_attribute,omitempty"`
	// EmailAttribute names the SAML attribute carrying the user's email address.
	EmailAttribute string `json:"email_attribute,omitempty"`
	// TenantClaim names the SAML attribute whose value identifies the user's tenant.
	TenantClaim string `json:"tenant_claim,omitempty"`
	// GroupsClaim names the SAML attribute carrying group memberships.
	GroupsClaim string `json:"groups_claim,omitempty"`
	// ClaimIsTenant, when true, uses TenantClaim directly as the trstctl tenant id.
	ClaimIsTenant bool `json:"claim_is_tenant,omitempty"`
	// TenantMappings binds SAML subject / tenant-claim value / group to a tenant and
	// roles. It reuses the OIDC mapping shape deliberately.
	TenantMappings []TenantMapping `json:"tenant_mappings,omitempty"`
	DefaultRoles   []string        `json:"default_roles,omitempty"`
	DefaultTenant  string          `json:"default_tenant,omitempty"`
	// AllowDefaultTenant opts into the DefaultTenant fallback. Off by default.
	AllowDefaultTenant bool `json:"allow_default_tenant,omitempty"`
}

// Kerberos configures served Kerberos/GSSAPI browser login (A79): the binary
// mounts GET /auth/kerberos/login, answers it with a Negotiate challenge, and
// verifies the SPNEGO ticket the browser presents against the service keytab
// inside the cryptography boundary. It is OFF by default and fails closed at
// startup when the keytab, session secret or tenant mapping is incomplete.
// A Kerberos ticket carries no groups unless the KDC is Active Directory and
// includes a PAC, whose group SIDs then map through tenant_mappings[].group.
type Kerberos struct {
	Enabled bool `json:"enabled,omitempty"`
	// KeytabFile holds the service principal's keys (HTTP/<host>@REALM)
	// exported from the KDC. It is read at startup; keep it mode 0600.
	KeytabFile string `json:"keytab_file,omitempty"`
	// ServicePrincipal pins which keytab principal the ticket must name; empty
	// accepts any principal the keytab holds.
	ServicePrincipal string `json:"service_principal,omitempty"`
	// Realm, when set, admits only clients authenticated by that realm.
	Realm string `json:"realm,omitempty"`
	// MaxClockSkew bounds ticket and authenticator time checks; empty uses the
	// Kerberos default of five minutes.
	MaxClockSkew string `json:"max_clock_skew,omitempty"`
	// PACGroups decodes the Active Directory PAC so group SIDs can map to
	// tenants. Leave it off for an MIT KDC, whose PAC carries no logon info and
	// would be refused when decoded.
	PACGroups         bool            `json:"pac_groups,omitempty"`
	SessionSecretFile string          `json:"session_secret_file,omitempty"`
	SessionTTL        string          `json:"session_ttl,omitempty"`
	LoginRedirect     string          `json:"login_redirect,omitempty"`
	TenantMappings    []TenantMapping `json:"tenant_mappings,omitempty"`
	DefaultRoles      []string        `json:"default_roles,omitempty"`
	DefaultTenant     string          `json:"default_tenant,omitempty"`
	// AllowDefaultTenant opts into the DefaultTenant fallback. Off by default.
	AllowDefaultTenant bool `json:"allow_default_tenant,omitempty"`
}

// ValidateEnabled reports Kerberos configuration problems as if the block were enabled.
func (k Kerberos) ValidateEnabled() error { return errors.Join(k.validate()...) }

// SessionTTLDuration parses the Kerberos-backed browser session lifetime.
func (k Kerberos) SessionTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(k.SessionTTL) == "" {
		return 12 * time.Hour, nil
	}
	return time.ParseDuration(k.SessionTTL)
}

// MaxClockSkewDuration parses max_clock_skew; empty means the library default.
func (k Kerberos) MaxClockSkewDuration() (time.Duration, error) {
	if strings.TrimSpace(k.MaxClockSkew) == "" {
		return 0, nil
	}
	return time.ParseDuration(k.MaxClockSkew)
}

func (k Kerberos) validate() []error {
	var errs []error
	if strings.TrimSpace(k.KeytabFile) == "" {
		errs = append(errs, errors.New("auth.kerberos.keytab_file is required when auth.kerberos.enabled is true"))
	}
	if strings.TrimSpace(k.SessionSecretFile) == "" {
		errs = append(errs, errors.New("auth.kerberos.session_secret_file is required when auth.kerberos.enabled is true"))
	}
	if d, err := k.SessionTTLDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.kerberos.session_ttl %q is invalid: %w", k.SessionTTL, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("auth.kerberos.session_ttl must be positive"))
	}
	if d, err := k.MaxClockSkewDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.kerberos.max_clock_skew %q is invalid: %w", k.MaxClockSkew, err))
	} else if d < 0 {
		errs = append(errs, errors.New("auth.kerberos.max_clock_skew must not be negative"))
	}
	errs = append(errs, validateTenantMappings("auth.kerberos", k.TenantMappings, "", k.AllowDefaultTenant, k.DefaultTenant)...)
	return errs
}

// NTLM configures served NTLM browser login (A80). trstctl never holds NT
// hashes and never validates an NTLM response itself: the handshake is relayed
// to a domain-joined NTLM helper speaking the squid-2.5-ntlmssp protocol
// (Samba's ntlm_auth, the same helper Apache and Squid use), reached as a
// local command or over a socket. GET /auth/ntlm/login answers with the NTLM
// challenge sequence and mints the normal session once the helper reports AF.
// OFF by default; fails closed at startup when the helper, session secret or
// tenant mapping is incomplete.
type NTLM struct {
	Enabled bool `json:"enabled,omitempty"`
	// HelperCommand is the absolute path of a squid-2.5-ntlmssp helper to run
	// per handshake (for example /usr/bin/ntlm_auth) with HelperArgs
	// (defaults to --helper-protocol=squid-2.5-ntlmssp). Exactly one of
	// HelperCommand and HelperAddress is required.
	HelperCommand string   `json:"helper_command,omitempty"`
	HelperArgs    []string `json:"helper_args,omitempty"`
	// HelperAddress reaches a helper exposed over a local socket:
	// tcp://loopback:port or unix:///path, one connection per handshake.
	HelperAddress string `json:"helper_address,omitempty"`
	// HelperTimeout bounds one handshake with the helper; empty means 10s.
	HelperTimeout string `json:"helper_timeout,omitempty"`
	// Domain, when set, admits only accounts the helper reports in that domain.
	Domain string `json:"domain,omitempty"`
	// ServiceNames are the host names browsers reach the console by (for
	// example trstctl.corp.example). A sign-in is admitted only when its
	// NTLMv2 message names HTTP/<one of them> as the service the client
	// addressed, so a host that relays another server's sign-in is refused
	// (C0210). Required when NTLM is enabled.
	ServiceNames []string `json:"service_names,omitempty"`
	// ChannelBindingCertFile is the PEM certificate browsers see on the
	// console's TLS endpoint (trstctl's own, or the terminating proxy's). When
	// set, the sign-in must also carry that certificate's TLS channel binding.
	ChannelBindingCertFile string          `json:"channel_binding_cert_file,omitempty"`
	SessionSecretFile      string          `json:"session_secret_file,omitempty"`
	SessionTTL             string          `json:"session_ttl,omitempty"`
	LoginRedirect          string          `json:"login_redirect,omitempty"`
	TenantMappings         []TenantMapping `json:"tenant_mappings,omitempty"`
	DefaultRoles           []string        `json:"default_roles,omitempty"`
	DefaultTenant          string          `json:"default_tenant,omitempty"`
	// AllowDefaultTenant opts into the DefaultTenant fallback. Off by default.
	// With NTLM it admits every account of the domain; machine accounts
	// (names ending in $) never take it.
	AllowDefaultTenant bool `json:"allow_default_tenant,omitempty"`
}

// ValidateEnabled reports NTLM configuration problems as if the block were enabled.
func (n NTLM) ValidateEnabled() error { return errors.Join(n.validate()...) }

// SessionTTLDuration parses the NTLM-backed browser session lifetime.
func (n NTLM) SessionTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(n.SessionTTL) == "" {
		return 12 * time.Hour, nil
	}
	return time.ParseDuration(n.SessionTTL)
}

// HelperTimeoutDuration parses helper_timeout; empty means ten seconds.
func (n NTLM) HelperTimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(n.HelperTimeout) == "" {
		return 10 * time.Second, nil
	}
	return time.ParseDuration(n.HelperTimeout)
}

func (n NTLM) validate() []error {
	var errs []error
	command, address := strings.TrimSpace(n.HelperCommand), strings.TrimSpace(n.HelperAddress)
	switch {
	case command == "" && address == "":
		errs = append(errs, errors.New("auth.ntlm needs helper_command or helper_address when enabled"))
	case command != "" && address != "":
		errs = append(errs, errors.New("auth.ntlm.helper_command and helper_address are mutually exclusive"))
	case command != "" && !filepath.IsAbs(command):
		errs = append(errs, errors.New("auth.ntlm.helper_command must be an absolute path"))
	case address != "" && !strings.HasPrefix(address, "tcp://") && !strings.HasPrefix(address, "unix://"):
		errs = append(errs, errors.New("auth.ntlm.helper_address must be tcp://host:port or unix:///path"))
	case strings.HasPrefix(address, "tcp://"):
		if _, err := netsec.CanonicalLocalTCPAddress(strings.TrimPrefix(address, "tcp://")); err != nil {
			errs = append(errs, fmt.Errorf("auth.ntlm.helper_address must use local TCP: %w", err))
		}
	}
	if strings.TrimSpace(n.SessionSecretFile) == "" {
		errs = append(errs, errors.New("auth.ntlm.session_secret_file is required when auth.ntlm.enabled is true"))
	}
	named := 0
	for _, name := range n.ServiceNames {
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, "/: \t") {
			errs = append(errs, fmt.Errorf("auth.ntlm.service_names entry %q must be a bare host name", name))
			continue
		}
		named++
	}
	if named == 0 {
		errs = append(errs, errors.New("auth.ntlm.service_names is required when auth.ntlm.enabled is true: the host names browsers reach the console by"))
	}
	if d, err := n.SessionTTLDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.ntlm.session_ttl %q is invalid: %w", n.SessionTTL, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("auth.ntlm.session_ttl must be positive"))
	}
	if d, err := n.HelperTimeoutDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.ntlm.helper_timeout %q is invalid: %w", n.HelperTimeout, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("auth.ntlm.helper_timeout must be positive"))
	}
	errs = append(errs, validateTenantMappings("auth.ntlm", n.TenantMappings, "", n.AllowDefaultTenant, n.DefaultTenant)...)
	return errs
}

// LDAP configures served LDAP / Active Directory browser login (IAM-03):
// username/password bind, directory group lookup, shared browser session cookies,
// and group-to-tenant/role mapping through the same tenant mapper as OIDC/SAML.
// It is OFF by default. When enabled, the binary mounts /auth/ldap/login and fails
// closed at startup if the directory, search, session, or tenant mapping config is
// incomplete.
type LDAP struct {
	Enabled bool `json:"enabled,omitempty"`
	// URL is the LDAP endpoint. Use ldaps:// for production directories, or
	// ldap:// with StartTLS; plain ldap:// is accepted only on loopback so local
	// OpenLDAP fixtures do not need TLS.
	URL string `json:"url,omitempty"`
	// CAFile is a PEM bundle of the CA certificates that issue the directory's
	// TLS certificate, for a directory under a private CA. Empty trusts the
	// operating system's roots.
	CAFile string `json:"ca_file,omitempty"`
	// StartTLS upgrades an ldap:// connection to TLS before any bind, for a
	// directory that serves TLS on the plain LDAP port (389).
	StartTLS bool `json:"start_tls,omitempty"`
	// UserDNTemplate enables direct bind without a service-account search, e.g.
	// "uid={username},ou=people,dc=example,dc=org". The username is DN-escaped.
	UserDNTemplate string `json:"user_dn_template,omitempty"`
	// BindDN and BindPasswordFile optionally configure a service account for user
	// and group searches. The password is file-backed so it is loaded as []byte.
	BindDN           string `json:"bind_dn,omitempty"`
	BindPasswordFile string `json:"bind_password_file,omitempty"`
	// UserSearchBaseDN and UserFilter locate the user DN when UserDNTemplate is not
	// used. UserFilter may contain {username}, which is LDAP-filter escaped.
	UserSearchBaseDN string `json:"user_search_base_dn,omitempty"`
	UserFilter       string `json:"user_filter,omitempty"`
	// GroupSearchBaseDN and GroupFilter locate directory groups after bind.
	// GroupFilter may contain {user_dn} and {username}; both are filter-escaped.
	GroupSearchBaseDN  string `json:"group_search_base_dn,omitempty"`
	GroupFilter        string `json:"group_filter,omitempty"`
	GroupNameAttribute string `json:"group_name_attribute,omitempty"`
	EmailAttribute     string `json:"email_attribute,omitempty"`
	// PasswordChange serves the self-service password change (A81):
	// POST /auth/ldap/password proves the current password by bind, then
	// changes it through the LDAP Password Modify extended operation (mode
	// "exop", RFC 3062: OpenLDAP, 389-ds, FreeIPA) or, for Active Directory
	// (mode "active_directory"), by replacing unicodePwd over ldaps://. A login
	// whose password the directory reports expired or "must change" is
	// answered with the password-change-required problem instead of a session.
	PasswordChange LDAPPasswordChange `json:"password_change,omitempty"`
	// NestedGroups expands group membership transitively for role mapping
	// (A82): mode "recursive" walks parent groups through NestedGroupFilter up
	// to MaxDepth; mode "in_chain" asks Active Directory for the transitive set
	// in one search (LDAP_MATCHING_RULE_IN_CHAIN). Off, only direct groups map.
	NestedGroups LDAPNestedGroups `json:"nested_groups,omitempty"`
	// Writeback applies member role changes and offboarding made in trstctl
	// to the directory's role groups (A83) through the service account
	// (bind_dn): RoleGroups maps a trstctl role to the group DN whose member
	// attribute carries that role; a member whose subject is a DN under
	// BaseDN is added to or removed from those groups by an outbox-backed
	// worker, and each application is recorded as ldap.writeback.recorded.
	Writeback         LDAPWriteback `json:"writeback,omitempty"`
	SessionSecretFile string        `json:"session_secret_file,omitempty"`
	SessionTTL        string        `json:"session_ttl,omitempty"`
	LoginRedirect     string        `json:"login_redirect,omitempty"`
	Timeout           string        `json:"timeout,omitempty"`

	TenantMappings     []TenantMapping `json:"tenant_mappings,omitempty"`
	DefaultRoles       []string        `json:"default_roles,omitempty"`
	DefaultTenant      string          `json:"default_tenant,omitempty"`
	AllowDefaultTenant bool            `json:"allow_default_tenant,omitempty"`
}

// SCIM configures served SCIM 2.0 provisioning (IAM-04). Each bearer token is
// tenant-bound before any provisioning request runs, so /scim/v2 never trusts a
// tenant id supplied by the IdP payload.
type SCIM struct {
	Enabled bool        `json:"enabled,omitempty"`
	Tokens  []SCIMToken `json:"tokens,omitempty"`
}

// SCIMToken configures one IdP bearer token. TokenFile points at the raw token
// bytes; startup hashes them through internal/crypto and retains only the hash.
type SCIMToken struct {
	// SubjectAttribute explicitly selects the trusted SCIM attribute matching the login subject.
	// Empty preserves userName; externalId is opt-in and must be mapped by the IdP administrator.
	SubjectAttribute string `json:"subject_attribute,omitempty"`
	Name             string `json:"name,omitempty"`
	TenantID         string `json:"tenant_id,omitempty"`
	TokenFile        string `json:"token_file,omitempty"`
	// WritebackEndpoint and WritebackTokenFile name the directory's own SCIM
	// 2.0 endpoint and the bearer trstctl presents to it (A73). With both set,
	// a change an operator makes in trstctl to a member this token provisioned
	// (roles, offboarding) is written back to the directory's User. Both or
	// neither; the endpoint must be https, or http to a loopback host.
	WritebackEndpoint  string `json:"writeback_endpoint,omitempty"`
	WritebackTokenFile string `json:"writeback_token_file,omitempty"`
	// WritebackPrivateEgressCIDRs are the private networks the operator lets
	// writeback reach, for a directory on a private network; any other
	// private address is refused at dial with the reason. WritebackCAFile is
	// the PEM root the directory's certificate chains to, when that is an
	// internal CA rather than a public one.
	WritebackPrivateEgressCIDRs []string `json:"writeback_private_egress_cidrs,omitempty"`
	WritebackCAFile             string   `json:"writeback_ca_file,omitempty"`
	// GroupRoles maps a directory group's displayName to the role its members
	// hold in the tenant (A207): a built-in role or a tenant custom role. A
	// group named for a built-in role needs no entry; any other group is
	// refused unless mapped here.
	GroupRoles map[string]string `json:"group_roles,omitempty"`
}

// WritebackConfigured reports whether this token writes member changes back
// to its directory.
func (t SCIMToken) WritebackConfigured() bool {
	return strings.TrimSpace(t.WritebackEndpoint) != "" || strings.TrimSpace(t.WritebackTokenFile) != ""
}

// ABAC configures the served attribute-based deny overlay. The Rego module must
// declare package trstctl.abac and boolean `deny`; it may define string `reason`.
type ABAC struct {
	Enabled     bool              `json:"enabled,omitempty"`
	Module      string            `json:"module,omitempty"`
	Environment map[string]string `json:"environment,omitempty"`
}

// Breakglass always pins the CA certificate and public key used by the recovery-side
// reconciliation route. OnlineEnabled additionally binds that exact public material
// to a persisted, purpose-constrained signer handle plus an authenticated m-of-n
// operator roster for served issuance, CA rotation, and cross-signing.
type Breakglass struct {
	Enabled          bool     `json:"enabled,omitempty"`
	OnlineEnabled    bool     `json:"online_enabled,omitempty"`
	CACertFile       string   `json:"ca_cert_file,omitempty"`
	PublicKeyFile    string   `json:"public_key_file,omitempty"`
	OfflineKitFile   string   `json:"offline_kit_file,omitempty"`
	OfflineKitSHA256 string   `json:"offline_kit_sha256,omitempty"`
	DeploymentID     string   `json:"deployment_id,omitempty"`
	TenantID         string   `json:"tenant_id,omitempty"`
	SignerHandle     string   `json:"signer_handle,omitempty"`
	Operators        []string `json:"operators,omitempty"`
	Threshold        int      `json:"threshold,omitempty"`
	// SingleOperator is the explicit single-operator option for online
	// break-glass: it accepts threshold 1 and a one-entry roster. The one roster
	// operator may then approve the ceremony they opened, but only with the
	// explicit single_operator mark on the approval and while the tenant's
	// single-operator standing holds. Refused under ca.governance_mode=regulated.
	SingleOperator bool `json:"single_operator,omitempty"`
}

// TenantMapping binds an OIDC user (by subject, by tenant-claim value, or by IdP
// group) to a tenant and the roles its session receives (the config mirror of
// auth.TenantMapping).
type TenantMapping struct {
	Subject  string   `json:"subject,omitempty"`
	Claim    string   `json:"claim,omitempty"`
	Group    string   `json:"group,omitempty"`
	TenantID string   `json:"tenant_id"`
	Roles    []string `json:"roles,omitempty"`
}

// ValidateEnabled reports the configuration problems of the OIDC block as if it
// were enabled, joined into a single error (nil when fully configured). It lets the
// server composition re-check the block at Build time so Build is safe to call
// directly with an enabled-but-misconfigured OIDC block (fail closed) even when the
// caller skipped Config.Validate. It is the same gate Validate applies.
func (o OIDC) ValidateEnabled() error { return errors.Join(o.validate()...) }

// SessionTTLDuration parses the session cookie lifetime, defaulting to 12h when
// empty.
func (o OIDC) SessionTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(o.SessionTTL) == "" {
		return 12 * time.Hour, nil
	}
	return time.ParseDuration(o.SessionTTL)
}

// ValidateEnabled reports the configuration problems of the SAML block as if it
// were enabled.
func (s SAML) ValidateEnabled() error { return errors.Join(s.validate()...) }

// SessionTTLDuration parses the SAML session cookie lifetime, defaulting to 12h
// when empty.
func (s SAML) SessionTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(s.SessionTTL) == "" {
		return 12 * time.Hour, nil
	}
	return time.ParseDuration(s.SessionTTL)
}

// LDAPWriteback configures LDAP directory writeback (A83).
type LDAPWriteback struct {
	Enabled bool `json:"enabled,omitempty"`
	// BaseDN is the suffix a member subject must have to be a directory
	// member (for example dc=example,dc=org).
	BaseDN string `json:"base_dn,omitempty"`
	// RoleGroups maps trstctl roles to directory group DNs.
	RoleGroups map[string]string `json:"role_groups,omitempty"`
}

// LDAPNestedGroups configures transitive group expansion (A82).
type LDAPNestedGroups struct {
	Enabled bool `json:"enabled,omitempty"`
	// Mode is "recursive" (default) or "in_chain" (Active Directory's
	// LDAP_MATCHING_RULE_IN_CHAIN, one server-side search).
	Mode string `json:"mode,omitempty"`
	// MaxDepth bounds the recursive walk; empty means 5, the ceiling is 20.
	MaxDepth int `json:"max_depth,omitempty"`
	// GroupFilter finds the parents of a group in recursive mode; {group_dn}
	// is filter-escaped. Empty means "(member={group_dn})".
	GroupFilter string `json:"group_filter,omitempty"`
}

// LDAP nested-group expansion modes.
const (
	LDAPNestedGroupsRecursive = "recursive"
	LDAPNestedGroupsInChain   = "in_chain"
)

// LDAPPasswordChange configures the LDAP self-service password change (A81).
type LDAPPasswordChange struct {
	Enabled bool `json:"enabled,omitempty"`
	// Mode is "exop" (default; RFC 3062 Password Modify as the bound user) or
	// "active_directory" (unicodePwd delete/add as the bound user; needs ldaps://).
	Mode string `json:"mode,omitempty"`
}

// LDAPPasswordChangeModes names the supported password-change mechanisms.
const (
	LDAPPasswordChangeExop            = "exop"
	LDAPPasswordChangeActiveDirectory = "active_directory"
)

// ValidateEnabled reports LDAP configuration problems as if the block were enabled.
func (l LDAP) ValidateEnabled() error { return errors.Join(l.validate()...) }

// SessionTTLDuration parses the LDAP-backed browser session lifetime.
func (l LDAP) SessionTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(l.SessionTTL) == "" {
		return 12 * time.Hour, nil
	}
	return time.ParseDuration(l.SessionTTL)
}

// TimeoutDuration parses the LDAP network/search timeout.
func (l LDAP) TimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(l.Timeout) == "" {
		return 5 * time.Second, nil
	}
	return time.ParseDuration(l.Timeout)
}

// ValidateEnabled reports SCIM configuration problems as if the block were enabled.
func (s SCIM) ValidateEnabled() error { return errors.Join(s.validate()...) }

// ValidateEnabled reports ABAC configuration problems as if the block were enabled.
func (a ABAC) ValidateEnabled() error { return errors.Join(a.validate()...) }

// ValidateEnabled reports break-glass configuration problems as if the block were
// enabled.
func (b Breakglass) ValidateEnabled() error { return errors.Join(b.validate()...) }

// Protocols enables/disables the served issuance-protocol endpoints (EXC-WIRE-02).
// Each enrollment protocol server (ACME, EST, SCEP, CMP, SPIFFE Workload API, SSH
// CA) is library-complete and, when enabled, mounted on the running control plane
// behind the same orchestrator-backed, signer-backed, tenant-scoped, profile-gated
// issuance path the API mint uses (AN-1..AN-5). TSA is also mounted here as an
// opt-in tenant-bound protocol surface: it issues RFC 3161 timestamp evidence through
// a signer-held timestamping key and audit sink rather than minting inventory
// certificates. A protocol is served only when its issuing CA is provisioned (a
// signer is configured); with no signer the routes fail closed.
//
// Posture: every served protocol surface is opt-in until the operator binds it to a
// tenant. The product speaks stock ACME/EST/SCEP/CMP/SPIFFE/SSH/TSA clients, but it
// must never expose a public endpoint that later discovers it has no tenant to mint
// into or issue evidence under (AN-1).
type Protocols struct {
	// Profile names an explicit operator-selected protocol preset. Empty preserves
	// the production posture below: every public enrollment surface remains off
	// until individually configured. "eval" is the only preset and is deliberately
	// tenant-bound; it exists so the shipped evaluation stack can expose the
	// already-served protocol implementations without hand-editing seven toggles.
	Profile string `json:"profile,omitempty"`
	// EvalTenantID is mandatory for the eval preset. A single value is copied to
	// every enabled protocol so a convenience profile cannot weaken AN-1 by
	// spraying enrollment events across implicit/default tenants.
	EvalTenantID string `json:"eval_tenant_id,omitempty"`
	// EvalSPIFFETrustDomain optionally replaces the eval preset's non-public trust
	// domain. Production/default-off configuration never consumes this value.
	EvalSPIFFETrustDomain string         `json:"eval_spiffe_trust_domain,omitempty"`
	ACME                  ProtocolToggle `json:"acme"`
	EST                   ProtocolToggle `json:"est"`
	// ESTMTLSAddr, when set, serves EST on a second HTTPS listener that requires
	// a client certificate issued by the enrollment CA, so /simplereenroll
	// authenticates devices by the certificate they present. The main listener
	// never requests a client certificate. Empty keeps the listener off.
	ESTMTLSAddr string         `json:"est_mtls_addr,omitempty"`
	SCEP        ProtocolToggle `json:"scep"`
	// SCEPPlainHTTP also serves SCEP on the plain-HTTP publication listener
	// (ca.publication_http_addr), for clients such as sscep and network devices
	// that speak SCEP only over http. SCEP messages are signed and encrypted
	// themselves (RFC 8894). Off by default; the TLS mount is unchanged.
	SCEPPlainHTTP bool           `json:"scep_plain_http,omitempty"`
	CMP           ProtocolToggle `json:"cmp"`
	TSA           ProtocolToggle `json:"tsa"`
	KMIP          KMIPProtocol   `json:"kmip"`
	// ACMEQuota caps public ACME state retained by the in-process protocol view.
	// It complements the protocol bulkhead: the bulkhead limits concurrent work,
	// while these caps bound total nonce/account/order/authz/challenge state.
	ACMEQuota ACMEQuota `json:"acme_quota,omitempty"`
	// ACMEEAB configures ACME External Account Binding (RFC 8555 §7.3.4).
	// When Required is true, /directory advertises externalAccountRequired and
	// new-account must carry an HMAC-verified binding for one configured key id.
	ACMEEAB ACMEExternalAccountBinding `json:"acme_eab,omitempty"`
	// ACMEDNSPersist offers dns-persist-01 (P1) for standing records that name
	// one of these issuer domain names; empty keeps it off.
	ACMEDNSPersist ACMEDNSPersist `json:"acme_dns_persist,omitempty"`
	// ACMEDNS01PrivateEgressCIDRs is the operator ceiling for tenant DNS-01
	// provider endpoints. An empty list refuses all private destinations.
	ACMEDNS01PrivateEgressCIDRs []string `json:"acme_dns01_private_egress_cidrs,omitempty"`
	// ACMEValidation lets http-01 and tls-alpn-01 validation connect to the
	// operator's own private networks and use a DNS server of their own.
	ACMEValidation ACMEValidation `json:"acme_validation,omitempty"`
	// ACMEEmail offers S/MIME certificates over ACME (RFC 8823, P15); an empty
	// from keeps it off.
	ACMEEmail ACMEEmail `json:"acme_email,omitempty"`
	// RAKeyFile is the sealed-at-rest RSA transport identity SCEP/CMP use for CMS
	// request decryption and response protection. It is not the issuing CA key, but
	// it must survive restarts and be shared by replicas so clients that cached
	// GetCACert material can keep enrolling during rolling deploys.
	RAKeyFile string `json:"ra_key_file,omitempty"`
	// CMPClientTrustAnchorFile is the PEM bundle a CMP client's PKIMessage
	// protection identity must chain to. CMP carries that identity in the
	// message's own extraCerts, so without anchors the protection check proves
	// only that the sender signed their own message and a self-signed key pair
	// is enough to enroll. Served CMP refuses to enroll while this is unset.
	CMPClientTrustAnchorFile string `json:"cmp_client_trust_anchor_file,omitempty"`
	// CMPClientCRLFile is a local PEM bundle of current, issuer-signed CRLs
	// for certificates under external CMP trust anchors. The served mount
	// rereads it on each enrollment and refuses absent or stale coverage.
	// An exact certificate pinned as its own trust anchor is revoked by
	// removing that pin from cmp_client_trust_anchor_file.
	CMPClientCRLFile string `json:"cmp_client_crl_file,omitempty"`
	// CMPAllowRAEnrollment is the explicit RFC 4210 registration-authority
	// opt-in (AUD-201 follow-up H1/V22). Off (the default), the CMP mount
	// fails closed: a CSR's subject and SANs must be authorized by the
	// authenticated protection identity, so a stolen device credential can
	// renew only itself. On, an authenticated client may enroll on behalf of
	// third parties.
	CMPAllowRAEnrollment bool `json:"cmp_allow_ra_enrollment,omitempty"`
	// CMPRenewalEnrollmentProtocols names the enrollment paths whose
	// certificates from trstctl's own CA may protect a CMP request (C0127).
	// Unset means ["cmp"]: only a certificate CMP itself issued renews here,
	// so a short-lived or single-purpose certificate another path issued
	// cannot be exchanged for a renewable CMP certificate. "est" and "scep"
	// may be added for devices that move to CMP from those protocols. The list
	// adds to "cmp"; it never removes it.
	CMPRenewalEnrollmentProtocols []string       `json:"cmp_renewal_enrollment_protocols,omitempty"`
	TSACertFile                   string         `json:"tsa_cert_file,omitempty"`
	SPIFFE                        SPIFFEProtocol `json:"spiffe"`
	SSH                           ProtocolToggle `json:"ssh"`
	// SSHUserPrincipals lists the only login names a direct (non-attested) SSH
	// user certificate may carry (F259). A certificate's principals are the
	// accounts sshd accepts it for, so without a list any certs:issue caller
	// could mint `root` for every host that trusts the CA. Matching is exact;
	// empty refuses direct user certificates. The eval profile defaults it to
	// DefaultEvalSSHUserPrincipal.
	SSHUserPrincipals []string `json:"ssh_user_principals,omitempty"`
	// SSHUserCertificateRules says who may ask the direct route for which of
	// SSHUserPrincipals, and for how long. With no rule, anyone who holds
	// certs:issue may ask for any listed name for up to 24 hours. With rules, a
	// request has to fit one of them.
	SSHUserCertificateRules []SSHUserCertificateRule `json:"ssh_user_certificate_rules,omitempty"`
	// SSHHostPrincipals is the operator-approved exact set of host identities
	// this CA may certify. Empty disables host certificates. Pattern syntax is
	// refused even if the operator accidentally lists it.
	SSHHostPrincipals []string `json:"ssh_host_principals,omitempty"`
	// SSHKRLResetKeysFile names a PEM file of ECDSA public keys. A signed
	// reset that takes an adopted SSH KRL out of the served list is accepted
	// only under one of them (C0463). Hosts pin the same keys with
	// --ssh-krl-reset-keys. Empty accepts no reset.
	SSHKRLResetKeysFile string `json:"ssh_krl_reset_keys_file,omitempty"`
	// SSHAttestedPrincipalClaims names the proof claim keys an operator allows
	// to become SSH user principals, as method:key entries (for example
	// k8s_sat:sa). A claim value must also appear in SSHUserPrincipals.
	// Empty permits only a verified attestation subject that the operator lists.
	SSHAttestedPrincipalClaims []string `json:"ssh_attested_principal_claims,omitempty"`
	// SCEPIntuneChallenge pins Microsoft Intune Connector challenge-signing
	// certificates. Served SCEP always wires this validator; without anchors the
	// validator fails closed rather than accepting unauthenticated CSRs.
	SCEPIntuneChallenge SCEPIntuneChallenge `json:"scep_intune_challenge,omitempty"`
}

// SSHUserCertificateRule lets the people or keys it names ask for some login
// names on the direct SSH user certificate route.
type SSHUserCertificateRule struct {
	// Subjects are exact caller names; Roles are role names. A caller that
	// matches either one falls under the rule.
	Subjects []string `json:"subjects,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	// Principals are the login names, each also in ssh_user_principals.
	Principals []string `json:"principals"`
	// MaxTTL is the longest lifetime, such as 1h; empty leaves the 24 hours of the route.
	MaxTTL string `json:"max_ttl,omitempty"`
}

const (
	// ProtocolProfileEval is the explicit local-evaluation protocol preset. It is
	// never selected by default and does not enable the separately gated KMIP
	// listener, which requires its own mTLS appliance material.
	ProtocolProfileEval = "eval"
	// DefaultEvalSPIFFETrustDomain is intentionally non-public and evaluation-only.
	DefaultEvalSPIFFETrustDomain = "eval.trstctl.local"
	// DefaultEvalSSHUserPrincipal is the one login name the eval profile lets a
	// direct SSH user certificate carry when protocols.ssh_user_principals is unset.
	DefaultEvalSSHUserPrincipal = "eval-user"
)

// Effective returns the protocol configuration the server must assemble. The
// default/empty profile is an exact copy, keeping production default-off. The
// eval profile enables every shipped enrollment/timestamp protocol against one
// explicit tenant and leaves KMIP untouched because KMIP has separate mTLS and
// key-management prerequisites.
func (p Protocols) Effective() (Protocols, error) {
	switch strings.ToLower(strings.TrimSpace(p.Profile)) {
	case "":
		return p, nil
	case ProtocolProfileEval:
		tenantID := strings.TrimSpace(p.EvalTenantID)
		if tenantID == "" {
			return Protocols{}, errors.New("protocols.eval_tenant_id is required when protocols.profile=eval (AN-1)")
		}
		p.Profile = ProtocolProfileEval
		p.ACME = ProtocolToggle{Enabled: true, TenantID: tenantID}
		p.EST = ProtocolToggle{Enabled: true, TenantID: tenantID}
		p.SCEP = ProtocolToggle{Enabled: true, TenantID: tenantID}
		p.CMP = ProtocolToggle{Enabled: true, TenantID: tenantID}
		p.TSA = ProtocolToggle{Enabled: true, TenantID: tenantID}
		p.SSH = ProtocolToggle{Enabled: true, TenantID: tenantID}
		if len(p.SSHUserPrincipals) == 0 {
			p.SSHUserPrincipals = []string{DefaultEvalSSHUserPrincipal}
		}
		p.SPIFFE.Enabled = true
		p.SPIFFE.TenantID = tenantID
		// The eval preset is one machine with no host agent: its own socket
		// stays the workload socket, audited on every SVID (A85).
		p.SPIFFE.ServeLocalWorkloads = true
		if trustDomain := strings.TrimSpace(p.EvalSPIFFETrustDomain); trustDomain != "" {
			p.SPIFFE.TrustDomain = trustDomain
		} else if strings.TrimSpace(p.SPIFFE.TrustDomain) == "" {
			p.SPIFFE.TrustDomain = DefaultEvalSPIFFETrustDomain
		}
		return p, nil
	default:
		return Protocols{}, fmt.Errorf("protocols.profile %q is invalid (want empty or %q)", p.Profile, ProtocolProfileEval)
	}
}

// ProtocolToggle enables a served protocol endpoint and binds it to a tenant. The
// served protocol endpoints are single-tenant by mount (the binary serves one tenant
// per protocol path); a future per-vhost/per-path multi-tenant mount is tracked
// separately. TenantID empty is valid only when the server composition provides an
// explicit platform protocol tenant fallback; normal config-file startup requires
// this field for every enabled protocol.
type ProtocolToggle struct {
	Enabled  bool   `json:"enabled,omitempty"`
	TenantID string `json:"tenant_id,omitempty"`
}

// SCEPIntuneChallenge configures the Microsoft Intune dynamic SCEP challenge
// gate. TrustAnchorsDER is runtime/test-only; operators normally use
// TrustAnchorFiles with PEM certificates.
type SCEPIntuneChallenge struct {
	TrustAnchorFiles []string `json:"trust_anchor_files,omitempty"`
	TrustAnchorsDER  [][]byte `json:"-"`
	ExpectedAudience string   `json:"expected_audience,omitempty"`
	ClockSkewSeconds int      `json:"clock_skew_seconds,omitempty"`
}

// KMIPProtocol configures the served KMIP 1.x key-management listener (KMS-02).
// KMIP is a raw mTLS TCP protocol, not an HTTP route: when enabled it binds Addr,
// presents CertFile/KeyFile, and accepts only client certificates chaining to
// ClientCAFile. TenantID is mandatory because every managed object and audit event
// the listener creates is tenant-attributed (AN-1/AN-2).
type KMIPProtocol struct {
	Enabled      bool   `json:"enabled,omitempty"`
	TenantID     string `json:"tenant_id,omitempty"`
	Addr         string `json:"addr,omitempty"`
	CertFile     string `json:"cert_file,omitempty"`
	KeyFile      string `json:"key_file,omitempty"`
	ClientCAFile string `json:"client_ca_file,omitempty"`
	// ClientRegistrations (A197) serves every tenant's self-service KMIP
	// clients on this listener: a client enrolls its own certificate with the
	// one-time enrollment its tenant registered. tenant_id and client_ca_file
	// then become optional; together they keep serving the clients the
	// deployment's CA issued for that tenant.
	ClientRegistrations bool `json:"client_registrations,omitempty"`
	// SharedObjects (C0136) lets every client of a tenant use every object of
	// that tenant, for clusters that share keys. Off by default: an object is
	// usable only by the client that created it. Owners are recorded and
	// audited either way.
	SharedObjects bool `json:"shared_objects,omitempty"`
}

// ACMEQuota bounds the public ACME protocol surface. Durability is handled by the
// event/projection backlog; these numbers are the abuse-budget fence for the
// memory-resident protocol view.
type ACMEQuota struct {
	MaxNonces                          int `json:"max_nonces,omitempty"`
	MaxAccounts                        int `json:"max_accounts,omitempty"`
	MaxPendingOrders                   int `json:"max_pending_orders,omitempty"`
	MaxPendingAuthorizations           int `json:"max_pending_authorizations,omitempty"`
	MaxPendingChallenges               int `json:"max_pending_challenges,omitempty"`
	MaxPendingOrdersPerAccount         int `json:"max_pending_orders_per_account,omitempty"`
	MaxPendingAuthorizationsPerAccount int `json:"max_pending_authorizations_per_account,omitempty"`
	MaxPendingChallengesPerAccount     int `json:"max_pending_challenges_per_account,omitempty"`
	MaxPendingAuthorizationsPerEAB     int `json:"max_pending_authorizations_per_eab,omitempty"`
	MaxPendingChallengesPerEAB         int `json:"max_pending_challenges_per_eab,omitempty"`
	MaxNewOrdersPerAccount             int `json:"max_new_orders_per_account,omitempty"`
	MaxAccountMutationsPerAccount      int `json:"max_account_mutations_per_account,omitempty"`
	MaxAccountMutationsPerTenant       int `json:"max_account_mutations_per_tenant,omitempty"`
	MaxNewNoncesPerSource              int `json:"max_new_nonces_per_source,omitempty"`
	MaxNewAccountsPerSource            int `json:"max_new_accounts_per_source,omitempty"`
	MaxNewOrdersPerSource              int `json:"max_new_orders_per_source,omitempty"`
	MaxAccountMutationsPerSource       int `json:"max_account_mutations_per_source,omitempty"`
	SourceWindowSeconds                int `json:"source_window_seconds,omitempty"`
	NonceTTLSeconds                    int `json:"nonce_ttl_seconds,omitempty"`
	StateTTLSeconds                    int `json:"state_ttl_seconds,omitempty"`
}

// ACMEExternalAccountBinding is the server-side EAB key registry for ACME account
// creation. HMAC keys are byte-backed or file-backed because they are shared MAC
// secrets (AN-8); KeyID is only the public external account key identifier.
type ACMEExternalAccountBinding struct {
	Required bool                            `json:"required,omitempty"`
	Keys     []ACMEExternalAccountBindingKey `json:"keys,omitempty"`
}

// ACMEExternalAccountBindingKey maps one ACME EAB kid to its HMAC key and to the
// scope that key authorizes. Operators may supply HMACKey directly in structured
// config/env for single-node evaluation, or HMACKeyFile for production
// file-backed secret injection.
//
// The scope fields turn a kid from a doorbell into an authorization: without them
// every account admitted by any credential is identical, and there is nothing to
// constrain what it goes on to ask for. All of them are optional and a key with
// none behaves exactly as it did before.
type ACMEExternalAccountBindingKey struct {
	KeyID       string `json:"key_id,omitempty"`
	HMACKey     []byte `json:"hmac_key,omitempty"`
	HMACKeyFile string `json:"hmac_key_file,omitempty"`
	// AllowedIdentifiers scopes which DNS names orders under this credential may
	// request. Each entry is an exact name ("api.example.com") or a wildcard
	// suffix ("*.example.com", which covers the apex and anything beneath it).
	// Empty means unscoped.
	AllowedIdentifiers []string `json:"allowed_identifiers,omitempty"`
	// MaxOrders caps how many orders may be created under this credential over
	// the process's lifetime. Zero means uncapped.
	MaxOrders int `json:"max_orders,omitempty"`
	// NotAfter closes the credential at an RFC 3339 instant. Empty means no
	// window. Certificates already issued under it are unaffected.
	NotAfter string `json:"not_after,omitempty"`
	// Disabled refuses new accounts and new orders under this credential while
	// leaving issued certificates alone. It is the configuration floor: the
	// served disable verb can switch a credential off at runtime but cannot
	// switch a config-disabled one back on.
	Disabled bool `json:"disabled,omitempty"`
	// Profile names the tenant certificate profile every order under this
	// credential is issued with (A55). Empty keeps the tenant's default
	// profile. The profile must exist and be active when an order arrives.
	Profile string `json:"profile,omitempty"`
}

// NotAfterTime parses the credential's validity window ("" = no window).
func (k ACMEExternalAccountBindingKey) NotAfterTime() (time.Time, error) {
	if strings.TrimSpace(k.NotAfter) == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, strings.TrimSpace(k.NotAfter))
}

// SPIFFEProtocol configures the served SPIFFE Workload API gRPC server (INTEROP-004).
// It binds a Unix domain socket a go-spiffe / spiffe-helper / Envoy SDS client dials
// to FetchX509SVID. TrustDomain is the SPIFFE trust domain; Entries register which
// SPIFFE IDs a caller's selectors authorize.
type SPIFFEProtocol struct {
	Enabled     bool   `json:"enabled,omitempty"`
	TenantID    string `json:"tenant_id,omitempty"`
	SocketPath  string `json:"socket_path,omitempty"`  // UDS path; empty uses /run/trstctl-spiffe/workload.sock
	TrustDomain string `json:"trust_domain,omitempty"` // e.g. "example.org"; empty disables (no default trust domain)
	// HybridSVIDs sends an additional post-quantum key pair on the Workload API.
	// Stock go-spiffe cannot parse that private key, so operators must opt in only
	// for clients that understand both entries. PQC remains available in core.
	HybridSVIDs bool `json:"hybrid_svids,omitempty"`
	// ServeLocalWorkloads (A85) keeps the control plane's own socket issuing SVIDs
	// to workloads on the control-plane machine. The default is off: the socket
	// still serves trust bundles and JWT validation, but FetchX509SVID and
	// FetchJWTSVID refuse and name the host agent's --workload-api-socket, which
	// is where workload identity is delivered. The retention release is over;
	// this switch is the last, explicit, audited escape hatch.
	ServeLocalWorkloads bool `json:"serve_local_workloads,omitempty"`
	// X509SVIDTTL is how long a Workload API X.509 identity lasts, from 5m to
	// 24h. The default is 1h. A shorter time ends a leaked identity sooner.
	X509SVIDTTL string `json:"x509_svid_ttl,omitempty"`
	// OIDCIssuerURL (N5) is the public https base URL at which this control
	// plane publishes an OpenID issuer per tenant, <base>/oidc/<tenant-id>, so
	// a cloud (AWS AssumeRoleWithWebIdentity, Google STS, Azure federated
	// credentials) can trust the tokens POST /oauth2/token exchanges: they then
	// carry that issuer as iss. Empty publishes no issuer.
	OIDCIssuerURL string `json:"oidc_issuer_url,omitempty"`
	// JWTKeyAlgorithm (OD-6) is the algorithm of the JWT-SVID and exchanged
	// token signing keys the signer creates: ES256 (ECDSA P-256, the default)
	// or RS256 (RSA-2048), for a relying party that accepts only RS256. It
	// applies to keys created from then on: the first key, and each key a
	// rotation creates; a key already in the signer keeps its algorithm.
	JWTKeyAlgorithm string `json:"jwt_key_algorithm,omitempty"`
	// OpaqueTokenAudiences (M4-L3) are audiences whose resource servers take
	// opaque access tokens: an exchange asking for an access token for them
	// gets a reference only trstctl can open, which the resource server
	// introspects (RFC 7662). Needs oidc_issuer_url.
	OpaqueTokenAudiences []string `json:"opaque_token_audiences,omitempty"`
	// ExchangeTenants (M4-L5) are more tenants whose workloads exchange
	// platform tokens at POST /oauth2/token, each in its own trust domain and
	// with its own JWT signing key in the signer, so one tenant's tokens never
	// verify against another's key set. With oidc_issuer_url each gets its
	// published issuer. They get the token exchange only, not the Workload
	// API socket, which serves tenant_id.
	ExchangeTenants []SPIFFEExchangeTenant `json:"exchange_tenants,omitempty"`
	// ExchangeAllTenants (N5-L2) has the token exchange serve every live
	// tenant, not only tenant_id and exchange_tenants: a tenant's first
	// exchange, or its issuer's first read, creates its own JWT key in the
	// signer, and its trust domain is <its ID without dashes>.<
	// tenant_trust_domain_suffix>. With oidc_issuer_url every tenant then has
	// a published issuer.
	ExchangeAllTenants bool `json:"exchange_all_tenants,omitempty"`
	// TenantTrustDomainSuffix is the parent of each tenant's own trust domain
	// under ExchangeAllTenants (N5-L2).
	TenantTrustDomainSuffix string `json:"tenant_trust_domain_suffix,omitempty"`
	// ExchangeRequestsPerMinute (M4-L6) is how many requests one client
	// address may make to the unauthenticated POST /oauth2/token a minute
	// (a token bucket holding that many); more answer 429 with a Retry-After
	// before the subject token is read. Zero means
	// DefaultExchangeRequestsPerMinute; at most 60000.
	ExchangeRequestsPerMinute int `json:"exchange_requests_per_minute,omitempty"`
	// Entries (B8-D1) register the workloads host agents deliver: each binds a
	// SPIFFE ID to the selectors the agent must observe of the calling process
	// and to the enrolled agent, by name, whose host Workload API
	// (--workload-api-socket) may deliver it. The control plane scopes the
	// entry to that agent's own certificate identity, so no other agent can
	// obtain it. They are read at start; changing one takes a restart.
	Entries []SPIFFEEntry `json:"entries,omitempty"`
}

// SPIFFEExchangeTenant is one more tenant the token exchange serves (M4-L5).
type SPIFFEExchangeTenant struct {
	TenantID    string `json:"tenant_id"`
	TrustDomain string `json:"trust_domain"`
}

// SPIFFEEntry is one workload a named host agent may deliver (B8-D1).
type SPIFFEEntry struct {
	// SPIFFEID is the workload's identity, inside protocols.spiffe.trust_domain.
	SPIFFEID string `json:"spiffe_id"`
	// Selectors are what the agent must observe, every one of them:
	// unix:uid:<n>, unix:gid:<n> or unix:path:<executable>. A bare "unix"
	// would match every process on the host, so each names a value.
	Selectors []string `json:"selectors"`
	// Agent is the name the host agent enrolled with.
	Agent string `json:"agent"`
	// X509TTL is how long this workload's X.509 identity lasts, from 5m to 24h.
	// Empty takes protocols.spiffe.x509_svid_ttl.
	X509TTL string `json:"x509_svid_ttl,omitempty"`
}

// The range of a Workload API X.509 identity's lifetime, and its default.
const (
	MinSPIFFEX509TTL     = 5 * time.Minute
	MaxSPIFFEX509TTL     = 24 * time.Hour
	DefaultSPIFFEX509TTL = time.Hour
)

// ParseSPIFFEX509TTL reads an X.509 identity lifetime. Empty gives fallback.
func ParseSPIFFEX509TTL(value string, fallback time.Duration) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	ttl, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || ttl < MinSPIFFEX509TTL || ttl > MaxSPIFFEX509TTL {
		return 0, fmt.Errorf("%q must be a duration from 5m to 24h, such as 15m or 1h", value)
	}
	return ttl, nil
}

// spiffeEntryAgentName is an enrolled agent's name as it appears in its
// certificate: letters, digits, dot, dash and underscore.
var spiffeEntryAgentName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// validateSPIFFEEntries checks protocols.spiffe.entries (B8-D1).
func validateSPIFFEEntries(p SPIFFEProtocol) []error {
	var errs []error
	if _, err := ParseSPIFFEX509TTL(p.X509SVIDTTL, DefaultSPIFFEX509TTL); err != nil {
		errs = append(errs, fmt.Errorf("protocols.spiffe.x509_svid_ttl: %w", err))
	}
	if len(p.Entries) == 0 {
		return errs
	}
	if !p.Enabled {
		return append(errs, errors.New("protocols.spiffe.entries needs protocols.spiffe.enabled: the entries are served by its trust domain"))
	}
	seen := map[string]bool{}
	for i, e := range p.Entries {
		where := fmt.Sprintf("protocols.spiffe.entries[%d]", i)
		id, err := crypto.ParseSPIFFEID(e.SPIFFEID)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s.spiffe_id: %v", where, err))
		case !strings.EqualFold(id.Host, strings.TrimSpace(p.TrustDomain)):
			errs = append(errs, fmt.Errorf("%s.spiffe_id %q is outside protocols.spiffe.trust_domain %q", where, e.SPIFFEID, p.TrustDomain))
		case crypto.IsReservedWorkloadSPIFFEID(e.SPIFFEID):
			errs = append(errs, fmt.Errorf("%s.spiffe_id %q is in trstctl's reserved namespace", where, e.SPIFFEID))
		}
		if len(e.Selectors) == 0 {
			errs = append(errs, fmt.Errorf("%s.selectors: an entry needs at least one selector", where))
		}
		for _, selector := range e.Selectors {
			kind, value, ok := strings.Cut(selector, ":")
			if !ok || kind == "" || value == "" || strings.TrimSpace(selector) != selector || strings.ContainsAny(selector, " \t\r\n") {
				errs = append(errs, fmt.Errorf("%s.selectors: %q must name a type and a value, such as unix:uid:1000", where, selector))
			}
		}
		// The executable path is read at attestation time, and every process of
		// one user can reach the socket and run that executable, so a path with
		// no user selector names no single workload (C0275).
		var hasPath, hasUID bool
		for _, selector := range e.Selectors {
			hasPath = hasPath || strings.HasPrefix(selector, "unix:path:")
			hasUID = hasUID || strings.HasPrefix(selector, "unix:uid:")
		}
		if hasPath && !hasUID {
			errs = append(errs, fmt.Errorf("%s.selectors: unix:path must be paired with unix:uid; a path alone does not separate the processes of one user", where))
		}
		if !spiffeEntryAgentName.MatchString(e.Agent) {
			errs = append(errs, fmt.Errorf("%s.agent %q must be the name a host agent enrolled with", where, e.Agent))
		}
		if _, err := ParseSPIFFEX509TTL(e.X509TTL, DefaultSPIFFEX509TTL); err != nil {
			errs = append(errs, fmt.Errorf("%s.x509_svid_ttl: %w", where, err))
		}
		key := e.SPIFFEID + "\x00" + e.Agent
		if seen[key] {
			errs = append(errs, fmt.Errorf("%s repeats spiffe_id %q for agent %q", where, e.SPIFFEID, e.Agent))
		}
		seen[key] = true
	}
	return errs
}

// ValidateOIDCIssuerURL checks an N5 issuer base: an absolute https URL with a
// host and no user information, query, fragment or trailing slash.
func ValidateOIDCIssuerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		strings.HasSuffix(raw, "/") || strings.Contains(u.Path, "//") {
		return fmt.Errorf("protocols.spiffe.oidc_issuer_url %q must be an https base URL with a host and no user, query, fragment or trailing slash", raw)
	}
	return nil
}

// ValidateTenantBindings reports AN-1 configuration errors for enabled served
// protocols. defaultTenant is only for an explicit server composition fallback
// (tests/embeds/single-tenant wrappers); the config file path passes "" so every
// enabled protocol must name protocols.<name>.tenant_id directly.
func (p Protocols) ValidateTenantBindings(defaultTenant string) []error {
	var errs []error
	hasTenant := func(tenant string) bool {
		return strings.TrimSpace(tenant) != "" || strings.TrimSpace(defaultTenant) != ""
	}
	requireTenant := func(name string, enabled bool, tenant string) {
		if enabled && !hasTenant(tenant) {
			errs = append(errs, fmt.Errorf("protocols.%s.tenant_id is required when protocols.%s.enabled is true (AN-1: served enrollment must bind to a tenant)", name, name))
		}
	}
	requireTenant("acme", p.ACME.Enabled, p.ACME.TenantID)
	requireTenant("est", p.EST.Enabled, p.EST.TenantID)
	requireTenant("scep", p.SCEP.Enabled, p.SCEP.TenantID)
	requireTenant("cmp", p.CMP.Enabled, p.CMP.TenantID)
	requireTenant("tsa", p.TSA.Enabled, p.TSA.TenantID)
	requireTenant("kmip", p.KMIP.Enabled && !p.KMIP.ClientRegistrations, p.KMIP.TenantID)
	requireTenant("ssh", p.SSH.Enabled, p.SSH.TenantID)
	if (p.SCEP.Enabled || p.CMP.Enabled) && strings.TrimSpace(p.RAKeyFile) == "" {
		errs = append(errs, errors.New("protocols.ra_key_file is required when SCEP or CMP is enabled so the RA transport identity survives restart/replicas"))
	}
	if p.TSA.Enabled && strings.TrimSpace(p.TSACertFile) == "" {
		errs = append(errs, errors.New("protocols.tsa_cert_file is required when TSA is enabled so the timestamping certificate stays stable across restart/replicas"))
	}
	if p.KMIP.Enabled {
		if strings.TrimSpace(p.KMIP.CertFile) == "" {
			errs = append(errs, errors.New("protocols.kmip.cert_file is required when protocols.kmip.enabled is true"))
		}
		if strings.TrimSpace(p.KMIP.KeyFile) == "" {
			errs = append(errs, errors.New("protocols.kmip.key_file is required when protocols.kmip.enabled is true"))
		}
		switch {
		case !p.KMIP.ClientRegistrations && strings.TrimSpace(p.KMIP.ClientCAFile) == "":
			errs = append(errs, errors.New("protocols.kmip.client_ca_file is required when protocols.kmip.enabled is true"))
		case p.KMIP.ClientRegistrations && strings.TrimSpace(p.KMIP.ClientCAFile) != "" && !hasTenant(p.KMIP.TenantID):
			errs = append(errs, errors.New("protocols.kmip.client_ca_file serves CA-issued clients for protocols.kmip.tenant_id; set the tenant or drop the CA when protocols.kmip.client_registrations serves every client"))
		}
	}
	if p.SPIFFE.Enabled {
		requireTenant("spiffe", true, p.SPIFFE.TenantID)
		if strings.TrimSpace(p.SPIFFE.TrustDomain) == "" {
			errs = append(errs, errors.New("protocols.spiffe.trust_domain is required when protocols.spiffe.enabled is true"))
		}
	}
	if p.SPIFFE.OIDCIssuerURL != "" {
		if err := ValidateOIDCIssuerURL(p.SPIFFE.OIDCIssuerURL); err != nil {
			errs = append(errs, err)
		}
	}
	switch p.SPIFFE.JWTKeyAlgorithm {
	case "", "ES256", "RS256":
	default:
		errs = append(errs, fmt.Errorf("protocols.spiffe.jwt_key_algorithm %q must be ES256 or RS256", p.SPIFFE.JWTKeyAlgorithm))
	}
	errs = append(errs, validateOpaqueTokenAudiences(p.SPIFFE)...)
	errs = append(errs, validateExchangeTenants(p.SPIFFE)...)
	errs = append(errs, validateExchangeAllTenants(p.SPIFFE)...)
	if n := p.SPIFFE.ExchangeRequestsPerMinute; n < 0 || n > 60000 {
		errs = append(errs, fmt.Errorf("protocols.spiffe.exchange_requests_per_minute must be between 0 (the default, %d) and 60000", DefaultExchangeRequestsPerMinute))
	}
	errs = append(errs, validateSPIFFEEntries(p.SPIFFE)...)
	return errs
}

// Server holds the control-plane listen settings.
type Server struct {
	Addr string `json:"addr"`
	TLS  TLS    `json:"tls"`
	// TenantPrivateEgressCIDRs caps tenant-authored private destinations.
	// Empty denies those destinations even with egress:private permission.
	TenantPrivateEgressCIDRs []string `json:"tenant_private_egress_cidrs,omitempty"`
	// ManagedOfferingProviderTenantID is the sole tenant allowed to register
	// hosted tenants through the core Provider-licensed route. Empty disables it.
	ManagedOfferingProviderTenantID string `json:"managed_offering_provider_tenant_id,omitempty"`
	// MetricsTokenFile is an operator-owned file containing a 256-bit scrape
	// token as 64 lowercase hex characters. Empty disables /metrics.
	MetricsTokenFile string `json:"metrics_token_file,omitempty"`
	// CORSAllowedOrigins is the explicit allow-list of browser Origins permitted to
	// make cross-origin requests to the API (SEC-003). Empty (the default) means
	// same-origin only: the served console and the API share an origin, so no
	// Access-Control-Allow-Origin is emitted and a cross-origin XHR is blocked by
	// the browser. List exact origins (scheme+host+port, e.g.
	// "https://console.example.com") to allow a separately-hosted UI; "*" is
	// deliberately NOT honored for a credentialed API.
	CORSAllowedOrigins []string `json:"cors_allowed_origins,omitempty"`
	// TrustedProxies are the networks of the load balancers or reverse
	// proxies in front of the control plane (M1-L1). From a peer inside one,
	// X-Forwarded-For names the client, read from its right end; from any
	// other peer it is ignored. Empty (the default) trusts no proxy: each
	// request's client is its connection's peer. A prefix matching every
	// address is refused.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// PublicOrigin is the one origin (scheme://host[:port], no path) browsers use
	// to reach the control plane. When set, the first-administrator claim and the
	// local sign-in accept only requests whose Origin and Host are exactly it, and
	// the setup link names it. With plain HTTP and none set, those two routes
	// accept only a loopback Host, which defeats DNS rebinding.
	PublicOrigin string `json:"public_origin,omitempty"`
	// PublishedPort is the port under which people reach the control plane when it
	// is not the one of Addr, as with a container that publishes another port. Only
	// the setup link uses it; unlike PublicOrigin it restricts nothing.
	PublishedPort string `json:"published_port,omitempty"`
}

// TLS configures the control plane's transport encryption (B4). Mode is one of
// internal (self-signed, the default), file (operator-provided cert+key), or
// disabled (plaintext, dev-only).
type TLS struct {
	Mode     string `json:"mode"`
	CertFile string `json:"cert_file"` // required when mode is file
	KeyFile  string `json:"key_file"`  // required when mode is file
	// InternalStateFile is the mode-0600 combined certificate/private-key state
	// used only by internal mode. Keeping one identity in the deployment data
	// directory lets explicitly pinned evaluation clients survive a process or
	// container restart. File mode never reads it.
	InternalStateFile string `json:"internal_state_file,omitempty"`
	// InternalTrustFile is a certificate-only PEM published by internal mode for
	// clients that need to verify the self-signed server. It must never alias the
	// combined private state file. Mount or distribute this file, never the state.
	InternalTrustFile string `json:"internal_trust_file,omitempty"`
	// InternalNames are further DNS names and IP addresses for internal mode's
	// certificate, beside localhost, trstctl and the host name: the names of a
	// Kubernetes Service, for example. A certificate that lacks one is made again
	// at the next start.
	InternalNames     []string `json:"internal_names,omitempty"`
	AllowPlaintextDev bool     `json:"allow_plaintext_dev,omitempty"`
	// MinVersion is the lowest TLS version the served listener negotiates:
	// "1.3" (the default; the credential control plane never negotiates a
	// legacy version) or "1.2", an explicit opt-in for device-enrollment fleets
	// whose stock EST/SCEP/CMP clients cap at TLS 1.2 (cisco libest does). At
	// 1.2 only AEAD cipher suites are offered. Design-partner finding DP2-036.
	MinVersion string `json:"min_version,omitempty"`
}

// validInternalServerName accepts a plain host name, with or without dots.
func validInternalServerName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") ||
			strings.Trim(strings.ToLower(label), "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// AllowsTLS12 reports whether the operator lowered the served floor to TLS 1.2.
// The crypto constants stay behind internal/crypto (AN-3); configuration only
// carries the decision. Validate rejects anything but "", "1.3" and "1.2".
func (t TLS) AllowsTLS12() bool {
	return strings.TrimSpace(t.MinVersion) == "1.2"
}

// Postgres selects the bundled single-node datastore or an external cluster.
type Postgres struct {
	Mode string `json:"mode"` // bundled | external
	DSN  string `json:"dsn"`  // required when external
	// AllowPlaintext lets an external DSN reach a non-loopback server over a
	// connection a network attacker can downgrade to plaintext (sslmode disable,
	// allow, prefer, or no sslmode). Evaluation only (C0396).
	AllowPlaintext bool   `json:"allow_plaintext,omitempty"`
	DataDir        string `json:"data_dir"` // used when bundled (the embedded data lives here)
	Port           int    `json:"port"`     // loopback port for the bundled datastore (default 5432)
	// Key-domain rewrap requires a distinct old login disabled by the owner,
	// a new login used by this process, and a maintenance attestation. These
	// names are identifiers, never credentials.
	RewrapOldLoginRole           string `json:"rewrap_old_login_role,omitempty"`
	RewrapNewLoginRole           string `json:"rewrap_new_login_role,omitempty"`
	RewrapMaintenanceAttestation string `json:"rewrap_maintenance_attestation,omitempty"`
	// StatementTimeout bounds every statement server-side; DR rebuild/restore
	// transactions widen it explicitly (OPS-TIMEOUTS-001). Default "60s".
	StatementTimeout string `json:"statement_timeout,omitempty"`
	// AcquireTimeout bounds how long a transaction may wait for a pooled
	// connection before failing closed with a structured 503. Default "10s".
	AcquireTimeout string `json:"acquire_timeout,omitempty"`
	// Connection budget per replica (0 = default). The request pool carries
	// client commands; the five small pools carry work that must not compete
	// with them: readiness probes, the durable projection tail, the idempotency
	// bookkeeping statements, projection-lock sessions and restore admission.
	// PostgreSQL's
	// max_connections must allow the sum for every replica (docs/operations.md).
	MaxConns         int `json:"max_conns,omitempty"`         // request pool, default 16
	ProbeConns       int `json:"probe_conns,omitempty"`       // default 2
	ReservedConns    int `json:"reserved_conns,omitempty"`    // default 2
	BookkeepingConns int `json:"bookkeeping_conns,omitempty"` // default 4
	LockConns        int `json:"lock_conns,omitempty"`        // default 8
	RestoreConns     int `json:"restore_conns,omitempty"`     // default 8
}

// ConnectionBudget is the per-replica PostgreSQL connection budget: the sum of
// the request pool and five dedicated pools, with zero fields defaulted.
func (p Postgres) ConnectionBudget() (request, probe, reserved, bookkeeping, lock, restore, total int) {
	pick := func(v, def int) int {
		if v > 0 {
			return v
		}
		return def
	}
	request, probe, reserved = pick(p.MaxConns, 16), pick(p.ProbeConns, 2), pick(p.ReservedConns, 2)
	bookkeeping, lock = pick(p.BookkeepingConns, 4), pick(p.LockConns, 8)
	restore = pick(p.RestoreConns, 8)
	return request, probe, reserved, bookkeeping, lock, restore, request + probe + reserved + bookkeeping + lock + restore
}

// StatementTimeoutDuration parses the statement deadline ("" = default 60s).
func (p Postgres) StatementTimeoutDuration() (time.Duration, error) {
	if p.StatementTimeout == "" {
		return 60 * time.Second, nil
	}
	return time.ParseDuration(p.StatementTimeout)
}

// AcquireTimeoutDuration parses the pool-acquire deadline ("" = default 10s).
func (p Postgres) AcquireTimeoutDuration() (time.Duration, error) {
	if p.AcquireTimeout == "" {
		return 10 * time.Second, nil
	}
	return time.ParseDuration(p.AcquireTimeout)
}

// NATS selects the embedded file-backed JetStream or an external cluster, and
// carries the source-of-truth event stream's durability and replication knobs
// (RESIL-001 / SPINE-004).
type NATS struct {
	Mode     string `json:"mode"`      // embedded | external
	URL      string `json:"url"`       // required when external
	StoreDir string `json:"store_dir"` // used when embedded
	// External links require authenticated TLS. Credentials and NKey seeds are
	// read from files mounted as secrets; URL userinfo is always refused.
	TLSCAFile         string `json:"tls_ca_file,omitempty"`
	TLSCertFile       string `json:"tls_cert_file,omitempty"`
	TLSKeyFile        string `json:"tls_key_file,omitempty"`
	CredentialsFile   string `json:"credentials_file,omitempty"`
	NKeySeedFile      string `json:"nkey_seed_file,omitempty"`
	EventAuthKeyFile  string `json:"event_auth_key_file,omitempty"`
	AllowPlaintextDev bool   `json:"allow_plaintext_dev,omitempty"`

	// Replicas is the JetStream replication factor for the event stream — the
	// source of truth (AN-2). In external (clustered) mode the default is 3, so a
	// single NATS node loss neither loses an acked event nor takes the log offline
	// (SPINE-004). It must not exceed the cluster size. In embedded single-node mode
	// it is forced to 1 (there is only one server), so this knob is a production-
	// cluster concern. Zero means "use the mode's default".
	Replicas int `json:"replicas"`

	// AllowSingleReplica explicitly permits external JetStream with one replica
	// (RESIL-004). This is an evaluation/dev escape hatch only: production external
	// mode defaults to three replicas and fails closed if the server cannot honor the
	// requested durability. A single-replica external stream gives no HA/RPO
	// protection beyond the one NATS node; require this flag so a production cluster
	// cannot silently degrade to eval durability.
	AllowSingleReplica bool `json:"allow_single_replica,omitempty"`

	// SyncInterval bounds how often the embedded, file-backed JetStream flushes the
	// stream to stable storage (fsync), i.e. the single-node durability/RPO window
	// (RESIL-001). nats-server defaults this to ~2 minutes, so out of the box a
	// Publish ACK is a page-cache write and a power loss within the window can lose
	// up to ~2 minutes of acked events from the source-of-truth log. trstctl
	// tightens it to a short default (see DefaultEmbeddedSyncInterval); an operator
	// may shorten it further, or set SyncAlways for fsync-on-every-append. It only
	// affects embedded mode (an external cluster manages its own durability). A Go
	// duration string, e.g. "1s"; empty uses the trstctl default.
	SyncInterval string `json:"sync_interval"`

	// SyncAlways makes the embedded JetStream fsync the stream on every append
	// (O_SYNC) rather than on the interval, giving a near-zero single-node RPO at a
	// throughput cost (RESIL-001). It only affects embedded mode. Off by default;
	// the bounded SyncInterval already caps the loss window without the per-write
	// fsync penalty.
	SyncAlways bool `json:"sync_always"`
}

// SyncIntervalDuration parses the embedded JetStream fsync cadence (RESIL-001). An
// empty value means the trstctl embedded default (DefaultEmbeddedSyncInterval)
// and returns a zero duration with no error so the caller can apply the default.
func (n NATS) SyncIntervalDuration() (time.Duration, error) {
	if n.SyncInterval == "" {
		return 0, nil
	}
	return time.ParseDuration(n.SyncInterval)
}

// Log configures structured logging.
type Log struct {
	Level  string `json:"level"`  // debug | info | warn | error
	Format string `json:"format"` // json | text
}

// Lifecycle configures certificate-lifecycle automation (F6): how far ahead of
// expiry to renew, and how far ahead to raise an expiration alert. Thresholds
// are Go durations (for example "720h" for 30 days). ARI-driven renewal timing
// (S4.17) will later refine RenewBefore when the upstream CA supplies a window.
type Lifecycle struct {
	RenewBefore string `json:"renew_before"`
	AlertBefore string `json:"alert_before"`
	// OwnershipAttestationCadence is how long one authenticated owner
	// attestation authorizes steady-state deployment before re-confirmation is
	// required. Empty selects 90 days.
	OwnershipAttestationCadence string `json:"ownership_attestation_cadence,omitempty"`
	// OwnershipLapse says what happens to certificates in service when nobody
	// confirmed their owner record in time: "renew" goes on and asks again, "stop"
	// renews nothing more for that owner. A first deployment always waits for the
	// confirmation. Empty is "renew", or "stop" under ca.governance_mode=regulated.
	OwnershipLapse string `json:"ownership_lapse,omitempty"`
	// NotBeforeSkew backdates every issued certificate's NotBefore so fresh
	// certs are immediately valid at verifiers with modest clock skew
	// (OPS-CLOCKSKEW-001). Default "5m" per common CA practice; bounds 30s..1h.
	NotBeforeSkew string `json:"not_before_skew,omitempty"`
	// LeafValidity is the reference leaf lifetime the CA calendar measures a
	// parent authority's remaining horizon against, so the scheduler can warn
	// that a parent is truncating the leaves issued under it before anyone
	// notices their certificates quietly getting shorter. Default "2160h"
	// (90 days). It is a yardstick for CA-horizon alerting, never a cap on what
	// any profile issues.
	LeafValidity string `json:"leaf_validity,omitempty"`

	// MaintenanceWindows restrict when the scheduler may renew (epic D6).
	//
	// A renewal deploys to a listener and reloads a service, and there are hours
	// in every organization's week when nobody wants that unattended — a change
	// freeze, a month-end close, a trading window. Before this the only control
	// was to switch renewal off, which trades an outage risk for an expiry risk.
	//
	// Each entry is "[Days ]HH:MM-HH:MM[ Timezone]", for example
	// "Mon,Tue,Wed,Thu,Fri 22:00-06:00 Europe/London" or "Sat,Sun 00:00-23:59".
	// A window whose end precedes its start wraps midnight, which is the shape
	// most operators actually want.
	//
	// EMPTY MEANS UNRESTRICTED, never "never". An operator who has configured no
	// windows has not asked for a freeze, and defaulting to closed would turn
	// an upgrade into a fleet-wide expiry event.
	// Parsed by the server rather than here: config stays free of dependencies
	// on the packages that consume it, and a window is only meaningful next to
	// a scheduler.
	MaintenanceWindows []string `json:"maintenance_windows,omitempty"`
}

// NotBeforeSkewDuration parses the issuance backdate window ("" = default 5m).
func (l Lifecycle) NotBeforeSkewDuration() (time.Duration, error) {
	if l.NotBeforeSkew == "" {
		return 5 * time.Minute, nil
	}
	return time.ParseDuration(l.NotBeforeSkew)
}

// RenewBeforeDuration parses the renewal threshold.
func (l Lifecycle) RenewBeforeDuration() (time.Duration, error) {
	return time.ParseDuration(l.RenewBefore)
}

// AlertBeforeDuration parses the alert threshold.
func (l Lifecycle) AlertBeforeDuration() (time.Duration, error) {
	return time.ParseDuration(l.AlertBefore)
}

func (l Lifecycle) OwnershipAttestationCadenceDuration() (time.Duration, error) {
	if l.OwnershipAttestationCadence == "" {
		return 90 * 24 * time.Hour, nil
	}
	return time.ParseDuration(l.OwnershipAttestationCadence)
}

// What lifecycle.ownership_lapse can say.
const (
	OwnershipLapseRenew = "renew"
	OwnershipLapseStop  = "stop"
)

// OwnershipLapseStopsRenewal reports whether a lapsed owner confirmation ends the renewals of
// the certificates in service.
func (c Config) OwnershipLapseStopsRenewal() bool {
	if c.Lifecycle.OwnershipLapse == "" {
		return c.CA.GovernanceModeValue() == GovernanceRegulated
	}
	return c.Lifecycle.OwnershipLapse == OwnershipLapseStop
}

// LeafValidityDuration parses the CA-calendar reference leaf validity
// ("" = default 90 days).
func (l Lifecycle) LeafValidityDuration() (time.Duration, error) {
	if l.LeafValidity == "" {
		return 90 * 24 * time.Hour, nil
	}
	return time.ParseDuration(l.LeafValidity)
}

// Notifications configures operator-managed notification sinks. The REST/console
// channel-authoring surface remains separate; these settings wire the normal binary
// to concrete outbox consumers at startup.
type Notifications struct {
	Slack     NotificationWebhook   `json:"slack,omitempty"`
	Teams     NotificationWebhook   `json:"teams,omitempty"`
	Email     NotificationEmail     `json:"email,omitempty"`
	SMS       NotificationSMS       `json:"sms,omitempty"`
	SIEM      NotificationSIEM      `json:"siem,omitempty"`
	PagerDuty NotificationPagerDuty `json:"pagerduty,omitempty"`
	OpsGenie  NotificationOpsGenie  `json:"opsgenie,omitempty"`

	// TenantPrivateEgress is the operator's grant of private networks to one
	// tenant's own notification channels (A223). Tenants never set it.
	TenantPrivateEgress []TenantPrivateEgress `json:"tenant_private_egress,omitempty"`
}

// NotificationWebhook configures one incoming-webhook-style channel. The
// private-egress fields (A99) are the operator's bounded exception to the SSRF
// guard: exact private CIDRs the webhook may resolve into, and loopback-only
// insecure HTTP for a development emulator. They mirror the incident channels.
type NotificationWebhook struct {
	Enabled           bool     `json:"enabled,omitempty"`
	WebhookURL        string   `json:"webhook_url,omitempty"`
	AllowPrivateCIDRs []string `json:"allow_private_cidrs,omitempty"`
	AllowInsecureHTTP bool     `json:"allow_insecure_http,omitempty"`
}

// NotificationEmail configures the SMTP email channel.
type NotificationEmail struct {
	Enabled      bool     `json:"enabled,omitempty"`
	SMTPAddr     string   `json:"smtp_addr,omitempty"`
	From         string   `json:"from,omitempty"`
	To           []string `json:"to,omitempty"`
	Username     string   `json:"username,omitempty"`
	Password     []byte   `json:"password,omitempty"`
	PasswordFile string   `json:"password_file,omitempty"`
	// NamedRecipients lets the channel address one person (A258-L2): a
	// notice addressed to an approver by name goes to that approver's own
	// address, from the tenant's member record, instead of To.
	NamedRecipients bool `json:"named_recipients,omitempty"`
	// CertificateOwnerNotices opts into personal expiry email in addition
	// to the ordinary route. NamedRecipients alone only enables approvers.
	CertificateOwnerNotices   bool   `json:"certificate_owner_notices,omitempty"`
	CertificateResponseWindow string `json:"certificate_response_window,omitempty"`
	// RequireTLS refuses a relay that does not offer STARTTLS, unless it is on
	// the loopback interface, so the password and mail never cross the network
	// in the clear (N0209).
	RequireTLS bool `json:"require_tls,omitempty"`
	// NamedRecipientDomains limits the addresses a named notice may go to
	// (N0256). When set, an approver whose address is outside these mail
	// domains is not mailed, so a tenant's member records cannot aim the
	// relay at arbitrary addresses. Empty keeps every address allowed.
	NamedRecipientDomains []string `json:"named_recipient_domains,omitempty"`
}

// NotificationSMS configures the SMS gateway channel. See NotificationWebhook
// for the private-egress fields (A99).
type NotificationSMS struct {
	Enabled           bool     `json:"enabled,omitempty"`
	Endpoint          string   `json:"endpoint,omitempty"`
	From              string   `json:"from,omitempty"`
	To                []string `json:"to,omitempty"`
	Token             []byte   `json:"token,omitempty"`
	TokenFile         string   `json:"token_file,omitempty"`
	AllowPrivateCIDRs []string `json:"allow_private_cidrs,omitempty"`
	AllowInsecureHTTP bool     `json:"allow_insecure_http,omitempty"`
}

// NotificationSIEM configures the SIEM collector channel. See
// NotificationWebhook for the private-egress fields (A99).
type NotificationSIEM struct {
	Enabled           bool     `json:"enabled,omitempty"`
	Endpoint          string   `json:"endpoint,omitempty"`
	Token             []byte   `json:"token,omitempty"`
	TokenFile         string   `json:"token_file,omitempty"`
	Source            string   `json:"source,omitempty"`
	AllowPrivateCIDRs []string `json:"allow_private_cidrs,omitempty"`
	AllowInsecureHTTP bool     `json:"allow_insecure_http,omitempty"`
}

// Trust configures the runtime certificate distrust list every outbound TLS
// client checks (eMudhra response, Part 2). The shipped list in
// internal/crypto/trust/distrust.json always applies; DistrustFile names a
// file in the same shape whose entries are ADDED for deployments that cannot
// take a release quickly (an air-gapped site). Configuration can never remove
// a shipped entry.
type Trust struct {
	DistrustFile string `json:"distrust_file,omitempty"`
	// WeakKeyBlocklistFiles are operator-supplied lists of known-compromised
	// RSA keys in Debian's openssl-blacklist format (one per key size); the
	// weak-key checks flag any key on them. trstctl ships no such list.
	WeakKeyBlocklistFiles []string `json:"weak_key_blocklist_files,omitempty"`
}

// AirGap configures the no-phone-home outbound HTTP guard. When enabled, public
// destinations are denied unless the operator names an explicit host or CIDR.
type AirGap struct {
	Enabled      bool     `json:"enabled,omitempty"`
	AllowPrivate bool     `json:"allow_private,omitempty"`
	AllowHosts   []string `json:"allow_hosts,omitempty"`
	AllowCIDRs   []string `json:"allow_cidrs,omitempty"`
}

// OutboundEnvCredentialBinding gives one env:NAME credential reference to the one
// tenant (TenantID) whose discovery sources, cloud machine changes, audit feeds or
// response integrations may name it, for the integration kinds listed, and only
// toward the exact origins listed (scheme://host[:port]; default endpoints too).
// Sharing a reference with a second tenant takes a second binding naming it.
type OutboundEnvCredentialBinding struct {
	Ref          string   `json:"ref"`
	TenantID     string   `json:"tenant_id"`
	Integrations []string `json:"integrations"`
	Origins      []string `json:"origins"`
}

// Runtime returns the binding the API and workers enforce.
func (b OutboundEnvCredentialBinding) Runtime() outboundcred.Binding {
	return outboundcred.Binding{Ref: b.Ref, TenantID: b.TenantID,
		Integrations: append([]string(nil), b.Integrations...), Origins: append([]string(nil), b.Origins...)}
}

// ITSM configures outbound ticketing integrations. Requests use only these
// operator-approved bindings; they cannot supply arbitrary token refs or endpoints.
type ITSM struct {
	ApplicationTickets []ApplicationTicketBinding `json:"application_tickets,omitempty"`
	ServiceNow         ServiceNowITSM             `json:"servicenow,omitempty"`
}

// ServiceNowITSM is the ServiceNow Table API integration policy.
type ServiceNowITSM struct {
	Bindings           []ServiceNowBinding            `json:"bindings,omitempty"`
	CertificateExports []CMDBCertificateExportBinding `json:"certificate_exports,omitempty"`
}

// ServiceNowBinding names one approved ServiceNow destination and credential
// reference. Ticket bindings use env:NAME; relay-only CMDB bindings use
// secret://NAME, which only the enrolled relay can redeem per attempt.
type ServiceNowBinding struct {
	// TenantID names the one tenant that may use the binding: no other tenant
	// can aim the control plane's ticket credential at this instance (C0091).
	// It is required; a second tenant gets its own binding.
	TenantID             string   `json:"tenant_id,omitempty"`
	InstanceURL          string   `json:"instance_url,omitempty"`
	TokenRef             string   `json:"token_ref,omitempty"`
	RelayOnly            bool     `json:"relay_only,omitempty"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
}

// Provider configures the Provider/MSP plane (L1). OIDC and SAML prove who an
// operator is; SCIM owns whether that identity is still active. A configured
// identity method is deliberately incomplete without its pinned verifier or
// credential file: startup fails instead of accepting a weaker substitute.
type Provider struct {
	OIDC ProviderOIDC `json:"oidc"`
	SAML ProviderSAML `json:"saml"`
	SCIM ProviderSCIM `json:"scim"`
	// BillingSync names the billing systems customers' signed usage periods
	// are pushed to (MSP-2).
	BillingSync ProviderBillingSync `json:"billing_sync,omitempty"`
}

// ProviderOIDC pins what a provider-operator bearer token must prove. The
// JWKS is pinned OFFLINE (file or inline): this plane must not fetch keys
// from a URL an attacker who minted the token might also control.
type ProviderOIDC struct {
	Issuer   string `json:"issuer,omitempty"`
	Audience string `json:"audience,omitempty"`
	JWKSFile string `json:"jwks_file,omitempty"`
	JWKSJSON string `json:"jwks_json,omitempty"`
	// RoleClaim names the claim carrying role values (default "roles").
	// AdminValues / OperatorValues map its entries onto the provider roles; a
	// token matching neither is refused outright — federation is not
	// enrollment, and the IdP vouching for the whole workforce must not make
	// every employee someone who can suspend customers.
	RoleClaim      string   `json:"role_claim,omitempty"`
	AdminValues    []string `json:"admin_values,omitempty"`
	OperatorValues []string `json:"operator_values,omitempty"`
	// MFAClaim (default "amr") and MFAValues (default mfa/otp/hwk/swk) decide
	// the Operator's MFA flag; the plane separately refuses mutations without
	// it.
	MFAClaim  string   `json:"mfa_claim,omitempty"`
	MFAValues []string `json:"mfa_values,omitempty"`
	// Login turns on the Provider console's OIDC authorization code flow
	// (A222). Its endpoints are configured, never discovered at request time,
	// and ID tokens verify against the pinned keys above with the client id
	// as the audience.
	Login ProviderOIDCLogin `json:"login,omitempty"`
}

// ProviderOIDCLogin configures Provider console sign-in through the IdP. The
// client secret and the session secret are read from files.
type ProviderOIDCLogin struct {
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`
	ClientID              string `json:"client_id,omitempty"`
	ClientSecretFile      string `json:"client_secret_file,omitempty"`
	RedirectURL           string `json:"redirect_url,omitempty"`
	SessionSecretFile     string `json:"session_secret_file,omitempty"`
	SessionTTL            string `json:"session_ttl,omitempty"`
	LoginRedirect         string `json:"login_redirect,omitempty"`
}

// Enabled reports whether any login field is set; validation then requires
// the whole flow.
func (l ProviderOIDCLogin) Enabled() bool {
	for _, value := range []string{l.AuthorizationEndpoint, l.TokenEndpoint, l.ClientID, l.ClientSecretFile,
		l.RedirectURL, l.SessionSecretFile, l.SessionTTL, l.LoginRedirect} {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// SessionTTLDuration is the console session lifetime (default 12h).
func (l ProviderOIDCLogin) SessionTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(l.SessionTTL) == "" {
		return 12 * time.Hour, nil
	}
	return time.ParseDuration(l.SessionTTL)
}

// Configured reports whether the operator pinned an IdP.
func (p ProviderOIDC) Configured() bool {
	return strings.TrimSpace(p.Issuer) != "" || strings.TrimSpace(p.Audience) != "" ||
		strings.TrimSpace(p.JWKSFile) != "" || strings.TrimSpace(p.JWKSJSON) != ""
}

// ProviderSAML configures the separate Provider-plane SAML Service Provider.
// It intentionally does not reuse the customer login session: a provider
// operator can act across customer boundaries and therefore needs its own
// cookie, role mapping, MFA proof, and signing metadata.
type ProviderSAML struct {
	Enabled           bool     `json:"enabled,omitempty"`
	EntityID          string   `json:"entity_id,omitempty"`
	MetadataURL       string   `json:"metadata_url,omitempty"`
	ACSURL            string   `json:"acs_url,omitempty"`
	IDPMetadataFile   string   `json:"idp_metadata_file,omitempty"`
	IDPMetadataXML    string   `json:"idp_metadata_xml,omitempty"`
	ResponseBinding   string   `json:"response_binding,omitempty"`
	SPKeyFile         string   `json:"sp_key_file,omitempty"`
	SessionSecretFile string   `json:"session_secret_file,omitempty"`
	SessionTTL        string   `json:"session_ttl,omitempty"`
	LoginRedirect     string   `json:"login_redirect,omitempty"`
	SubjectAttribute  string   `json:"subject_attribute,omitempty"`
	EmailAttribute    string   `json:"email_attribute,omitempty"`
	RoleAttribute     string   `json:"role_attribute,omitempty"`
	AdminValues       []string `json:"admin_values,omitempty"`
	OperatorValues    []string `json:"operator_values,omitempty"`
	MFAAttribute      string   `json:"mfa_attribute,omitempty"`
	MFAValues         []string `json:"mfa_values,omitempty"`
}

func (p ProviderSAML) SessionTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(p.SessionTTL) == "" {
		return 12 * time.Hour, nil
	}
	return time.ParseDuration(p.SessionTTL)
}

// ProviderSCIM is the provider workforce directory joiner/leaver feed. Token
// bytes are loaded from files and hashed at startup; configuration never embeds
// the live bearer credential in an immutable Go string.
type ProviderSCIM struct {
	Enabled bool                `json:"enabled,omitempty"`
	Tokens  []ProviderSCIMToken `json:"tokens,omitempty"`
}

type ProviderSCIMToken struct {
	Name      string `json:"name,omitempty"`
	TokenFile string `json:"token_file,omitempty"`
}

// AttestedIssuance turns on the attestation-gated workload SVID mint (I3/F30).
//
// It existed as a Deps field with no config key at all, so the two routes it
// gates — POST /api/v1/workloads/attested-issuance and
// POST /api/v1/ssh/attested-user-certs — were registered, documented, and
// permanently 503 on every deployment. There was no operator switch: the zero
// value is what production always got, and the six attestors behind them,
// including the GitHub OIDC attestor a CI pipeline needs, were constructed by
// code no request could reach.
//
// Off by default is correct for a mint that trades a cloud attestation for a
// certificate; unreachable-when-on is not.
type AttestedIssuance struct {
	Enabled bool `json:"enabled"`
	// TrustDomain is the SPIFFE trust domain minted SVIDs belong to. Required
	// when enabled: an SVID with no trust domain names nothing.
	TrustDomain string `json:"trust_domain,omitempty"`
	// DefaultTTL and MaxTTL bound the lifetime. Empty takes the built-in
	// 10-minute default and 1-hour ceiling — attested SVIDs are short-lived
	// because the attestation they rest on is a point-in-time claim.
	DefaultTTL string `json:"default_ttl,omitempty"`
	MaxTTL     string `json:"max_ttl,omitempty"`
}

// EphemeralIssuance turns on the approval-gated F25 workload-certificate
// workflow. Trust decisions remain tenant-owned: enabled workload attester
// trust sources supply public verification material, while this process-level
// block only opts into minting and sets hard lifetime/approval bounds.
type EphemeralIssuance struct {
	Enabled           bool   `json:"enabled"`
	TrustDomain       string `json:"trust_domain,omitempty"`
	DefaultTTL        string `json:"default_ttl,omitempty"`
	MaxTTL            string `json:"max_ttl,omitempty"`
	ApprovalTTL       string `json:"approval_ttl,omitempty"`
	RequiredApprovals int    `json:"required_approvals,omitempty"`
}

// AgentBroker turns on the brokered agent-identity mint (AUD-12).
//
// Same defect as AUD-10: Deps.AgentBroker was never assigned anywhere in
// production, so POST /api/v1/broker/agent-identities returned
// ErrBrokerUnavailable on every deployment with no config key an operator could
// set. Off by default is right for a mint; unreachable when on is not.
type AgentBroker struct {
	Enabled bool `json:"enabled"`
	// TrustDomain is required when enabled — an identity with no trust domain
	// names nothing.
	TrustDomain string `json:"trust_domain,omitempty"`
	DefaultTTL  string `json:"default_ttl,omitempty"`
	MaxTTL      string `json:"max_ttl,omitempty"`
	// PolicyModule is an optional policy gate over brokered identities.
	PolicyModule string `json:"policy_module,omitempty"`
	// RequireRegistration issues identities only for agent IDs that a person
	// registered. Unset means true under ca.governance_mode=regulated and false
	// otherwise, where an ID belongs to the workload that uses it first.
	RequireRegistration *bool `json:"require_registration,omitempty"`
}

// AgentDelegation configures chain-bound agent credential issuance.
type AgentDelegation struct {
	// ReachCeilings bound what a chain-bound credential's authority may reach
	// in the tenant's credential graph, per designated authority class (C0053).
	ReachCeilings AgentReachCeilings `json:"reach_ceilings"`
}

// AgentReachCeilings is the per-class reachability policy. With neither field
// set, every class is bounded only to its own tenant. Once either is set, a
// class with no entry uses Default, and with no Default it is refused.
type AgentReachCeilings struct {
	Default *AgentReachCeiling           `json:"default,omitempty"`
	Classes map[string]AgentReachCeiling `json:"classes,omitempty"`
}

// AgentReachCeiling is one class's bound. A zero field bounds nothing in that
// dimension; the tenant bound always applies.
type AgentReachCeiling struct {
	// MaxCardinality is the largest number of reachable assets allowed.
	MaxCardinality int `json:"max_cardinality,omitempty"`
	// MaxSensitivity is the most sensitive asset class allowed: "public",
	// "internal", "confidential" or "restricted".
	MaxSensitivity string `json:"max_sensitivity,omitempty"`
	// ProhibitedLabels are "key=value" asset labels the authority must not reach.
	ProhibitedLabels []string `json:"prohibited_labels,omitempty"`
}

// Validate reports every malformed ceiling.
func (r AgentReachCeilings) Validate() []error {
	var errs []error
	check := func(label string, c AgentReachCeiling) {
		if c.MaxCardinality < 0 {
			errs = append(errs, fmt.Errorf("%s.max_cardinality must not be negative", label))
		}
		switch c.MaxSensitivity {
		case "", "public", "internal", "confidential", "restricted":
		default:
			errs = append(errs, fmt.Errorf("%s.max_sensitivity must be public, internal, confidential or restricted", label))
		}
		for i, l := range c.ProhibitedLabels {
			key, value, ok := strings.Cut(strings.TrimSpace(l), "=")
			if !ok || strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
				errs = append(errs, fmt.Errorf("%s.prohibited_labels[%d] must be key=value", label, i))
			}
		}
	}
	if r.Default != nil {
		check("agent_delegation.reach_ceilings.default", *r.Default)
	}
	seen := map[string]bool{}
	for class, c := range r.Classes {
		name := strings.ToLower(strings.TrimSpace(class))
		label := fmt.Sprintf("agent_delegation.reach_ceilings.classes[%q]", class)
		if name == "" {
			errs = append(errs, fmt.Errorf("%s: class name is required", label))
		} else if seen[name] {
			errs = append(errs, fmt.Errorf("%s: class is listed twice (names are case-insensitive)", label))
		}
		seen[name] = true
		check(label, c)
	}
	return errs
}

// PAM turns on just-in-time privileged access sessions (AUD-13).
//
// The broker resolves tenant-managed attester trust at request time. PostgreSQL
// targets reference a separately configured tenant dynamic-secret provider,
// whose administrator DSN lives in a protected file:/secret:// reference. This
// config never carries an administrator DSN or a private SSH key.
type PAM struct {
	// AllowEmptyTargets permits an explicit tenant registration bootstrap.
	// It does not grant access or change how a target or request is checked.
	AllowEmptyTargets bool   `json:"allow_empty_targets,omitempty"`
	Enabled           bool   `json:"enabled"`
	DefaultTTL        string `json:"default_ttl,omitempty"`
	MaxTTL            string `json:"max_ttl,omitempty"`
	ExpiryInterval    string `json:"expiry_interval,omitempty"`
	ApprovalTTL       string `json:"approval_ttl,omitempty"`
	RequiredApprovals int    `json:"required_approvals,omitempty"`
	// AutoApprovalAlone (CR-001) lets a matching automatic approval rule
	// approve a privileged access request by itself. Off by default: the
	// rule's approval is one of the request's required approvals (its
	// template's, or required_approvals) and reviewers give the rest.
	AutoApprovalAlone bool `json:"auto_approval_alone,omitempty"`
	// RecordingRetention (A255) is how long a sealed gateway session
	// recording is kept before its objects are deleted, unless a legal hold
	// keeps it; empty keeps recordings.
	RecordingRetention string `json:"recording_retention,omitempty"`
	// GatewayRecording says what happens to a session through an access gateway
	// when nothing keeps recordings: "required" (the default) refuses it,
	// "optional" opens it unrecorded and says so wherever the session is shown.
	GatewayRecording string `json:"gateway_recording,omitempty"`
	// SignInRetention (A274) is how long the sign-ins bypass detection read
	// are kept; empty is 90 days.
	SignInRetention string `json:"signin_retention,omitempty"`
	// UnusedAfter (A276) flags a brokered account with no session or
	// check-out for this long; empty is 90 days.
	UnusedAfter string `json:"unused_after,omitempty"`
	// GatewayLostAfter (A278) is how long a pooled gateway may go without a
	// heartbeat before it is lost: new sessions go to the pool's other
	// gateways and the sessions it owned end. Empty is two minutes (four
	// missed 30-second heartbeats); at least 30 seconds.
	GatewayLostAfter string `json:"gateway_lost_after,omitempty"`
	// RecordingStagingBytes (A278) bounds the sealed bytes one session's
	// recording may have waiting for the object store before uploads are
	// refused as retryable; a tenant may stage sixteen times this. Zero is
	// 16 MiB; at least 1 MiB.
	RecordingStagingBytes int64 `json:"recording_staging_bytes,omitempty"`
	// CertificationInterval (A276) starts a certification campaign of
	// brokered accounts and approver lists this often; empty never.
	// CertificationReviewer is the subject it is assigned to.
	CertificationInterval string `json:"certification_interval,omitempty"`
	CertificationReviewer string `json:"certification_reviewer,omitempty"`
	// HealthCheckInterval (A258) is how often each brokered account's stored
	// credential is signed in with, read-only; empty is an hour. Checks are
	// spread over the interval.
	HealthCheckInterval string `json:"health_check_interval,omitempty"`
	// WebConsoleAllowLoopback admits web console targets (A273) whose route
	// is a loopback address: a lab's stand-in console. Off by default, so an
	// access gateway is never pointed at its own host's services.
	WebConsoleAllowLoopback bool                `json:"web_console_allow_loopback,omitempty"`
	PostgresTargets         []PAMPostgresTarget `json:"postgres_targets,omitempty"`
	SSHTargets              []PAMSSHTarget      `json:"ssh_targets,omitempty"`
	// DatabaseTargets (A256) are provider-backed targets of the other
	// database kinds, reached only through an access gateway: target_type
	// redis, mysql, mongodb or clickhouse. Each names a dynamic-secret
	// provider of its kind, whose per-session login only the gateway ever
	// holds.
	DatabaseTargets []PAMDatabaseTarget `json:"database_targets,omitempty"`
	// KubernetesTargets (A256) are clusters reached only through an access
	// gateway. Each names a Kubernetes dynamic-secret provider: a session's
	// credential is a TokenRequest token for a lease-scoped service account.
	KubernetesTargets []PAMKubernetesTarget `json:"kubernetes_targets,omitempty"`
}

// PAMKubernetesTarget is one gateway-delivered Kubernetes target (A256).
type PAMKubernetesTarget struct {
	AllowPersonalSessions bool     `json:"allow_personal_sessions,omitempty"`
	TenantID              string   `json:"tenant_id"`
	ID                    string   `json:"id"`
	ProviderID            string   `json:"provider_id"`
	AllowedRoles          []string `json:"allowed_roles"`
	GatewayAgentID        string   `json:"gateway_agent_id"`
	GatewayAddress        string   `json:"gateway_address"`
}

// PAMDatabaseTarget is one gateway-delivered database target (A256).
type PAMDatabaseTarget struct {
	AllowPersonalSessions bool     `json:"allow_personal_sessions,omitempty"`
	TenantID              string   `json:"tenant_id"`
	ID                    string   `json:"id"`
	TargetType            string   `json:"target_type"`
	ProviderID            string   `json:"provider_id"`
	AllowedRoles          []string `json:"allowed_roles"`
	GatewayAgentID        string   `json:"gateway_agent_id"`
	GatewayAddress        string   `json:"gateway_address"`
}

// PAMDatabaseTargetTypes are the database kinds a PAM database target may
// name (A256), each served only through an access gateway.
var PAMDatabaseTargetTypes = []string{"aws", "aws-console", "azure", "clickhouse", "gcp", "mongodb", "mysql", "redis", "snowflake"}

type PAMPostgresTarget struct {
	AllowPersonalSessions bool     `json:"allow_personal_sessions,omitempty"`
	TenantID              string   `json:"tenant_id"`
	ID                    string   `json:"id"`
	ProviderID            string   `json:"provider_id"`
	AllowedRoles          []string `json:"allowed_roles"`
	// GatewayAgentID and GatewayAddress (A254) bind the target to the
	// gateway-role agent that serves it and where clients reach it: sessions to
	// it are delivered through that gateway, never as a credential.
	GatewayAgentID string `json:"gateway_agent_id,omitempty"`
	GatewayAddress string `json:"gateway_address,omitempty"`
}

type PAMSSHTarget struct {
	AllowPersonalSessions bool     `json:"allow_personal_sessions,omitempty"`
	TenantID              string   `json:"tenant_id"`
	ID                    string   `json:"id"`
	Host                  string   `json:"host"`
	Port                  int      `json:"port"`
	Principals            []string `json:"principals"`
	// GatewayAgentID and GatewayAddress (A254) bind the target to the
	// gateway-role agent that serves it, as for PostgreSQL targets.
	// HostKeyFingerprints pin the host keys that gateway accepts from the
	// target (SHA256:..., as ssh-keygen -l prints them); a gateway-bound SSH
	// target names at least one.
	GatewayAgentID      string   `json:"gateway_agent_id,omitempty"`
	GatewayAddress      string   `json:"gateway_address,omitempty"`
	HostKeyFingerprints []string `json:"host_key_fingerprints,omitempty"`
}

// ValidSSHHostKeyFingerprint reports whether fp is an SSH host key's SHA-256
// fingerprint as ssh-keygen -l prints it: "SHA256:" and 43 unpadded base64
// characters.
func ValidSSHHostKeyFingerprint(fp string) bool {
	raw, ok := strings.CutPrefix(fp, "SHA256:")
	if !ok {
		return false
	}
	sum, err := base64.RawStdEncoding.DecodeString(raw)
	return err == nil && len(sum) == 32
}

// Reconcile configures cross-authority reconciliation rounds (C4/XREC, AUD-1).
//
// The rounds worker existed, was registered, and appeared in the runtime worker
// roster — and hit a len(Schedules)==0 guard on its first tick, then blocked for
// the life of the process. Zero rounds ever ran, no witness was ever raised, and
// the served agreement report answered "0 open witnesses" forever. An
// operator saw a healthy registered worker and concluded reconciliation was
// running while nothing was ever compared.
//
// There was no config key to populate schedules. This is it.
type Reconcile struct {
	// Schedules is the set of reconciliation rounds to run. EMPTY means nothing
	// compares anything, which the served report already states as
	// collecting=false rather than letting zero witnesses read as agreement.
	Schedules []ReconcileSchedule `json:"schedules,omitempty"`
	// QuarantineOverrideKeys are the operator keys whose signed override may
	// release a reconciliation quarantine through the served route (N0054).
	// Empty means no override is accepted and a quarantine is released only
	// when a later round finds its authorities in agreement.
	QuarantineOverrideKeys []ReconcileOverrideKey `json:"quarantine_override_keys,omitempty"`
}

// ReconcileOverrideKey names one operator key, by the key id an override
// presents, and the PEM public key file it must verify under.
type ReconcileOverrideKey struct {
	KeyID         string `json:"key_id"`
	PublicKeyFile string `json:"public_key_file"`
}

// ReconcileSchedule is one tenant's reconciliation round.
type ReconcileSchedule struct {
	TenantID string `json:"tenant_id"`
	// Cadence is how often a round runs, e.g. "1h".
	Cadence string `json:"cadence,omitempty"`
	// Jitter spreads rounds so a fleet of control planes does not stampede one
	// authority in the same second.
	Jitter string `json:"jitter,omitempty"`
	// Liveness is how stale an authority's digest may be before staleness is
	// itself a witness. An authority nobody collected from is not agreeing.
	Liveness    string               `json:"liveness,omitempty"`
	Authorities []ReconcileAuthority `json:"authorities,omitempty"`
}

// ReconcileAuthority names one authority in a round. The store-backed
// authorities ("trstctl-self", "trstctl-ca") need no source; an external
// authority is observed only when Source says where and how (A10). Without a
// source an external authority keeps its nil source and observation fails
// closed.
type ReconcileAuthority struct {
	AuthorityID string                    `json:"authority_id"`
	Liveness    string                    `json:"liveness,omitempty"`
	Source      *ReconcileAuthoritySource `json:"source,omitempty"`
}

// ReconcileAuthoritySource says how to observe one external authority. Kind
// "vault" reads a HashiCorp Vault or OpenBao server over its HTTP API with a
// token read from TokenFile at each observation: KV v2 secret METADATA (never
// secret data), PKI-issued certificates and Transit key metadata from the
// listed mounts. Plain http is accepted only with AllowInsecureLoopback.
//
// Kind "kmip" (A124) reads a KMIP 1.4 server at Address (host:port) over TLS
// with the client certificate in ClientCertFile and ClientKeyFile, trusting
// only CAFile: object metadata with Locate and Get Attributes and certificate
// values with Get, never key values. The TLS floor is 1.3 unless AllowTLS12;
// AllowInsecureLoopback permits a loopback address (TLS is still required).
//
// Kinds "ejbca" and "stepca" (A218) read an external CA's issuance ledger for
// the CAs in IssuerCertificatesFile: EJBCA's REST v2 certificate search at
// Address with that client certificate, or step-ca's PostgreSQL database
// through the connection string in DSNFile. Kind "inventory" is the
// certificate inventory scoped to the CAs in IssuerCertificatesFile, the
// authority such a ledger is compared with.
type ReconcileAuthoritySource struct {
	Kind      string `json:"kind"`
	Address   string `json:"address"`
	Namespace string `json:"namespace,omitempty"`
	TokenFile string `json:"token_file,omitempty"`
	// KMIP: the server certificate's name (default: the address host), the
	// trust anchor, the client certificate and key, the most objects one
	// observation reads (default 10000), and the TLS 1.2 opt-in.
	ServerName     string `json:"server_name,omitempty"`
	CAFile         string `json:"ca_file,omitempty"`
	ClientCertFile string `json:"client_cert_file,omitempty"`
	ClientKeyFile  string `json:"client_key_file,omitempty"`
	MaxObjects     int    `json:"max_objects,omitempty"`
	AllowTLS12     bool   `json:"allow_tls12,omitempty"`
	// KVMounts, PKIMounts and TransitMounts choose what the authority asserts.
	// Pair a vault authority with another authority that observes the same
	// universe: list only pki_mounts to compare certificates, for example.
	KVMounts      []string `json:"kv_mounts,omitempty"`
	PKIMounts     []string `json:"pki_mounts,omitempty"`
	TransitMounts []string `json:"transit_mounts,omitempty"`
	// IssuerCertificatesFile is the PEM bundle of the CA certificates an
	// ejbca, stepca or inventory authority speaks for; CANames narrows an
	// EJBCA search to those CA names and PageSize sets its page (default 500).
	// DSNFile holds step-ca's PostgreSQL connection string.
	IssuerCertificatesFile string   `json:"issuer_certificates_file,omitempty"`
	CANames                []string `json:"ca_names,omitempty"`
	PageSize               int      `json:"page_size,omitempty"`
	DSNFile                string   `json:"dsn_file,omitempty"`
	// AllowInsecureLoopback permits http:// and loopback addresses for a lab or
	// sidecar Vault, and only for a loopback host: plain http to any other host
	// is refused (N0132). PrivateEndpointCIDRs lets the SSRF-safe client dial a
	// Vault on an operator-owned private range.
	AllowInsecureLoopback bool     `json:"allow_insecure_loopback,omitempty"`
	PrivateEndpointCIDRs  []string `json:"private_endpoint_cidrs,omitempty"`
	// Region, the credential files and AllCustomerKeys belong to an awskms
	// source (A168): the account's region, files holding its read-only access
	// key id, secret access key and optional session token, and whether to
	// assert every customer key rather than only the keys trstctl tagged as
	// its own. Address optionally overrides the regional endpoint.
	Region              string `json:"region,omitempty"`
	AccessKeyIDFile     string `json:"access_key_id_file,omitempty"`
	SecretAccessKeyFile string `json:"secret_access_key_file,omitempty"`
	SessionTokenFile    string `json:"session_token_file,omitempty"`
	AllCustomerKeys     bool   `json:"all_customer_keys,omitempty"`
	// Provider names the managed-key provider a managed_keys authority
	// asserts (A168): aws-kms, gcp-kms or azure-key-vault (A168-L1).
	Provider string `json:"provider,omitempty"`
	// KeyRing names the Cloud KMS key ring a gcpkms source observes
	// (A168-L1): projects/{project}/locations/{location}/keyRings/{ring}. A
	// gcpkms source reads its bearer token from TokenFile, and an azurekv
	// source names its vault in Address (https://{vault}.vault.azure.net)
	// and reads its token from TokenFile; both take AllCustomerKeys.
	KeyRing string `json:"key_ring,omitempty"`
	// KeyDatesSince (an RFC 3339 time; awskms, gcpkms, azurekv and
	// managed_keys, A168-L3) compares key creation and deletion dates for
	// keys the provider created at or after it: the cloud sources assert the
	// provider's dates and the managed-key authority the provider dates its
	// lifecycle results recorded. Every cloud KMS and managed_keys authority
	// in one round sets the same value; set it no earlier than the upgrade
	// that records provider dates, so every key it covers has them.
	KeyDatesSince string `json:"key_dates_since,omitempty"`
}

// KeyDatesSinceTime parses KeyDatesSince; zero when unset (A168-L3).
func (src *ReconcileAuthoritySource) KeyDatesSinceTime() (time.Time, error) {
	if src == nil || strings.TrimSpace(src.KeyDatesSince) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(src.KeyDatesSince))
	if err != nil {
		return time.Time{}, fmt.Errorf("key_dates_since must be an RFC 3339 time")
	}
	return t.UTC(), nil
}

// cloudKMSDatesKind reports whether a source kind takes key_dates_since.
func cloudKMSDatesKind(kind string) bool {
	switch strings.TrimSpace(kind) {
	case ReconcileSourceKindAWSKMS, ReconcileSourceKindGCPKMS, ReconcileSourceKindAzureKV, ReconcileSourceKindManagedKeys:
		return true
	}
	return false
}

// The external authority source kinds served today. An awskms source observes
// an AWS KMS account and a managed_keys authority asserts what trstctl holds
// there (A168).
const (
	ReconcileSourceKindVault     = "vault"
	ReconcileSourceKindKMIP      = "kmip"
	ReconcileSourceKindEJBCA     = "ejbca"
	ReconcileSourceKindStepCA    = "stepca"
	ReconcileSourceKindInventory = "inventory"
	ReconcileSourceKindAWSKMS    = "awskms"
	// ReconcileSourceKindManagedKeys is the managed-key inventory authority.
	ReconcileSourceKindManagedKeys = "managed_keys"
	// ReconcileSourceKindGCPKMS observes a Cloud KMS key ring and
	// ReconcileSourceKindAzureKV a Key Vault vault's keys (A168-L1).
	ReconcileSourceKindGCPKMS  = "gcpkms"
	ReconcileSourceKindAzureKV = "azurekv"
)

func validateReconcileAuthoritySource(label string, src *ReconcileAuthoritySource) []error {
	if src == nil {
		return nil
	}
	errs := refuseCloudKMSFields(label, src)
	switch strings.TrimSpace(src.Kind) {
	case ReconcileSourceKindAWSKMS:
		return append(errs, validateReconcileAWSKMSSource(label, src)...)
	case ReconcileSourceKindGCPKMS, ReconcileSourceKindAzureKV:
		return append(errs, validateReconcileTokenKMSSource(label, src)...)
	case ReconcileSourceKindManagedKeys:
		return append(errs, validateReconcileManagedKeysSource(label, src)...)
	case ReconcileSourceKindVault:
		return append(errs, append(validateReconcileVaultSource(label, src), refuseCALedgerFields(label, "vault", src)...)...)
	case ReconcileSourceKindKMIP:
		return append(errs, append(validateReconcileKMIPSource(label, src), refuseCALedgerFields(label, "kmip", src)...)...)
	case ReconcileSourceKindEJBCA:
		return append(errs, validateReconcileEJBCASource(label, src)...)
	case ReconcileSourceKindStepCA:
		return append(errs, validateReconcileStepCASource(label, src)...)
	case ReconcileSourceKindInventory:
		return append(errs, validateReconcileInventorySource(label, src)...)
	default:
		return []error{fmt.Errorf("%s.kind %q is not served; use %q, %q, %q, %q, %q, %q, %q, %q or %q", label, src.Kind,
			ReconcileSourceKindVault, ReconcileSourceKindKMIP, ReconcileSourceKindEJBCA, ReconcileSourceKindStepCA, ReconcileSourceKindInventory,
			ReconcileSourceKindAWSKMS, ReconcileSourceKindGCPKMS, ReconcileSourceKindAzureKV, ReconcileSourceKindManagedKeys)}
	}
}

// refuseCloudKMSFields rejects the awskms and managed_keys fields on any other
// kind of source, where nothing would read them.
func refuseCloudKMSFields(label string, src *ReconcileAuthoritySource) []error {
	kind := strings.TrimSpace(src.Kind)
	var errs []error
	if kind != ReconcileSourceKindAWSKMS && strings.TrimSpace(src.Region+src.AccessKeyIDFile+src.SecretAccessKeyFile+src.SessionTokenFile) != "" {
		errs = append(errs, fmt.Errorf("%s: region and the access key files belong to an awskms source, not a %s one", label, kind))
	}
	if src.AllCustomerKeys && kind != ReconcileSourceKindAWSKMS && kind != ReconcileSourceKindGCPKMS && kind != ReconcileSourceKindAzureKV {
		errs = append(errs, fmt.Errorf("%s.all_customer_keys belongs to an awskms, gcpkms or azurekv source, not a %s one", label, kind))
	}
	if kind != ReconcileSourceKindGCPKMS && strings.TrimSpace(src.KeyRing) != "" {
		errs = append(errs, fmt.Errorf("%s.key_ring belongs to a gcpkms source, not a %s one", label, kind))
	}
	if kind != ReconcileSourceKindManagedKeys && strings.TrimSpace(src.Provider) != "" {
		errs = append(errs, fmt.Errorf("%s.provider belongs to a managed_keys authority, not a %s one", label, kind))
	}
	if strings.TrimSpace(src.KeyDatesSince) != "" {
		if !cloudKMSDatesKind(kind) {
			errs = append(errs, fmt.Errorf("%s.key_dates_since belongs to awskms, gcpkms, azurekv and managed_keys authorities, not a %s one", label, kind))
		} else if _, err := src.KeyDatesSinceTime(); err != nil {
			errs = append(errs, fmt.Errorf("%s.%w", label, err))
		}
	}
	return errs
}

// validateReconcileAWSKMSSource checks a kind "awskms" source (A168).
func validateReconcileAWSKMSSource(label string, src *ReconcileAuthoritySource) []error {
	var errs []error
	if strings.TrimSpace(src.Region) == "" {
		errs = append(errs, fmt.Errorf("%s.region is required for an awskms source", label))
	}
	for field, value := range map[string]string{"access_key_id_file": src.AccessKeyIDFile, "secret_access_key_file": src.SecretAccessKeyFile} {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, fmt.Errorf("%s.%s is required for an awskms source", label, field))
		}
	}
	if address := strings.TrimSpace(src.Address); address != "" {
		u, err := url.Parse(address)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !reconcilePlainHTTPAllowed(u, src.AllowInsecureLoopback)) {
			errs = append(errs, fmt.Errorf("%s.address must be an https URL (plain http needs allow_insecure_loopback and a loopback host)", label))
		}
	}
	if src.MaxObjects < 0 {
		errs = append(errs, fmt.Errorf("%s.max_objects cannot be negative", label))
	}
	if strings.TrimSpace(src.TokenFile+src.Namespace+src.ServerName+src.CAFile+src.ClientCertFile+src.ClientKeyFile+src.DSNFile+src.IssuerCertificatesFile) != "" ||
		len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts)+len(src.CANames) > 0 || src.PageSize != 0 || src.AllowTLS12 {
		errs = append(errs, fmt.Errorf("%s: an awskms source takes region, address, the access key files, all_customer_keys, max_objects and the endpoint egress fields only", label))
	}
	errs = append(errs, validateManagedKeyPrivateCIDRs(label+".private_endpoint_cidrs", src.PrivateEndpointCIDRs)...)
	return errs
}

// validateReconcileTokenKMSSource checks a kind "gcpkms" or "azurekv" source
// (A168-L1): a Cloud KMS key ring or a Key Vault vault read with a bearer
// token from a file.
func validateReconcileTokenKMSSource(label string, src *ReconcileAuthoritySource) []error {
	kind := strings.TrimSpace(src.Kind)
	var errs []error
	if strings.TrimSpace(src.TokenFile) == "" {
		errs = append(errs, fmt.Errorf("%s.token_file is required for a %s source", label, kind))
	}
	address := strings.TrimSpace(src.Address)
	switch kind {
	case ReconcileSourceKindGCPKMS:
		parts := strings.Split(strings.Trim(strings.TrimSpace(src.KeyRing), "/"), "/")
		if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "keyRings" || slices.Contains(parts, "") {
			errs = append(errs, fmt.Errorf("%s.key_ring must be projects/{project}/locations/{location}/keyRings/{ring}", label))
		}
	case ReconcileSourceKindAzureKV:
		if address == "" {
			errs = append(errs, fmt.Errorf("%s.address (the vault URL) is required for an azurekv source", label))
		}
	}
	if address != "" {
		u, err := url.Parse(address)
		if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && !reconcilePlainHTTPAllowed(u, src.AllowInsecureLoopback)) {
			errs = append(errs, fmt.Errorf("%s.address must be an https URL with no path (plain http needs allow_insecure_loopback and a loopback host)", label))
		}
	}
	if src.MaxObjects < 0 {
		errs = append(errs, fmt.Errorf("%s.max_objects cannot be negative", label))
	}
	if strings.TrimSpace(src.Namespace+src.ServerName+src.CAFile+src.ClientCertFile+src.ClientKeyFile+src.DSNFile+src.IssuerCertificatesFile) != "" ||
		len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts)+len(src.CANames) > 0 || src.PageSize != 0 || src.AllowTLS12 {
		errs = append(errs, fmt.Errorf("%s: a %s source takes address, token_file, key_ring (gcpkms), all_customer_keys, max_objects and the endpoint egress fields only", label, kind))
	}
	errs = append(errs, validateManagedKeyPrivateCIDRs(label+".private_endpoint_cidrs", src.PrivateEndpointCIDRs)...)
	return errs
}

// validateReconcileManagedKeysSource checks a kind "managed_keys" authority
// (A168): the managed-key inventory at one provider.
func validateReconcileManagedKeysSource(label string, src *ReconcileAuthoritySource) []error {
	switch strings.ToLower(strings.TrimSpace(src.Provider)) {
	case "aws-kms", "aws", "gcp-kms", "gcp", "azure-key-vault", "azure-kv", "azure":
	default:
		return []error{fmt.Errorf("%s.provider must be aws-kms, gcp-kms or azure-key-vault for a managed_keys authority", label)}
	}
	if strings.TrimSpace(src.Address+src.TokenFile+src.Namespace+src.ServerName+src.CAFile+src.ClientCertFile+src.ClientKeyFile+src.DSNFile+src.IssuerCertificatesFile) != "" ||
		len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts)+len(src.CANames)+len(src.PrivateEndpointCIDRs) > 0 ||
		src.PageSize != 0 || src.MaxObjects != 0 || src.AllowTLS12 || src.AllowInsecureLoopback {
		return []error{fmt.Errorf("%s: a managed_keys authority reads the managed-key inventory; only provider and key_dates_since belong to it", label)}
	}
	return nil
}

// refuseCALedgerFields rejects the external-CA ledger fields on a vault or
// kmip source, where nothing would read them.
func refuseCALedgerFields(label, kind string, src *ReconcileAuthoritySource) []error {
	if strings.TrimSpace(src.IssuerCertificatesFile+src.DSNFile) != "" || len(src.CANames) > 0 || src.PageSize != 0 {
		return []error{fmt.Errorf("%s: issuer_certificates_file, ca_names, page_size and dsn_file belong to ejbca, stepca and inventory sources, not a %s one", label, kind)}
	}
	return nil
}

// validateReconcileEJBCASource checks a kind "ejbca" source (A218).
func validateReconcileEJBCASource(label string, src *ReconcileAuthoritySource) []error {
	var errs []error
	u, err := url.Parse(strings.TrimSpace(src.Address))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, fmt.Errorf("%s.address must be the https URL of EJBCA", label))
	}
	for field, value := range map[string]string{"ca_file": src.CAFile, "client_cert_file": src.ClientCertFile,
		"client_key_file": src.ClientKeyFile, "issuer_certificates_file": src.IssuerCertificatesFile} {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, fmt.Errorf("%s.%s is required for an ejbca source", label, field))
		}
	}
	if src.MaxObjects < 0 {
		errs = append(errs, fmt.Errorf("%s.max_objects cannot be negative", label))
	}
	if src.PageSize < 0 || src.PageSize > 1000 {
		errs = append(errs, fmt.Errorf("%s.page_size must be between 1 and 1000 (EJBCA's maximum; above 500 needs EJBCA's Maximum Query Count raised)", label))
	}
	if strings.TrimSpace(src.TokenFile+src.Namespace+src.DSNFile) != "" || len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts) > 0 {
		errs = append(errs, fmt.Errorf("%s: token_file, namespace, mounts and dsn_file do not belong to an ejbca source", label))
	}
	errs = append(errs, validateManagedKeyPrivateCIDRs(label+".private_endpoint_cidrs", src.PrivateEndpointCIDRs)...)
	return errs
}

// validateReconcileStepCASource checks a kind "stepca" source (A218).
func validateReconcileStepCASource(label string, src *ReconcileAuthoritySource) []error {
	var errs []error
	for field, value := range map[string]string{"dsn_file": src.DSNFile, "issuer_certificates_file": src.IssuerCertificatesFile} {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, fmt.Errorf("%s.%s is required for a stepca source", label, field))
		}
	}
	if src.MaxObjects < 0 {
		errs = append(errs, fmt.Errorf("%s.max_objects cannot be negative", label))
	}
	if strings.TrimSpace(src.Address+src.TokenFile+src.Namespace+src.ServerName+src.CAFile+src.ClientCertFile+src.ClientKeyFile) != "" ||
		len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts)+len(src.CANames) > 0 || src.PageSize != 0 || src.AllowTLS12 {
		errs = append(errs, fmt.Errorf("%s: a stepca source reads its database through dsn_file; address, TLS files, token, mounts, ca_names and page_size do not belong to it", label))
	}
	errs = append(errs, validateManagedKeyPrivateCIDRs(label+".private_endpoint_cidrs", src.PrivateEndpointCIDRs)...)
	return errs
}

// validateReconcileInventorySource checks a kind "inventory" source (A218).
func validateReconcileInventorySource(label string, src *ReconcileAuthoritySource) []error {
	if strings.TrimSpace(src.IssuerCertificatesFile) == "" {
		return []error{fmt.Errorf("%s.issuer_certificates_file is required for an inventory source", label)}
	}
	if strings.TrimSpace(src.Address+src.TokenFile+src.Namespace+src.ServerName+src.CAFile+src.ClientCertFile+src.ClientKeyFile+src.DSNFile) != "" ||
		len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts)+len(src.CANames)+len(src.PrivateEndpointCIDRs) > 0 ||
		src.PageSize != 0 || src.MaxObjects != 0 || src.AllowTLS12 || src.AllowInsecureLoopback {
		return []error{fmt.Errorf("%s: an inventory source reads the certificate inventory; only issuer_certificates_file belongs to it", label)}
	}
	return nil
}

// validateReconcileKMIPSource checks a kind "kmip" source (A124).
func validateReconcileKMIPSource(label string, src *ReconcileAuthoritySource) []error {
	var errs []error
	host, port, err := net.SplitHostPort(strings.TrimSpace(src.Address))
	if n, convErr := strconv.Atoi(port); err != nil || host == "" || convErr != nil || n < 1 || n > 65535 {
		errs = append(errs, fmt.Errorf("%s.address must be host:port for a kmip source", label))
	}
	for field, value := range map[string]string{"ca_file": src.CAFile, "client_cert_file": src.ClientCertFile, "client_key_file": src.ClientKeyFile} {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, fmt.Errorf("%s.%s is required for a kmip source", label, field))
		}
	}
	if src.MaxObjects < 0 {
		errs = append(errs, fmt.Errorf("%s.max_objects cannot be negative", label))
	}
	if strings.TrimSpace(src.TokenFile) != "" || len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts) > 0 || strings.TrimSpace(src.Namespace) != "" {
		errs = append(errs, fmt.Errorf("%s: token_file, namespace and mounts belong to a vault source, not a kmip one", label))
	}
	errs = append(errs, validateManagedKeyPrivateCIDRs(label+".private_endpoint_cidrs", src.PrivateEndpointCIDRs)...)
	return errs
}

// reconcilePlainHTTPAllowed reports whether a reconcile source may speak plain http
// to u: only with allow_insecure_loopback AND a loopback host. The flag is named for
// loopback, so it must not send a Vault token or cloud bearer token in cleartext to
// any other host (N0132).
func reconcilePlainHTTPAllowed(u *url.URL, allowInsecureLoopback bool) bool {
	return u != nil && u.Scheme == "http" && allowInsecureLoopback && netsec.IsLoopbackHost(u.Hostname())
}

func validateReconcileVaultSource(label string, src *ReconcileAuthoritySource) []error {
	var errs []error
	address := strings.TrimSpace(src.Address)
	u, err := url.Parse(address)
	switch {
	case address == "" || err != nil || u.Host == "":
		errs = append(errs, fmt.Errorf("%s.address must be an http(s) URL with a host", label))
	case u.Scheme == "https":
	case reconcilePlainHTTPAllowed(u, src.AllowInsecureLoopback):
	default:
		errs = append(errs, fmt.Errorf("%s.address must use https (http needs allow_insecure_loopback and a loopback host)", label))
	}
	if strings.TrimSpace(src.TokenFile) == "" {
		errs = append(errs, fmt.Errorf("%s.token_file is required", label))
	}
	if len(src.KVMounts)+len(src.PKIMounts)+len(src.TransitMounts) == 0 {
		errs = append(errs, fmt.Errorf("%s needs at least one of kv_mounts, pki_mounts or transit_mounts", label))
	}
	if strings.TrimSpace(src.ServerName+src.CAFile+src.ClientCertFile+src.ClientKeyFile) != "" || src.MaxObjects != 0 || src.AllowTLS12 {
		errs = append(errs, fmt.Errorf("%s: server_name, ca_file, client certificate, max_objects and allow_tls12 belong to a kmip source, not a vault one", label))
	}
	errs = append(errs, validateManagedKeyPrivateCIDRs(label+".private_endpoint_cidrs", src.PrivateEndpointCIDRs)...)
	return errs
}

// Telemetry configures opt-in, off-by-default usage reporting (F-telemetry).
// When Enabled is false (the default) nothing is ever sent. When enabled, the
// reporter sends only coarse, anonymized, non-PII data to Endpoint every
// Interval.
type Telemetry struct {
	Enabled        bool   `json:"enabled"`
	Endpoint       string `json:"endpoint"`
	Interval       string `json:"interval"` // Go duration, e.g. "24h"
	InstanceIDFile string `json:"instance_id_file,omitempty"`
}

// IntervalDuration parses the telemetry reporting interval.
func (t Telemetry) IntervalDuration() (time.Duration, error) {
	return time.ParseDuration(t.Interval)
}

// OTLP configures operator-owned OpenTelemetry collector export for traces and
// audit events. It is off by default and is independent from product telemetry:
// data goes only to the endpoint the operator configures.
type OTLP struct {
	Enabled     bool   `json:"enabled"`
	Endpoint    string `json:"endpoint,omitempty"`
	Insecure    bool   `json:"insecure,omitempty"`
	Token       []byte `json:"token,omitempty"`
	TokenFile   string `json:"token_file,omitempty"`
	Timeout     string `json:"timeout,omitempty"`
	QueueSize   int    `json:"queue_size,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
}

// TimeoutDuration parses the per-export OTLP timeout.
func (o OTLP) TimeoutDuration() (time.Duration, error) {
	return time.ParseDuration(o.Timeout)
}

// Audit configures the event-sourced audit trail's evidence export (F9 / B5) and
// its retention lifecycle (R4.4). By default (empty Retention) the event log is
// retained indefinitely in the served audit view. When Retention is set AND
// ArchiveDir is given, a background worker enforces the served-view window:
// records older than the window are archived as signed, offline-verifiable
// bundles under ArchiveDir, then a replayable checkpoint advances the query
// floor. The underlying AN-2 event envelopes remain in the event log because
// projection rebuild, disaster recovery, and authorized privacy rewrites require
// the complete source history. SigningKeyFile is now migration-only: on upgrade,
// trstctl-signer imports that historical PEM into its sealed audit-export handle
// and deletes the plaintext. Fresh deployments never create it (AUD-63 / AN-4).
type Audit struct {
	SigningKeyFile string `json:"signing_key_file"` // legacy PEM migration path; private custody lives in trstctl-signer
	Retention      string `json:"retention"`        // Go duration; empty means an indefinite served audit view
	ArchiveDir     string `json:"archive_dir"`      // signed cold-storage bundles; required to advance the served-view retention floor
	// ArchiveObjectStore sends signed audit archive segments and scheduled
	// report artifacts to object_store, under each tenant's prefix, instead of
	// ArchiveDir. An ArchiveDir set alongside it stays readable for report
	// artifacts written there before the move.
	ArchiveObjectStore bool `json:"archive_object_store,omitempty"`
	// ReportRetention is the opt-in report retention (A206): a completed
	// scheduled report older than this Go duration is removed from the archive
	// unless a person holds it. Empty keeps reports until an operator removes
	// them.
	ReportRetention string `json:"report_retention,omitempty"`
	// AnchorInterval is the cadence at which each tenant's full audit chain is
	// timestamped and the anchor appended to its audit log (Enterprise audit
	// compliance with the TSA served). Go duration; empty means hourly, "0s"
	// turns continuous anchoring off.
	AnchorInterval string `json:"anchor_interval,omitempty"`
}

// DefaultAuditAnchorInterval is the continuous anchoring cadence when
// audit.anchor_interval is unset.
const DefaultAuditAnchorInterval = time.Hour

// AnchorIntervalDuration parses the continuous anchoring cadence: empty means
// DefaultAuditAnchorInterval and zero means off.
func (a Audit) AnchorIntervalDuration() (time.Duration, error) {
	if strings.TrimSpace(a.AnchorInterval) == "" {
		return DefaultAuditAnchorInterval, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(a.AnchorInterval))
	if err != nil {
		return 0, err
	}
	if d != 0 && (d < time.Minute || d > 24*time.Hour) {
		return 0, fmt.Errorf("must be 0s (off) or between 1m and 24h")
	}
	return d, nil
}

// RetentionDuration parses the retention window. An empty value means indefinite
// retention and returns a zero duration with no error.
// MinimumReportRetention bounds audit.report_retention below, so a typo
// cannot remove reports minutes after they are written.
const MinimumReportRetention = time.Hour

// ReportRetentionDuration parses audit.report_retention; zero keeps reports.
func (a Audit) ReportRetentionDuration() (time.Duration, error) {
	if strings.TrimSpace(a.ReportRetention) == "" {
		return 0, nil
	}
	return time.ParseDuration(strings.TrimSpace(a.ReportRetention))
}

func (a Audit) RetentionDuration() (time.Duration, error) {
	if a.Retention == "" {
		return 0, nil
	}
	return time.ParseDuration(a.Retention)
}

// Privacy configures personal-data retention and opt-in event-key custody.
type Privacy struct {
	Retention       PrivacyRetention `json:"retention"`
	EventProtection EventProtection  `json:"event_protection,omitempty"`
}

// PrivacyRetention configures non-audit PII retention. Empty windows use the
// product's conservative class defaults; explicit values are Go durations.
type PrivacyRetention struct {
	Enabled      bool   `json:"enabled,omitempty"`
	Interval     string `json:"interval,omitempty"`
	Owners       string `json:"owners,omitempty"`
	Identities   string `json:"identities,omitempty"`
	Certificates string `json:"certificates,omitempty"`
	SSHKeys      string `json:"ssh_keys,omitempty"`
	Access       string `json:"access,omitempty"`
	Approvals    string `json:"approvals,omitempty"`
	Profiles     string `json:"profiles,omitempty"`
	Attestations string `json:"attestations,omitempty"`
	Agents       string `json:"agents,omitempty"`
	// ThirdPartyScans bounds how long redacted third-party artifact scan
	// findings stay in discovery before the worker deletes them.
	ThirdPartyScans string `json:"third_party_scans,omitempty"`
}

// IntervalDuration parses the worker cadence. Empty means the server should use
// the privacy package default; disabled retention returns zero.
func (r PrivacyRetention) IntervalDuration() (time.Duration, error) {
	if !r.Enabled {
		return 0, nil
	}
	if r.Interval == "" {
		return 0, nil
	}
	return time.ParseDuration(r.Interval)
}

// Backup configures full disaster-recovery artifact handling. Event-log backups
// are already integrity-protected by the audit key; full backups additionally
// contain operational secrets (audit signing key, signer auth verifier, sealed
// signer keystore), so production backups require an operator-held encryption key.
// The key file is raw bytes (normally 32 random bytes) and is NOT copied into the
// backup set. AllowUnencrypted is a break-glass override for lab/export cases; it
// is recorded in the manifest so an auditor can see that the locked box was not
// used.
type Backup struct {
	EncryptionKeyFile string `json:"encryption_key_file,omitempty"`
	// SignerKeyStoreDir is the key store directory of an external signer
	// (its --keystore), for a backup or restore that runs where the replicas'
	// own key directory (signer.key_store_dir) is not the signer's. Empty means
	// signer.key_store_dir is the signer's store, as with a child signer.
	SignerKeyStoreDir string `json:"signer_key_store_dir,omitempty"`
	// RestoreCarryUncertain, on by default, lets a full restore bring back a
	// backup that holds deliveries whose outcome was unknown when it was taken
	// (a crash or failover in progress). Their uncertainty marker stays, as after
	// a crash, until a tenant administrator releases it. Off, such a backup is
	// refused before anything is written.
	RestoreCarryUncertain bool `json:"restore_carry_uncertain"`
	// ManifestSigningKeyFile is the deployment key that signs each artifact's
	// manifest. It is deliberately NOT derived from the KEK: the whole point is
	// that a restorer sharing no secret with this deployment can still establish
	// where an artifact came from, and a KEK-derived key can only ever be checked
	// by something already holding the KEK.
	ManifestSigningKeyFile string `json:"manifest_signing_key_file,omitempty"`
	// TrustedManifestKeyFiles lists the deployment public keys whose signed
	// artifacts this deployment will restore. Empty keeps the previous behavior
	// (signatures recorded but not required), which is what an in-place restore of
	// this deployment's own backup needs. Set it on a disaster-recovery target and
	// an artifact from an unknown deployment is refused.
	TrustedManifestKeyFiles []string `json:"trusted_manifest_key_files,omitempty"`
	AllowUnencrypted        bool     `json:"allow_unencrypted,omitempty"`
	// Directory is the full-backup directory the served DR posture reports on
	// (epic J2). Empty means the control plane reports "not configured" rather
	// than guessing a path — a guessed default would report a directory that
	// was never meant to exist as a missing backup, which is a false alarm on
	// every deployment that backs up some other way.
	Directory string `json:"directory,omitempty"`
	// DrillInterval is how often the scheduled restore drill runs (epic J2).
	// Empty uses the default; "0" disables the drill.
	//
	// Disabling is spelled explicitly rather than inferred from an absent
	// setting, because a drill that quietly never runs leaves the DR surface
	// reporting "never drilled" forever — a state indistinguishable from a
	// configuration oversight, which is exactly the confusion this surface
	// exists to remove.
	DrillInterval string `json:"drill_interval,omitempty"`
	// DrillRPO and DrillRTO are the largest measured recovery-point loss and
	// isolated-target restore time accepted without an operational alert.
	// Empty values use the explicit defaults below; "0" means every positive
	// measurement breaches the objective, not disabled alerting.
	DrillRPO string `json:"drill_rpo,omitempty"`
	DrillRTO string `json:"drill_rto,omitempty"`
}

// DrillIntervalDuration is how often the restore drill runs, and whether it runs
// at all (epic J2).
//
// Defaults to daily. A drill is not free — it creates a database, replays the
// event log into it, and drops it — so the default is the longest interval that
// still answers "could we restore what we backed up last night" before the next
// night's backup replaces the evidence.
func (b Backup) DrillIntervalDuration() (time.Duration, error) {
	if strings.TrimSpace(b.DrillInterval) == "" {
		return DefaultBackupDrillInterval, nil
	}
	return time.ParseDuration(b.DrillInterval)
}

// DefaultBackupDrillInterval is how often the restore drill runs when the
// operator sets nothing.
//
// Resolved HERE rather than in the scheduler, and that placement is the fix for
// a real bug: while the scheduler also applied a default, a zero could mean
// either "unset" or "the operator asked for no drill", the scheduler could not
// tell them apart, and "0" — documented as the way to disable — silently ran
// the drill daily instead. With the default resolved at parse time, a zero
// reaching the scheduler can only mean disabled.
const DefaultBackupDrillInterval = 24 * time.Hour

const (
	DefaultBackupDrillRPO = 24 * time.Hour
	DefaultBackupDrillRTO = time.Hour
)

// DrillObjectiveDurations parses the alert thresholds. Negative objectives are
// nonsensical and fail startup instead of silently disabling an alarm.
func (b Backup) DrillObjectiveDurations() (time.Duration, time.Duration, error) {
	parse := func(raw string, fallback time.Duration) (time.Duration, error) {
		if strings.TrimSpace(raw) == "" {
			return fallback, nil
		}
		value, err := time.ParseDuration(raw)
		if err != nil {
			return 0, err
		}
		if value < 0 {
			return 0, errors.New("recovery objective must not be negative")
		}
		return value, nil
	}
	rpo, err := parse(b.DrillRPO, DefaultBackupDrillRPO)
	if err != nil {
		return 0, 0, fmt.Errorf("drill_rpo: %w", err)
	}
	rto, err := parse(b.DrillRTO, DefaultBackupDrillRTO)
	if err != nil {
		return 0, 0, fmt.Errorf("drill_rto: %w", err)
	}
	return rpo, rto, nil
}

// RateLimit configures the PostgreSQL-backed per-tenant rate limiter (R2.3 /
// AN-7): each tenant may make Requests calls per Window (a token bucket admitting
// a burst of Requests, refilling steadily over Window). It sheds excess load with
// 429 + Retry-After so one noisy tenant cannot exhaust the control plane.
type RateLimit struct {
	Enabled  bool   `json:"enabled"`
	Requests int    `json:"requests"` // burst/budget per window, per tenant
	Window   string `json:"window"`   // Go duration, e.g. "1m"
}

// WindowDuration parses the rate-limit window.
func (r RateLimit) WindowDuration() (time.Duration, error) {
	return time.ParseDuration(r.Window)
}

// BulkheadLimit configures one bounded worker pool. Workers is the concurrent
// execution cap; Queue is the positive backlog depth before new work is rejected.
type BulkheadLimit struct {
	Workers int `json:"workers"`
	Queue   int `json:"queue"`
}

// Bulkheads configures the AN-7 worker pools that isolate subsystems from each
// other. Defaults match bulkhead.DefaultConfigs; operators tune these per fleet
// size without changing code.
type Bulkheads struct {
	API         BulkheadLimit `json:"api"`
	Projections BulkheadLimit `json:"projections"`
	// Outbox is the compatibility/default limit and the independent "other"
	// destination lane. A nil family override inherits this value, so existing
	// config files and TRSTCTL_BULKHEAD_OUTBOX_* settings retain their meaning
	// while every family still receives a distinct Pool instance.
	Outbox                    BulkheadLimit  `json:"outbox"`
	OutboxExternalCA          *BulkheadLimit `json:"outbox_external_ca,omitempty"`
	OutboxExternalCAIssue     *BulkheadLimit `json:"outbox_external_ca_issue,omitempty"`
	OutboxConnectors          *BulkheadLimit `json:"outbox_connectors,omitempty"`
	OutboxCloudMachine        *BulkheadLimit `json:"outbox_cloud_machine,omitempty"`
	OutboxPAMDiscovery        *BulkheadLimit `json:"outbox_pam_discovery,omitempty"`
	OutboxDiscovery           *BulkheadLimit `json:"outbox_discovery,omitempty"`
	OutboxSecrets             *BulkheadLimit `json:"outbox_secrets,omitempty"`
	OutboxSecretSync          *BulkheadLimit `json:"outbox_secret_sync,omitempty"`
	OutboxManagedKeys         *BulkheadLimit `json:"outbox_managed_keys,omitempty"`
	OutboxTransparency        *BulkheadLimit `json:"outbox_transparency,omitempty"`
	OutboxCodeSigning         *BulkheadLimit `json:"outbox_code_signing,omitempty"`
	OutboxNotifications       *BulkheadLimit `json:"outbox_notifications,omitempty"`
	OutboxTenantSeal          *BulkheadLimit `json:"outbox_tenant_seal,omitempty"`
	OutboxFleet               *BulkheadLimit `json:"outbox_fleet_reissuance,omitempty"`
	OutboxAuditFeeds          *BulkheadLimit `json:"outbox_audit_feeds,omitempty"`
	OutboxCMDBExports         *BulkheadLimit `json:"outbox_cmdb_exports,omitempty"`
	OutboxEventKeyPreparation *BulkheadLimit `json:"outbox_event_key_preparation,omitempty"`
	OutboxEventKeyDestruction *BulkheadLimit `json:"outbox_event_key_destruction,omitempty"`
	Signing                   BulkheadLimit  `json:"signing"`
	Query                     BulkheadLimit  `json:"query"`
	Policy                    BulkheadLimit  `json:"policy"`
	Protocols                 BulkheadLimit  `json:"protocols"`
	ProtocolHTTP              BulkheadLimit  `json:"protocol_http"`
	PublicHTTP                BulkheadLimit  `json:"public_http"`
	RevocationHTTP            BulkheadLimit  `json:"revocation_http"`
	AgentDownloads            BulkheadLimit  `json:"agent_downloads"`
	// KMIP is connection-scoped: a worker is held for a whole client
	// connection, TLS handshake included, so it must never share the
	// request-scoped protocols lane (AN-7). This field was missing after the
	// lane was registered in bulkhead.DefaultConfigs(), so the production
	// config-derived set had no kmip pool and the runtime silently fell back
	// to the shared protocols pool (AUD-201 follow-up A2/V11).
	KMIP            BulkheadLimit `json:"kmip"`
	Agent           BulkheadLimit `json:"agent"`
	GatewayCommands BulkheadLimit `json:"gateway_commands"`
	CBOM            BulkheadLimit `json:"cbom"`
}

type bulkheadLimitItem struct {
	name  string
	limit BulkheadLimit
}

func defaultBulkheads() Bulkheads {
	var out Bulkheads
	for _, cfg := range bulkhead.DefaultConfigs() {
		limit := BulkheadLimit{Workers: cfg.Workers, Queue: cfg.Queue}
		switch cfg.Name {
		case bulkhead.SubsystemAPI:
			out.API = limit
		case bulkhead.SubsystemProjections:
			out.Projections = limit
		case bulkhead.SubsystemOutbox:
			out.Outbox = limit
		case bulkhead.SubsystemOutboxExternalCAIssue:
			out.OutboxExternalCAIssue = &limit
		case bulkhead.SubsystemOutboxCloudMachine:
			out.OutboxCloudMachine = &limit
		case bulkhead.SubsystemOutboxPAMDiscovery:
			out.OutboxPAMDiscovery = &limit
		case bulkhead.SubsystemOutboxDiscovery:
			out.OutboxDiscovery = &limit
		case bulkhead.SubsystemSigning:
			out.Signing = limit
		case bulkhead.SubsystemQuery:
			out.Query = limit
		case bulkhead.SubsystemPolicy:
			out.Policy = limit
		case bulkhead.SubsystemProtocols:
			out.Protocols = limit
		case bulkhead.SubsystemProtocolHTTP:
			out.ProtocolHTTP = limit
		case bulkhead.SubsystemPublicHTTP:
			out.PublicHTTP = limit
		case bulkhead.SubsystemRevocationHTTP:
			out.RevocationHTTP = limit
		case bulkhead.SubsystemAgentDownloads:
			out.AgentDownloads = limit
		case bulkhead.SubsystemKMIP:
			out.KMIP = limit
		case bulkhead.SubsystemAgent:
			out.Agent = limit
		case bulkhead.SubsystemGatewayCommands:
			out.GatewayCommands = limit
		case bulkhead.SubsystemCBOM:
			out.CBOM = limit
		}
	}
	return out
}

func (b Bulkheads) items() []bulkheadLimitItem {
	familyLimit := func(override *BulkheadLimit) BulkheadLimit {
		if override == nil {
			return b.Outbox
		}
		return *override
	}
	return []bulkheadLimitItem{
		{name: bulkhead.SubsystemAPI, limit: b.API},
		{name: bulkhead.SubsystemProjections, limit: b.Projections},
		{name: bulkhead.SubsystemOutbox, limit: b.Outbox},
		{name: bulkhead.SubsystemOutboxExternalCA, limit: familyLimit(b.OutboxExternalCA)},
		{name: bulkhead.SubsystemOutboxExternalCAIssue, limit: familyLimit(b.OutboxExternalCAIssue)},
		{name: bulkhead.SubsystemOutboxConnectors, limit: familyLimit(b.OutboxConnectors)},
		{name: bulkhead.SubsystemOutboxCloudMachine, limit: familyLimit(b.OutboxCloudMachine)},
		{name: bulkhead.SubsystemOutboxPAMDiscovery, limit: familyLimit(b.OutboxPAMDiscovery)},
		{name: bulkhead.SubsystemOutboxDiscovery, limit: familyLimit(b.OutboxDiscovery)},
		{name: bulkhead.SubsystemOutboxSecrets, limit: familyLimit(b.OutboxSecrets)},
		{name: bulkhead.SubsystemOutboxSecretSync, limit: familyLimit(b.OutboxSecretSync)},
		{name: bulkhead.SubsystemOutboxManagedKeys, limit: familyLimit(b.OutboxManagedKeys)},
		{name: bulkhead.SubsystemOutboxTransparency, limit: familyLimit(b.OutboxTransparency)},
		{name: bulkhead.SubsystemOutboxCodeSigning, limit: familyLimit(b.OutboxCodeSigning)},
		{name: bulkhead.SubsystemOutboxNotifications, limit: familyLimit(b.OutboxNotifications)},
		{name: bulkhead.SubsystemOutboxTenantSeal, limit: familyLimit(b.OutboxTenantSeal)},
		{name: bulkhead.SubsystemOutboxFleet, limit: familyLimit(b.OutboxFleet)},
		{name: bulkhead.SubsystemOutboxAuditFeeds, limit: familyLimit(b.OutboxAuditFeeds)},
		{name: bulkhead.SubsystemOutboxCMDBExports, limit: familyLimit(b.OutboxCMDBExports)},
		{name: bulkhead.SubsystemOutboxEventKeyPreparation, limit: familyLimit(b.OutboxEventKeyPreparation)},
		{name: bulkhead.SubsystemOutboxEventKeyDestruction, limit: familyLimit(b.OutboxEventKeyDestruction)},
		{name: bulkhead.SubsystemSigning, limit: b.Signing},
		{name: bulkhead.SubsystemQuery, limit: b.Query},
		{name: bulkhead.SubsystemPolicy, limit: b.Policy},
		{name: bulkhead.SubsystemProtocols, limit: b.Protocols},
		{name: bulkhead.SubsystemProtocolHTTP, limit: b.ProtocolHTTP},
		{name: bulkhead.SubsystemPublicHTTP, limit: b.PublicHTTP},
		{name: bulkhead.SubsystemRevocationHTTP, limit: b.RevocationHTTP},
		{name: bulkhead.SubsystemAgentDownloads, limit: b.AgentDownloads},
		{name: bulkhead.SubsystemKMIP, limit: b.KMIP},
		{name: bulkhead.SubsystemAgent, limit: b.Agent},
		{name: bulkhead.SubsystemGatewayCommands, limit: b.GatewayCommands},
		{name: bulkhead.SubsystemCBOM, limit: b.CBOM},
	}
}

// Configs converts deployment config into concrete pool configs.
func (b Bulkheads) Configs() []bulkhead.Config {
	items := b.items()
	out := make([]bulkhead.Config, 0, len(items))
	for _, item := range items {
		out = append(out, bulkhead.Config{
			Name: item.name, Workers: item.limit.Workers, Queue: item.limit.Queue,
		})
	}
	return out
}

func (b Bulkheads) validate() []error {
	var errs []error
	for _, item := range b.items() {
		if item.limit.Workers <= 0 {
			errs = append(errs, fmt.Errorf("bulkheads.%s.workers must be positive", item.name))
		}
		if item.limit.Queue <= 0 {
			errs = append(errs, fmt.Errorf("bulkheads.%s.queue must be positive", item.name))
		}
	}
	return errs
}

// Migrate configures database schema migration at boot (R2.5). With Auto on
// (the default), the control plane applies any pending migrations on startup,
// serialized across instances by an advisory lock. With Auto off, a boot that
// finds pending migrations fails fast with guidance instead of migrating
// silently — the pre-migration backup gate: an operator inspects the plan
// (`trstctl --migrate-status`), takes a backup, then applies them explicitly
// (`trstctl --migrate`).
type Migrate struct {
	Auto bool `json:"auto"`
}

// defaultTenantKeyDomainMinRotationInterval spaces one tenant's key-domain
// rotations.
const defaultTenantKeyDomainMinRotationInterval = time.Hour

// TenantKeyDomainMinRotationIntervalDuration parses
// secrets.tenant_key_domain_min_rotation_interval.
func (s Secrets) TenantKeyDomainMinRotationIntervalDuration() (time.Duration, error) {
	if strings.TrimSpace(s.TenantKeyDomainMinRotationInterval) == "" {
		return defaultTenantKeyDomainMinRotationInterval, nil
	}
	d, err := time.ParseDuration(s.TenantKeyDomainMinRotationInterval)
	if err != nil || d < 0 || d > 720*time.Hour {
		return 0, errors.New("secrets.tenant_key_domain_min_rotation_interval must be a duration from 0s to 720h")
	}
	return d, nil
}

// defaultKEKRotationSettle is the deployment KEK rotation's default wait.
const defaultKEKRotationSettle = 2 * time.Minute

// KEKRotationSettleDuration parses secrets.kek_rotation_settle.
func (s Secrets) KEKRotationSettleDuration() (time.Duration, error) {
	if strings.TrimSpace(s.KEKRotationSettle) == "" {
		return defaultKEKRotationSettle, nil
	}
	d, err := time.ParseDuration(s.KEKRotationSettle)
	if err != nil || d < 0 || d > 24*time.Hour {
		return 0, errors.New("secrets.kek_rotation_settle must be a duration from 0s to 24h")
	}
	return d, nil
}

// defaultDeletedSecretRetention is how long a deleted application secret is
// kept for restore by default (A236-L4).
const defaultDeletedSecretRetention = 30 * 24 * time.Hour

// maxDeletedSecretRetention bounds secrets.deleted_retention at a year.
const maxDeletedSecretRetention = 365 * 24 * time.Hour

// DeletedRetentionDuration parses secrets.deleted_retention: how long a
// deleted application secret is kept, sealed with its version history, so it
// can be restored (default 720h, 30 days). 0s keeps none: a deletion removes
// the value and its history at once.
func (s Secrets) DeletedRetentionDuration() (time.Duration, error) {
	if strings.TrimSpace(s.DeletedRetention) == "" {
		return defaultDeletedSecretRetention, nil
	}
	d, err := time.ParseDuration(s.DeletedRetention)
	if err != nil || d < 0 || d > maxDeletedSecretRetention {
		return 0, errors.New("secrets.deleted_retention must be a duration from 0s to 8760h")
	}
	return d, nil
}

// defaultRotationSchedulerInterval is how often the leader looks for due
// rotation schedules by default.
const defaultRotationSchedulerInterval = time.Minute

// RotationSchedulerOn reports whether the leader runs due rotation schedules
// by itself. It is on unless secrets.rotation_scheduler_enabled is false.
func (s Secrets) RotationSchedulerOn() bool {
	return s.RotationSchedulerEnabled == nil || *s.RotationSchedulerEnabled
}

// RotationSchedulerIntervalDuration parses secrets.rotation_scheduler_interval:
// how often the leader looks for due rotation schedules (default 1m, from 10s
// to 24h).
func (s Secrets) RotationSchedulerIntervalDuration() (time.Duration, error) {
	if strings.TrimSpace(s.RotationSchedulerInterval) == "" {
		return defaultRotationSchedulerInterval, nil
	}
	d, err := time.ParseDuration(s.RotationSchedulerInterval)
	if err != nil || d < 10*time.Second || d > 24*time.Hour {
		return 0, errors.New("secrets.rotation_scheduler_interval must be a duration from 10s to 24h")
	}
	return d, nil
}

// Secrets configures credentials-at-rest (R3.1). KEKFile is the key-encryption
// key that wraps every stored CA/connector credential (envelope encryption). It
// is the root of trust for secrets at rest: back it up with the same care as the
// audit signing key, or front it with an HSM/KMS in production. If the file is
// absent it is created (random, 0600) on first boot.
type Secrets struct {
	KEKFile string `json:"kek_file"`
	// IngressJournalKeys are separate target-local HMAC keys for producer
	// evidence. The active version signs new events; older configured versions
	// remain readable until every journal token using them is terminal. Neither
	// these files nor their bytes belong in PostgreSQL, NATS or backups.
	IngressJournalActiveKeyID string              `json:"ingress_journal_active_key_id,omitempty"`
	IngressJournalKeys        []IngressJournalKey `json:"ingress_journal_keys,omitempty"`
	// KEKOperatorTenantID is the one tenant whose keys:write principals may
	// rotate the deployment KEK (A198): the rotation re-wraps every tenant's
	// data, so no tenant holds that authority by default. Unset, the
	// deployment KEK's status stays readable and a rotation is refused.
	KEKOperatorTenantID string `json:"kek_operator_tenant_id,omitempty"`
	// KEKRotationSettle is how long a deployment KEK rotation waits after
	// recording its next generation before it re-wraps anything, so every
	// request and delivery that sealed under the previous generation first
	// finishes (default 2m; at most 24h).
	KEKRotationSettle string `json:"kek_rotation_settle,omitempty"`
	// TenantKeyDomainTenants names the tenants whose keys:write principals
	// may migrate or rotate their own tenant key domain. Those operations hold
	// a deployment-wide lock while the shared event history is copied, so every
	// other tenant waits for them. Unset, the KEK operator tenant may always
	// run them and any other tenant only while it is the deployment's one
	// tenant. "*" allows every tenant.
	TenantKeyDomainTenants []string `json:"tenant_key_domain_tenants,omitempty"`
	// TenantKeyDomainMinRotationInterval is the shortest time between two
	// completed migrate or rotate operations of one tenant's key domain
	// (default 1h; 0s turns the wait off; at most 720h).
	TenantKeyDomainMinRotationInterval string `json:"tenant_key_domain_min_rotation_interval,omitempty"`
	// DeletedRetention is how long a deleted application secret is kept,
	// sealed with its version history, so it can be restored (A236-L4;
	// default 720h, at most 8760h). 0s keeps none.
	DeletedRetention string `json:"deleted_retention,omitempty"`
	// RotationSchedulerEnabled turns the leader's own run of due rotation
	// schedules on or off (default on). Turn it off only when something else
	// calls POST /api/v1/secrets/rotation-schedules/run-due.
	RotationSchedulerEnabled *bool `json:"rotation_scheduler_enabled,omitempty"`
	// RotationSchedulerInterval is how often the leader looks for due rotation
	// schedules (default 1m, from 10s to 24h).
	RotationSchedulerInterval string `json:"rotation_scheduler_interval,omitempty"`
	// TenantSealLocalWrappers are operator-provisioned local custody keys that may
	// independently wrap tenant data-domain KEKs. The database stores only the
	// stable ID; paths stay in operator configuration. Multiple entries are
	// configured in the file. The environment overlay exposes one explicit entry
	// for simple deployments through TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_ID and
	// TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_FILE.
	TenantSealLocalWrappers []TenantSealLocalWrapper `json:"tenant_seal_local_wrappers,omitempty"`
	// TenantSealPKCS11Wrappers name the wrappers the isolated signer holds under
	// operator HSM keys (A123). A tenant domain KEK migrated to one of them never
	// reaches the control plane: the signer creates, opens and uses it, and the
	// database stores only its wrapped form. The signer's own tenant KEK file
	// (--tenant-kek-config) maps each ID to its HSM key; this list is the control
	// plane's exact allowlist. The environment overlay exposes one entry through
	// TRSTCTL_TENANT_SEAL_PKCS11_WRAPPER_ID.
	TenantSealPKCS11Wrappers []TenantSealPKCS11Wrapper `json:"tenant_seal_pkcs11_wrappers,omitempty"`
	// TenantSealKMSWrappers name the wrappers the isolated signer keeps as
	// wrapper keys under a cloud KMS key through its KMS wrap adapter
	// (OD-10). As with pkcs11, a tenant domain KEK migrated to one never
	// reaches the control plane. The signer's tenant KEK file maps each ID
	// to its KMS key and sets the optional cache time limit; this list is
	// the control plane's exact allowlist. The environment overlay exposes
	// one entry through TRSTCTL_TENANT_SEAL_KMS_WRAPPER_ID.
	TenantSealKMSWrappers []TenantSealKMSWrapper `json:"tenant_seal_kms_wrappers,omitempty"`
	// IdempotencyResultFleetReady is the operator assertion that every writer
	// sharing this PostgreSQL database understands sealed-row-v1 and durable
	// indeterminate claims. Startup then installs the incompatible sealed-only
	// database floor after draining legacy rows. It is never inferred from one
	// process seeing zero legacy rows.
	IdempotencyResultFleetReady bool `json:"idempotency_result_fleet_ready,omitempty"`
	// SecretRotationHistoryFleetReady is the operator assertion that every old
	// process capable of reading, exporting, or writing schema-v1 scheduler runs
	// has been stopped. Startup may then replace unsafe retained error bytes with
	// a signed generation rewrite. It is never inferred from one replica's scan.
	SecretRotationHistoryFleetReady bool `json:"secret_rotation_history_fleet_ready,omitempty"`
	// EnableAPI turns on the served secrets/identity surface (GAP-006): the secret
	// store (CRUD + rotation), one-time secret sharing, the dynamic PKI secret, and
	// machine login under /api/v1/secrets/*. OFF by default (fail closed): an upgrade
	// does not silently expose a secrets surface. When on, the served secret store
	// seals values under the KEK above (envelope encryption at rest, AN-8); every route
	// is auth-gated, tenant-scoped under RLS (AN-1), idempotent (AN-5), and
	// event-sourced (AN-2).
	EnableAPI bool `json:"enable_api,omitempty"`
	// AuthSecretFile is the path to the HMAC key the served machine-login token method
	// verifies a workload token against (authmethod/F58). When set (and EnableAPI is
	// on) the login route accepts the "token" method; when unset, the login route
	// reports the method is not configured while the secret store / share / pki
	// sub-features still work. Like the KEK, it is created (random, 0600) on first boot
	// if absent. The key is held as []byte and never logged (AN-8).
	AuthSecretFile string `json:"auth_secret_file,omitempty"`
	// AuthTokenTenantID pins the builtin HMAC machine-token authority to exactly
	// one tenant. The verifier secret is deployment-wide, so serving it without a
	// tenant pin would let a holder mint credentials for neighboring tenants.
	AuthTokenTenantID string `json:"auth_token_tenant_id,omitempty"`
	// AuthTokenScopes are the exact API permissions a successful builtin-token
	// exchange receives. They must be explicit; an empty grant fails closed.
	AuthTokenScopes []string `json:"auth_token_scopes,omitempty"`
	// GitleaksBin points at the pinned Gitleaks v8.27.2 binary used by the served
	// code/CI secret scan route. Served scans require an absolute path here or
	// in TRSTCTL_GITLEAKS_BIN.
	GitleaksBin string `json:"gitleaks_bin,omitempty"`
	// ScanRoots lists operator-mounted parent directories. Served local scans
	// read only the requesting tenant's UUID-named child below each parent;
	// a missing child or empty list grants no local path. Keep the process
	// temporary directory outside these parents. Worker-owned clones have
	// their own one-scan root.
	ScanRoots []string `json:"scan_roots,omitempty"`
	// DriftRoots lists operator-owned parents of UUID-named tenant drift
	// directories. Empty or a missing tenant child disables local drift reads;
	// scan_roots never grants this access.
	DriftRoots []string `json:"drift_roots,omitempty"`
	// MachineAuth configures the non-token machine-auth login methods exposed by
	// POST /api/v1/secrets/login. Each entry is either tenant-pinned with tenant_id
	// or token-bound with tenant_claim; otherwise a credential could be replayed
	// across tenant headers.
	MachineAuth []MachineAuthMethod `json:"machine_auth,omitempty"`
	// MachineAuthSingleUseLimit bounds each tenant's live single-use records of
	// machine-login and token-exchange tokens (M4-L2): a token that would be
	// one more is refused with 429 and a Retry-After until older ones expire.
	// Zero means DefaultMachineAuthSingleUseLimit; at most 10,000,000.
	MachineAuthSingleUseLimit int `json:"machine_auth_single_use_limit,omitempty"`
	// ScanWebhooks are provider-native repository webhooks (P6): GitHub signs
	// each delivery with the hook's own secret, and a push it verifies queues a
	// repository secret scan for the hook's tenant.
	ScanWebhooks []SecretScanWebhook `json:"scan_webhooks,omitempty"`
	// RepositoryClonePrivateCIDRs is the operator ceiling for tenant-approved
	// private HTTPS Git clones. Empty keeps all repository clones public-only.
	RepositoryClonePrivateCIDRs []string `json:"repository_clone_private_cidrs,omitempty"`
	// ValidityChecks (P14) checks, on the scanning host, whether a leaked
	// secret still works. Off unless enabled.
	ValidityChecks SecretValidityChecks `json:"validity_checks,omitempty"`
}

type IngressJournalKey struct {
	ID   string `json:"id"`
	File string `json:"file"`
}

// IngressJournalKeyFiles resolves only non-secret version IDs and paths. The
// default places a distinct file beside the deployment KEK, which makes
// isolated single-node fixtures follow their own KEK path without sharing a
// process-global journal key. Runtime recovery never creates this file.
func (s Secrets) IngressJournalKeyFiles() (string, map[string]string, error) {
	if s.IngressJournalActiveKeyID == "" && len(s.IngressJournalKeys) == 0 {
		if strings.TrimSpace(s.KEKFile) == "" {
			return "", nil, errors.New("secrets.kek_file is required to locate the default ingress journal key")
		}
		return "v1", map[string]string{"v1": filepath.Join(filepath.Dir(s.KEKFile), "ingress-journal-v1.key")}, nil
	}
	if s.IngressJournalActiveKeyID == "" || len(s.IngressJournalKeys) == 0 {
		return "", nil, errors.New("secrets.ingress_journal_keys and active key id must be configured together")
	}
	paths := make(map[string]string, len(s.IngressJournalKeys))
	usedPaths := make(map[string]bool, len(s.IngressJournalKeys))
	for _, key := range s.IngressJournalKeys {
		if len(key.ID) == 0 || len(key.ID) > 128 || strings.TrimSpace(key.ID) != key.ID ||
			strings.IndexFunc(key.ID, func(r rune) bool {
				return (r < '0' || r > '9') && (r < 'A' || r > 'Z') &&
					(r < 'a' || r > 'z') && r != '-' && r != '_' && r != '.'
			}) >= 0 {
			return "", nil, errors.New("secrets.ingress_journal_keys requires a plain 1-to-128-character version id")
		}
		if strings.TrimSpace(key.File) == "" || strings.TrimSpace(key.File) != key.File {
			return "", nil, errors.New("secrets.ingress_journal_keys requires a nonempty file path")
		}
		path := filepath.Clean(key.File)
		if path == filepath.Clean(s.KEKFile) || usedPaths[path] || paths[key.ID] != "" {
			return "", nil, errors.New("secrets.ingress_journal_keys must use distinct IDs and files separate from the deployment KEK")
		}
		usedPaths[path] = true
		paths[key.ID] = path
	}
	if paths[s.IngressJournalActiveKeyID] == "" {
		return "", nil, errors.New("secrets.ingress_journal_active_key_id must name a configured version")
	}
	return s.IngressJournalActiveKeyID, paths, nil
}

// SecretValidityChecks configures leaked-secret validity checks (P14): which
// providers' checks run, which identity endpoint each provider's check calls,
// the checks' declared outbound destinations, and how many checks a second
// each provider gets.
type SecretValidityChecks struct {
	Enabled bool `json:"enabled,omitempty"`
	// Providers names the providers whose checks run (P14-L1): aws (alone
	// when empty), github, gitlab, slack, azure (Microsoft Entra ID client
	// secrets) and gcp (Google service-account keys). A GitHub, GitLab or
	// Slack token and an Entra client secret are presented to their own
	// issuer; the AWS and Google checks send only a signature.
	Providers []string `json:"providers,omitempty"`
	// Endpoints maps a provider to the base URL its check calls; the default
	// is the provider's public identity endpoint (a GitHub Enterprise
	// Server's https://host/api/v3 or a self-managed GitLab's root instead).
	Endpoints map[string]string `json:"endpoints,omitempty"`
	// Allowlist names every destination a check may call
	// (scheme://host[:port]); empty declares the default of each provider
	// whose checks run.
	Allowlist []string `json:"allowlist,omitempty"`
	// Rates maps a provider to checks per second (default 5, at most 100).
	Rates map[string]float64 `json:"rates,omitempty"`
}

// Validate checks the validity-check configuration.
func (v SecretValidityChecks) Validate() error {
	known := strings.Join(validity.Providers(), ", ")
	named := map[string]bool{}
	for _, provider := range v.Providers {
		if !validity.KnownProvider(provider) || named[provider] {
			return fmt.Errorf("secrets.validity_checks.providers: %q must be one of %s, named once", provider, known)
		}
		named[provider] = true
	}
	for provider, endpoint := range v.Endpoints {
		u, err := url.Parse(endpoint)
		if !validity.KnownProvider(provider) || err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("secrets.validity_checks.endpoints: %q must name one of %s with an https URL", provider, known)
		}
	}
	for _, entry := range v.Allowlist {
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
			return fmt.Errorf("secrets.validity_checks.allowlist: %q must be https://host[:port]", entry)
		}
	}
	for provider, rate := range v.Rates {
		if !validity.KnownProvider(provider) || rate <= 0 || rate > 100 {
			return fmt.Errorf("secrets.validity_checks.rates: %q must name one of %s with a rate above 0 and at most 100", provider, known)
		}
	}
	return nil
}

// SecretScanWebhook is one provider-native repository webhook endpoint,
// POST /api/v1/secrets/scans/hooks/{id}.
type SecretScanWebhook struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	// Provider is github (X-Hub-Signature-256 over the body), gitlab (the
	// hook's signing token, webhook-signature over webhook-id, timestamp and
	// body, or its secret token in X-Gitlab-Token; OD-3) or bitbucket
	// (X-Hub-Signature, HMAC-SHA256 over the body; OD-3).
	Provider string `json:"provider"`
	// SecretRef holds the hook's signing secret (file: or secret://): for
	// gitlab, a signing token (whsec_...) or the secret token.
	SecretRef string `json:"secret_ref"`
	// CloneCredentialRef holds the access token a pushed private repository
	// clones with (OD-1; file: or secret://); CloneCredentialUsername is the
	// user it clones as, by default the provider's (x-access-token).
	CloneCredentialRef      string `json:"clone_credential_ref,omitempty"`
	CloneCredentialUsername string `json:"clone_credential_username,omitempty"`
	// CloneOrigin is the exact HTTPS origin allowed to receive the hook's clone
	// credential, for example https://git.example.com (without a path).
	CloneOrigin string `json:"clone_origin,omitempty"`
	// ClonePrivateEgressCIDRs grants a signed hook only these operator-pinned
	// private clone networks. The clone origin remains exact and HTTPS.
	ClonePrivateEgressCIDRs []string `json:"clone_private_egress_cidrs,omitempty"`
}

// Transit configures the encryption-as-a-service keyring's durability.
// KeyringDir is where the transit keyring is sealed at rest under the
// deployment KEK (AN-8). Empty keeps the keyring in memory only — transit keys
// then do not survive a restart, and every ciphertext under them becomes
// permanently undecryptable when the process stops. Persistence also requires
// the deployment KEK (secrets.kek_file): key material is sealed at rest or it
// is not written at all.
type Transit struct {
	KeyringDir string `json:"keyring_dir,omitempty"`
}

// TenantSealLocalWrapper maps one non-secret stable reference to an existing
// local wrapper-key file. trstctl never creates this file: independent custody
// is useful only when the operator provisions and controls it separately.
type TenantSealLocalWrapper struct {
	ID   string `json:"id"`
	File string `json:"file"`
	// AllowedTenants lists the tenant IDs that may place their key domain
	// under this wrapper (C0302). Empty leaves it open to every tenant.
	AllowedTenants []string `json:"allowed_tenants,omitempty"`
}

// TenantSealPKCS11Wrapper names one wrapper the signer holds under an HSM key.
type TenantSealPKCS11Wrapper struct {
	ID string `json:"id"`
	// AllowedTenants: as on a local wrapper (C0302).
	AllowedTenants []string `json:"allowed_tenants,omitempty"`
}

// TenantSealKMSWrapper is one signer-held wrapper under a cloud KMS key
// (OD-10).
type TenantSealKMSWrapper struct {
	ID string `json:"id"`
	// AllowedTenants: as on a local wrapper (C0302).
	AllowedTenants []string `json:"allowed_tenants,omitempty"`
}

// MachineAuthMethod configures one served workload-login method.
type MachineAuthMethod struct {
	Name            string   `json:"name"`
	TenantID        string   `json:"tenant_id,omitempty"`
	TenantClaim     string   `json:"tenant_claim,omitempty"`
	Issuer          string   `json:"issuer,omitempty"`
	Audience        string   `json:"audience,omitempty"`
	JWKSFile        string   `json:"jwks_file,omitempty"`
	JWKSJSON        string   `json:"jwks_json,omitempty"`
	SubjectClaim    string   `json:"subject_claim,omitempty"`
	PrincipalPrefix string   `json:"principal_prefix,omitempty"`
	Scopes          []string `json:"scopes,omitempty"`
	ScopesClaim     string   `json:"scopes_claim,omitempty"`
	// BoundSubjects (oidc and jwt) are patterns of which the token's subject
	// claim must match one; * stands for any characters. BoundClaims names
	// claims that must each match one of their patterns. An issuer that many
	// customers share needs one of the two.
	BoundSubjects          []string            `json:"bound_subjects,omitempty"`
	BoundClaims            map[string][]string `json:"bound_claims,omitempty"`
	AllowedNamespaces      []string            `json:"allowed_namespaces,omitempty"`
	AllowedServiceAccounts []string            `json:"allowed_service_accounts,omitempty"`
	AllowedAccounts        []string            `json:"allowed_accounts,omitempty"`
	AllowedARNs            []string            `json:"allowed_arns,omitempty"`
	AllowedProjects        []string            `json:"allowed_projects,omitempty"`
	AllowedAzureTenants    []string            `json:"allowed_azure_tenants,omitempty"`
	STSEndpoint            string              `json:"sts_endpoint,omitempty"`
	// ServerID is the exact trstctl relying-party value signed into AWS IAM
	// GetCallerIdentity proofs through X-Trstctl-AWS-IAM-Server-ID.
	ServerID string `json:"server_id,omitempty"`
	// AllowTokenReuse (kubernetes, gcp and azure only, A238-L8) lets the same
	// token log in again until it expires. Off by default: like an oidc or jwt
	// token, each one logs in once. Turn it on only for a method whose clients
	// present a platform-managed token more than once — the CSI secrets driver
	// presents the kubelet's projected token until the kubelet rotates it.
	AllowTokenReuse bool `json:"allow_token_reuse,omitempty"`
	// ExchangeUses (every method but aws-iam, M4-L4) is how many token
	// exchanges (POST /oauth2/token) one subject token may make before it
	// expires: 1 to MaxMachineAuthExchangeUses, 0 means 1. RFC 8693 does not
	// require single use; a pod that exchanges its kubelet-projected token
	// more than once per rotation sets it.
	ExchangeUses int `json:"exchange_uses,omitempty"`
	// ExchangeAudiences (every method but aws-iam) limits the audiences a token
	// exchange may ask for. Without it any audience is granted. With it a job
	// gets only the audiences of the rules whose subject matches it.
	ExchangeAudiences []ExchangeAudienceRule `json:"exchange_audiences,omitempty"`
}

// ExchangeAudienceRule gives the jobs whose subject matches Subject (* stands
// for any characters, empty for every job of the method) these audiences.
type ExchangeAudienceRule struct {
	Subject   string   `json:"subject,omitempty"`
	Audiences []string `json:"audiences"`
}

// MaxMachineAuthExchangeUses bounds a method's exchange_uses (M4-L4).
const MaxMachineAuthExchangeUses = 10

// AI configures the served AI / RCA / NL-query / MCP surface (SURFACE-003; F75/F76/
// F77/F78) under /api/v1/ai/* and /api/v1/mcp/*. It is OFF by default (fail closed): an
// upgrade does not silently expose an AI surface. When on, the MCP surface remains
// read-only unless MCPWriteTools is explicitly enabled. All calls are tenant-scoped
// under RLS (the tenant is the authenticated principal's, never a request field —
// AN-1), auth-gated, and rate-limited. The AI
// MODEL is AIR-GAPPED / OPT-IN by product posture: with no model configured (the
// default) grounding + citations still work and nothing phones home; when a model is
// configured the boundary redactor + residual-entropy refuse-gate sit between any
// prompt and the model (AN-8).
type AI struct {
	// EnableAPI turns on the served AI/RCA/MCP surface. OFF by default (fail closed).
	EnableAPI bool `json:"enable_api,omitempty"`
	// MCPIdentity is the workload identity the served MCP server presents (dogfooding
	// the F61 broker). Informational; empty is fine.
	MCPIdentity string `json:"mcp_identity,omitempty"`
	// MCPWriteTools exposes policy-gated write tools such as issue_certificate and
	// rotate_certificate. Default false keeps MCP investigation read-only/fail-closed.
	MCPWriteTools bool `json:"mcp_write_tools,omitempty"`
	// RateMax bounds the per-(caller,tool) MCP call count per RateWindow
	// (enumeration-abuse protection). Zero selects a conservative default.
	RateMax int `json:"rate_max,omitempty"`
	// RateWindowSeconds is the MCP rate-limit window in seconds. Zero selects one
	// minute.
	RateWindowSeconds int `json:"rate_window_seconds,omitempty"`
	// Model configures the optional reasoning model. Mode "off" is the default and
	// means no prompt egress. Mode "local" targets an operator-owned Ollama/vLLM
	// completion endpoint. Mode "cloud" requires AllowEgress=true so cloud prompt
	// egress is a deliberate, inspectable choice.
	Model AIModel `json:"model,omitempty"`
}

// AIModel configures the optional model adapter behind the served AI surface. It
// carries no credentials by design: secrets belong in operator-managed network
// controls or a future secret-backed auth mechanism, not in JSON/string config.
type AIModel struct {
	Mode        string `json:"mode,omitempty"`         // off | local | cloud
	Runtime     string `json:"runtime,omitempty"`      // local: ollama | vllm
	Provider    string `json:"provider,omitempty"`     // cloud: provider/gateway label
	Endpoint    string `json:"endpoint,omitempty"`     // completion endpoint; never echoed in full
	Name        string `json:"name,omitempty"`         // model name at the endpoint
	AllowEgress bool   `json:"allow_egress,omitempty"` // required only for cloud mode
	// AllowPII consents to sending personal/identifying data (emails, IPs,
	// OIDC/SPIFFE subjects, hostnames, person names) to the configured model
	// (PRIVACY-005). Default false is default-private: such data is redacted before
	// any prompt egress. Set true only after confirming the model provider's data
	// retention/use terms and that egress of subject data is permitted.
	AllowPII bool `json:"allow_pii,omitempty"`
	// BlockPII, when true and AllowPII is false, refuses any prompt that still
	// carries personal/identifying data after secret redaction rather than redacting
	// it in place. Use this for a strict fail-closed posture. Ignored when AllowPII
	// is true.
	BlockPII bool `json:"block_pii,omitempty"`
}

// RateWindow returns the MCP rate-limit window, defaulting to one minute.
func (a AI) RateWindow() time.Duration {
	if a.RateWindowSeconds <= 0 {
		return time.Minute
	}
	return time.Duration(a.RateWindowSeconds) * time.Second
}

// ModeValue normalizes the configured model mode. Empty means off, so old configs
// keep the air-gapped default.
func (m AIModel) ModeValue() string {
	mode := strings.ToLower(strings.TrimSpace(m.Mode))
	if mode == "" {
		return AIModelOff
	}
	return mode
}

// Signer configures the out-of-process signing service (AN-4 / R3.2). In "child"
// mode the control plane supervises trstctl-signer as a child process (single
// binary); in "external" mode it connects to a separately deployed signer over
// either a co-located UDS (Socket) or — across nodes — a mutually-authenticated
// mTLS channel (MTLSAddress + the mTLS material, SIGNER-005). KeyStoreDir is where
// the signer seals its keys at rest so a restart preserves the issuing CA rather
// than rotating it; the keys are sealed with the same KEK as credentials
// (Secrets.KEKFile).
type Signer struct {
	// TrustOperatorCommand is displayed as plain text on the waiting page for
	// an external signer. trstctl never executes it.
	TrustOperatorCommand string `json:"trust_operator_command,omitempty"`

	Mode   string `json:"mode"`   // "child" (default) or "external"
	Socket string `json:"socket"` // UDS path; in external mode use this OR the mTLS fields
	// CallTimeout bounds every signer RPC that lacks a tighter caller
	// deadline, so a hung signer fails closed instead of stalling issuance
	// (OPS-TIMEOUTS-001). Default "10s"; bounds 1s..2m.
	CallTimeout    string `json:"call_timeout,omitempty"`
	KeyStoreDir    string `json:"key_store_dir"`    // sealed key persistence directory
	AuthSecretFile string `json:"auth_secret_file"` // signer-side verifier secret path; do not expose to the control plane in production
	// AuthTokenCommand is an independent approval-token authority. The control
	// plane writes sign-intent JSON to stdin and reads a base64 token from stdout.
	AuthTokenCommand string `json:"auth_token_command,omitempty"`
	// Authority is the approval authority the control plane asks before each
	// privileged signature.
	Authority SignerAuthority `json:"authority,omitempty"`
	// TenantApproversDir is a directory of "<tenant-id>.pem" files the child
	// signer pins: the public keys of each listed tenant's own sign approver.
	// A CA key sealed to a listed tenant signs only with that tenant's fresh
	// approval. An external signer takes the same directory as
	// --tenant-approvers on its own host.
	TenantApproversDir string `json:"tenant_approvers_dir,omitempty"`
	// TenantApprovalCommand carries a signing request to the tenant's own
	// approver and returns its approval. The control plane writes the request
	// JSON to stdin and reads a base64 approval from stdout. The command is a
	// messenger: the approver key and its policy stay on the tenant's side.
	TenantApprovalCommand string `json:"tenant_approval_command,omitempty"`
	// AllowCoResidentAuthorizer is an evaluation-only escape hatch that lets the
	// control plane load AuthSecretFile and mint signer tokens locally. Production-
	// like external NATS deployments reject it.
	AllowCoResidentAuthorizer bool `json:"allow_co_resident_authorizer,omitempty"`
	// AllowInsecureDevNonLinux is a local-development-only escape hatch for
	// running child signer mode on non-Linux hosts. Without it, trstctl-signer
	// refuses unsupported hardening targets instead of silently dropping
	// core-dump/ptrace controls, UDS peer UID binding, and locked memory.
	AllowInsecureDevNonLinux bool `json:"allow_insecure_dev_nonlinux,omitempty"`
	// AutoTrust controls the first-boot AGID verdict-key trust step in child
	// mode. "auto" (the default) lets the control plane run the signer's own
	// one-shot provisioning command when the signer has no trust yet; "off"
	// keeps the manual operator step. External signers never auto-provision.
	AutoTrust string `json:"auto_trust,omitempty"`

	// Cross-node mTLS transport for an external signer (SIGNER-005 / design §3,§5.2).
	// When MTLSAddress is set in external mode the control plane dials the signer
	// over TLS 1.3 mutual auth, presenting MTLSCertFile/MTLSKeyFile, verifying the
	// signer against MTLSPeerCAFile, and PINNING the signer's key (MTLSPeerPin). It
	// is the cross-host alternative to a shared Socket; exactly one of Socket or
	// MTLSAddress must be set in external mode, and a partial mTLS block fails
	// closed at startup. MTLSServerName is the signer certificate's expected SAN.
	MTLSAddress    string `json:"mtls_address,omitempty"`      // host:port of the signer's mTLS listener
	MTLSServerName string `json:"mtls_server_name,omitempty"`  // expected SAN on the signer certificate
	MTLSCertFile   string `json:"mtls_cert_file,omitempty"`    // control-plane client certificate (PEM)
	MTLSKeyFile    string `json:"mtls_key_file,omitempty"`     // control-plane client key (PEM)
	MTLSPeerCAFile string `json:"mtls_peer_ca_file,omitempty"` // CA bundle anchoring the signer certificate (PEM)
	MTLSPeerPin    string `json:"mtls_peer_pin,omitempty"`     // hex SHA-256 of the signer certificate's public key

	// TenantKEKConfig is the signer-local tenant KEK custody file (A123) a
	// child signer receives as --tenant-kek-config: the PKCS#11 token and the
	// HSM keys that wrap tenant domain KEKs (a cgo signer build, the
	// signer-hsm image), and the wrapper keys a cloud KMS key wraps through
	// the KMS wrap adapter, with the optional cache time limit (OD-10). It
	// needs the BYOK license. An external signer takes the flag directly.
	TenantKEKConfig string `json:"tenant_kek_config,omitempty"`
}

const (
	// SignerChild supervises trstctl-signer as a child process (single binary).
	SignerChild = "child"
	// SignerExternal connects to a separately deployed signer over a UDS (Socket)
	// or, across nodes, an mTLS channel (MTLSAddress, SIGNER-005).
	SignerExternal = "external"

	// SignerAutoTrustAuto lets a child-mode control plane run the signer's own
	// one-shot AGID trust provisioning on first boot. SignerAutoTrustOff keeps
	// the manual operator step.
	SignerAutoTrustAuto = "auto"
	SignerAutoTrustOff  = "off"
)

// MTLSEnabled reports whether the external signer is reached over the cross-node
// mTLS channel rather than a co-located UDS.
func (s Signer) MTLSEnabled() bool { return s.MTLSAddress != "" }

// CA configures the assembled issuing CA. CertFile is where its self-signed
// certificate is persisted; reusing it (with the signer's persisted key) keeps
// the CA stable across restarts (R3.2 — no silent rotation). PublicCertFile is
// an optional certificate-only mirror for less-privileged clients that must not
// receive the control plane's private data volume.
type CA struct {
	CertFile       string `json:"cert_file"`
	PublicCertFile string `json:"public_cert_file,omitempty"`
	// TenantDNSNamespaces are deployment-owned grants for the shared platform
	// CA. A tenant profile cannot add names to this map. Multi-tenant issuance
	// without a grant fails closed; a one-tenant evaluation keeps its default.
	TenantDNSNamespaces tenantnames.Grants `json:"tenant_dns_namespaces,omitempty"`

	// Served-leaf issuance profile (PKIGOV-001). These RFC 5280 / CA-Browser-Forum
	// pointers are stamped on every leaf the served binary mints so relying parties
	// can locate revocation status and build the chain. They are operator-supplied
	// because the URLs are deployment-specific; the Subject Key Identifier is always
	// set regardless. The binary now serves OCSP at /ocsp/{tenant} and a CRL at
	// /crl/{tenant} (EXC-REVOKE-01). Use {tenant_id} in the configured route;
	// issuance expands it for each tenant. A legacy route ending in a tenant UUID
	// is also rebound to the issuing tenant. Issuer-wide external responders
	// retain their configured URLs.
	CRLDistributionPoints []string `json:"crl_distribution_points,omitempty"`
	OCSPServers           []string `json:"ocsp_servers,omitempty"`
	IssuerURLs            []string `json:"issuer_urls,omitempty"`
	// PublicationBaseURL opts the built-in issuer into publishing its public
	// certificate, plus tenant-bound CRL and OCSP addresses. Never infer it
	// from a request Host header, a proxy header or the console's login URL.
	PublicationBaseURL string `json:"publication_base_url,omitempty"`
	// PublicationHTTPAddr opens a second listener that serves the public CRL,
	// OCSP and issuer-certificate routes over plain HTTP, and nothing else. The
	// objects are signed, and stock revocation clients fetch them that way.
	PublicationHTTPAddr string `json:"publication_http_addr,omitempty"`
	// HierarchyRevocationBaseURL is the operator-owned origin that serves the
	// exact managed-CA CRL and OCSP routes. Ordinary ca.* leaf pointers are for
	// the built-in issuer and must not be stamped on another authority's leaf.
	HierarchyRevocationBaseURL string `json:"hierarchy_revocation_base_url,omitempty"`
	// CertificatePolicyOIDs are placed in the certificatePolicies extension. The
	// default is a single private-enterprise policy OID identifying trstctl
	// issuance; override it with your CP/CPS policy OID(s).
	CertificatePolicyOIDs []string `json:"certificate_policy_oids,omitempty"`

	// DefaultProfile is the certificate-profile name applied to the served mint
	// (PKIGOV-002). When set and the named profile resolves for the tenant, the
	// served issuance is validated against it (validity/EKU/key/DNS-suffix) and an
	// out-of-profile request is rejected with an issuance.profile_evaluated deny
	// event. Empty means no served-side profile binding (the prior behavior).
	DefaultProfile string `json:"default_profile,omitempty"`

	// Policy gates the served issue/deploy/revoke path with the OPA/Rego default-deny
	// engine, the RA scope split, and dual-control approval (EXC-WIRE-03; closes
	// SEC-002/SEC-005/CORRECT-003, the served half of RED-004). The zero value leaves
	// enforcement off so an upgrade does not silently start denying; turn it on per
	// deployment.
	Policy PolicyGate `json:"policy,omitempty"`

	// GovernanceMode is the issuance-governance posture (PKIGOV-003). The empty value
	// (and "standard") leave the individual controls independent — each is enabled on
	// its own. "regulated" is the single coherent switch a compliance deployment sets:
	// it FAILS STARTUP unless ALL of the regulated controls are coherently present
	// together — the OPA policy gate, distinct-approver (four-eyes) dual control with a
	// bound approval threshold, a bound default certificate profile, revocation
	// publication (CRL DP and/or OCSP), and — when RequireFIPS is set — an active FIPS
	// 140-3 module. A deployment cannot half-enable a regulated posture and silently
	// drop a control.
	GovernanceMode string `json:"governance_mode,omitempty"`

	// RequireFIPS, in regulated mode, additionally requires the FIPS 140-3
	// cryptographic module to be active for this process (built with GOFIPS140 or run
	// with GODEBUG=fips140=on). When set and the module is inactive, startup fails
	// closed — the same posture as the --fips / TRSTCTL_FIPS assertion, declared in
	// the regulated config so the requirement travels with the deployment. Ignored
	// outside regulated mode.
	RequireFIPS bool `json:"require_fips,omitempty"`

	// CeremonyMinApprovals is the fewest custodian approvals a CA key ceremony may
	// ask for, in addition to its opener (F264). A request may raise the threshold
	// but never lower it below this floor. 0 keeps the default floor of 1 (two
	// people: the opener and one approver); regulated governance raises the floor
	// to at least 2.
	CeremonyMinApprovals int `json:"ceremony_min_approvals,omitempty"`

	// RolloverDraftBandMonths opts into scheduled CA rollover drafts (A216):
	// when an authority's remaining life enters this CA calendar band (36, 24,
	// 12, 6 or 3 months), the leader opens a re-key ceremony for it, with the
	// reviewed plan, that custodians approve and a person executes. 0 (the
	// default) drafts nothing.
	RolloverDraftBandMonths int `json:"rollover_draft_band_months,omitempty"`
}

// AgentChannel configures the served agent ↔ control-plane steady-state mTLS gRPC
// channel (WIRE-004 / OPS-005): the listener an enrolled agent connects to in order to
// heartbeat its inventory/status and renew its own client certificate. The AGENT CA
// (whose key is custodied in the signer, AN-4) anchors both the channel's server
// certificate and the agents' client certificates. The channel is tenant-scoped by the
// agent's verified certificate (AN-1), event-sourced (AN-2), idempotent (AN-5).
type AgentChannel struct {
	// Enabled mounts the served agent gRPC channel on Addr. OFF by default (fail
	// closed): the bootstrap path still mints agent certs, but there is no steady-state
	// listener until an operator opts in. Requires a signer (the agent CA is custodied
	// there) — enabling it without one is a startup error.
	Enabled bool `json:"enabled,omitempty"`
	// Addr is the agent channel's mTLS gRPC listen address. Empty defaults to ":9443"
	// (the port the shipped fleet manifests point agents at).
	Addr string `json:"addr,omitempty"`
	// PublicAddress is the exact host:port an operator should give an agent. Addr is
	// only where this process listens; a container port, Service, load balancer, or
	// reverse tunnel can publish it somewhere else. Empty is allowed, but the web
	// console then refuses to guess an install command.
	PublicAddress string `json:"public_address,omitempty"`
	// HTTPRenewalAddr is the dedicated embedded-client HTTPS renewal listener. It is
	// served only when Enabled is true, uses the same signer-custodied agent CA as the
	// gRPC channel, and requires verified agent client certificates. Empty defaults to
	// ":9444".
	HTTPRenewalAddr string `json:"http_renewal_addr,omitempty"`
	// ServerName is the DNS SAN the channel's server certificate carries — the name
	// agents set as their --server-name when they pin/verify the control plane.
	// Loopback SANs are always added so a co-located agent can verify a localhost
	// connection. Empty is allowed (loopback-only SANs).
	ServerName string `json:"server_name,omitempty"`
	// CACertFile is where the agent CA certificate is persisted so the agent CA is
	// stable across restarts (an agent's pinned CA does not change on a restart).
	// Empty defaults to "data/ca/agent-ca.crt".
	CACertFile string `json:"ca_cert_file,omitempty"`
	// HeartbeatInterval is the next-beat hint returned to agents (a Go duration, e.g.
	// "30s"). Empty selects a conservative default.
	HeartbeatInterval string `json:"heartbeat_interval,omitempty"`
	// ClaimableJobKinds are the estate-touching job kinds enrolled agents may claim
	// and execute (A1): connector.deploy, connector.rollback, connector.test,
	// endpoint.verify, endpoint.renew, discovery.run, revocation.probe,
	// adcs.inventory, trust.distribute, agent.upgrade, cmdb.sync.
	//
	// Empty — the default — means the job ledger is served but hands nothing out.
	// That is deliberate: a kind should be enabled when an agent-side executor for
	// it exists, and handing out work nothing can perform fills a queue while the
	// control plane's own worker stops doing it. Anything outside the allowlist is
	// dropped rather than honored, so naming ca.issue here does not move
	// CA-adjacent effects onto a host.
	ClaimableJobKinds []string `json:"claimable_job_kinds,omitempty"`
	// MaxLiveClaimsPerAgent caps how many leases ONE agent may hold at once (A66).
	// The shared agent bulkhead bounds the channel; this bounds the blast radius
	// of a single agent that claims everything and finishes nothing. At the cap
	// the channel withholds new claims until a lease completes, fails or lapses.
	// Zero, the default, means no per-agent quota.
	MaxLiveClaimsPerAgent int `json:"max_live_claims_per_agent,omitempty"`
	// UpgradePublisherKeyFile pins the Ed25519 public key (PEM) that must have signed
	// every artifact a staged upgrade campaign publishes (A68). Empty, the default,
	// accepts the operator-supplied sha256 pin alone.
	UpgradePublisherKeyFile string `json:"upgrade_publisher_key_file,omitempty"`
	// ReleasesDir holds official agent releases, one folder per version, which
	// campaigns roll out and agents download from this control plane.
	ReleasesDir string `json:"releases_dir,omitempty"`
	// ClockSkewWarning is how far an agent's clock may be from the control
	// plane's, measured on each heartbeat, before the agent is flagged (A194):
	// a Go duration, default "2m". The agent still times its own certificate
	// renewal by its own clock.
	ClockSkewWarning string `json:"clock_skew_warning,omitempty"`
	// RenewExpiredFor is how long after its certificate has ended an agent may still
	// renew it, and do nothing else with it: a Go duration of at most 720h. Empty or 0,
	// the default, refuses an expired certificate for everything.
	RenewExpiredFor string `json:"renew_expired_for,omitempty"`
	// ProbeScannedCertificates has network discovery sweeps keep the public
	// bytes of each certificate they find, with its first served issuers, and
	// has the revocation health scheduler probe CRL and OCSP for certificates
	// known only from those scans (A211). Off by default: it adds outbound
	// revocation requests from relays.
	ProbeScannedCertificates bool `json:"probe_scanned_certificates,omitempty"`
}

// DefaultAgentClockSkewWarning is the clock drift past which an agent is
// flagged when agent_channel.clock_skew_warning is unset.
const DefaultAgentClockSkewWarning = 2 * time.Minute

// maxAgentRenewExpiredFor bounds how old an expired agent certificate may be when it is
// renewed. A host that was off for longer enrolls again.
const maxAgentRenewExpiredFor = 720 * time.Hour

// RenewExpiredForDuration parses agent_channel.renew_expired_for; zero refuses every
// expired agent certificate.
func (a AgentChannel) RenewExpiredForDuration() (time.Duration, error) {
	if strings.TrimSpace(a.RenewExpiredFor) == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(a.RenewExpiredFor))
	if err != nil {
		return 0, err
	}
	if d < 0 || d > maxAgentRenewExpiredFor {
		return 0, fmt.Errorf("%s is outside 0 to %s", d, maxAgentRenewExpiredFor)
	}
	return d, nil
}

// ClockSkewWarningDuration parses agent_channel.clock_skew_warning, returning
// DefaultAgentClockSkewWarning when it is unset.
func (a AgentChannel) ClockSkewWarningDuration() (time.Duration, error) {
	if strings.TrimSpace(a.ClockSkewWarning) == "" {
		return DefaultAgentClockSkewWarning, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(a.ClockSkewWarning))
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, errors.New("must be a positive duration")
	}
	return d, nil
}

// HeartbeatIntervalDuration parses the agent channel's next-beat hint. An empty value
// returns a zero duration with no error so the caller applies its own default.
func (a AgentChannel) HeartbeatIntervalDuration() (time.Duration, error) {
	if a.HeartbeatInterval == "" {
		return 0, nil
	}
	return time.ParseDuration(a.HeartbeatInterval)
}

// PolicyGate configures the served authorization gate on the mutating issuance path
// (EXC-WIRE-03). It is part of the CA config because it governs issuance/revocation.
type PolicyGate struct {
	// Enabled turns on the served default-deny OPA/Rego policy gate: every served
	// issue/deploy/revoke transition is denied unless the policy explicitly allows it
	// (fail closed). The RA scope split (a requester cannot self-issue) is always
	// enforced for privileged transitions independent of this flag.
	Enabled bool `json:"enabled,omitempty"`
	// Module is the Rego policy document (its text). Empty uses the built-in
	// default-deny base policy (permit revoke; require a bound profile to issue/deploy).
	Module string `json:"module,omitempty"`
	// RequireApproval turns on served dual control for privileged transitions: an
	// issue/revoke is denied unless a DISTINCT approver has approved it via the served
	// approval endpoint (self-approval is rejected).
	RequireApproval bool `json:"require_approval,omitempty"`
	// RequiredApprovals is the number of distinct approvals, besides the
	// requester's, required when RequireApproval is on. Zero means the
	// two-person way, one approver, or two under regulated governance (see
	// CA.EffectiveRequiredApprovals).
	RequiredApprovals int `json:"required_approvals,omitempty"`
}

const (
	// GovernanceStandard is the default issuance-governance posture: the individual
	// controls are independent and each is enabled on its own. The empty string is
	// treated as standard.
	GovernanceStandard = "standard"
	// GovernanceRegulated is the single coherent compliance posture (PKIGOV-003): it
	// fails startup unless the OPA policy gate, four-eyes dual control, a bound
	// default certificate profile, revocation publication, and any declared FIPS
	// requirement are ALL present together.
	GovernanceRegulated = "regulated"
)

// GovernanceModeValue normalizes the configured governance mode: empty is treated
// as standard. Used by config validation and the server's startup posture.
func (c CA) GovernanceModeValue() string {
	m := strings.ToLower(strings.TrimSpace(c.GovernanceMode))
	if m == "" {
		return GovernanceStandard
	}
	return m
}

// EffectiveRequiredApprovals is how many distinct approvals, besides the
// requester's, an issue or revoke needs under dual control: the configured
// count, else one approver (the two-person way), or two under regulated
// governance, which refuses fewer.
func (c CA) EffectiveRequiredApprovals() int {
	if c.Policy.RequiredApprovals > 0 {
		return c.Policy.RequiredApprovals
	}
	if c.GovernanceModeValue() == GovernanceRegulated {
		return 2
	}
	return 1
}

// CeremonyApprovalFloor is the effective minimum custodian approvals for a CA key
// ceremony: at least 1, at least 2 under regulated governance, and never below
// the operator's ceremony_min_approvals (F264).
func (c CA) CeremonyApprovalFloor() int {
	floor := 1
	if c.GovernanceModeValue() == GovernanceRegulated {
		floor = 2
	}
	if c.CeremonyMinApprovals > floor {
		floor = c.CeremonyMinApprovals
	}
	return floor
}

// Default returns the built-in configuration: a self-contained single-node
// deployment that needs no external services.
func Default() *Config {
	return &Config{
		Server: Server{Addr: "127.0.0.1:8443", TLS: TLS{
			Mode: TLSInternal, InternalStateFile: "data/tls/internal-server.pem", InternalTrustFile: "data/tls/internal-server.crt",
		}},
		Backup:   Backup{RestoreCarryUncertain: true},
		Postgres: Postgres{Mode: PostgresBundled, DataDir: "data/postgres", Port: 5432},
		// The embedded event log fsyncs on a tight bounded cadence by default so a
		// single-node power loss bounds data loss to ~1s rather than nats-server's
		// ~2-minute default (RESIL-001). Replicas defaults to 0 here ("use the mode
		// default"): embedded forces 1, external uses DefaultExternalReplicas (3) for
		// HA (SPINE-004).
		NATS:       NATS{Mode: NATSEmbedded, StoreDir: "data/nats", SyncInterval: DefaultEmbeddedSyncInterval.String()},
		Log:        Log{Level: "info", Format: "json"},
		Lifecycle:  Lifecycle{RenewBefore: "720h", AlertBefore: "336h", NotBeforeSkew: "5m", OwnershipAttestationCadence: "2160h"}, // 30d renew, 14d alert, 5m issuance backdate, 90d ownership re-attestation
		Connectors: Connectors{HTTPTimeout: "15s"},
		AirGap:     AirGap{Enabled: false, AllowPrivate: true},
		// Telemetry is OFF by default (privacy-first) and ships NO default endpoint:
		// the project runs no public collector, so Validate rejects enabled+empty.
		Telemetry: Telemetry{Enabled: false, Endpoint: "", Interval: "24h", InstanceIDFile: "data/telemetry/instance-id"},
		// OTLP export is OFF by default. When enabled, it sends traces and audit
		// event metadata only to the operator's collector endpoint.
		OTLP: OTLP{Enabled: false, Timeout: "5s", QueueSize: 1024, ServiceName: "trstctl"},
		// Legacy audit PEM migration path. Fresh evidence keys live only in the
		// signer's sealed keystore; retention is indefinite by default.
		Audit: Audit{SigningKeyFile: "data/audit/signing-key.pem"},
		Privacy: Privacy{Retention: PrivacyRetention{
			Enabled:      true,
			Interval:     "24h",
			Owners:       "17520h",
			Identities:   "9528h",
			Certificates: "9528h",
			SSHKeys:      "4320h",
			Access:       "2160h",
			Approvals:    "9528h",
			Profiles:     "9528h",
			Attestations: "9528h",
			Agents:       "4320h",
		}},
		// Per-tenant rate limiting is on by default so the product ships with
		// backpressure; the budget is generous and tunable.
		RateLimit: RateLimit{Enabled: true, Requests: 600, Window: "1m"},
		// Per-subsystem bulkheads are conservative by default and tunable per
		// deployment size (SPINE-08-003 / AN-7).
		Bulkheads: defaultBulkheads(),
		// Automatic migration is on by default so first boot and the single-node
		// eval path apply the schema without extra steps; production deployments
		// can disable it to gate migrations behind an explicit, backed-up step.
		Migrate: Migrate{Auto: true},
		// The credential KEK persists under the data directory so sealed
		// credentials stay openable across restarts; created on first boot if absent.
		Secrets: Secrets{KEKFile: "data/secrets/kek.bin"},
		// Cloud/HSM managed-key custody is opt-in. Leaving it disabled keeps the
		// served managed-key routes fail-closed until an operator binds a backend.
		ManagedKeys: ManagedKeys{Enabled: false, Provider: ManagedKeyProviderAWS},
		// The signer runs as a supervised child by default (single binary); its
		// keys are sealed under the data directory so a restart preserves the CA.
		Signer: Signer{Mode: SignerChild, KeyStoreDir: "data/signer/keys", AuthSecretFile: "data/signer/sign-auth.bin", AllowCoResidentAuthorizer: true, AutoTrust: SignerAutoTrustAuto}, // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
		Setup:  defaultSetup(),
		Auth:   Auth{SessionSecretFile: DefaultAuthSessionSecretFile, Local: defaultAuthLocal()},
		// The issuing CA certificate persists so it is stable across restarts. A
		// baseline certificatePolicies OID is set so every served leaf carries a
		// policy (RFC 5280 / BR-thin, PKIGOV-001); CDP/AIA URLs are left empty for the
		// operator to point at their own CDP/OCSP responders. The OID is a private
		// arc under the OID Repository's example/private space — override it with your
		// CP/CPS policy OID.
		CA: CA{
			CertFile:              "data/ca/issuing-ca.crt",
			CertificatePolicyOIDs: []string{enterpriseoid.DefaultCertificatePolicy},
		},
		PCAS: PCAS{
			Recovery:    PCASRecovery{Enabled: false, OutboxTopic: "pcas.recovery-request"},
			Federation:  PCASFederation{Enabled: false, OutboxTopic: "pcas.federation-import"},
			KEM:         PCASKEM{Enabled: false, OutboxTopic: "pcas.kem-rewrap"},
			Checkpoints: PCASCheckpoints{Enabled: false, Interval: "1m", SigningKeyHandle: "pcas-checkpoint-signer", SigningAlgorithm: string(crypto.ECDSAP256)},
			Monitors:    PCASMonitors{Enabled: false, Interval: "1m"},
			Retirement:  PCASRetirement{Enabled: false, Interval: "1m", ValidityWindow: "24h"},
			Issuer:      PCASIssuer{Enabled: false},
			Staple:      PCASStaple{Enabled: false},
		},
		// Served issuance protocols (EXC-WIRE-02). Enrollment protocols are opt-in
		// until explicitly tenant-bound. That keeps a fresh binary from exposing
		// public enrollment routes that later fail or mint into a blank tenant (AN-1).
		Protocols: Protocols{
			Profile:               "",
			EvalSPIFFETrustDomain: DefaultEvalSPIFFETrustDomain,
			ACME:                  ProtocolToggle{Enabled: false},
			EST:                   ProtocolToggle{Enabled: false},
			SCEP:                  ProtocolToggle{Enabled: false},
			CMP:                   ProtocolToggle{Enabled: false},
			TSA:                   ProtocolToggle{Enabled: false},
			KMIP:                  KMIPProtocol{Enabled: false, Addr: ":5696"},
			ACMEQuota: ACMEQuota{
				MaxNonces:                          4096,
				MaxAccounts:                        2048,
				MaxPendingOrders:                   4096,
				MaxPendingAuthorizations:           8192,
				MaxPendingChallenges:               24576,
				MaxPendingOrdersPerAccount:         128,
				MaxPendingAuthorizationsPerAccount: 200,
				MaxPendingChallengesPerAccount:     600,
				MaxPendingAuthorizationsPerEAB:     400,
				MaxPendingChallengesPerEAB:         1200,
				MaxNewOrdersPerAccount:             100,
				MaxAccountMutationsPerAccount:      60,
				MaxAccountMutationsPerTenant:       600,
				MaxNewNoncesPerSource:              120,
				MaxNewAccountsPerSource:            20,
				MaxNewOrdersPerSource:              60,
				MaxAccountMutationsPerSource:       60,
				SourceWindowSeconds:                600,
				NonceTTLSeconds:                    600,
				StateTTLSeconds:                    86400,
			},
			RAKeyFile:   "data/protocols/ra-transport.key",
			TSACertFile: "data/protocols/tsa.crt",
			SPIFFE:      SPIFFEProtocol{Enabled: false},
			SSH:         ProtocolToggle{Enabled: false},
		},
	}
}

// Parse overlays a JSON or YAML document onto the defaults. Keys absent from the
// document keep their default values.
func Parse(data []byte) (*Config, error) {
	data, fromYAML, err := settingsJSON(data)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if raw := root["pcas"]; len(raw) > 0 {
		var pcasFields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &pcasFields); err != nil {
			return nil, fmt.Errorf("parse pcas config: %w", err)
		}
		if _, old := pcasFields["delegation"]; old {
			return nil, errors.New("pcas.delegation control-plane settings are retired; configure the isolated signer --keystore and use the delegation API")
		}
	}
	cfg := Default()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.UnknownSettings, err = checkConfigFields(data, fromYAML); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.normalizeExternalCATypes()
	return cfg, nil
}

// Load builds the effective configuration from defaults, then the optional file
// named by TRSTCTL_CONFIG_FILE, then environment overrides, and validates it.
// getenv is injected (pass os.Getenv) for testability.
func Load(getenv func(string) string) (*Config, error) {
	for _, old := range []string{
		"TRSTCTL_PCAS_DELEGATION_ENABLED",
		"TRSTCTL_PCAS_DELEGATION_REFRESH_INTERVAL",
		"TRSTCTL_PCAS_DELEGATION_SIGNER_STORE_DIR",
	} {
		if getenv(old) != "" {
			return nil, fmt.Errorf("%s is retired; configure the isolated signer --keystore and use the delegation API", old)
		}
	}
	cfg := Default()
	if path := getenv("TRSTCTL_CONFIG_FILE"); path != "" {
		data, err := os.ReadFile(path) // #nosec G304 -- the config loader reading the operator's own config file (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("read config file %q: %w", path, err)
		}
		parsed, err := Parse(data)
		if err != nil {
			return nil, err
		}
		cfg = parsed
	}
	cfg.applyEnv(getenv)
	cfg.shareSessionSecret()
	cfg.normalizeExternalCATypes()
	cfg.preferIndependentSignerTokens()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// preferIndependentSignerTokens turns the evaluation-only co-resident
// authorizer off when an independent token provider is configured. The
// default child signer has it on, so setting signer.auth_token_command alone
// used to be refused as conflicting with a setting the operator never chose.
func (c *Config) preferIndependentSignerTokens() {
	if strings.TrimSpace(c.Signer.AuthTokenCommand) != "" || c.Signer.Authority.Configured() {
		c.Signer.AllowCoResidentAuthorizer = false
	}
}

// applyEnv overlays TRSTCTL_*-prefixed environment variables. Only non-empty
// variables take effect, so the environment can override but not blank out
// file or default values.
func (c *Config) applyEnv(getenv func(string) string) {
	applyServerAndSpineEnv(getenv, c)
	applyLifecycleEnv(getenv, &c.Lifecycle)
	setCSV(getenv, "TRSTCTL_CONNECTORS_ENABLED", &c.Connectors.Enabled)
	setString(getenv, "TRSTCTL_CONNECTORS_HTTP_TIMEOUT", &c.Connectors.HTTPTimeout)
	setCSV(getenv, "TRSTCTL_CONNECTORS_ALLOW_PRIVATE_CIDRS", &c.Connectors.AllowPrivateCIDRs)
	setBool(getenv, "TRSTCTL_CONNECTORS_ALLOW_INSECURE_HTTP", &c.Connectors.AllowInsecureHTTP)
	setString(getenv, "TRSTCTL_CONNECTORS_ISOLATION", &c.Connectors.Isolation)
	setNotificationEnv(getenv, &c.Notifications)
	applyCodeSigningEnv(getenv, &c.CodeSigning)
	applyProviderEnv(getenv, &c.Provider)
	setServiceNowEnv(getenv, &c.ITSM.ServiceNow)
	setString(getenv, "TRSTCTL_TRUST_DISTRUST_FILE", &c.Trust.DistrustFile)
	setCSV(getenv, "TRSTCTL_TRUST_WEAK_KEY_BLOCKLIST_FILES", &c.Trust.WeakKeyBlocklistFiles)
	setBool(getenv, "TRSTCTL_AIRGAP_ENABLED", &c.AirGap.Enabled)
	setBool(getenv, "TRSTCTL_AIRGAP_ALLOW_PRIVATE", &c.AirGap.AllowPrivate)
	setCSV(getenv, "TRSTCTL_AIRGAP_ALLOW_HOSTS", &c.AirGap.AllowHosts)
	setCSV(getenv, "TRSTCTL_AIRGAP_ALLOW_CIDRS", &c.AirGap.AllowCIDRs)
	setCSV(getenv, "TRSTCTL_OUTBOUND_ENV_CREDENTIAL_REFS", &c.OutboundEnvCredentialRefs)
	c.applyOutboundEnvCredentialBindingsEnv(getenv)
	applyTelemetryEnv(getenv, &c.Telemetry, &c.OTLP)
	setString(getenv, "TRSTCTL_AUDIT_SIGNING_KEY_FILE", &c.Audit.SigningKeyFile)
	setString(getenv, "TRSTCTL_AUDIT_RETENTION", &c.Audit.Retention)
	setString(getenv, "TRSTCTL_AUDIT_ARCHIVE_DIR", &c.Audit.ArchiveDir)
	setString(getenv, "TRSTCTL_AUDIT_REPORT_RETENTION", &c.Audit.ReportRetention)
	setBool(getenv, "TRSTCTL_AUDIT_ARCHIVE_OBJECT_STORE", &c.Audit.ArchiveObjectStore)
	setString(getenv, "TRSTCTL_AUDIT_ANCHOR_INTERVAL", &c.Audit.AnchorInterval)
	setBool(getenv, "TRSTCTL_BREAKGLASS_ENABLED", &c.Breakglass.Enabled)
	setBool(getenv, "TRSTCTL_BREAKGLASS_ONLINE_ENABLED", &c.Breakglass.OnlineEnabled)
	setString(getenv, "TRSTCTL_BREAKGLASS_CA_CERT_FILE", &c.Breakglass.CACertFile)
	setString(getenv, "TRSTCTL_BREAKGLASS_PUBLIC_KEY_FILE", &c.Breakglass.PublicKeyFile)
	setString(getenv, "TRSTCTL_BREAKGLASS_OFFLINE_KIT_FILE", &c.Breakglass.OfflineKitFile)
	setString(getenv, "TRSTCTL_BREAKGLASS_OFFLINE_KIT_SHA256", &c.Breakglass.OfflineKitSHA256)
	setString(getenv, "TRSTCTL_BREAKGLASS_DEPLOYMENT_ID", &c.Breakglass.DeploymentID)
	setString(getenv, "TRSTCTL_BREAKGLASS_TENANT_ID", &c.Breakglass.TenantID)
	setString(getenv, "TRSTCTL_BREAKGLASS_SIGNER_HANDLE", &c.Breakglass.SignerHandle)
	setCSV(getenv, "TRSTCTL_BREAKGLASS_OPERATORS", &c.Breakglass.Operators)
	setInt(getenv, "TRSTCTL_BREAKGLASS_THRESHOLD", &c.Breakglass.Threshold)
	setBool(getenv, "TRSTCTL_BREAKGLASS_SINGLE_OPERATOR", &c.Breakglass.SingleOperator)
	applyPrivacyEnv(getenv, &c.Privacy)
	applyBackupEnv(getenv, &c.Backup)
	applyObjectStoreEnv(getenv, &c.ObjectStore)
	setString(getenv, "TRSTCTL_LICENSE_FILE", &c.License.File)
	setString(getenv, "TRSTCTL_LICENSE_DEPLOYMENT_ID", &c.License.DeploymentID)
	setString(getenv, "TRSTCTL_LICENSE_ENVIRONMENT", &c.License.Environment)
	setBool(getenv, "TRSTCTL_RATE_LIMIT_ENABLED", &c.RateLimit.Enabled)
	setInt(getenv, "TRSTCTL_RATE_LIMIT_REQUESTS", &c.RateLimit.Requests)
	setString(getenv, "TRSTCTL_RATE_LIMIT_WINDOW", &c.RateLimit.Window)
	applyBulkheadEnv(getenv, &c.Bulkheads)
	setBool(getenv, "TRSTCTL_MIGRATE_AUTO", &c.Migrate.Auto)
	setString(getenv, "TRSTCTL_SECRETS_KEK_FILE", &c.Secrets.KEKFile)
	setString(getenv, "TRSTCTL_SECRETS_INGRESS_JOURNAL_ACTIVE_KEY_ID", &c.Secrets.IngressJournalActiveKeyID)
	if path := getenv("TRSTCTL_SECRETS_INGRESS_JOURNAL_KEY_FILE"); path != "" {
		if c.Secrets.IngressJournalActiveKeyID == "" {
			c.Secrets.IngressJournalActiveKeyID = "v1"
		}
		found := false
		for i := range c.Secrets.IngressJournalKeys {
			if c.Secrets.IngressJournalKeys[i].ID == c.Secrets.IngressJournalActiveKeyID {
				c.Secrets.IngressJournalKeys[i].File = path
				found = true
				break
			}
		}
		if !found {
			c.Secrets.IngressJournalKeys = append(c.Secrets.IngressJournalKeys,
				IngressJournalKey{ID: c.Secrets.IngressJournalActiveKeyID, File: path})
		}
	}
	setString(getenv, "TRSTCTL_SECRETS_KEK_OPERATOR_TENANT_ID", &c.Secrets.KEKOperatorTenantID)
	setString(getenv, "TRSTCTL_SECRETS_KEK_ROTATION_SETTLE", &c.Secrets.KEKRotationSettle)
	setCSV(getenv, "TRSTCTL_SECRETS_TENANT_KEY_DOMAIN_TENANTS", &c.Secrets.TenantKeyDomainTenants)
	setString(getenv, "TRSTCTL_SECRETS_TENANT_KEY_DOMAIN_MIN_ROTATION_INTERVAL", &c.Secrets.TenantKeyDomainMinRotationInterval)
	setString(getenv, "TRSTCTL_SECRETS_DELETED_RETENTION", &c.Secrets.DeletedRetention)
	setBoolPtr(getenv, "TRSTCTL_SECRETS_ROTATION_SCHEDULER_ENABLED", &c.Secrets.RotationSchedulerEnabled)
	setString(getenv, "TRSTCTL_SECRETS_ROTATION_SCHEDULER_INTERVAL", &c.Secrets.RotationSchedulerInterval)
	setBool(getenv, "TRSTCTL_SECRETS_ENABLE_API", &c.Secrets.EnableAPI)
	setString(getenv, "TRSTCTL_SECRETS_AUTH_SECRET_FILE", &c.Secrets.AuthSecretFile)
	setString(getenv, "TRSTCTL_SECRETS_AUTH_TOKEN_TENANT_ID", &c.Secrets.AuthTokenTenantID)
	setCSV(getenv, "TRSTCTL_SECRETS_AUTH_TOKEN_SCOPES", &c.Secrets.AuthTokenScopes)
	setString(getenv, "TRSTCTL_SECRETS_GITLEAKS_BIN", &c.Secrets.GitleaksBin)
	setCSV(getenv, "TRSTCTL_SECRETS_SCAN_ROOTS", &c.Secrets.ScanRoots)
	setCSV(getenv, "TRSTCTL_SECRETS_DRIFT_ROOTS", &c.Secrets.DriftRoots)
	setCSV(getenv, "TRSTCTL_SECRETS_REPOSITORY_CLONE_PRIVATE_CIDRS", &c.Secrets.RepositoryClonePrivateCIDRs)
	setString(getenv, "TRSTCTL_TRANSIT_KEYRING_DIR", &c.Transit.KeyringDir)
	setBool(getenv, "TRSTCTL_IDEMPOTENCY_RESULT_FLEET_READY", &c.Secrets.IdempotencyResultFleetReady)
	setBool(getenv, "TRSTCTL_SECRET_ROTATION_HISTORY_FLEET_READY", &c.Secrets.SecretRotationHistoryFleetReady)
	if id := getenv("TRSTCTL_TENANT_SEAL_PKCS11_WRAPPER_ID"); id != "" {
		c.Secrets.TenantSealPKCS11Wrappers = []TenantSealPKCS11Wrapper{{ID: id}}
	}
	if id := getenv("TRSTCTL_TENANT_SEAL_KMS_WRAPPER_ID"); id != "" {
		c.Secrets.TenantSealKMSWrappers = []TenantSealKMSWrapper{{ID: id}}
	}
	localWrapperID := getenv("TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_ID")
	localWrapperFile := getenv("TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_FILE")
	if localWrapperID != "" || localWrapperFile != "" {
		c.Secrets.TenantSealLocalWrappers = []TenantSealLocalWrapper{{
			ID: localWrapperID, File: localWrapperFile,
		}}
	}
	applyManagedKeysEnv(getenv, &c.ManagedKeys)
	// Served AI / RCA / NL-query / MCP surface (SURFACE-003). OFF by default (fail
	// closed). The AI model stays air-gapped/opt-in regardless of these flags.
	setBool(getenv, "TRSTCTL_AI_ENABLE_API", &c.AI.EnableAPI)
	setString(getenv, "TRSTCTL_AI_MCP_IDENTITY", &c.AI.MCPIdentity)
	setBool(getenv, "TRSTCTL_AI_MCP_WRITE_TOOLS", &c.AI.MCPWriteTools)
	setInt(getenv, "TRSTCTL_AI_RATE_MAX", &c.AI.RateMax)
	setInt(getenv, "TRSTCTL_AI_RATE_WINDOW_SECONDS", &c.AI.RateWindowSeconds)
	setString(getenv, "TRSTCTL_AI_MODEL_MODE", &c.AI.Model.Mode)
	setString(getenv, "TRSTCTL_AI_MODEL_RUNTIME", &c.AI.Model.Runtime)
	setString(getenv, "TRSTCTL_AI_MODEL_PROVIDER", &c.AI.Model.Provider)
	setString(getenv, "TRSTCTL_AI_MODEL_ENDPOINT", &c.AI.Model.Endpoint)
	setString(getenv, "TRSTCTL_AI_MODEL_NAME", &c.AI.Model.Name)
	setBool(getenv, "TRSTCTL_AI_MODEL_ALLOW_EGRESS", &c.AI.Model.AllowEgress)
	setString(getenv, "TRSTCTL_SIGNER_MODE", &c.Signer.Mode)
	setString(getenv, "TRSTCTL_SIGNER_SOCKET", &c.Signer.Socket)
	setString(getenv, "TRSTCTL_SIGNER_CALL_TIMEOUT", &c.Signer.CallTimeout)
	setString(getenv, "TRSTCTL_SIGNER_KEY_STORE_DIR", &c.Signer.KeyStoreDir)
	setString(getenv, "TRSTCTL_SIGNER_AUTH_SECRET_FILE", &c.Signer.AuthSecretFile)
	setString(getenv, "TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND", &c.Signer.AuthTokenCommand)
	setCSV(getenv, "TRSTCTL_SIGNER_AUTHORITY_ADDRESSES", &c.Signer.Authority.Addresses)
	setString(getenv, "TRSTCTL_SIGNER_AUTHORITY_SERVER_NAME", &c.Signer.Authority.ServerName)
	setString(getenv, "TRSTCTL_SIGNER_AUTHORITY_CERT_FILE", &c.Signer.Authority.CertFile)
	setString(getenv, "TRSTCTL_SIGNER_AUTHORITY_KEY_FILE", &c.Signer.Authority.KeyFile)
	setString(getenv, "TRSTCTL_SIGNER_AUTHORITY_CA_FILE", &c.Signer.Authority.CAFile)
	setString(getenv, "TRSTCTL_SIGNER_AUTHORITY_PIN", &c.Signer.Authority.Pin)
	setBool(getenv, "TRSTCTL_PRODUCTION", &c.Production)
	setString(getenv, "TRSTCTL_SIGNER_TENANT_APPROVERS_DIR", &c.Signer.TenantApproversDir)
	setString(getenv, "TRSTCTL_SIGNER_TENANT_APPROVAL_COMMAND", &c.Signer.TenantApprovalCommand)
	setBool(getenv, "TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER", &c.Signer.AllowCoResidentAuthorizer)
	setBool(getenv, "TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX", &c.Signer.AllowInsecureDevNonLinux)
	setString(getenv, "TRSTCTL_SIGNER_TRUST_OPERATOR_COMMAND", &c.Signer.TrustOperatorCommand)
	setString(getenv, "TRSTCTL_SIGNER_AUTO_TRUST", &c.Signer.AutoTrust)
	c.Setup.KubernetesPod = getenv("KUBERNETES_SERVICE_HOST") != ""
	setBool(getenv, "TRSTCTL_REHEARSAL_COPY", &c.RehearsalCopy.Enabled)
	setString(getenv, "TRSTCTL_REHEARSAL_COPY_ADDR", &c.RehearsalCopy.Addr)
	setString(getenv, "TRSTCTL_SETUP_FIRST_RUN", &c.Setup.FirstRun)
	setString(getenv, "TRSTCTL_SETUP_SECRET_TTL", &c.Setup.SecretTTL)
	setString(getenv, "TRSTCTL_SETUP_PRINT_LINK", &c.Setup.PrintLink)
	setString(getenv, "TRSTCTL_SETUP_SECRET_FILE", &c.Setup.SecretFile) // #nosec G101 -- names a file path, not a credential value (CWE-798)
	setString(getenv, "TRSTCTL_SETUP_LINK_FILE", &c.Setup.LinkFile)
	setBool(getenv, "TRSTCTL_SETUP_CLAIM_LOOPBACK_ONLY", &c.Setup.ClaimLoopbackOnly)
	setString(getenv, "TRSTCTL_SIGNER_MTLS_ADDRESS", &c.Signer.MTLSAddress)
	setString(getenv, "TRSTCTL_SIGNER_MTLS_SERVER_NAME", &c.Signer.MTLSServerName)
	setString(getenv, "TRSTCTL_SIGNER_MTLS_CERT_FILE", &c.Signer.MTLSCertFile)
	setString(getenv, "TRSTCTL_SIGNER_MTLS_KEY_FILE", &c.Signer.MTLSKeyFile)
	setString(getenv, "TRSTCTL_SIGNER_MTLS_PEER_CA_FILE", &c.Signer.MTLSPeerCAFile)
	setString(getenv, "TRSTCTL_SIGNER_MTLS_PEER_PIN", &c.Signer.MTLSPeerPin)
	setString(getenv, "TRSTCTL_SIGNER_TENANT_KEK_CONFIG", &c.Signer.TenantKEKConfig)
	applyCAEnv(getenv, &c.CA)
	applyAgentChannelEnv(getenv, &c.AgentChannel)
	applyWorkloadIdentityEnv(getenv, &c.AttestedIssuance)
	applyEphemeralIssuanceEnv(getenv, &c.EphemeralIssuance)
	// Served issuance protocols (EXC-WIRE-02): per-protocol enable + tenant binding.
	applyProtocolsEnv(getenv, &c.Protocols)
	applyAuthEnv(getenv, &c.Auth)
	// Served WASM-plugin surface (EXC-WIRE-05; ARCH-007/SUPPLY-004). Off by default;
	// when enabled the binary loads + provenance-verifies connector plugins from the
	// directory against the trusted keys, failing closed on an unverified module.
	setBool(getenv, "TRSTCTL_PLUGINS_ENABLED", &c.Plugins.Enabled)
	setString(getenv, "TRSTCTL_PLUGINS_DIR", &c.Plugins.Dir)
	setString(getenv, "TRSTCTL_PLUGINS_CA_DIR", &c.Plugins.CADir)
	setString(getenv, "TRSTCTL_PLUGINS_DNS_DIR", &c.Plugins.DNSDir)
	setString(getenv, "TRSTCTL_PLUGINS_CONNECTOR_DIR", &c.Plugins.ConnectorDir)
	setCSV(getenv, "TRSTCTL_PLUGINS_TRUSTED_KEY_FILES", &c.Plugins.TrustedKeyFiles)
	setCSV(getenv, "TRSTCTL_PLUGINS_PINNED_DIGESTS", &c.Plugins.PinnedDigests)
	setString(getenv, "TRSTCTL_PLUGINS_HIGH_WATER_FILE", &c.Plugins.HighWaterFile)
	setCSV(getenv, "TRSTCTL_PLUGINS_CAPABILITIES", &c.Plugins.Capabilities)
	setCSV(getenv, "TRSTCTL_PLUGINS_PATH_PREFIXES", &c.Plugins.PathPrefixes)
	// Multi-replica HA (RESIL-002 / RESIL-004 / SPINE-007). Leader election defaults
	// ON (safe on a single replica, required for multi-replica); an operator can turn
	// it off explicitly. Snapshot/campaign intervals tune the SPINE-007 accelerator and
	// failover cadence.
	setBoolPtr(getenv, "TRSTCTL_HA_LEADER_ELECTION", &c.HA.LeaderElection)
	setString(getenv, "TRSTCTL_HA_LEADER_CAMPAIGN_INTERVAL", &c.HA.LeaderCampaignInterval)
	setString(getenv, "TRSTCTL_HA_SNAPSHOT_INTERVAL", &c.HA.SnapshotInterval)
	setBool(getenv, "TRSTCTL_FEDERATION_ENABLED", &c.Federation.Enabled)
	setString(getenv, "TRSTCTL_FEDERATION_CLUSTER_ID", &c.Federation.ClusterID)
	setString(getenv, "TRSTCTL_FEDERATION_REGION", &c.Federation.Region)
	setString(getenv, "TRSTCTL_FEDERATION_INTERVAL", &c.Federation.Interval)
	setString(getenv, "TRSTCTL_FEDERATION_RPO", &c.Federation.RPO)
	setString(getenv, "TRSTCTL_FEDERATION_RTO", &c.Federation.RTO)
	peer := FederationPeer{}
	setString(getenv, "TRSTCTL_FEDERATION_PEER_ID", &peer.ID)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_REGION", &peer.Region)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_NATS_URL", &peer.NATSURL)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_NATS_TLS_CA_FILE", &peer.NATSTLSCAFile)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_NATS_CREDENTIALS_FILE", &peer.NATSCredentialsFile)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_NATS_NKEY_SEED_FILE", &peer.NATSNKeySeedFile)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_NATS_EVENT_AUTH_KEY_FILE", &peer.NATSEventAuthKeyFile)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_NATS_TLS_CERT_FILE", &peer.NATSTLSCertFile)
	setString(getenv, "TRSTCTL_FEDERATION_PEER_NATS_TLS_KEY_FILE", &peer.NATSTLSKeyFile)
	setBool(getenv, "TRSTCTL_FEDERATION_PEER_ALLOW_PLAINTEXT_DEV", &peer.AllowPlaintextDev)
	setCSV(getenv, "TRSTCTL_FEDERATION_PEER_TENANTS", &peer.Tenants)
	if peer.ID != "" || peer.Region != "" || peer.NATSURL != "" {
		c.Federation.Peers = []FederationPeer{peer}
	}
	applyPCASEnv(getenv, &c.PCAS)
}

// applyWorkloadIdentityEnv exposes the attestation-gated SVID mint to the same
// container-first deployment model as the served protocol endpoints. The mint
// remains off by default; operators must opt in and name the trust domain and
// lifetime boundaries explicitly.
// applyCAEnv overlays the issuing-CA files, the regulated CA-governance posture
// (PKIGOV-003: the single coherent switch and its declared FIPS requirement) and
// the CA key-ceremony approval floor.
func applyCAEnv(getenv func(string) string, ca *CA) {
	setString(getenv, "TRSTCTL_CA_CERT_FILE", &ca.CertFile)
	setString(getenv, "TRSTCTL_CA_PUBLIC_CERT_FILE", &ca.PublicCertFile)
	setString(getenv, "TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL", &ca.HierarchyRevocationBaseURL)
	setString(getenv, "TRSTCTL_CA_PUBLICATION_BASE_URL", &ca.PublicationBaseURL)
	setString(getenv, "TRSTCTL_CA_PUBLICATION_HTTP_ADDR", &ca.PublicationHTTPAddr)
	setString(getenv, "TRSTCTL_CA_GOVERNANCE_MODE", &ca.GovernanceMode)
	// The regulated-mode startup message names these three variables, so they
	// must do what it says.
	setBool(getenv, "TRSTCTL_CA_POLICY_ENABLED", &ca.Policy.Enabled)
	setBool(getenv, "TRSTCTL_CA_POLICY_REQUIRE_APPROVAL", &ca.Policy.RequireApproval)
	setInt(getenv, "TRSTCTL_CA_POLICY_REQUIRED_APPROVALS", &ca.Policy.RequiredApprovals)
	setString(getenv, "TRSTCTL_CA_DEFAULT_PROFILE", &ca.DefaultProfile)
	setBool(getenv, "TRSTCTL_CA_REQUIRE_FIPS", &ca.RequireFIPS)
	setInt(getenv, "TRSTCTL_CA_CEREMONY_MIN_APPROVALS", &ca.CeremonyMinApprovals)
	setInt(getenv, "TRSTCTL_CA_ROLLOVER_DRAFT_BAND_MONTHS", &ca.RolloverDraftBandMonths)
}

func applyWorkloadIdentityEnv(getenv func(string) string, a *AttestedIssuance) {
	setBool(getenv, "TRSTCTL_ATTESTED_ISSUANCE_ENABLED", &a.Enabled)
	setString(getenv, "TRSTCTL_ATTESTED_ISSUANCE_TRUST_DOMAIN", &a.TrustDomain)
	setString(getenv, "TRSTCTL_ATTESTED_ISSUANCE_DEFAULT_TTL", &a.DefaultTTL)
	setString(getenv, "TRSTCTL_ATTESTED_ISSUANCE_MAX_TTL", &a.MaxTTL)
}

func applyEphemeralIssuanceEnv(getenv func(string) string, e *EphemeralIssuance) {
	setBool(getenv, "TRSTCTL_EPHEMERAL_ISSUANCE_ENABLED", &e.Enabled)
	setString(getenv, "TRSTCTL_EPHEMERAL_ISSUANCE_TRUST_DOMAIN", &e.TrustDomain)
	setString(getenv, "TRSTCTL_EPHEMERAL_ISSUANCE_DEFAULT_TTL", &e.DefaultTTL)
	setString(getenv, "TRSTCTL_EPHEMERAL_ISSUANCE_MAX_TTL", &e.MaxTTL)
	setString(getenv, "TRSTCTL_EPHEMERAL_ISSUANCE_APPROVAL_TTL", &e.ApprovalTTL)
	setInt(getenv, "TRSTCTL_EPHEMERAL_ISSUANCE_REQUIRED_APPROVALS", &e.RequiredApprovals)
}

func applyLifecycleEnv(getenv func(string) string, lifecycle *Lifecycle) {
	setString(getenv, "TRSTCTL_LIFECYCLE_RENEW_BEFORE", &lifecycle.RenewBefore)
	setString(getenv, "TRSTCTL_LIFECYCLE_ALERT_BEFORE", &lifecycle.AlertBefore)
	setString(getenv, "TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW", &lifecycle.NotBeforeSkew)
	setString(getenv, "TRSTCTL_LIFECYCLE_LEAF_VALIDITY", &lifecycle.LeafValidity)
	setString(getenv, "TRSTCTL_LIFECYCLE_OWNERSHIP_ATTESTATION_CADENCE", &lifecycle.OwnershipAttestationCadence)
	setString(getenv, "TRSTCTL_LIFECYCLE_OWNERSHIP_LAPSE", &lifecycle.OwnershipLapse)
}

func applyProviderEnv(getenv func(string) string, provider *Provider) {
	setString(getenv, "TRSTCTL_PROVIDER_OIDC_ISSUER", &provider.OIDC.Issuer)
	setString(getenv, "TRSTCTL_PROVIDER_OIDC_AUDIENCE", &provider.OIDC.Audience)
	setString(getenv, "TRSTCTL_PROVIDER_OIDC_JWKS_FILE", &provider.OIDC.JWKSFile)
	setString(getenv, "TRSTCTL_PROVIDER_OIDC_JWKS_JSON", &provider.OIDC.JWKSJSON)
	setString(getenv, "TRSTCTL_PROVIDER_OIDC_ROLE_CLAIM", &provider.OIDC.RoleClaim)
	setCSV(getenv, "TRSTCTL_PROVIDER_OIDC_ADMIN_VALUES", &provider.OIDC.AdminValues)
	setCSV(getenv, "TRSTCTL_PROVIDER_OIDC_OPERATOR_VALUES", &provider.OIDC.OperatorValues)
	setString(getenv, "TRSTCTL_PROVIDER_OIDC_MFA_CLAIM", &provider.OIDC.MFAClaim)
	setCSV(getenv, "TRSTCTL_PROVIDER_OIDC_MFA_VALUES", &provider.OIDC.MFAValues)
	setBool(getenv, "TRSTCTL_PROVIDER_SAML_ENABLED", &provider.SAML.Enabled)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_ENTITY_ID", &provider.SAML.EntityID)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_METADATA_URL", &provider.SAML.MetadataURL)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_ACS_URL", &provider.SAML.ACSURL)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_IDP_METADATA_FILE", &provider.SAML.IDPMetadataFile)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_IDP_METADATA_XML", &provider.SAML.IDPMetadataXML)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_SESSION_SECRET_FILE", &provider.SAML.SessionSecretFile)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_SESSION_TTL", &provider.SAML.SessionTTL)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_LOGIN_REDIRECT", &provider.SAML.LoginRedirect)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_SUBJECT_ATTRIBUTE", &provider.SAML.SubjectAttribute)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_EMAIL_ATTRIBUTE", &provider.SAML.EmailAttribute)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_ROLE_ATTRIBUTE", &provider.SAML.RoleAttribute)
	setCSV(getenv, "TRSTCTL_PROVIDER_SAML_ADMIN_VALUES", &provider.SAML.AdminValues)
	setCSV(getenv, "TRSTCTL_PROVIDER_SAML_OPERATOR_VALUES", &provider.SAML.OperatorValues)
	setString(getenv, "TRSTCTL_PROVIDER_SAML_MFA_ATTRIBUTE", &provider.SAML.MFAAttribute)
	setCSV(getenv, "TRSTCTL_PROVIDER_SAML_MFA_VALUES", &provider.SAML.MFAValues)
	setBool(getenv, "TRSTCTL_PROVIDER_SCIM_ENABLED", &provider.SCIM.Enabled)
	token := ProviderSCIMToken{}
	setString(getenv, "TRSTCTL_PROVIDER_SCIM_TOKEN_NAME", &token.Name)
	setString(getenv, "TRSTCTL_PROVIDER_SCIM_TOKEN_FILE", &token.TokenFile)
	if token.Name != "" || token.TokenFile != "" {
		provider.SCIM.Tokens = []ProviderSCIMToken{token}
	}
}

// applyAgentChannelEnv resolves the served agent steady-state mTLS gRPC channel
// (WIRE-004 / OPS-005).
//
// Its own named stage so the agent channel's environment reads in one place;
// applyEnv resolves every subsystem's environment, and a precedence bug hides
// most easily in one long list.
func applyAgentChannelEnv(getenv func(string) string, a *AgentChannel) {
	setBool(getenv, "TRSTCTL_AGENT_CHANNEL_ENABLED", &a.Enabled)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_ADDR", &a.Addr)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS", &a.PublicAddress)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR", &a.HTTPRenewalAddr)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_SERVER_NAME", &a.ServerName)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_CA_CERT_FILE", &a.CACertFile)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_HEARTBEAT_INTERVAL", &a.HeartbeatInterval)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_CLOCK_SKEW_WARNING", &a.ClockSkewWarning)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_RENEW_EXPIRED_FOR", &a.RenewExpiredFor)
	// The claimable-job allowlist was the ONE AgentChannel field with no env key,
	// so a container deployment could enable the channel and had no way to let an
	// agent claim anything — the ledger is served, hands nothing out, and the
	// enrolled agent idles while every surface looks healthy. Every sibling above
	// is env-settable; this closes the gap rather than leaving a compose file to
	// set a variable nothing reads.
	setCSV(getenv, "TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS", &a.ClaimableJobKinds)
	setInt(getenv, "TRSTCTL_AGENT_CHANNEL_MAX_LIVE_CLAIMS_PER_AGENT", &a.MaxLiveClaimsPerAgent)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_UPGRADE_PUBLISHER_KEY_FILE", &a.UpgradePublisherKeyFile)
	setString(getenv, "TRSTCTL_AGENT_CHANNEL_RELEASES_DIR", &a.ReleasesDir)
	setBool(getenv, "TRSTCTL_AGENT_CHANNEL_PROBE_SCANNED_CERTIFICATES", &a.ProbeScannedCertificates)
}

func applyServerAndSpineEnv(getenv func(string) string, c *Config) {
	setString(getenv, "TRSTCTL_CBOM_TLS_PROBE_OPENSSL", &c.CBOM.TLSProbeOpenSSL)
	setCSV(getenv, "TRSTCTL_CBOM_PRIVATE_EGRESS_CIDRS", &c.CBOM.PrivateEgressCIDRs)
	setCSV(getenv, "TRSTCTL_CBOM_HOST_ROOTS", &c.CBOM.HostRoots)
	setString(getenv, "TRSTCTL_SERVER_ADDR", &c.Server.Addr)
	setString(getenv, "TRSTCTL_METRICS_TOKEN_FILE", &c.Server.MetricsTokenFile)
	setString(getenv, "TRSTCTL_SERVER_TLS_MODE", &c.Server.TLS.Mode)
	setString(getenv, "TRSTCTL_SERVER_TLS_CERT_FILE", &c.Server.TLS.CertFile)
	setString(getenv, "TRSTCTL_SERVER_TLS_KEY_FILE", &c.Server.TLS.KeyFile)
	setString(getenv, "TRSTCTL_SERVER_TLS_INTERNAL_STATE_FILE", &c.Server.TLS.InternalStateFile)
	setString(getenv, "TRSTCTL_SERVER_TLS_INTERNAL_TRUST_FILE", &c.Server.TLS.InternalTrustFile)
	setCSV(getenv, "TRSTCTL_SERVER_TLS_INTERNAL_NAMES", &c.Server.TLS.InternalNames)
	setBool(getenv, "TRSTCTL_DEV_ALLOW_PLAINTEXT", &c.Server.TLS.AllowPlaintextDev)
	setString(getenv, "TRSTCTL_SERVER_TLS_MIN_VERSION", &c.Server.TLS.MinVersion)
	setCSV(getenv, "TRSTCTL_CORS_ALLOWED_ORIGINS", &c.Server.CORSAllowedOrigins)
	setCSV(getenv, "TRSTCTL_SERVER_TRUSTED_PROXIES", &c.Server.TrustedProxies)
	setString(getenv, "TRSTCTL_SERVER_PUBLIC_ORIGIN", &c.Server.PublicOrigin)
	setString(getenv, "TRSTCTL_SERVER_PUBLISHED_PORT", &c.Server.PublishedPort)
	setCSV(getenv, "TRSTCTL_SERVER_TENANT_PRIVATE_EGRESS_CIDRS", &c.Server.TenantPrivateEgressCIDRs)
	setString(getenv, "TRSTCTL_MANAGED_OFFERING_PROVIDER_TENANT_ID", &c.Server.ManagedOfferingProviderTenantID)
	setString(getenv, "TRSTCTL_POSTGRES_MODE", &c.Postgres.Mode)
	setString(getenv, "TRSTCTL_POSTGRES_DSN", &c.Postgres.DSN)
	setBool(getenv, "TRSTCTL_POSTGRES_ALLOW_PLAINTEXT", &c.Postgres.AllowPlaintext)
	setString(getenv, "TRSTCTL_POSTGRES_REWRAP_OLD_LOGIN_ROLE", &c.Postgres.RewrapOldLoginRole)
	setString(getenv, "TRSTCTL_POSTGRES_REWRAP_NEW_LOGIN_ROLE", &c.Postgres.RewrapNewLoginRole)
	setString(getenv, "TRSTCTL_POSTGRES_REWRAP_MAINTENANCE_ATTESTATION", &c.Postgres.RewrapMaintenanceAttestation)
	setString(getenv, "TRSTCTL_POSTGRES_STATEMENT_TIMEOUT", &c.Postgres.StatementTimeout)
	setString(getenv, "TRSTCTL_POSTGRES_ACQUIRE_TIMEOUT", &c.Postgres.AcquireTimeout)
	setInt(getenv, "TRSTCTL_POSTGRES_MAX_CONNS", &c.Postgres.MaxConns)
	setInt(getenv, "TRSTCTL_POSTGRES_PROBE_CONNS", &c.Postgres.ProbeConns)
	setInt(getenv, "TRSTCTL_POSTGRES_RESERVED_CONNS", &c.Postgres.ReservedConns)
	setInt(getenv, "TRSTCTL_POSTGRES_BOOKKEEPING_CONNS", &c.Postgres.BookkeepingConns)
	setInt(getenv, "TRSTCTL_POSTGRES_LOCK_CONNS", &c.Postgres.LockConns)
	setInt(getenv, "TRSTCTL_POSTGRES_RESTORE_CONNS", &c.Postgres.RestoreConns)
	setString(getenv, "TRSTCTL_POSTGRES_DATA_DIR", &c.Postgres.DataDir)
	setInt(getenv, "TRSTCTL_POSTGRES_PORT", &c.Postgres.Port)
	setString(getenv, "TRSTCTL_NATS_MODE", &c.NATS.Mode)
	setString(getenv, "TRSTCTL_NATS_URL", &c.NATS.URL)
	setString(getenv, "TRSTCTL_NATS_TLS_CA_FILE", &c.NATS.TLSCAFile)
	setString(getenv, "TRSTCTL_NATS_TLS_CERT_FILE", &c.NATS.TLSCertFile)
	setString(getenv, "TRSTCTL_NATS_TLS_KEY_FILE", &c.NATS.TLSKeyFile)
	setString(getenv, "TRSTCTL_NATS_CREDENTIALS_FILE", &c.NATS.CredentialsFile)
	setString(getenv, "TRSTCTL_NATS_NKEY_SEED_FILE", &c.NATS.NKeySeedFile)
	setString(getenv, "TRSTCTL_NATS_EVENT_AUTH_KEY_FILE", &c.NATS.EventAuthKeyFile)
	setBool(getenv, "TRSTCTL_NATS_ALLOW_PLAINTEXT_DEV", &c.NATS.AllowPlaintextDev)
	setString(getenv, "TRSTCTL_NATS_STORE_DIR", &c.NATS.StoreDir)
	setInt(getenv, "TRSTCTL_NATS_REPLICAS", &c.NATS.Replicas)
	setBool(getenv, "TRSTCTL_NATS_ALLOW_SINGLE_REPLICA", &c.NATS.AllowSingleReplica)
	setString(getenv, "TRSTCTL_NATS_SYNC_INTERVAL", &c.NATS.SyncInterval)
	setBool(getenv, "TRSTCTL_NATS_SYNC_ALWAYS", &c.NATS.SyncAlways)
	setString(getenv, "TRSTCTL_LOG_LEVEL", &c.Log.Level)
	setString(getenv, "TRSTCTL_LOG_FORMAT", &c.Log.Format)
}

func applyPCASEnv(getenv func(string) string, p *PCAS) {
	setBool(getenv, "TRSTCTL_PCAS_RECOVERY_ENABLED", &p.Recovery.Enabled)
	setString(getenv, "TRSTCTL_PCAS_RECOVERY_OUTBOX_TOPIC", &p.Recovery.OutboxTopic)
	setBool(getenv, "TRSTCTL_PCAS_FEDERATION_ENABLED", &p.Federation.Enabled)
	setString(getenv, "TRSTCTL_PCAS_FEDERATION_OUTBOX_TOPIC", &p.Federation.OutboxTopic)
	setBool(getenv, "TRSTCTL_PCAS_KEM_ENABLED", &p.KEM.Enabled)
	setString(getenv, "TRSTCTL_PCAS_KEM_OUTBOX_TOPIC", &p.KEM.OutboxTopic)
	setBool(getenv, "TRSTCTL_PCAS_CHECKPOINTS_ENABLED", &p.Checkpoints.Enabled)
	setString(getenv, "TRSTCTL_PCAS_CHECKPOINTS_INTERVAL", &p.Checkpoints.Interval)
	setString(getenv, "TRSTCTL_PCAS_CHECKPOINTS_SIGNING_KEY_HANDLE", &p.Checkpoints.SigningKeyHandle)
	setString(getenv, "TRSTCTL_PCAS_CHECKPOINTS_SIGNING_ALGORITHM", &p.Checkpoints.SigningAlgorithm)
	setBool(getenv, "TRSTCTL_PCAS_MONITORS_ENABLED", &p.Monitors.Enabled)
	setString(getenv, "TRSTCTL_PCAS_MONITORS_INTERVAL", &p.Monitors.Interval)
	setBool(getenv, "TRSTCTL_PCAS_RETIREMENT_ENABLED", &p.Retirement.Enabled)
	setString(getenv, "TRSTCTL_PCAS_RETIREMENT_INTERVAL", &p.Retirement.Interval)
	setString(getenv, "TRSTCTL_PCAS_RETIREMENT_VALIDITY_WINDOW", &p.Retirement.ValidityWindow)
	setBool(getenv, "TRSTCTL_PCAS_ISSUER_ENABLED", &p.Issuer.Enabled)
	setBool(getenv, "TRSTCTL_PCAS_STAPLE_ENABLED", &p.Staple.Enabled)
}

func applyManagedKeysEnv(getenv func(string) string, m *ManagedKeys) {
	setBool(getenv, "TRSTCTL_MANAGED_KEYS_ENABLED", &m.Enabled)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_PROVIDER", &m.Provider)
	setCSV(getenv, "TRSTCTL_MANAGED_KEYS_PROVIDERS", &m.Providers)
	setManagedKeyTenantProviders(getenv, "TRSTCTL_MANAGED_KEYS_TENANT_PROVIDERS", &m.TenantProviders)
	setManagedKeyTenantKeyLimits(getenv, "TRSTCTL_MANAGED_KEYS_TENANT_KEY_LIMITS", &m.TenantKeyLimits)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AWS_REGION", &m.AWS.Region)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AWS_ENDPOINT", &m.AWS.Endpoint)
	setBool(getenv, "TRSTCTL_MANAGED_KEYS_AWS_ALLOW_INSECURE_LOOPBACK", &m.AWS.AllowInsecureLoopback)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AWS_ACCESS_KEY_ID", &m.AWS.AccessKeyID)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_AWS_SECRET_ACCESS_KEY", &m.AWS.SecretAccessKey)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AWS_SECRET_ACCESS_KEY_FILE", &m.AWS.SecretAccessKeyFile)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_AWS_SESSION_TOKEN", &m.AWS.SessionToken)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AWS_SESSION_TOKEN_FILE", &m.AWS.SessionTokenFile)
	setCSV(getenv, "TRSTCTL_MANAGED_KEYS_AWS_PRIVATE_EGRESS_CIDRS", &m.AWS.PrivateEgressCIDRs)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_VAULT_URL", &m.Azure.VaultURL)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_ENDPOINT", &m.Azure.Endpoint)
	setBool(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_ALLOW_INSECURE_LOOPBACK", &m.Azure.AllowInsecureLoopback)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_BEARER_TOKEN", &m.Azure.BearerToken)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_BEARER_TOKEN_FILE", &m.Azure.BearerTokenFile)
	// A169: workload identity in place of the static bearer token.
	var wi ManagedKeysAzureWorkloadIdentity
	if m.Azure.WorkloadIdentity != nil {
		wi = *m.Azure.WorkloadIdentity
	}
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_TENANT_ID", &wi.TenantID)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_CLIENT_ID", &wi.ClientID)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_FEDERATED_TOKEN_FILE", &wi.FederatedTokenFile)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_AUTHORITY_HOST", &wi.AuthorityHost)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_WORKLOAD_SCOPE", &wi.Scope)
	if wi != (ManagedKeysAzureWorkloadIdentity{}) {
		m.Azure.WorkloadIdentity = &wi
	}
	setCSV(getenv, "TRSTCTL_MANAGED_KEYS_AZURE_PRIVATE_EGRESS_CIDRS", &m.Azure.PrivateEgressCIDRs)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_PARENT", &m.GCP.Parent)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_ENDPOINT", &m.GCP.Endpoint)
	setBool(getenv, "TRSTCTL_MANAGED_KEYS_GCP_ALLOW_INSECURE_LOOPBACK", &m.GCP.AllowInsecureLoopback)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_GCP_BEARER_TOKEN", &m.GCP.BearerToken)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_BEARER_TOKEN_FILE", &m.GCP.BearerTokenFile)
	// A169-L1: workload identity in place of the static bearer token.
	var gwi ManagedKeysGCPWorkloadIdentity
	if m.GCP.WorkloadIdentity != nil {
		gwi = *m.GCP.WorkloadIdentity
	}
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_AUDIENCE", &gwi.Audience)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_SUBJECT_TOKEN_FILE", &gwi.SubjectTokenFile)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_SERVICE_ACCOUNT", &gwi.ServiceAccount)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_STS_ENDPOINT", &gwi.STSEndpoint)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_IMPERSONATION_ENDPOINT", &gwi.ImpersonationEndpoint)
	if gwi != (ManagedKeysGCPWorkloadIdentity{}) {
		m.GCP.WorkloadIdentity = &gwi
	}
	setCSV(getenv, "TRSTCTL_MANAGED_KEYS_GCP_PRIVATE_EGRESS_CIDRS", &m.GCP.PrivateEgressCIDRs)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_PKCS11_MODULE_PATH", &m.PKCS11.ModulePath)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_PKCS11_TOKEN_LABEL", &m.PKCS11.TokenLabel)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_PKCS11_USER_PIN", &m.PKCS11.UserPIN)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_PKCS11_USER_PIN_FILE", &m.PKCS11.UserPINFile)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_PKCS11_KEY_LABEL_PREFIX", &m.PKCS11.KeyLabelPrefix)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_TPM2_PATH", &m.TPM2.Path)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_TPM2_OWNER_AUTH", &m.TPM2.OwnerAuth)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_TPM2_OWNER_AUTH_FILE", &m.TPM2.OwnerAuthFile)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_TPM2_KEY_AUTH", &m.TPM2.KeyAuth)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_TPM2_KEY_AUTH_FILE", &m.TPM2.KeyAuthFile)
	if raw := strings.TrimSpace(getenv("TRSTCTL_MANAGED_KEYS_TPM2_PERSISTENT_HANDLE_BASE")); raw != "" {
		if parsed, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(raw), "0x"), 16, 32); err == nil {
			m.TPM2.PersistentHandleBase = uint32(parsed)
		}
	}
	setString(getenv, "TRSTCTL_MANAGED_KEYS_YUBIHSM2_MODULE_PATH", &m.YubiHSM2.ModulePath)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_YUBIHSM2_TOKEN_LABEL", &m.YubiHSM2.TokenLabel)
	setBytes(getenv, "TRSTCTL_MANAGED_KEYS_YUBIHSM2_USER_PIN", &m.YubiHSM2.UserPIN)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_YUBIHSM2_USER_PIN_FILE", &m.YubiHSM2.UserPINFile)
	setString(getenv, "TRSTCTL_MANAGED_KEYS_YUBIHSM2_KEY_LABEL_PREFIX", &m.YubiHSM2.KeyLabelPrefix)
}

// applyAuthEnv overlays browser-auth environment knobs. The structured
// TenantMappings tables are file-only (lists of objects); scalar knobs overlay from
// the environment like the rest of the config.
func applyAuthEnv(getenv func(string) string, a *Auth) {
	setString(getenv, "TRSTCTL_AUTH_SESSION_SECRET_FILE", &a.SessionSecretFile)
	setBool(getenv, "TRSTCTL_AUTH_LOCAL_ENABLED", &a.Local.Enabled)
	setInt(getenv, "TRSTCTL_AUTH_LOCAL_MAX_CONCURRENT_HASHES", &a.Local.MaxConcurrentHashes)
	setString(getenv, "TRSTCTL_AUTH_API_TOKEN_MAX_LIFETIME", &a.APITokens.MaxLifetime)
	setBool(getenv, "TRSTCTL_AUTH_OIDC_ENABLED", &a.OIDC.Enabled)
	setString(getenv, "TRSTCTL_AUTH_OIDC_ISSUER", &a.OIDC.Issuer)
	setBool(getenv, "TRSTCTL_AUTH_OIDC_AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED", &a.OIDC.AuthorizationResponseIssParamSupported)
	setString(getenv, "TRSTCTL_AUTH_OIDC_CLIENT_ID", &a.OIDC.ClientID)
	setJSONBytes(getenv, "TRSTCTL_AUTH_OIDC_CLIENT_SECRET", &a.OIDC.ClientSecret)
	setString(getenv, "TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT", &a.OIDC.ClientSecretTenant)
	setString(getenv, "TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF", &a.OIDC.ClientSecretRef)
	setString(getenv, "TRSTCTL_AUTH_OIDC_AUTH_ENDPOINT", &a.OIDC.AuthEndpoint)
	setString(getenv, "TRSTCTL_AUTH_OIDC_TOKEN_ENDPOINT", &a.OIDC.TokenEndpoint)
	setString(getenv, "TRSTCTL_AUTH_OIDC_REDIRECT_URI", &a.OIDC.RedirectURI)
	setString(getenv, "TRSTCTL_AUTH_OIDC_JWKS_FILE", &a.OIDC.JWKSFile)
	setString(getenv, "TRSTCTL_AUTH_OIDC_JWKS_JSON", &a.OIDC.JWKSJSON)
	setString(getenv, "TRSTCTL_AUTH_OIDC_JWKS_URL", &a.OIDC.JWKSURL)
	setString(getenv, "TRSTCTL_AUTH_OIDC_CA_FILE", &a.OIDC.CAFile)
	setString(getenv, "TRSTCTL_AUTH_OIDC_SESSION_SECRET_FILE", &a.OIDC.SessionSecretFile)
	setString(getenv, "TRSTCTL_AUTH_OIDC_SESSION_TTL", &a.OIDC.SessionTTL)
	setString(getenv, "TRSTCTL_AUTH_OIDC_LOGIN_REDIRECT", &a.OIDC.LoginRedirect)
	setString(getenv, "TRSTCTL_AUTH_OIDC_TENANT_CLAIM", &a.OIDC.TenantClaim)
	setString(getenv, "TRSTCTL_AUTH_OIDC_GROUPS_CLAIM", &a.OIDC.GroupsClaim)
	setCSV(getenv, "TRSTCTL_AUTH_OIDC_SCOPES", &a.OIDC.Scopes)
	setBool(getenv, "TRSTCTL_AUTH_OIDC_CLAIM_IS_TENANT", &a.OIDC.ClaimIsTenant)
	setString(getenv, "TRSTCTL_AUTH_OIDC_DEFAULT_TENANT", &a.OIDC.DefaultTenant)
	setBool(getenv, "TRSTCTL_AUTH_OIDC_ALLOW_DEFAULT_TENANT", &a.OIDC.AllowDefaultTenant)
	setCSV(getenv, "TRSTCTL_AUTH_OIDC_DEFAULT_ROLES", &a.OIDC.DefaultRoles)

	setBool(getenv, "TRSTCTL_AUTH_SAML_ENABLED", &a.SAML.Enabled)
	setString(getenv, "TRSTCTL_AUTH_SAML_ENTITY_ID", &a.SAML.EntityID)
	setString(getenv, "TRSTCTL_AUTH_SAML_METADATA_URL", &a.SAML.MetadataURL)
	setString(getenv, "TRSTCTL_AUTH_SAML_ACS_URL", &a.SAML.ACSURL)
	setString(getenv, "TRSTCTL_AUTH_SAML_IDP_METADATA_FILE", &a.SAML.IDPMetadataFile)
	setString(getenv, "TRSTCTL_AUTH_SAML_IDP_METADATA_XML", &a.SAML.IDPMetadataXML)
	setString(getenv, "TRSTCTL_AUTH_SAML_SESSION_SECRET_FILE", &a.SAML.SessionSecretFile)
	setString(getenv, "TRSTCTL_AUTH_SAML_SESSION_TTL", &a.SAML.SessionTTL)
	setString(getenv, "TRSTCTL_AUTH_SAML_LOGIN_REDIRECT", &a.SAML.LoginRedirect)
	setString(getenv, "TRSTCTL_AUTH_SAML_SUBJECT_ATTRIBUTE", &a.SAML.SubjectAttribute)
	setString(getenv, "TRSTCTL_AUTH_SAML_EMAIL_ATTRIBUTE", &a.SAML.EmailAttribute)
	setString(getenv, "TRSTCTL_AUTH_SAML_TENANT_CLAIM", &a.SAML.TenantClaim)
	setString(getenv, "TRSTCTL_AUTH_SAML_GROUPS_CLAIM", &a.SAML.GroupsClaim)
	setBool(getenv, "TRSTCTL_AUTH_SAML_CLAIM_IS_TENANT", &a.SAML.ClaimIsTenant)
	setString(getenv, "TRSTCTL_AUTH_SAML_DEFAULT_TENANT", &a.SAML.DefaultTenant)
	setBool(getenv, "TRSTCTL_AUTH_SAML_ALLOW_DEFAULT_TENANT", &a.SAML.AllowDefaultTenant)
	setBool(getenv, "TRSTCTL_AUTH_SAML_REQUIRE_REQUEST_CORRELATION", &a.SAML.RequireRequestCorrelation)
	setCSV(getenv, "TRSTCTL_AUTH_SAML_DEFAULT_ROLES", &a.SAML.DefaultRoles)

	setBool(getenv, "TRSTCTL_AUTH_LDAP_ENABLED", &a.LDAP.Enabled)
	setString(getenv, "TRSTCTL_AUTH_LDAP_URL", &a.LDAP.URL)
	setString(getenv, "TRSTCTL_AUTH_LDAP_CA_FILE", &a.LDAP.CAFile)
	setBool(getenv, "TRSTCTL_AUTH_LDAP_START_TLS", &a.LDAP.StartTLS)
	setString(getenv, "TRSTCTL_AUTH_LDAP_USER_DN_TEMPLATE", &a.LDAP.UserDNTemplate)
	setString(getenv, "TRSTCTL_AUTH_LDAP_BIND_DN", &a.LDAP.BindDN)
	setString(getenv, "TRSTCTL_AUTH_LDAP_BIND_PASSWORD_FILE", &a.LDAP.BindPasswordFile)
	setString(getenv, "TRSTCTL_AUTH_LDAP_USER_SEARCH_BASE_DN", &a.LDAP.UserSearchBaseDN)
	setString(getenv, "TRSTCTL_AUTH_LDAP_USER_FILTER", &a.LDAP.UserFilter)
	setString(getenv, "TRSTCTL_AUTH_LDAP_GROUP_SEARCH_BASE_DN", &a.LDAP.GroupSearchBaseDN)
	setString(getenv, "TRSTCTL_AUTH_LDAP_GROUP_FILTER", &a.LDAP.GroupFilter)
	setString(getenv, "TRSTCTL_AUTH_LDAP_GROUP_NAME_ATTRIBUTE", &a.LDAP.GroupNameAttribute)
	setString(getenv, "TRSTCTL_AUTH_LDAP_EMAIL_ATTRIBUTE", &a.LDAP.EmailAttribute)
	setString(getenv, "TRSTCTL_AUTH_LDAP_SESSION_SECRET_FILE", &a.LDAP.SessionSecretFile)
	setString(getenv, "TRSTCTL_AUTH_LDAP_SESSION_TTL", &a.LDAP.SessionTTL)
	setString(getenv, "TRSTCTL_AUTH_LDAP_LOGIN_REDIRECT", &a.LDAP.LoginRedirect)
	setString(getenv, "TRSTCTL_AUTH_LDAP_TIMEOUT", &a.LDAP.Timeout)
	setString(getenv, "TRSTCTL_AUTH_LDAP_DEFAULT_TENANT", &a.LDAP.DefaultTenant)
	setBool(getenv, "TRSTCTL_AUTH_LDAP_ALLOW_DEFAULT_TENANT", &a.LDAP.AllowDefaultTenant)
	setCSV(getenv, "TRSTCTL_AUTH_LDAP_DEFAULT_ROLES", &a.LDAP.DefaultRoles)

	setBool(getenv, "TRSTCTL_AUTH_SCIM_ENABLED", &a.SCIM.Enabled)
	scimToken := SCIMToken{}
	setString(getenv, "TRSTCTL_AUTH_SCIM_TOKEN_NAME", &scimToken.Name)
	setString(getenv, "TRSTCTL_AUTH_SCIM_TOKEN_TENANT_ID", &scimToken.TenantID)
	setString(getenv, "TRSTCTL_AUTH_SCIM_TOKEN_FILE", &scimToken.TokenFile)
	setString(getenv, "TRSTCTL_AUTH_SCIM_SUBJECT_ATTRIBUTE", &scimToken.SubjectAttribute)
	if scimToken.Name != "" || scimToken.TenantID != "" || scimToken.TokenFile != "" || scimToken.SubjectAttribute != "" {
		a.SCIM.Tokens = []SCIMToken{scimToken}
	}

	setBool(getenv, "TRSTCTL_AUTH_ABAC_ENABLED", &a.ABAC.Enabled)
	setString(getenv, "TRSTCTL_AUTH_ABAC_MODULE", &a.ABAC.Module)
	setStringMap(getenv, "TRSTCTL_AUTH_ABAC_ENVIRONMENT", &a.ABAC.Environment)
}

// applyProtocolsEnv overlays the served issuance-protocol environment knobs
// (EXC-WIRE-02). It is a named stage of applyEnv so the protocol knobs read
// together.
func applyProtocolsEnv(getenv func(string) string, p *Protocols) {
	setString(getenv, "TRSTCTL_PROTOCOLS_PROFILE", &p.Profile)
	setString(getenv, "TRSTCTL_PROTOCOLS_EVAL_TENANT_ID", &p.EvalTenantID)
	setString(getenv, "TRSTCTL_PROTOCOLS_EVAL_SPIFFE_TRUST_DOMAIN", &p.EvalSPIFFETrustDomain)
	setBool(getenv, "TRSTCTL_PROTOCOLS_ACME_ENABLED", &p.ACME.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_ACME_TENANT_ID", &p.ACME.TenantID)
	setBool(getenv, "TRSTCTL_PROTOCOLS_ACME_EAB_REQUIRED", &p.ACMEEAB.Required)
	eabKey := ACMEExternalAccountBindingKey{}
	setString(getenv, "TRSTCTL_PROTOCOLS_ACME_EAB_KEY_ID", &eabKey.KeyID)
	setBytes(getenv, "TRSTCTL_PROTOCOLS_ACME_EAB_HMAC_KEY", &eabKey.HMACKey)
	setString(getenv, "TRSTCTL_PROTOCOLS_ACME_EAB_HMAC_KEY_FILE", &eabKey.HMACKeyFile)
	if eabKey.KeyID != "" || len(eabKey.HMACKey) > 0 || eabKey.HMACKeyFile != "" {
		p.ACMEEAB.Keys = []ACMEExternalAccountBindingKey{eabKey}
	}
	setCSV(getenv, "TRSTCTL_PROTOCOLS_ACME_DNS_PERSIST_ISSUER_DOMAINS", &p.ACMEDNSPersist.IssuerDomainNames)
	setCSV(getenv, "TRSTCTL_PROTOCOLS_ACME_DNS01_PRIVATE_EGRESS_CIDRS", &p.ACMEDNS01PrivateEgressCIDRs)
	setBool(getenv, "TRSTCTL_PROTOCOLS_SCEP_PLAIN_HTTP", &p.SCEPPlainHTTP)
	setCSV(getenv, "TRSTCTL_PROTOCOLS_ACME_VALIDATION_PRIVATE_CIDRS", &p.ACMEValidation.PrivateCIDRs)
	setString(getenv, "TRSTCTL_PROTOCOLS_ACME_VALIDATION_RESOLVER", &p.ACMEValidation.Resolver)
	setString(getenv, "TRSTCTL_PROTOCOLS_ACME_DNS_PERSIST_ACCOUNTURI_FORM", &p.ACMEDNSPersist.AccountURIForm)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_NONCES", &p.ACMEQuota.MaxNonces)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNTS", &p.ACMEQuota.MaxAccounts)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_ORDERS", &p.ACMEQuota.MaxPendingOrders)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_AUTHORIZATIONS", &p.ACMEQuota.MaxPendingAuthorizations)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_CHALLENGES", &p.ACMEQuota.MaxPendingChallenges)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_ORDERS_PER_ACCOUNT", &p.ACMEQuota.MaxPendingOrdersPerAccount)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_AUTHORIZATIONS_PER_ACCOUNT", &p.ACMEQuota.MaxPendingAuthorizationsPerAccount)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_CHALLENGES_PER_ACCOUNT", &p.ACMEQuota.MaxPendingChallengesPerAccount)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_AUTHORIZATIONS_PER_EAB", &p.ACMEQuota.MaxPendingAuthorizationsPerEAB)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_PENDING_CHALLENGES_PER_EAB", &p.ACMEQuota.MaxPendingChallengesPerEAB)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_NEW_ORDERS_PER_ACCOUNT", &p.ACMEQuota.MaxNewOrdersPerAccount)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNT_MUTATIONS_PER_ACCOUNT", &p.ACMEQuota.MaxAccountMutationsPerAccount)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNT_MUTATIONS_PER_TENANT", &p.ACMEQuota.MaxAccountMutationsPerTenant)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_NEW_NONCES_PER_SOURCE", &p.ACMEQuota.MaxNewNoncesPerSource)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_NEW_ACCOUNTS_PER_SOURCE", &p.ACMEQuota.MaxNewAccountsPerSource)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_NEW_ORDERS_PER_SOURCE", &p.ACMEQuota.MaxNewOrdersPerSource)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_MAX_ACCOUNT_MUTATIONS_PER_SOURCE", &p.ACMEQuota.MaxAccountMutationsPerSource)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_SOURCE_WINDOW_SECONDS", &p.ACMEQuota.SourceWindowSeconds)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_NONCE_TTL_SECONDS", &p.ACMEQuota.NonceTTLSeconds)
	setInt(getenv, "TRSTCTL_PROTOCOLS_ACME_STATE_TTL_SECONDS", &p.ACMEQuota.StateTTLSeconds)
	setBool(getenv, "TRSTCTL_PROTOCOLS_EST_ENABLED", &p.EST.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_EST_TENANT_ID", &p.EST.TenantID)
	setString(getenv, "TRSTCTL_PROTOCOLS_EST_MTLS_ADDR", &p.ESTMTLSAddr)
	setBool(getenv, "TRSTCTL_PROTOCOLS_SCEP_ENABLED", &p.SCEP.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_SCEP_TENANT_ID", &p.SCEP.TenantID)
	setCSV(getenv, "TRSTCTL_PROTOCOLS_SCEP_INTUNE_TRUST_ANCHOR_FILES", &p.SCEPIntuneChallenge.TrustAnchorFiles)
	setString(getenv, "TRSTCTL_PROTOCOLS_SCEP_INTUNE_EXPECTED_AUDIENCE", &p.SCEPIntuneChallenge.ExpectedAudience)
	setInt(getenv, "TRSTCTL_PROTOCOLS_SCEP_INTUNE_CLOCK_SKEW_SECONDS", &p.SCEPIntuneChallenge.ClockSkewSeconds)
	setBool(getenv, "TRSTCTL_PROTOCOLS_CMP_ENABLED", &p.CMP.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_CMP_TENANT_ID", &p.CMP.TenantID)
	setBool(getenv, "TRSTCTL_PROTOCOLS_TSA_ENABLED", &p.TSA.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_TSA_TENANT_ID", &p.TSA.TenantID)
	setBool(getenv, "TRSTCTL_PROTOCOLS_KMIP_ENABLED", &p.KMIP.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_KMIP_TENANT_ID", &p.KMIP.TenantID)
	setString(getenv, "TRSTCTL_PROTOCOLS_KMIP_ADDR", &p.KMIP.Addr)
	setString(getenv, "TRSTCTL_PROTOCOLS_KMIP_CERT_FILE", &p.KMIP.CertFile)
	setString(getenv, "TRSTCTL_PROTOCOLS_KMIP_KEY_FILE", &p.KMIP.KeyFile)
	setString(getenv, "TRSTCTL_PROTOCOLS_KMIP_CLIENT_CA_FILE", &p.KMIP.ClientCAFile)
	setBool(getenv, "TRSTCTL_PROTOCOLS_KMIP_CLIENT_REGISTRATIONS", &p.KMIP.ClientRegistrations)
	setBool(getenv, "TRSTCTL_PROTOCOLS_KMIP_SHARED_OBJECTS", &p.KMIP.SharedObjects)
	setString(getenv, "TRSTCTL_PROTOCOLS_RA_KEY_FILE", &p.RAKeyFile)
	setString(getenv, "TRSTCTL_PROTOCOLS_CMP_CLIENT_TRUST_ANCHOR_FILE", &p.CMPClientTrustAnchorFile)
	setString(getenv, "TRSTCTL_PROTOCOLS_CMP_CLIENT_CRL_FILE", &p.CMPClientCRLFile)
	setBool(getenv, "TRSTCTL_PROTOCOLS_CMP_ALLOW_RA_ENROLLMENT", &p.CMPAllowRAEnrollment)
	setCSV(getenv, "TRSTCTL_PROTOCOLS_CMP_RENEWAL_ENROLLMENT_PROTOCOLS", &p.CMPRenewalEnrollmentProtocols)
	setString(getenv, "TRSTCTL_PROTOCOLS_TSA_CERT_FILE", &p.TSACertFile)
	setBool(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_ENABLED", &p.SPIFFE.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_TENANT_ID", &p.SPIFFE.TenantID)
	setString(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH", &p.SPIFFE.SocketPath)
	setString(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_TRUST_DOMAIN", &p.SPIFFE.TrustDomain)
	setString(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_OIDC_ISSUER_URL", &p.SPIFFE.OIDCIssuerURL)
	setString(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_JWT_KEY_ALGORITHM", &p.SPIFFE.JWTKeyAlgorithm)
	setBool(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_HYBRID_SVIDS_ENABLED", &p.SPIFFE.HybridSVIDs)
	setBool(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_SERVE_LOCAL_WORKLOADS", &p.SPIFFE.ServeLocalWorkloads)
	setString(getenv, "TRSTCTL_PROTOCOLS_SPIFFE_X509_SVID_TTL", &p.SPIFFE.X509SVIDTTL)
	setBool(getenv, "TRSTCTL_PROTOCOLS_SSH_ENABLED", &p.SSH.Enabled)
	setString(getenv, "TRSTCTL_PROTOCOLS_SSH_TENANT_ID", &p.SSH.TenantID)
	setCSV(getenv, "TRSTCTL_PROTOCOLS_SSH_USER_PRINCIPALS", &p.SSHUserPrincipals)
	setSSHUserCertificateRules(getenv, "TRSTCTL_PROTOCOLS_SSH_USER_CERTIFICATE_RULES", &p.SSHUserCertificateRules)
	setCSV(getenv, "TRSTCTL_PROTOCOLS_SSH_HOST_PRINCIPALS", &p.SSHHostPrincipals)
	setString(getenv, "TRSTCTL_PROTOCOLS_SSH_KRL_RESET_KEYS_FILE", &p.SSHKRLResetKeysFile)
	setCSV(getenv, "TRSTCTL_PROTOCOLS_SSH_ATTESTED_PRINCIPAL_CLAIMS", &p.SSHAttestedPrincipalClaims)
}

// applyTelemetryEnv is the usage-telemetry and OpenTelemetry-export stage of
// the environment overlay.
func applyTelemetryEnv(getenv func(string) string, t *Telemetry, o *OTLP) {
	setBool(getenv, "TRSTCTL_TELEMETRY_ENABLED", &t.Enabled)
	setString(getenv, "TRSTCTL_TELEMETRY_ENDPOINT", &t.Endpoint)
	setString(getenv, "TRSTCTL_TELEMETRY_INTERVAL", &t.Interval)
	setString(getenv, "TRSTCTL_TELEMETRY_INSTANCE_ID_FILE", &t.InstanceIDFile)
	setBool(getenv, "TRSTCTL_OTLP_ENABLED", &o.Enabled)
	setString(getenv, "TRSTCTL_OTLP_ENDPOINT", &o.Endpoint)
	setBool(getenv, "TRSTCTL_OTLP_INSECURE", &o.Insecure)
	setBytes(getenv, "TRSTCTL_OTLP_BEARER_TOKEN", &o.Token)
	setString(getenv, "TRSTCTL_OTLP_BEARER_TOKEN_FILE", &o.TokenFile)
	setString(getenv, "TRSTCTL_OTLP_TIMEOUT", &o.Timeout)
	setInt(getenv, "TRSTCTL_OTLP_QUEUE_SIZE", &o.QueueSize)
	setString(getenv, "TRSTCTL_OTLP_SERVICE_NAME", &o.ServiceName)
}

// applyBackupEnv is the DR/backup stage of the environment overlay. Every
// exported Backup field has a TRSTCTL_BACKUP_* line here — enforced by the
// reflection guard TestEveryBackupFieldHasEnvWiring, because the manifest
// signing fields shipped without theirs (AUD-201 follow-up A3/V35) and
// env-configured deployments silently wrote unsigned backups.
func applyBackupEnv(getenv func(string) string, b *Backup) {
	setString(getenv, "TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE", &b.EncryptionKeyFile)
	setString(getenv, "TRSTCTL_BACKUP_MANIFEST_SIGNING_KEY_FILE", &b.ManifestSigningKeyFile)
	setCSV(getenv, "TRSTCTL_BACKUP_TRUSTED_MANIFEST_KEY_FILES", &b.TrustedManifestKeyFiles)
	setBool(getenv, "TRSTCTL_BACKUP_ALLOW_UNENCRYPTED", &b.AllowUnencrypted)
	setBool(getenv, "TRSTCTL_BACKUP_RESTORE_CARRY_UNCERTAIN", &b.RestoreCarryUncertain)
	setString(getenv, "TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR", &b.SignerKeyStoreDir)
	setString(getenv, "TRSTCTL_BACKUP_DIRECTORY", &b.Directory)
	setString(getenv, "TRSTCTL_BACKUP_DRILL_INTERVAL", &b.DrillInterval)
	setString(getenv, "TRSTCTL_BACKUP_DRILL_RPO", &b.DrillRPO)
	setString(getenv, "TRSTCTL_BACKUP_DRILL_RTO", &b.DrillRTO)
}

func applyPrivacyEnv(getenv func(string) string, privacy *Privacy) {
	setString(getenv, "TRSTCTL_PRIVACY_EVENT_PROTECTION_KEY_DIRECTORY", &privacy.EventProtection.KeyDirectory)
	setString(getenv, "TRSTCTL_PRIVACY_EVENT_PROTECTION_VERIFICATION_KEYS_FILE", &privacy.EventProtection.VerificationKeysFile)
	setString(getenv, "TRSTCTL_PRIVACY_EVENT_PROTECTION_AUDIT_RETENTION_FLOOR", &privacy.EventProtection.AuditRetentionFloor)
	setBool(getenv, "TRSTCTL_PRIVACY_RETENTION_ENABLED", &privacy.Retention.Enabled)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_INTERVAL", &privacy.Retention.Interval)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_OWNERS", &privacy.Retention.Owners)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_IDENTITIES", &privacy.Retention.Identities)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_CERTIFICATES", &privacy.Retention.Certificates)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_SSH_KEYS", &privacy.Retention.SSHKeys)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_ACCESS", &privacy.Retention.Access)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_APPROVALS", &privacy.Retention.Approvals)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_PROFILES", &privacy.Retention.Profiles)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_ATTESTATIONS", &privacy.Retention.Attestations)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_AGENTS", &privacy.Retention.Agents)
	setString(getenv, "TRSTCTL_PRIVACY_RETENTION_THIRD_PARTY_SCANS", &privacy.Retention.ThirdPartyScans)
}

func applyBulkheadEnv(getenv func(string) string, b *Bulkheads) {
	setInt(getenv, "TRSTCTL_BULKHEAD_API_WORKERS", &b.API.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_API_QUEUE", &b.API.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_PROJECTIONS_WORKERS", &b.Projections.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_PROJECTIONS_QUEUE", &b.Projections.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_OUTBOX_WORKERS", &b.Outbox.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_OUTBOX_QUEUE", &b.Outbox.Queue)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA", b.Outbox, &b.OutboxExternalCA)
	externalCAIssueBase := b.Outbox
	if b.OutboxExternalCAIssue != nil {
		externalCAIssueBase = *b.OutboxExternalCAIssue
	}
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_ISSUE", externalCAIssueBase, &b.OutboxExternalCAIssue)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_CONNECTORS", b.Outbox, &b.OutboxConnectors)
	cloudMachineBase := b.Outbox
	if b.OutboxCloudMachine != nil {
		cloudMachineBase = *b.OutboxCloudMachine
	}
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_CLOUD_MACHINE", cloudMachineBase, &b.OutboxCloudMachine)
	pamDiscoveryBase := b.Outbox
	if b.OutboxPAMDiscovery != nil {
		pamDiscoveryBase = *b.OutboxPAMDiscovery
	}
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_PAM_DISCOVERY", pamDiscoveryBase, &b.OutboxPAMDiscovery)
	discoveryBase := b.Outbox
	if b.OutboxDiscovery != nil {
		discoveryBase = *b.OutboxDiscovery
	}
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_DISCOVERY", discoveryBase, &b.OutboxDiscovery)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_SECRETS", b.Outbox, &b.OutboxSecrets)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_SECRET_SYNC", b.Outbox, &b.OutboxSecretSync)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_MANAGED_KEYS", b.Outbox, &b.OutboxManagedKeys)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_TRANSPARENCY", b.Outbox, &b.OutboxTransparency)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_CODE_SIGNING", b.Outbox, &b.OutboxCodeSigning)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_NOTIFICATIONS", b.Outbox, &b.OutboxNotifications)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_TENANT_SEAL", b.Outbox, &b.OutboxTenantSeal)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_FLEET_REISSUANCE", b.Outbox, &b.OutboxFleet)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_AUDIT_FEEDS", b.Outbox, &b.OutboxAuditFeeds)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_EVENT_KEY_PREPARATION", b.Outbox, &b.OutboxEventKeyPreparation)
	applyOptionalBulkheadEnv(getenv, "TRSTCTL_BULKHEAD_OUTBOX_EVENT_KEY_DESTRUCTION", b.Outbox, &b.OutboxEventKeyDestruction)
	setInt(getenv, "TRSTCTL_BULKHEAD_SIGNING_WORKERS", &b.Signing.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_SIGNING_QUEUE", &b.Signing.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_QUERY_WORKERS", &b.Query.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_QUERY_QUEUE", &b.Query.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_POLICY_WORKERS", &b.Policy.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_POLICY_QUEUE", &b.Policy.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_PROTOCOLS_WORKERS", &b.Protocols.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_PROTOCOLS_QUEUE", &b.Protocols.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_PROTOCOL_HTTP_WORKERS", &b.ProtocolHTTP.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_PROTOCOL_HTTP_QUEUE", &b.ProtocolHTTP.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_PUBLIC_HTTP_WORKERS", &b.PublicHTTP.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_PUBLIC_HTTP_QUEUE", &b.PublicHTTP.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_AGENT_DOWNLOADS_WORKERS", &b.AgentDownloads.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_AGENT_DOWNLOADS_QUEUE", &b.AgentDownloads.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_REVOCATION_HTTP_WORKERS", &b.RevocationHTTP.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_REVOCATION_HTTP_QUEUE", &b.RevocationHTTP.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_KMIP_WORKERS", &b.KMIP.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_KMIP_QUEUE", &b.KMIP.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_AGENT_WORKERS", &b.Agent.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_AGENT_QUEUE", &b.Agent.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_GATEWAY_COMMANDS_WORKERS", &b.GatewayCommands.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_GATEWAY_COMMANDS_QUEUE", &b.GatewayCommands.Queue)
	setInt(getenv, "TRSTCTL_BULKHEAD_CBOM_WORKERS", &b.CBOM.Workers)
	setInt(getenv, "TRSTCTL_BULKHEAD_CBOM_QUEUE", &b.CBOM.Queue)
}

func applyOptionalBulkheadEnv(getenv func(string) string, prefix string, fallback BulkheadLimit, dst **BulkheadLimit) {
	workers := strings.TrimSpace(getenv(prefix + "_WORKERS"))
	queue := strings.TrimSpace(getenv(prefix + "_QUEUE"))
	if workers == "" && queue == "" {
		return
	}
	limit := fallback
	if n, err := strconv.Atoi(workers); workers != "" && err == nil {
		limit.Workers = n
	}
	if n, err := strconv.Atoi(queue); queue != "" && err == nil {
		limit.Queue = n
	}
	*dst = &limit
}

func setString(getenv func(string) string, key string, dst *string) {
	if v := getenv(key); v != "" {
		*dst = v
	}
}

func setBytes(getenv func(string) string, key string, dst *[]byte) {
	if v := getenv(key); v != "" {
		*dst = []byte(v)
	}
}

// setJSONBytes is setBytes for secret.JSONBytes fields: credential material that
// decodes from a plain JSON string but is held as wipeable bytes (AN-8). The
// environment hands us a string we cannot control, so this is the earliest point
// the value can be moved into byte memory; everything downstream stays bytes.
func setJSONBytes(getenv func(string) string, key string, dst *secret.JSONBytes) {
	if v := getenv(key); v != "" {
		*dst = secret.JSONBytes(v)
	}
}

func setNotificationEnv(getenv func(string) string, n *Notifications) {
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_SLACK_ENABLED", &n.Slack.Enabled)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_SLACK_WEBHOOK_URL", &n.Slack.WebhookURL)
	setCSV(getenv, "TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_PRIVATE_CIDRS", &n.Slack.AllowPrivateCIDRs)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_INSECURE_HTTP", &n.Slack.AllowInsecureHTTP)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_TEAMS_ENABLED", &n.Teams.Enabled)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_TEAMS_WEBHOOK_URL", &n.Teams.WebhookURL)
	setCSV(getenv, "TRSTCTL_NOTIFICATIONS_TEAMS_ALLOW_PRIVATE_CIDRS", &n.Teams.AllowPrivateCIDRs)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_TEAMS_ALLOW_INSECURE_HTTP", &n.Teams.AllowInsecureHTTP)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED", &n.Email.Enabled)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_SMTP_ADDR", &n.Email.SMTPAddr)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_FROM", &n.Email.From)
	setCSV(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_TO", &n.Email.To)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_USERNAME", &n.Email.Username)
	setBytes(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_PASSWORD", &n.Email.Password)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_PASSWORD_FILE", &n.Email.PasswordFile)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENTS", &n.Email.NamedRecipients)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_OWNER_NOTICES", &n.Email.CertificateOwnerNotices)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_RESPONSE_WINDOW", &n.Email.CertificateResponseWindow)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_REQUIRE_TLS", &n.Email.RequireTLS)
	setCSV(getenv, "TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENT_DOMAINS", &n.Email.NamedRecipientDomains)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_SMS_ENABLED", &n.SMS.Enabled)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_SMS_ENDPOINT", &n.SMS.Endpoint)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_SMS_FROM", &n.SMS.From)
	setCSV(getenv, "TRSTCTL_NOTIFICATIONS_SMS_TO", &n.SMS.To)
	setBytes(getenv, "TRSTCTL_NOTIFICATIONS_SMS_TOKEN", &n.SMS.Token)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_SMS_TOKEN_FILE", &n.SMS.TokenFile)
	setCSV(getenv, "TRSTCTL_NOTIFICATIONS_SMS_ALLOW_PRIVATE_CIDRS", &n.SMS.AllowPrivateCIDRs)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_SMS_ALLOW_INSECURE_HTTP", &n.SMS.AllowInsecureHTTP)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_SIEM_ENABLED", &n.SIEM.Enabled)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_SIEM_ENDPOINT", &n.SIEM.Endpoint)
	setBytes(getenv, "TRSTCTL_NOTIFICATIONS_SIEM_TOKEN", &n.SIEM.Token)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_SIEM_TOKEN_FILE", &n.SIEM.TokenFile)
	setString(getenv, "TRSTCTL_NOTIFICATIONS_SIEM_SOURCE", &n.SIEM.Source)
	setCSV(getenv, "TRSTCTL_NOTIFICATIONS_SIEM_ALLOW_PRIVATE_CIDRS", &n.SIEM.AllowPrivateCIDRs)
	setBool(getenv, "TRSTCTL_NOTIFICATIONS_SIEM_ALLOW_INSECURE_HTTP", &n.SIEM.AllowInsecureHTTP)
	setIncidentNotificationEnv(getenv, &n.PagerDuty, &n.OpsGenie)
}

func setServiceNowEnv(getenv func(string) string, sn *ServiceNowITSM) {
	instanceURL := strings.TrimSpace(getenv("TRSTCTL_SERVICENOW_INSTANCE_URL"))
	tokenRef := strings.TrimSpace(getenv("TRSTCTL_SERVICENOW_TOKEN_REF"))
	allowPrivateRaw := strings.TrimSpace(getenv("TRSTCTL_SERVICENOW_ALLOW_PRIVATE_ENDPOINT"))
	privateCIDRsRaw := strings.TrimSpace(getenv("TRSTCTL_SERVICENOW_PRIVATE_EGRESS_CIDRS"))
	tenantID := strings.TrimSpace(getenv("TRSTCTL_SERVICENOW_TENANT_ID"))
	if instanceURL == "" && tokenRef == "" && allowPrivateRaw == "" && privateCIDRsRaw == "" && tenantID == "" {
		return
	}
	if tokenRef == "" {
		tokenRef = "env:TRSTCTL_SERVICENOW_TOKEN" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
	}
	// C0091: the environment-configured binding can be bound to one tenant too.
	binding := ServiceNowBinding{TenantID: tenantID, InstanceURL: instanceURL, TokenRef: tokenRef}
	if allowPrivateRaw != "" {
		if b, err := strconv.ParseBool(allowPrivateRaw); err == nil {
			binding.AllowPrivateEndpoint = b
		}
	}
	if privateCIDRsRaw != "" {
		binding.PrivateEgressCIDRs = splitCSV(privateCIDRsRaw)
	}
	sn.Bindings = []ServiceNowBinding{binding}
}

// setBool overlays a boolean environment variable. A malformed value is ignored
// (the prior value stands), so a typo can never silently turn telemetry on.
func setBool(getenv func(string) string, key string, dst *bool) {
	if v := getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			*dst = b
		}
	}
}

// setBoolPtr overlays a boolean environment variable onto a *bool, allocating the
// pointer on first set (RESIL-004 leader-election toggle). A nil/unset pointer means
// "use the default"; an explicit env value materializes it to true or false. A
// malformed value is ignored (the prior value stands), like setBool.
func setBoolPtr(getenv func(string) string, key string, dst **bool) {
	if v := getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			*dst = &b
		}
	}
}

// setCSV overlays a comma-separated environment variable as a string slice,
// trimming surrounding whitespace and dropping empty entries (SEC-003 CORS
// allow-list). A non-empty value replaces the destination; an empty/blank value
// leaves the prior value (so the env can override but not blank out a file value).
// setManagedKeyTenantProviders reads comma-separated tenant_id:provider pins.
// A malformed pair is kept as written so validation names it.
func setManagedKeyTenantProviders(getenv func(string) string, key string, dst *[]ManagedKeyTenantProvider) {
	v := getenv(key)
	if v == "" {
		return
	}
	var out []ManagedKeyTenantProvider
	for _, pair := range splitCSV(v) {
		tenantID, provider, _ := strings.Cut(pair, ":")
		out = append(out, ManagedKeyTenantProvider{TenantID: strings.TrimSpace(tenantID), Provider: strings.TrimSpace(provider)})
	}
	*dst = out
}

// setManagedKeyTenantKeyLimits reads comma-separated provider:limit pairs. A
// malformed limit is kept as zero so validation names it.
func setManagedKeyTenantKeyLimits(getenv func(string) string, key string, dst *map[string]int) {
	v := getenv(key)
	if v == "" {
		return
	}
	out := map[string]int{}
	for _, pair := range splitCSV(v) {
		provider, limit, _ := strings.Cut(pair, ":")
		n, _ := strconv.Atoi(strings.TrimSpace(limit))
		out[strings.TrimSpace(provider)] = n
	}
	*dst = out
}

func setCSV(getenv func(string) string, key string, dst *[]string) {
	v := getenv(key)
	if v == "" {
		return
	}
	out := splitCSV(v)
	if len(out) > 0 {
		*dst = out
	}
}

func splitCSV(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// setStringMap overlays comma-separated key=value pairs into a string map. It is
// used for small operator-state maps such as ABAC environment attributes.
func setStringMap(getenv func(string) string, key string, dst *map[string]string) {
	v := getenv(key)
	if v == "" {
		return
	}
	out := map[string]string{}
	for _, part := range strings.Split(v, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		k, val, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		val = strings.TrimSpace(val)
		if k != "" {
			out[k] = val
		}
	}
	if len(out) > 0 {
		*dst = out
	}
}

// setInt overlays an integer environment variable. A malformed value is ignored
// (the prior value stands).
func setInt(getenv func(string) string, key string, dst *int) {
	if v := getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			*dst = n
		}
	}
}

// Validate reports whether the configuration is internally consistent,
// reporting all problems together.
// validateProviderConfig checks every Provider identity input (L1). Partial
// setup must stop startup because an operator must never believe SAML or SCIM is
// protecting the plane while the runtime silently fell back to bearer-only.
func validateProviderConfig(c *Config) []error {
	var errs []error
	oidc := c.Provider.OIDC
	if oidc.Configured() {
		if strings.TrimSpace(oidc.Issuer) == "" {
			errs = append(errs, errors.New("provider.oidc.issuer is required when provider OIDC is configured"))
		}
		if strings.TrimSpace(oidc.Audience) == "" {
			errs = append(errs, errors.New("provider.oidc.audience is required when provider OIDC is configured"))
		}
		if strings.TrimSpace(oidc.JWKSFile) == "" && strings.TrimSpace(oidc.JWKSJSON) == "" {
			errs = append(errs, errors.New("provider.oidc needs jwks_file or jwks_json: the IdP's keys are pinned offline, never fetched from a URL the token's minter might control"))
		}
		if strings.TrimSpace(oidc.JWKSFile) != "" && strings.TrimSpace(oidc.JWKSJSON) != "" {
			errs = append(errs, errors.New("provider.oidc.jwks_file and jwks_json are mutually exclusive; two key sets invite the wrong one to win silently"))
		}
		if len(oidc.AdminValues) == 0 && len(oidc.OperatorValues) == 0 {
			errs = append(errs, errors.New("provider.oidc needs admin_values and/or operator_values: without a role mapping every authenticated token is refused, and the plane reads as broken rather than unmapped"))
		}
	}
	if login := oidc.Login; login.Enabled() {
		if !oidc.Configured() {
			errs = append(errs, errors.New("provider.oidc.login needs the provider.oidc issuer and pinned keys: the console sign-in verifies ID tokens with them"))
		}
		for name, value := range map[string]string{
			"authorization_endpoint": login.AuthorizationEndpoint, "token_endpoint": login.TokenEndpoint,
			"client_id": login.ClientID, "client_secret_file": login.ClientSecretFile,
			"redirect_url": login.RedirectURL, "session_secret_file": login.SessionSecretFile,
		} {
			if strings.TrimSpace(value) == "" {
				errs = append(errs, fmt.Errorf("provider.oidc.login.%s is required when the console sign-in is configured", name))
			}
		}
		if _, err := login.SessionTTLDuration(); err != nil {
			errs = append(errs, fmt.Errorf("provider.oidc.login.session_ttl: %w", err))
		}
	}

	saml := c.Provider.SAML
	if saml.Enabled {
		require := func(value, name string) {
			if strings.TrimSpace(value) == "" {
				errs = append(errs, fmt.Errorf("provider.saml.%s is required when provider.saml.enabled is true", name))
			}
		}
		require(saml.EntityID, "entity_id")
		require(saml.MetadataURL, "metadata_url")
		require(saml.ACSURL, "acs_url")
		require(saml.SessionSecretFile, "session_secret_file")
		require(saml.RoleAttribute, "role_attribute")
		require(saml.MFAAttribute, "mfa_attribute")
		if strings.TrimSpace(saml.IDPMetadataFile) == "" && strings.TrimSpace(saml.IDPMetadataXML) == "" {
			errs = append(errs, errors.New("provider.saml requires idp_metadata_file or idp_metadata_xml when enabled"))
		}
		if strings.TrimSpace(saml.IDPMetadataFile) != "" && strings.TrimSpace(saml.IDPMetadataXML) != "" {
			errs = append(errs, errors.New("provider.saml.idp_metadata_file and idp_metadata_xml are mutually exclusive"))
		}
		if len(saml.AdminValues) == 0 && len(saml.OperatorValues) == 0 {
			errs = append(errs, errors.New("provider.saml needs admin_values and/or operator_values"))
		}
		if len(saml.MFAValues) == 0 {
			errs = append(errs, errors.New("provider.saml.mfa_values requires at least one accepted MFA proof"))
		}
		for _, endpoint := range []struct{ value, name string }{{saml.EntityID, "entity_id"}, {saml.MetadataURL, "metadata_url"}, {saml.ACSURL, "acs_url"}} {
			if strings.TrimSpace(endpoint.value) == "" {
				continue
			}
			u, err := url.Parse(endpoint.value)
			if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !netsec.IsLoopbackHost(u.Hostname()))) {
				errs = append(errs, fmt.Errorf("provider.saml.%s %q must be an absolute https URL (http is allowed only for loopback)", endpoint.name, endpoint.value))
			}
		}
		if ttl, err := saml.SessionTTLDuration(); err != nil || ttl <= 0 {
			errs = append(errs, fmt.Errorf("provider.saml.session_ttl %q must be a positive Go duration", saml.SessionTTL))
		}
		if err := validateSAMLResponseBinding("provider.saml", saml.ResponseBinding); err != nil {
			errs = append(errs, err)
		}
	}

	if scim := c.Provider.SCIM; scim.Enabled {
		if len(scim.Tokens) == 0 {
			errs = append(errs, errors.New("provider.scim.tokens requires at least one file-backed bearer token when enabled"))
		}
		seen := map[string]bool{}
		for i, token := range scim.Tokens {
			name := strings.TrimSpace(token.Name)
			if name == "" {
				errs = append(errs, fmt.Errorf("provider.scim.tokens[%d].name is required", i))
			}
			if strings.TrimSpace(token.TokenFile) == "" {
				errs = append(errs, fmt.Errorf("provider.scim.tokens[%d].token_file is required", i))
			}
			if seen[name] && name != "" {
				errs = append(errs, fmt.Errorf("provider.scim token name %q is duplicated", name))
			}
			seen[name] = true
		}
	}
	return errs
}

func (c *Config) Validate() error {
	var errs []error
	for _, validate := range []func(*Config) []error{
		validateServerConfig,
		validateCBOMConfig,
		validateDatastores,
		validateLoggingAndLifecycle,
		func(c *Config) []error { return validateConnectors(c.Connectors) },
		func(c *Config) []error { return validateExternalCAs(c.ExternalCAs) },
		func(c *Config) []error { return validateSecretIntegrations(c.SecretIntegrations, c.Secrets.EnableAPI) },
		func(c *Config) []error { return validateCodeSigning(c.CodeSigning) },
		func(c *Config) []error {
			if err := c.SlackApp.Validate(); err != nil {
				return []error{err}
			}
			return nil
		},
		validateOptionalServices,
		validateBulkheadConfig,
		validateSignerConfig,
		validateSignerAuthority,
		validateProduction,
		validateSetupConfig,
		validateAuthLocalConfig,
		validateServedSurfaces,
		validateGovernanceConfig,
		validateHierarchyRevocationBaseURL,
		validatePlatformPublication,
		validatePublicationHTTPAddr,
		validateHAConfig,
		validateFederationConfig,
		validatePCASConfig,
		validateProviderConfig,
		validateLicenseConfig,
	} {
		errs = append(errs, validate(c)...)
	}
	return errors.Join(errs...)
}

func validateHierarchyRevocationBaseURL(c *Config) []error {
	return validatePublicationOrigin("ca.hierarchy_revocation_base_url", c.CA.HierarchyRevocationBaseURL)
}

func validatePlatformPublication(c *Config) []error {
	if c.CA.PublicationBaseURL == "" {
		return nil
	}
	if len(c.CA.CRLDistributionPoints)+len(c.CA.OCSPServers)+len(c.CA.IssuerURLs) != 0 {
		return []error{errors.New("ca.publication_base_url cannot be combined with individual ca.crl_distribution_points, ca.ocsp_servers or ca.issuer_urls. Choose a single publication origin or preserve the existing custom addresses")}
	}
	base := c.CA.PublicationBaseURL
	if strings.Contains(base, "%") || strings.IndexFunc(base, func(r rune) bool { return r > 127 }) >= 0 {
		return []error{errors.New("ca.publication_base_url must use an ASCII hostname and no escape sequences")}
	}
	return validatePublicationOrigin("ca.publication_base_url", base)
}

func validatePublicationHTTPAddr(c *Config) []error {
	addr := c.CA.PublicationHTTPAddr
	if addr == "" {
		if c.Protocols.SCEPPlainHTTP {
			return []error{errors.New("protocols.scep_plain_http needs ca.publication_http_addr: SCEP over plain HTTP is served on that listener")}
		}
		return nil
	}
	if c.Protocols.SCEPPlainHTTP && !c.Protocols.SCEP.Enabled && c.Protocols.Profile == "" {
		return []error{errors.New("protocols.scep_plain_http needs protocols.scep.enabled: there is no SCEP to serve over plain HTTP")}
	}
	_, port, err := net.SplitHostPort(addr)
	if number, parseErr := strconv.ParseUint(port, 10, 16); err != nil || parseErr != nil || number == 0 || addr != strings.TrimSpace(addr) {
		return []error{errors.New("ca.publication_http_addr must be a listen address with a port, such as :8080 or 10.0.0.5:80")}
	}
	if addr == c.Server.Addr {
		return []error{errors.New("ca.publication_http_addr must differ from server.addr: it is a second listener that serves only revocation status and CA certificates over plain HTTP")}
	}
	return nil
}

func validatePublicationOrigin(field, base string) []error {
	if base == "" {
		return nil
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed == nil || base != strings.TrimSpace(base) ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") ||
		parsed.Hostname() == "" || strings.HasSuffix(parsed.Host, ":") || parsed.User != nil || parsed.Opaque != "" ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.ForceQuery ||
		strings.Contains(base, "#") || parsed.Fragment != "" {
		return []error{fmt.Errorf("%s must be an http(s) origin without credentials, path, query, or fragment", field)}
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return []error{fmt.Errorf("%s has an invalid TCP port", field)}
		}
	}
	return nil
}

func validateCBOMConfig(c *Config) []error {
	var errs []error
	path := c.CBOM.TLSProbeOpenSSL
	if path != "" && (!filepath.IsAbs(path) || strings.ContainsRune(path, 0)) {
		errs = append(errs, errors.New("cbom.tls_probe_openssl must be an absolute local executable path"))
	}
	for _, raw := range c.CBOM.PrivateEgressCIDRs {
		if _, err := netsec.ParseEgressAllowPrefix(raw); err != nil {
			errs = append(errs, fmt.Errorf("cbom.private_egress_cidrs: %w", err))
		}
	}
	if _, err := safefile.HostRoots(c.CBOM.HostRoots); err != nil {
		errs = append(errs, fmt.Errorf("cbom.host_roots: %w", err))
	}
	return errs
}

func validateLicenseConfig(c *Config) []error {
	var errs []error
	if c.License.DeploymentID != "" {
		errs = append(errs, errors.New("license.deployment_id is retired: the installation's ID is minted at the first start and a license names that ID; remove the setting and run `trstctl license install-id` to read the ID"))
	}
	if c.License.Environment != "" && c.License.File == "" {
		errs = append(errs, errors.New("license.file is required when license.environment is configured"))
	}
	if c.License.Environment != "" && c.License.Environment != "production" && c.License.Environment != "non_production" {
		errs = append(errs, errors.New("license.environment must be production or non_production"))
	}
	return errs
}

func validateBulkheadConfig(c *Config) []error {
	return c.Bulkheads.validate()
}

func validateServerConfig(c *Config) []error {
	var errs []error
	if c.Server.Addr == "" {
		errs = append(errs, errors.New("server.addr must not be empty"))
	}
	if tenantID := c.Server.ManagedOfferingProviderTenantID; tenantID != "" {
		parsed, err := uuid.Parse(tenantID)
		if err != nil || parsed.String() != tenantID {
			errs = append(errs, errors.New("server.managed_offering_provider_tenant_id must be a canonical UUID"))
		}
	}
	if port := c.Server.PublishedPort; port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			errs = append(errs, fmt.Errorf("server.published_port %q must be a port number from 1 to 65535", port))
		}
	}
	if _, err := ParsePublicOrigin(c.Server.PublicOrigin); err != nil {
		errs = append(errs, err)
	}
	if _, err := netsec.ParseTrustedProxies(c.Server.TrustedProxies); err != nil {
		errs = append(errs, fmt.Errorf("server.trusted_proxies: %w", err))
	}
	for _, raw := range c.Server.TenantPrivateEgressCIDRs {
		prefix, err := netsec.ParsePrivateEgressPrefix(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("server.tenant_private_egress_cidrs: %w", err))
		} else if prefix.Addr().IsLoopback() {
			errs = append(errs, errors.New("server.tenant_private_egress_cidrs must exclude loopback networks"))
		}
	}
	switch strings.TrimSpace(c.Server.TLS.MinVersion) {
	case "", "1.3", "1.2":
	default:
		errs = append(errs, fmt.Errorf("server.tls.min_version %q is invalid (want \"1.3\" or \"1.2\")", c.Server.TLS.MinVersion))
	}
	switch c.Server.TLS.Mode {
	case TLSInternal:
		if strings.TrimSpace(c.Server.TLS.InternalStateFile) == "" {
			errs = append(errs, errors.New("server.tls.internal_state_file is required when server.tls.mode is internal"))
		}
		if strings.TrimSpace(c.Server.TLS.InternalTrustFile) == "" {
			errs = append(errs, errors.New("server.tls.internal_trust_file is required when server.tls.mode is internal"))
		}
		if c.Server.TLS.InternalStateFile != "" && c.Server.TLS.InternalTrustFile != "" && filepath.Clean(c.Server.TLS.InternalStateFile) == filepath.Clean(c.Server.TLS.InternalTrustFile) {
			errs = append(errs, errors.New("server.tls.internal_trust_file must not alias the private server.tls.internal_state_file"))
		}
		for _, name := range c.Server.TLS.InternalNames {
			if net.ParseIP(name) == nil && !validInternalServerName(name) {
				errs = append(errs, fmt.Errorf("server.tls.internal_names: %q is not a DNS name or an IP address", name))
			}
		}
	case TLSDisabled:
		if !c.Server.TLS.AllowPlaintextDev {
			errs = append(errs, errors.New("server.tls.mode=disabled requires explicit local-dev override TRSTCTL_DEV_ALLOW_PLAINTEXT=true (or server.tls.allow_plaintext_dev=true)"))
		}
		if !isLoopbackListenAddr(c.Server.Addr) {
			errs = append(errs, fmt.Errorf("server.tls.mode=disabled requires server.addr to bind loopback only, got %q", c.Server.Addr))
		}
	case TLSFile:
		if c.Server.TLS.CertFile == "" {
			errs = append(errs, errors.New("server.tls.cert_file is required when server.tls.mode is file"))
		}
		if c.Server.TLS.KeyFile == "" {
			errs = append(errs, errors.New("server.tls.key_file is required when server.tls.mode is file"))
		}
	default:
		errs = append(errs, fmt.Errorf("server.tls.mode %q is invalid (want %q, %q, or %q)", c.Server.TLS.Mode, TLSInternal, TLSFile, TLSDisabled))
	}
	return errs
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	return netsec.IsLoopbackHost(host)
}

func validateDatastores(c *Config) []error {
	var errs []error
	switch c.Postgres.Mode {
	case PostgresBundled:
		// no extra requirements
	case PostgresExternal:
		if c.Postgres.DSN == "" {
			errs = append(errs, errors.New("postgres.dsn is required when postgres.mode is external"))
		} else if err := c.Postgres.ValidateTransport(); err != nil {
			errs = append(errs, err)
		}
	default:
		errs = append(errs, fmt.Errorf("postgres.mode %q is invalid (want %q or %q)", c.Postgres.Mode, PostgresBundled, PostgresExternal))
	}
	switch c.NATS.Mode {
	case NATSEmbedded:
		// no extra requirements
	case NATSExternal:
		if c.NATS.URL == "" {
			errs = append(errs, errors.New("nats.url is required when nats.mode is external"))
		} else if err := c.NATS.ValidateExternalSecurity(); err != nil {
			errs = append(errs, err)
		}
	default:
		errs = append(errs, fmt.Errorf("nats.mode %q is invalid (want %q or %q)", c.NATS.Mode, NATSEmbedded, NATSExternal))
	}
	// Event-stream replication factor (SPINE-004): zero means "use the mode default"
	// (embedded forces 1; external uses DefaultExternalReplicas); a negative value is
	// nonsensical, and JetStream caps a stream at 5 replicas.
	if c.NATS.Replicas < 0 {
		errs = append(errs, errors.New("nats.replicas must not be negative"))
	} else if c.NATS.Replicas > 5 {
		errs = append(errs, fmt.Errorf("nats.replicas %d exceeds the JetStream maximum of 5", c.NATS.Replicas))
	}
	if c.NATS.Mode == NATSExternal && c.NATS.Replicas == 1 && !c.NATS.AllowSingleReplica {
		errs = append(errs, errors.New("nats.replicas=1 in external mode requires nats.allow_single_replica=true (TRSTCTL_NATS_ALLOW_SINGLE_REPLICA=true); this is evaluation-only and not HA"))
	}
	// Embedded fsync cadence (RESIL-001): empty means the trstctl default; when set
	// it must be a valid, positive Go duration.
	if d, err := c.NATS.SyncIntervalDuration(); err != nil {
		errs = append(errs, fmt.Errorf("nats.sync_interval %q is invalid: %w", c.NATS.SyncInterval, err))
	} else if d < 0 {
		errs = append(errs, errors.New("nats.sync_interval must not be negative"))
	}
	return errs
}

func validateLoggingAndLifecycle(c *Config) []error {
	var errs []error
	if !validLevel(c.Log.Level) {
		errs = append(errs, fmt.Errorf("log.level %q is invalid (want debug, info, warn, or error)", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
		// ok
	default:
		errs = append(errs, fmt.Errorf("log.format %q is invalid (want json or text)", c.Log.Format))
	}
	if d, err := c.Lifecycle.RenewBeforeDuration(); err != nil {
		errs = append(errs, fmt.Errorf("lifecycle.renew_before %q is invalid: %w", c.Lifecycle.RenewBefore, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("lifecycle.renew_before must be positive"))
	}
	if d, err := c.Lifecycle.AlertBeforeDuration(); err != nil {
		errs = append(errs, fmt.Errorf("lifecycle.alert_before %q is invalid: %w", c.Lifecycle.AlertBefore, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("lifecycle.alert_before must be positive"))
	}
	if d, err := c.Lifecycle.OwnershipAttestationCadenceDuration(); err != nil {
		errs = append(errs, fmt.Errorf("lifecycle.ownership_attestation_cadence %q is invalid: %w", c.Lifecycle.OwnershipAttestationCadence, err))
	} else if d < time.Hour || d > 365*24*time.Hour {
		errs = append(errs, errors.New("lifecycle.ownership_attestation_cadence must be within [1h, 1 year]"))
	}
	switch c.Lifecycle.OwnershipLapse {
	case "", OwnershipLapseRenew, OwnershipLapseStop:
	default:
		errs = append(errs, fmt.Errorf("lifecycle.ownership_lapse %q is invalid (want renew or stop)", c.Lifecycle.OwnershipLapse))
	}
	if d, err := c.Postgres.StatementTimeoutDuration(); err != nil {
		errs = append(errs, fmt.Errorf("postgres.statement_timeout %q is invalid: %w", c.Postgres.StatementTimeout, err))
	} else if d < time.Second || d > 10*time.Minute {
		errs = append(errs, errors.New("postgres.statement_timeout must be within [1s, 10m]"))
	}
	if d, err := c.Postgres.AcquireTimeoutDuration(); err != nil {
		errs = append(errs, fmt.Errorf("postgres.acquire_timeout %q is invalid: %w", c.Postgres.AcquireTimeout, err))
	} else if d < 100*time.Millisecond || d > time.Minute {
		errs = append(errs, errors.New("postgres.acquire_timeout must be within [100ms, 1m]"))
	}
	if c.Signer.CallTimeout != "" {
		if d, err := time.ParseDuration(c.Signer.CallTimeout); err != nil {
			errs = append(errs, fmt.Errorf("signer.call_timeout %q is invalid: %w", c.Signer.CallTimeout, err))
		} else if d < time.Second || d > 2*time.Minute {
			errs = append(errs, errors.New("signer.call_timeout must be within [1s, 2m]"))
		}
	}
	if d, err := c.Lifecycle.LeafValidityDuration(); err != nil {
		errs = append(errs, fmt.Errorf("lifecycle.leaf_validity %q is invalid: %w", c.Lifecycle.LeafValidity, err))
	} else if d < time.Hour || d > 10*365*24*time.Hour {
		errs = append(errs, errors.New("lifecycle.leaf_validity must be within [1h, 10 years]"))
	}
	if d, err := c.Lifecycle.NotBeforeSkewDuration(); err != nil {
		errs = append(errs, fmt.Errorf("lifecycle.not_before_skew %q is invalid: %w", c.Lifecycle.NotBeforeSkew, err))
	} else if d < 30*time.Second || d > time.Hour {
		errs = append(errs, errors.New("lifecycle.not_before_skew must be within [30s, 1h]"))
	}
	errs = append(errs, validateNotifications(c.Notifications)...)
	return errs
}

func validateNotifications(n Notifications) []error {
	errs := validateTenantPrivateEgress(n.TenantPrivateEgress)
	if n.Slack.Enabled && strings.TrimSpace(n.Slack.WebhookURL) == "" {
		errs = append(errs, errors.New("notifications.slack.webhook_url is required when Slack notifications are enabled"))
	}
	if n.Slack.Enabled {
		errs = append(errs, validateNotificationEgress("notifications.slack", "webhook_url", n.Slack.WebhookURL, n.Slack.AllowPrivateCIDRs, n.Slack.AllowInsecureHTTP)...)
	}
	if n.Teams.Enabled && strings.TrimSpace(n.Teams.WebhookURL) == "" {
		errs = append(errs, errors.New("notifications.teams.webhook_url is required when Teams notifications are enabled"))
	}
	if n.Teams.Enabled {
		errs = append(errs, validateNotificationEgress("notifications.teams", "webhook_url", n.Teams.WebhookURL, n.Teams.AllowPrivateCIDRs, n.Teams.AllowInsecureHTTP)...)
	}
	if n.Email.CertificateResponseWindow != "" {
		if w, err := time.ParseDuration(n.Email.CertificateResponseWindow); err != nil || w < time.Minute || w > 7*24*time.Hour {
			errs = append(errs, errors.New("notifications.email.certificate_response_window must be between 1m and 168h"))
		}
	}
	if n.Email.CertificateOwnerNotices && (!n.Email.Enabled || !n.Email.NamedRecipients) {
		errs = append(errs, errors.New("notifications.email.certificate_owner_notices requires email.enabled and email.named_recipients"))
	}
	if n.Email.Enabled {
		if strings.TrimSpace(n.Email.SMTPAddr) == "" {
			errs = append(errs, errors.New("notifications.email.smtp_addr is required when email notifications are enabled"))
		}
		if strings.TrimSpace(n.Email.From) == "" {
			errs = append(errs, errors.New("notifications.email.from is required when email notifications are enabled"))
		}
		if len(n.Email.To) == 0 {
			errs = append(errs, errors.New("notifications.email.to must name at least one recipient when email notifications are enabled"))
		}
		if n.Email.Username != "" && len(n.Email.Password) == 0 && strings.TrimSpace(n.Email.PasswordFile) == "" {
			errs = append(errs, errors.New("notifications.email.password or password_file is required when email username is set"))
		}
	}
	if n.SMS.Enabled {
		if strings.TrimSpace(n.SMS.Endpoint) == "" {
			errs = append(errs, errors.New("notifications.sms.endpoint is required when SMS notifications are enabled"))
		}
		if len(n.SMS.To) == 0 {
			errs = append(errs, errors.New("notifications.sms.to must name at least one recipient when SMS notifications are enabled"))
		}
		errs = append(errs, validateNotificationEgress("notifications.sms", "endpoint", n.SMS.Endpoint, n.SMS.AllowPrivateCIDRs, n.SMS.AllowInsecureHTTP)...)
	}
	if n.SIEM.Enabled && strings.TrimSpace(n.SIEM.Endpoint) == "" {
		errs = append(errs, errors.New("notifications.siem.endpoint is required when SIEM notifications are enabled"))
	}
	if n.SIEM.Enabled {
		errs = append(errs, validateNotificationEgress("notifications.siem", "endpoint", n.SIEM.Endpoint, n.SIEM.AllowPrivateCIDRs, n.SIEM.AllowInsecureHTTP)...)
	}
	errs = append(errs, validateIncidentNotifications(n.PagerDuty, n.OpsGenie)...)
	return errs
}

func validateOptionalServices(c *Config) []error {
	var errs []error
	// Telemetry only constrains anything when the operator has opted in;
	// disabled telemetry needs no endpoint or interval.
	if c.Telemetry.Enabled {
		if strings.TrimSpace(c.Telemetry.Endpoint) == "" {
			errs = append(errs, errors.New("telemetry.endpoint is required when telemetry is enabled: trstctl ships no default collector, so set TRSTCTL_TELEMETRY_ENDPOINT to an https collector you operate"))
		} else if u, err := url.Parse(c.Telemetry.Endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, fmt.Errorf("telemetry.endpoint %q must be an absolute https URL", c.Telemetry.Endpoint))
		}
		if d, err := c.Telemetry.IntervalDuration(); err != nil {
			errs = append(errs, fmt.Errorf("telemetry.interval %q is invalid: %w", c.Telemetry.Interval, err))
		} else if d <= 0 {
			errs = append(errs, errors.New("telemetry.interval must be positive"))
		}
		if strings.TrimSpace(c.Telemetry.InstanceIDFile) == "" {
			errs = append(errs, errors.New("telemetry.instance_id_file is required when telemetry is enabled"))
		}
	}
	errs = append(errs, validateAirGap(c)...)
	errs = append(errs, validateTrust(c)...)
	errs = append(errs, validateITSM(c)...)
	errs = append(errs, validateOutboundEnvCredentialRefs(c)...)
	errs = append(errs, validateOutboundEnvCredentialBindings(c)...)
	if c.OTLP.Enabled {
		if strings.TrimSpace(c.OTLP.Endpoint) == "" {
			errs = append(errs, errors.New("otlp.endpoint is required when otlp is enabled"))
		} else if u, err := url.Parse(c.OTLP.Endpoint); err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("otlp.endpoint %q must be an absolute URL", c.OTLP.Endpoint))
		} else if u.Scheme != "https" && (u.Scheme != "http" || !c.OTLP.Insecure) {
			errs = append(errs, fmt.Errorf("otlp.endpoint %q must be https, or http with otlp.insecure=true", c.OTLP.Endpoint))
		}
		if d, err := c.OTLP.TimeoutDuration(); err != nil {
			errs = append(errs, fmt.Errorf("otlp.timeout %q is invalid: %w", c.OTLP.Timeout, err))
		} else if d <= 0 {
			errs = append(errs, errors.New("otlp.timeout must be positive"))
		}
		if c.OTLP.QueueSize < 0 {
			errs = append(errs, errors.New("otlp.queue_size must be zero or positive"))
		}
		if len(c.OTLP.Token) > 0 && strings.TrimSpace(c.OTLP.TokenFile) != "" {
			errs = append(errs, errors.New("otlp.token and otlp.token_file are mutually exclusive"))
		}
	}
	// Audit retention is optional (empty means indefinite); when set it must be a
	// valid, non-negative Go duration.
	if d, err := c.Audit.RetentionDuration(); err != nil {
		errs = append(errs, fmt.Errorf("audit.retention %q is invalid: %w", c.Audit.Retention, err))
	} else if d < 0 {
		errs = append(errs, errors.New("audit.retention must not be negative"))
	}
	if _, err := c.Audit.AnchorIntervalDuration(); err != nil {
		errs = append(errs, fmt.Errorf("audit.anchor_interval %q is invalid: %w", c.Audit.AnchorInterval, err))
	}
	if d, err := c.Audit.ReportRetentionDuration(); err != nil {
		errs = append(errs, fmt.Errorf("audit.report_retention %q is invalid: %w", c.Audit.ReportRetention, err))
	} else if d != 0 && d < MinimumReportRetention {
		errs = append(errs, fmt.Errorf("audit.report_retention must be at least %s", MinimumReportRetention))
	} else if d != 0 && strings.TrimSpace(c.Audit.ArchiveDir) == "" && !c.Audit.ArchiveObjectStore {
		errs = append(errs, errors.New("audit.report_retention needs a report archive (audit.archive_dir or audit.archive_object_store)"))
	}
	if _, _, err := c.Backup.DrillObjectiveDurations(); err != nil {
		errs = append(errs, fmt.Errorf("backup recovery objectives are invalid: %w", err))
	}
	errs = append(errs, validateEventProtection(c.Privacy.EventProtection)...)
	if d, err := c.Privacy.Retention.IntervalDuration(); err != nil {
		errs = append(errs, fmt.Errorf("privacy.retention.interval %q is invalid: %w", c.Privacy.Retention.Interval, err))
	} else if c.Privacy.Retention.Enabled && d < 0 {
		errs = append(errs, errors.New("privacy.retention.interval must not be negative"))
	}
	// Reconcile authority sources: an external authority with a source block is
	// observed over the network, so the block is checked before anything dials.
	// One authority id keeps one source across schedules.
	reconcileSources := map[string]string{}
	for i, s := range c.Reconcile.Schedules {
		errs = append(errs, validateReconcileKeyDatesSince(fmt.Sprintf("reconcile.schedules[%d]", i), s)...)
		for j, a := range s.Authorities {
			if a.Source == nil {
				continue
			}
			label := fmt.Sprintf("reconcile.schedules[%d].authorities[%d].source", i, j)
			errs = append(errs, validateReconcileAuthoritySource(label, a.Source)...)
			id := strings.TrimSpace(a.AuthorityID)
			if id == "trstctl-self" || id == "trstctl-ca" {
				errs = append(errs, fmt.Errorf("%s: authority %q is store-backed and takes no source; name the external authority differently", label, id))
			}
			fingerprint, _ := json.Marshal(a.Source)
			if prev, ok := reconcileSources[id]; ok && prev != string(fingerprint) {
				errs = append(errs, fmt.Errorf("%s differs from an earlier source for authority %q", label, id))
			}
			reconcileSources[id] = string(fingerprint)
		}
	}
	errs = append(errs, c.AgentDelegation.ReachCeilings.Validate()...)
	overrideKeyIDs := map[string]bool{}
	for i, k := range c.Reconcile.QuarantineOverrideKeys {
		label := fmt.Sprintf("reconcile.quarantine_override_keys[%d]", i)
		id := strings.TrimSpace(k.KeyID)
		switch {
		case id == "":
			errs = append(errs, fmt.Errorf("%s.key_id is required", label))
		case overrideKeyIDs[id]:
			errs = append(errs, fmt.Errorf("%s.key_id %q is listed twice", label, id))
		}
		overrideKeyIDs[id] = true
		if strings.TrimSpace(k.PublicKeyFile) == "" {
			errs = append(errs, fmt.Errorf("%s.public_key_file is required", label))
		}
	}
	for _, f := range []struct {
		name  string
		value string
	}{
		{"owners", c.Privacy.Retention.Owners},
		{"identities", c.Privacy.Retention.Identities},
		{"certificates", c.Privacy.Retention.Certificates},
		{"ssh_keys", c.Privacy.Retention.SSHKeys},
		{"access", c.Privacy.Retention.Access},
		{"approvals", c.Privacy.Retention.Approvals},
		{"profiles", c.Privacy.Retention.Profiles},
		{"attestations", c.Privacy.Retention.Attestations},
		{"agents", c.Privacy.Retention.Agents},
		{"third_party_scans", c.Privacy.Retention.ThirdPartyScans},
	} {
		if f.value == "" {
			continue
		}
		if d, err := time.ParseDuration(f.value); err != nil {
			errs = append(errs, fmt.Errorf("privacy.retention.%s %q is invalid: %w", f.name, f.value, err))
		} else if d <= 0 {
			errs = append(errs, fmt.Errorf("privacy.retention.%s must be positive", f.name))
		}
	}
	// Rate limiting, when enabled, needs a positive per-tenant budget and a valid,
	// positive window.
	if c.RateLimit.Enabled {
		if c.RateLimit.Requests <= 0 {
			errs = append(errs, errors.New("rate_limit.requests must be positive when rate limiting is enabled"))
		}
		if d, err := c.RateLimit.WindowDuration(); err != nil {
			errs = append(errs, fmt.Errorf("rate_limit.window %q is invalid: %w", c.RateLimit.Window, err))
		} else if d <= 0 {
			errs = append(errs, errors.New("rate_limit.window must be positive"))
		}
	}
	return errs
}

// validateTrust reads the operator distrust file at load so a malformed entry
// fails startup instead of silently protecting nothing.
func validateTrust(c *Config) []error {
	var errs []error
	if _, err := LoadWeakKeyBlocklists(c.Trust); err != nil {
		errs = append(errs, err)
	}
	path := strings.TrimSpace(c.Trust.DistrustFile)
	if path == "" {
		return errs
	}
	data, err := os.ReadFile(path) // #nosec G304 G703 -- operator-configured local file path from deployment config (CWE-22)
	if err != nil {
		return append(errs, fmt.Errorf("trust.distrust_file: %w", err))
	}
	if _, err := trust.Parse(data); err != nil {
		return append(errs, fmt.Errorf("trust.distrust_file %q: %w", path, err))
	}
	return errs
}

// LoadWeakKeyBlocklists reads trust.weak_key_blocklist_files; a missing,
// empty or malformed list is an error, never a silently empty check.
func LoadWeakKeyBlocklists(t Trust) ([]weakkey.Blocklist, error) {
	var lists []weakkey.Blocklist
	for _, raw := range t.WeakKeyBlocklistFiles {
		path := strings.TrimSpace(raw)
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path) // #nosec G304 G703 -- operator-configured local file path from deployment config (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("trust.weak_key_blocklist_files: %w", err)
		}
		list, err := weakkey.LoadOpenSSLBlocklist(filepath.Base(path), data)
		if err != nil {
			return nil, fmt.Errorf("trust.weak_key_blocklist_files %q: %w", path, err)
		}
		lists = append(lists, list)
	}
	return lists, nil
}

func validateAirGap(c *Config) []error {
	var errs []error
	for _, raw := range c.AirGap.AllowHosts {
		host := strings.TrimSpace(raw)
		if host == "" {
			continue
		}
		if strings.Contains(host, "://") {
			errs = append(errs, fmt.Errorf("air_gap.allow_hosts entry %q must be a host, not a URL", raw))
		}
	}
	for _, raw := range c.AirGap.AllowCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// Route through the shared egress-prefix parser like every other egress
		// allowlist surface (J1): it rejects host-bits ("10.1.2.3/8" silently
		// widening to 10.0.0.0/8) and wildcards ("0.0.0.0/0" meaning allow-all),
		// which the air-gap guard — the platform's strictest control — must not
		// accept while reading as a normal entry (AUD-201 follow-up).
		if _, err := netsec.ParseEgressAllowPrefix(raw); err != nil {
			errs = append(errs, fmt.Errorf("air_gap.allow_cidrs entry %q is invalid: %w", raw, err))
		}
	}
	if c.AirGap.Enabled {
		if c.Telemetry.Enabled {
			errs = append(errs, errors.New("telemetry.enabled must be false when air_gap.enabled is true"))
		}
		if c.AI.Model.ModeValue() == AIModelCloud {
			errs = append(errs, errors.New("ai.model.mode=cloud is not allowed when air_gap.enabled is true"))
		}
	}
	return errs
}

func validateITSM(c *Config) []error {
	errs := ValidateCMDBCertificateExports(c.ITSM.ServiceNow.CertificateExports)
	errs = append(errs, ValidateApplicationTickets(c.ITSM.ApplicationTickets)...)
	for i, b := range c.ITSM.ServiceNow.Bindings {
		prefix := fmt.Sprintf("itsm.servicenow.bindings[%d]", i)
		instanceURL := strings.TrimSpace(b.InstanceURL)
		if instanceURL == "" {
			errs = append(errs, fmt.Errorf("%s.instance_url is required", prefix))
			continue
		}
		// Every binding names the one tenant that may use it. A binding with no
		// tenant would let any tenant of the deployment write tickets with the
		// operator's ServiceNow credential, so it is refused at startup (C0091).
		if tenant := strings.TrimSpace(b.TenantID); tenant == "" {
			errs = append(errs, fmt.Errorf("%s.tenant_id is required: name the tenant UUID that may use this binding (add one binding per tenant to share an instance)", prefix))
		} else if _, err := uuid.Parse(tenant); err != nil {
			errs = append(errs, fmt.Errorf("%s.tenant_id must be a tenant UUID", prefix))
		}
		u, err := url.Parse(instanceURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s.instance_url must be an absolute HTTP(S) URL", prefix))
		} else {
			if u.Scheme != "http" && u.Scheme != "https" {
				errs = append(errs, fmt.Errorf("%s.instance_url must use http or https", prefix))
			}
			if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				errs = append(errs, fmt.Errorf("%s.instance_url must not include credentials, query, or fragment", prefix))
			}
			if u.Scheme != "https" && !b.AllowPrivateEndpoint {
				errs = append(errs, fmt.Errorf("%s.instance_url must use https unless allow_private_endpoint is true", prefix))
			}
		}
		tokenRef := strings.TrimSpace(b.TokenRef)
		if tokenRef == "" {
			errs = append(errs, fmt.Errorf("%s.token_ref is required", prefix))
		} else if b.RelayOnly {
			if _, err := credref.Parse(tokenRef); err != nil {
				errs = append(errs, fmt.Errorf("%s.token_ref must be a secret:// reference for relay_only bindings (%w)", prefix, err))
			}
		} else if name, ok := strings.CutPrefix(tokenRef, "env:"); !ok || strings.TrimSpace(name) == "" {
			errs = append(errs, fmt.Errorf("%s.token_ref must be an env:NAME credential reference", prefix))
		}
		if b.RelayOnly && b.AllowPrivateEndpoint {
			errs = append(errs, fmt.Errorf("%s.relay_only bindings cannot grant control-plane private egress", prefix))
		}
		if len(b.PrivateEgressCIDRs) > 0 && !b.AllowPrivateEndpoint {
			errs = append(errs, fmt.Errorf("%s.private_egress_cidrs requires allow_private_endpoint", prefix))
		}
		if b.AllowPrivateEndpoint && len(b.PrivateEgressCIDRs) == 0 {
			errs = append(errs, fmt.Errorf("%s.private_egress_cidrs is required when allow_private_endpoint is true", prefix))
		}
		for _, raw := range b.PrivateEgressCIDRs {
			if _, err := netsec.ParseEgressAllowPrefix(raw); err != nil {
				errs = append(errs, fmt.Errorf("%s.private_egress_cidrs contains invalid CIDR %q: %w", prefix, raw, err))
			}
		}
	}
	return errs
}

// applyOutboundEnvCredentialBindingsEnv overlays
// TRSTCTL_OUTBOUND_ENV_CREDENTIAL_BINDINGS, a JSON array of
// {"ref","tenant_id","integrations","origins"} bindings, onto the file's
// bindings. A malformed value is kept for Validate, so a typo fails startup
// instead of approving nothing silently.
func (c *Config) applyOutboundEnvCredentialBindingsEnv(getenv func(string) string) {
	var raw string
	setString(getenv, "TRSTCTL_OUTBOUND_ENV_CREDENTIAL_BINDINGS", &raw)
	if strings.TrimSpace(raw) == "" {
		return
	}
	var bindings []OutboundEnvCredentialBinding
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bindings); err != nil {
		c.outboundEnvCredentialBindingsErr = err
		return
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		c.outboundEnvCredentialBindingsErr = errors.New("unexpected data after the JSON array")
		return
	}
	c.OutboundEnvCredentialBindings = bindings
	c.outboundEnvCredentialBindingsErr = nil
}

func validateOutboundEnvCredentialBindings(c *Config) []error {
	var errs []error
	if c.outboundEnvCredentialBindingsErr != nil {
		errs = append(errs, fmt.Errorf("TRSTCTL_OUTBOUND_ENV_CREDENTIAL_BINDINGS must be a JSON array of {\"ref\",\"tenant_id\",\"integrations\",\"origins\"} bindings: %w", c.outboundEnvCredentialBindingsErr))
	}
	for i, binding := range c.OutboundEnvCredentialBindings {
		if err := binding.Runtime().Validate(); err != nil {
			errs = append(errs, fmt.Errorf("outbound_env_credential_bindings[%d]: %w", i, err))
		}
	}
	return errs
}

func validateOutboundEnvCredentialRefs(c *Config) []error {
	var errs []error
	seen := map[string]bool{}
	for i, raw := range c.OutboundEnvCredentialRefs {
		ref := strings.TrimSpace(raw)
		prefix := fmt.Sprintf("outbound_env_credential_refs[%d]", i)
		name, ok := strings.CutPrefix(ref, "env:")
		if !ok || strings.TrimSpace(name) == "" {
			errs = append(errs, fmt.Errorf("%s must be an env:NAME credential reference", prefix))
			continue
		}
		if seen[ref] {
			errs = append(errs, fmt.Errorf("%s duplicates outbound env credential reference %q", prefix, ref))
			continue
		}
		seen[ref] = true
	}
	return errs
}

func validateSignerConfig(c *Config) []error {
	var errs []error
	if c.Signer.TenantApproversDir != "" && !filepath.IsAbs(c.Signer.TenantApproversDir) {
		errs = append(errs, errors.New("signer.tenant_approvers_dir must be an absolute path"))
	}
	if c.Signer.TenantApproversDir != "" && c.Signer.Mode == SignerExternal {
		errs = append(errs, errors.New("signer.tenant_approvers_dir applies to the child signer; give an external signer --tenant-approvers on its own host"))
	}
	if c.Signer.TenantApprovalCommand != "" && !filepath.IsAbs(c.Signer.TenantApprovalCommand) {
		errs = append(errs, errors.New("signer.tenant_approval_command must be an absolute path"))
	}
	if c.Signer.TenantApproversDir != "" && c.Signer.TenantApprovalCommand == "" {
		errs = append(errs, errors.New("signer.tenant_approvers_dir pins tenant approvers, so signer.tenant_approval_command is required to reach them"))
	}
	if c.Signer.AuthTokenCommand != "" && c.Signer.AllowCoResidentAuthorizer {
		errs = append(errs, errors.New("signer.auth_token_command and signer.allow_co_resident_authorizer are mutually exclusive"))
	}
	if c.NATS.Mode == NATSExternal && !c.NATS.AllowSingleReplica {
		if c.Signer.AllowCoResidentAuthorizer {
			errs = append(errs, errors.New("signer.allow_co_resident_authorizer is evaluation-only; production external NATS deployments must use signer.authority, signer.auth_token_command or another independent token provider"))
		}
		if c.Signer.AuthTokenCommand == "" && !c.Signer.Authority.Configured() {
			errs = append(errs, errors.New("production external NATS deployments need an independent approval authority so privileged signer handles have an independent token provider: set signer.authority (run \"trstctl-authority init\") or signer.auth_token_command"))
		}
	}
	if c.Signer.TrustOperatorCommand != "" && (c.Signer.Mode != SignerExternal || c.Server.TLS.Mode == TLSDisabled || len(c.Signer.TrustOperatorCommand) > 4096) {
		errs = append(errs, errors.New("signer.trust_operator_command requires an external signer, HTTPS and at most 4096 bytes of public operator instructions"))
	}
	switch c.Signer.AutoTrust {
	case "", SignerAutoTrustAuto, SignerAutoTrustOff:
	default:
		errs = append(errs, fmt.Errorf("signer.auto_trust must be %q or %q, got %q", SignerAutoTrustAuto, SignerAutoTrustOff, c.Signer.AutoTrust))
	}
	if c.Signer.AllowInsecureDevNonLinux && c.Signer.Mode != SignerChild {
		errs = append(errs, errors.New("signer.allow_insecure_dev_nonlinux is only valid for local child signer development; external signer deployments must harden the signer process directly"))
	}
	// The signer runs as a supervised child or connects to an external service. An
	// external signer is reached over EITHER a co-located UDS (signer.socket) OR a
	// cross-node mTLS channel (signer.mtls_address + the mTLS material, SIGNER-005);
	// exactly one must be configured, and a partial mTLS block fails closed here so
	// the binary never serves issuance against a half-configured signer transport.
	switch c.Signer.Mode {
	case SignerChild:
		// ok — single-binary supervises the child
		if c.Signer.AuthSecretFile == "" {
			errs = append(errs, errors.New("signer.auth_secret_file is required so the child signer can verify content authorization tokens"))
		}
	case SignerExternal:
		switch {
		case c.Signer.Socket != "" && c.Signer.MTLSEnabled():
			errs = append(errs, errors.New("signer.socket and signer.mtls_address are mutually exclusive (the signer has one listener)"))
		case c.Signer.MTLSEnabled():
			var miss []string
			if c.Signer.MTLSCertFile == "" {
				miss = append(miss, "signer.mtls_cert_file")
			}
			if c.Signer.MTLSKeyFile == "" {
				miss = append(miss, "signer.mtls_key_file")
			}
			if c.Signer.MTLSPeerCAFile == "" {
				miss = append(miss, "signer.mtls_peer_ca_file")
			}
			if c.Signer.MTLSPeerPin == "" {
				miss = append(miss, "signer.mtls_peer_pin")
			}
			if c.Signer.MTLSServerName == "" {
				miss = append(miss, "signer.mtls_server_name")
			}
			if len(miss) > 0 {
				errs = append(errs, fmt.Errorf("signer.mtls_address is set but the mTLS material is incomplete; also set %v", miss))
			}
		case c.Signer.Socket == "":
			errs = append(errs, errors.New("signer.socket or signer.mtls_address is required when signer.mode is external"))
		case !filepath.IsAbs(c.Signer.Socket):
			// The signer and each replica resolve it in their own working folder.
			errs = append(errs, fmt.Errorf("signer.socket %q is a relative path; give the full path of the signer's socket, "+
				"at most %d bytes long, such as /run/trstctl/signer.sock", c.Signer.Socket, unixsock.MaxPathBytes()))
		default:
			if err := unixsock.CheckPath("signer.socket", c.Signer.Socket); err != nil {
				errs = append(errs, err)
			}
		}
	default:
		errs = append(errs, fmt.Errorf("signer.mode %q is invalid (want %q or %q)", c.Signer.Mode, SignerChild, SignerExternal))
	}
	return errs
}

// maxSSHUserPrincipals bounds protocols.ssh_user_principals; each certificate
// may carry at most 64 principals and the list is compared on every issuance.
const maxSSHUserPrincipals = 256

// validateSSHUserPrincipals refuses entries sshd would not match literally: blank,
// padded, over-long, containing whitespace, commas, control characters or the
// wildcard characters * and ?, and duplicates.
func validateSSHUserPrincipals(principals []string) []error {
	var errs []error
	if len(principals) > maxSSHUserPrincipals {
		errs = append(errs, fmt.Errorf("protocols.ssh_user_principals lists %d names; at most %d are allowed", len(principals), maxSSHUserPrincipals))
	}
	seen := make(map[string]bool, len(principals))
	for i, principal := range principals {
		switch {
		case principal == "" || strings.TrimSpace(principal) != principal:
			errs = append(errs, fmt.Errorf("protocols.ssh_user_principals[%d] must be a non-empty login name without surrounding spaces", i))
		case len(principal) > 256 || !utf8.ValidString(principal):
			errs = append(errs, fmt.Errorf("protocols.ssh_user_principals[%d] must be valid UTF-8 of at most 256 bytes", i))
		case strings.ContainsAny(principal, ",*?") || strings.IndexFunc(principal, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
			errs = append(errs, fmt.Errorf("protocols.ssh_user_principals[%d] %q must be one literal login name: no spaces, commas, control characters or wildcards", i, principal))
		case seen[principal]:
			errs = append(errs, fmt.Errorf("protocols.ssh_user_principals lists %q more than once", principal))
		}
		seen[principal] = true
	}
	return errs
}

// ValidSSHHostPrincipal refuses OpenSSH pattern tokens. A host certificate
// carrying one of these is trusted for more than one literal host by clients.
// ASCII DNS names (including punycode), simple names and IP literals remain
// available for exact operator approval.
func ValidSSHHostPrincipal(principal string) bool {
	if principal == "" || len(principal) > 256 || strings.TrimSpace(principal) != principal || !utf8.ValidString(principal) {
		return false
	}
	return strings.IndexFunc(principal, func(r rune) bool {
		return r > 127 || unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("*?[]!,\\", r)
	}) < 0
}

func validateSSHHostPrincipals(principals []string) []error {
	var errs []error
	const maxSSHHostPrincipals = 256
	if len(principals) > maxSSHHostPrincipals {
		errs = append(errs, fmt.Errorf("protocols.ssh_host_principals lists %d names; at most %d are allowed", len(principals), maxSSHHostPrincipals))
	}
	seen := make(map[string]bool, len(principals))
	for i, principal := range principals {
		if !ValidSSHHostPrincipal(principal) {
			errs = append(errs, fmt.Errorf("protocols.ssh_host_principals[%d] must be one literal ASCII host name or IP address without patterns", i))
		} else if seen[principal] {
			errs = append(errs, fmt.Errorf("protocols.ssh_host_principals lists %q more than once", principal))
		}
		seen[principal] = true
	}
	return errs
}

func validateSSHAttestedPrincipalClaims(claims []string) []error {
	var errs []error
	if len(claims) > 64 {
		errs = append(errs, fmt.Errorf("protocols.ssh_attested_principal_claims lists %d keys; at most 64 are allowed", len(claims)))
	}
	seen := make(map[string]bool, len(claims))
	for i, claim := range claims {
		method, key, ok := strings.Cut(claim, ":")
		if !ok || method == "" || key == "" || strings.Contains(key, ":") ||
			strings.IndexFunc(claim, func(r rune) bool {
				return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789_:", r)
			}) >= 0 {
			errs = append(errs, fmt.Errorf("protocols.ssh_attested_principal_claims[%d] must be a method:claim_key pair of lowercase ASCII letters, digits and underscores", i))
		} else if method == "github_oidc" && (key == "repository_id" || key == "repository_owner_id") {
			errs = append(errs, fmt.Errorf("protocols.ssh_attested_principal_claims[%d] cannot use GitHub repository ID evidence as a login principal", i))
		} else if seen[claim] {
			errs = append(errs, fmt.Errorf("protocols.ssh_attested_principal_claims lists %q more than once", claim))
		}
		seen[claim] = true
	}
	return errs
}

func validateServedSurfaces(c *Config) []error {
	var errs []error
	errs = append(errs, validateEphemeralIssuance(c.EphemeralIssuance)...)
	errs = append(errs, validatePAM(c.PAM)...)
	// Served OIDC login (EXC-WIRE-01): when enabled it must be FULLY configured, so
	// the binary never serves a half-wired login (fail closed). When disabled the
	// block is ignored.
	if c.Auth.OIDC.Enabled {
		errs = append(errs, c.Auth.OIDC.validate()...)
	}
	if c.Auth.SAML.Enabled {
		errs = append(errs, c.Auth.SAML.validate()...)
	}
	if c.Auth.Kerberos.Enabled {
		errs = append(errs, c.Auth.Kerberos.validate()...)
	}
	if c.Auth.NTLM.Enabled {
		errs = append(errs, c.Auth.NTLM.validate()...)
	}
	if c.Auth.LDAP.Enabled {
		errs = append(errs, c.Auth.LDAP.validate()...)
	}
	if c.Auth.SCIM.Enabled {
		errs = append(errs, c.Auth.SCIM.validate()...)
	}
	if c.Auth.ABAC.Enabled {
		errs = append(errs, c.Auth.ABAC.validate()...)
	}
	if _, err := c.Auth.APITokens.MaxLifetimeValue(); err != nil {
		errs = append(errs, err)
	}
	if c.Breakglass.Enabled || c.Breakglass.OnlineEnabled {
		errs = append(errs, c.Breakglass.validate()...)
	}
	if c.Breakglass.SingleOperator && c.CA.GovernanceModeValue() == GovernanceRegulated {
		errs = append(errs, errors.New("breakglass.single_operator cannot be true under ca.governance_mode=regulated"))
	}
	if c.CodeSigning.Enabled && c.CodeSigning.TransparencyOff() && c.CA.GovernanceModeValue() == GovernanceRegulated {
		errs = append(errs, errors.New("code_signing.transparency cannot be off under ca.governance_mode=regulated"))
	}
	if c.Secrets.KEKOperatorTenantID != "" {
		if err := uuid.Validate(c.Secrets.KEKOperatorTenantID); err != nil {
			errs = append(errs, errors.New("secrets.kek_operator_tenant_id must be a UUID"))
		}
	}
	if _, _, err := c.Secrets.IngressJournalKeyFiles(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.Secrets.KEKRotationSettleDuration(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.Secrets.TenantKeyDomainMinRotationIntervalDuration(); err != nil {
		errs = append(errs, err)
	}
	for _, protocol := range c.Protocols.CMPRenewalEnrollmentProtocols {
		switch protocol {
		case "cmp", "est", "scep":
		default:
			errs = append(errs, fmt.Errorf("protocols.cmp_renewal_enrollment_protocols names %q; it accepts cmp, est and scep", protocol))
		}
	}
	for _, tenant := range c.Secrets.TenantKeyDomainTenants {
		if tenant != "*" && uuid.Validate(tenant) != nil {
			errs = append(errs, errors.New(`secrets.tenant_key_domain_tenants entries must be tenant UUIDs or "*"`))
			break
		}
	}
	if _, err := c.Secrets.DeletedRetentionDuration(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.Secrets.RotationSchedulerIntervalDuration(); err != nil {
		errs = append(errs, err)
	}
	if c.Secrets.AuthSecretFile != "" {
		if err := uuid.Validate(c.Secrets.AuthTokenTenantID); err != nil {
			errs = append(errs, errors.New("secrets.auth_token_tenant_id must be a UUID when secrets.auth_secret_file is configured"))
		}
		if len(c.Secrets.AuthTokenScopes) == 0 {
			errs = append(errs, errors.New("secrets.auth_token_scopes must grant at least one explicit permission when secrets.auth_secret_file is configured"))
		}
		seen := map[string]bool{}
		for i, rawScope := range c.Secrets.AuthTokenScopes {
			scope := strings.TrimSpace(rawScope)
			if scope == "" {
				errs = append(errs, fmt.Errorf("secrets.auth_token_scopes[%d] must be a non-empty permission", i))
				continue
			}
			if scope != rawScope {
				errs = append(errs, fmt.Errorf("secrets.auth_token_scopes[%d] must not contain leading or trailing whitespace", i))
			}
			if seen[scope] {
				errs = append(errs, fmt.Errorf("secrets.auth_token_scopes contains duplicate %q", scope))
			}
			seen[scope] = true
		}
	}
	errs = append(errs, validateSecretsMachineAuth(c.Secrets.MachineAuth)...)
	if n := c.Secrets.MachineAuthSingleUseLimit; n < 0 || n > 10_000_000 {
		errs = append(errs, fmt.Errorf("secrets.machine_auth_single_use_limit must be between 0 (the default, %d) and 10000000", DefaultMachineAuthSingleUseLimit))
	}
	errs = append(errs, validateSecretScanWebhooks(c.Secrets.ScanWebhooks)...)
	for _, raw := range c.Secrets.RepositoryClonePrivateCIDRs {
		if _, err := netsec.ParsePrivateEgressPrefix(raw); err != nil {
			errs = append(errs, fmt.Errorf("secrets.repository_clone_private_cidrs: %w", err))
		}
	}
	if _, err := safefile.ScanRoots(c.Secrets.ScanRoots); err != nil {
		errs = append(errs, fmt.Errorf("secrets.scan_roots: %w", err))
	}
	if _, err := safefile.ScanRoots(c.Secrets.DriftRoots); err != nil {
		errs = append(errs, fmt.Errorf("secrets.drift_roots: %w", err))
	}
	if err := c.Secrets.ValidityChecks.Validate(); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, validateTenantSealLocalWrappers(c.Secrets.TenantSealLocalWrappers)...)
	errs = append(errs, validateTenantSealPKCS11Wrappers(c.Secrets.TenantSealPKCS11Wrappers)...)
	errs = append(errs, validateTenantSealKMSWrappers(c.Secrets.TenantSealKMSWrappers, c.Secrets.TenantSealPKCS11Wrappers)...)
	errs = append(errs, validateManagedKeys(c.ManagedKeys)...)
	errs = append(errs, validateObjectStore(c.ObjectStore)...)
	if c.Audit.ArchiveObjectStore && !c.ObjectStore.Configured() {
		errs = append(errs, errors.New("audit.archive_object_store requires an object_store section (or TRSTCTL_OBJECT_STORE_*)"))
	}
	// Served enrollment protocols are public protocol endpoints. Resolve the
	// explicit eval preset before validation so its convenience never bypasses the
	// same tenant/material checks as seven hand-written toggles. Production keeps
	// an empty profile and therefore the exact default-off posture.
	effectiveProtocols, profileErr := c.Protocols.Effective()
	if profileErr != nil {
		errs = append(errs, profileErr)
	} else {
		errs = append(errs, effectiveProtocols.ValidateTenantBindings("")...)
	}
	errs = append(errs, validateSSHUserPrincipals(c.Protocols.SSHUserPrincipals)...)
	errs = append(errs, validateSSHUserCertificateRules(c.Protocols.SSHUserCertificateRules, c.Protocols.SSHUserPrincipals)...)
	if c.AttestedIssuance.Enabled && strings.TrimSpace(c.AttestedIssuance.TrustDomain) == "" {
		errs = append(errs, errors.New("attested_issuance.enabled needs attested_issuance.trust_domain (TRSTCTL_ATTESTED_ISSUANCE_TRUST_DOMAIN), "+
			"the SPIFFE trust domain of the identities it issues"))
	}
	errs = append(errs, validateSSHHostPrincipals(c.Protocols.SSHHostPrincipals)...)
	errs = append(errs, validateSSHAttestedPrincipalClaims(c.Protocols.SSHAttestedPrincipalClaims)...)
	errs = append(errs, c.Protocols.ACMEQuota.validate()...)
	errs = append(errs, validateACMEEAB(c.Protocols.ACMEEAB)...)
	errs = append(errs, validateACMEDNSPersist(c.Protocols.ACMEDNSPersist)...)
	errs = append(errs, validateACMEValidation(c.Protocols.ACMEValidation)...)
	for _, raw := range c.Protocols.ACMEDNS01PrivateEgressCIDRs {
		if _, err := netsec.ParsePrivateEgressPrefix(raw); err != nil {
			errs = append(errs, fmt.Errorf("protocols.acme_dns01_private_egress_cidrs: %w", err))
		}
	}
	errs = append(errs, validateACMEEmail(c.Protocols.ACMEEmail)...)
	// Served plugin surface (EXC-WIRE-05; ARCH-007/SUPPLY-004): when enabled it must
	// name a directory and at least one trusted key, so the binary never serves an
	// unverifiable plugin path (fail closed). When disabled the block is ignored.
	if c.Plugins.Enabled {
		errs = append(errs, c.Plugins.validate()...)
	}
	errs = append(errs, validateAIModel(c.AI.Model)...)
	// Served agent steady-state channel (WIRE-004 / OPS-005): when enabled it requires a
	// signer (the agent CA is custodied there, AN-4) so the binary never advertises an
	// agent channel it cannot back with a signer-custodied CA — fail closed. The
	// heartbeat interval, if set, must parse. When disabled the block is ignored.
	if c.AgentChannel.Enabled {
		if c.Signer.Mode == "" {
			errs = append(errs, errors.New("agent_channel.enabled requires a signer (signer.mode), as the agent CA is custodied in the signer (AN-4)"))
		}
		if _, err := c.AgentChannel.HeartbeatIntervalDuration(); err != nil {
			errs = append(errs, fmt.Errorf("agent_channel.heartbeat_interval: %w", err))
		}
		if _, err := c.AgentChannel.ClockSkewWarningDuration(); err != nil {
			errs = append(errs, fmt.Errorf("agent_channel.clock_skew_warning: %w", err))
		}
		if _, err := c.AgentChannel.RenewExpiredForDuration(); err != nil {
			errs = append(errs, fmt.Errorf("agent_channel.renew_expired_for: %w", err))
		}
		if c.AgentChannel.MaxLiveClaimsPerAgent < 0 {
			errs = append(errs, errors.New("agent_channel.max_live_claims_per_agent must be zero (no quota) or a positive count"))
		}
		if public := c.AgentChannel.PublicAddress; public != "" {
			host, port, err := net.SplitHostPort(public)
			parsedPort, portErr := strconv.ParseUint(port, 10, 16)
			if strings.TrimSpace(public) != public || err != nil || strings.TrimSpace(host) == "" || portErr != nil || parsedPort == 0 {
				errs = append(errs, errors.New("agent_channel.public_address must be a trimmed host:port such as agents.example.com:9443 or localhost:19443"))
			} else if !agentPublicHostIsLoopback(host) && strings.TrimSpace(c.AgentChannel.ServerName) == "" {
				errs = append(errs, errors.New("agent_channel.public_address for a non-loopback host requires agent_channel.server_name so agents can verify the channel certificate"))
			}
		}
	}
	return errs
}

// ValidPAMPostgresRole lists the exact role names an operator-configured
// PostgreSQL target takes. A target registered through the API may also name
// any role its provider classifies, by name or by role_access.
func ValidPAMPostgresRole(role string) bool {
	return role == "reader" || role == "readonly" || role == "writer" || role == "readwrite"
}

func validatePAM(p PAM) []error {
	if !p.Enabled {
		return nil
	}
	var errs []error
	if !p.AllowEmptyTargets && len(p.PostgresTargets)+len(p.DatabaseTargets)+len(p.KubernetesTargets)+len(p.SSHTargets) == 0 {
		errs = append(errs, errors.New("pam requires at least one postgres_targets, database_targets, kubernetes_targets or ssh_targets entry. To register the first target after startup, set pam.allow_empty_targets to true"))
	}
	parsePositive := func(name, raw string) time.Duration {
		if strings.TrimSpace(raw) == "" {
			return 0
		}
		d, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("pam.%s must be a positive duration", name))
			return 0
		}
		return d
	}
	defaultTTL := parsePositive("default_ttl", p.DefaultTTL)
	maxTTL := parsePositive("max_ttl", p.MaxTTL)
	_ = parsePositive("expiry_interval", p.ExpiryInterval)
	_ = parsePositive("approval_ttl", p.ApprovalTTL)
	_ = parsePositive("recording_retention", p.RecordingRetention)
	_ = parsePositive("signin_retention", p.SignInRetention)
	_ = parsePositive("unused_after", p.UnusedAfter)
	switch p.GatewayRecording {
	case "", GatewayRecordingRequired, GatewayRecordingOptional:
	default:
		errs = append(errs, errors.New("pam.gateway_recording must be required or optional"))
	}
	if p.RecordingStagingBytes != 0 && p.RecordingStagingBytes < 1<<20 {
		errs = append(errs, errors.New("pam.recording_staging_bytes must be 0 (16 MiB) or at least 1 MiB"))
	}
	if lost := parsePositive("gateway_lost_after", p.GatewayLostAfter); lost > 0 && lost < 30*time.Second {
		errs = append(errs, errors.New("pam.gateway_lost_after must be at least 30s: a gateway heartbeats every 30 seconds"))
	}
	_ = parsePositive("certification_interval", p.CertificationInterval)
	_ = parsePositive("health_check_interval", p.HealthCheckInterval)
	if defaultTTL > 0 && maxTTL > 0 && defaultTTL > maxTTL {
		errs = append(errs, errors.New("pam.default_ttl must not exceed pam.max_ttl"))
	}
	if p.RequiredApprovals < 0 {
		errs = append(errs, errors.New("pam.required_approvals must be nonnegative; zero uses two distinct reviewers"))
	}
	seen := map[string]bool{}
	for i, target := range p.PostgresTargets {
		prefix := fmt.Sprintf("pam.postgres_targets[%d]", i)
		if _, err := uuid.Parse(target.TenantID); err != nil || target.ID == "" || target.ProviderID == "" || len(target.AllowedRoles) == 0 {
			errs = append(errs, fmt.Errorf("%s requires tenant_id UUID, id, provider_id, and allowed_roles", prefix))
		}
		if (target.GatewayAgentID == "") != (target.GatewayAddress == "") {
			errs = append(errs, fmt.Errorf("%s gateway binding names both gateway_agent_id and gateway_address", prefix))
		} else if target.GatewayAgentID != "" {
			if _, err := uuid.Parse(target.GatewayAgentID); err != nil {
				errs = append(errs, fmt.Errorf("%s gateway_agent_id must be an agent UUID", prefix))
			}
			if host, port, err := net.SplitHostPort(target.GatewayAddress); err != nil || host == "" || port == "" {
				errs = append(errs, fmt.Errorf("%s gateway_address must be host:port", prefix))
			}
		}
		key := target.TenantID + "/postgres/" + target.ID
		if seen[key] {
			errs = append(errs, fmt.Errorf("%s duplicates a tenant target id", prefix))
		}
		seen[key] = true
		for _, role := range target.AllowedRoles {
			if !ValidPAMPostgresRole(role) {
				errs = append(errs, fmt.Errorf("%s role %q must be reader, readonly, writer or readwrite; register the target through the API to use a role its provider binds with role_access", prefix, role))
			}
		}
	}
	for i, target := range p.DatabaseTargets {
		prefix := fmt.Sprintf("pam.database_targets[%d]", i)
		if _, err := uuid.Parse(target.TenantID); err != nil || target.ID == "" || target.ProviderID == "" || len(target.AllowedRoles) == 0 {
			errs = append(errs, fmt.Errorf("%s requires tenant_id UUID, id, provider_id, and allowed_roles", prefix))
		}
		if !slices.Contains(PAMDatabaseTargetTypes, target.TargetType) {
			errs = append(errs, fmt.Errorf("%s target_type must be one of %s", prefix, strings.Join(PAMDatabaseTargetTypes, ", ")))
		}
		if _, err := uuid.Parse(target.GatewayAgentID); err != nil {
			errs = append(errs, fmt.Errorf("%s is served only through a gateway: gateway_agent_id must be an agent UUID", prefix))
		}
		if host, port, err := net.SplitHostPort(target.GatewayAddress); err != nil || host == "" || port == "" {
			errs = append(errs, fmt.Errorf("%s gateway_address must be host:port", prefix))
		}
		key := target.TenantID + "/" + target.TargetType + "/" + target.ID
		if seen[key] {
			errs = append(errs, fmt.Errorf("%s duplicates a tenant target id", prefix))
		}
		seen[key] = true
	}
	for i, target := range p.KubernetesTargets {
		prefix := fmt.Sprintf("pam.kubernetes_targets[%d]", i)
		if _, err := uuid.Parse(target.TenantID); err != nil || target.ID == "" || target.ProviderID == "" || len(target.AllowedRoles) == 0 {
			errs = append(errs, fmt.Errorf("%s requires tenant_id UUID, id, provider_id, and allowed_roles", prefix))
		}
		if _, err := uuid.Parse(target.GatewayAgentID); err != nil {
			errs = append(errs, fmt.Errorf("%s is served only through a gateway: gateway_agent_id must be an agent UUID", prefix))
		}
		if host, port, err := net.SplitHostPort(target.GatewayAddress); err != nil || host == "" || port == "" {
			errs = append(errs, fmt.Errorf("%s gateway_address must be host:port", prefix))
		}
		key := target.TenantID + "/kubernetes/" + target.ID
		if seen[key] {
			errs = append(errs, fmt.Errorf("%s duplicates a tenant target id", prefix))
		}
		seen[key] = true
	}
	for i, target := range p.SSHTargets {
		prefix := fmt.Sprintf("pam.ssh_targets[%d]", i)
		if _, err := uuid.Parse(target.TenantID); err != nil || target.ID == "" || target.Host == "" || target.Port < 1 || target.Port > 65535 || len(target.Principals) == 0 {
			errs = append(errs, fmt.Errorf("%s requires tenant_id UUID, id, host, TCP port, and principals", prefix))
		}
		key := target.TenantID + "/ssh/" + target.ID
		if seen[key] {
			errs = append(errs, fmt.Errorf("%s duplicates a tenant target id", prefix))
		}
		seen[key] = true
		if (target.GatewayAgentID == "") != (target.GatewayAddress == "") {
			errs = append(errs, fmt.Errorf("%s gateway binding names both gateway_agent_id and gateway_address", prefix))
		} else if target.GatewayAgentID != "" {
			if _, err := uuid.Parse(target.GatewayAgentID); err != nil {
				errs = append(errs, fmt.Errorf("%s gateway_agent_id must be an agent UUID", prefix))
			}
			if host, port, err := net.SplitHostPort(target.GatewayAddress); err != nil || host == "" || port == "" {
				errs = append(errs, fmt.Errorf("%s gateway_address must be host:port", prefix))
			}
			if len(target.HostKeyFingerprints) == 0 || len(target.HostKeyFingerprints) > 8 {
				errs = append(errs, fmt.Errorf("%s gateway binding pins one to eight host_key_fingerprints", prefix))
			}
		}
		for _, fp := range target.HostKeyFingerprints {
			if !ValidSSHHostKeyFingerprint(fp) {
				errs = append(errs, fmt.Errorf("%s host_key_fingerprints entry %q is not SHA256:<base64>", prefix, fp))
			}
		}
		if len(target.HostKeyFingerprints) != 0 && target.GatewayAgentID == "" {
			errs = append(errs, fmt.Errorf("%s host_key_fingerprints apply only to a gateway-bound target", prefix))
		}
		for _, principal := range target.Principals {
			if strings.TrimSpace(principal) == "" || principal == "*" {
				errs = append(errs, fmt.Errorf("%s contains an empty or wildcard principal", prefix))
			}
		}
	}
	return errs
}

func validateEphemeralIssuance(e EphemeralIssuance) []error {
	if !e.Enabled {
		return nil
	}
	var errs []error
	if strings.TrimSpace(e.TrustDomain) == "" {
		errs = append(errs, errors.New("ephemeral_issuance.trust_domain is required when ephemeral issuance is enabled"))
	}
	parsePositive := func(name, raw string) time.Duration {
		if strings.TrimSpace(raw) == "" {
			return 0
		}
		d, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("ephemeral_issuance.%s %q must be a positive Go duration", name, raw))
			return 0
		}
		return d
	}
	defaultTTL := parsePositive("default_ttl", e.DefaultTTL)
	maxTTL := parsePositive("max_ttl", e.MaxTTL)
	_ = parsePositive("approval_ttl", e.ApprovalTTL)
	if defaultTTL > 0 && maxTTL > 0 && defaultTTL > maxTTL {
		errs = append(errs, errors.New("ephemeral_issuance.default_ttl must not exceed max_ttl"))
	}
	if e.RequiredApprovals < 0 {
		errs = append(errs, errors.New("ephemeral_issuance.required_approvals must not be negative; zero uses the secure default"))
	}
	return errs
}

func agentPublicHostIsLoopback(host string) bool {
	if strings.EqualFold(strings.TrimSpace(host), "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// validateWrapperAllowedTenants checks a wrapper's tenant allow-list (C0302):
// canonical tenant UUIDs, each once.
func validateWrapperAllowedTenants(field string, tenants []string) []error {
	var errs []error
	seen := make(map[string]struct{}, len(tenants))
	for _, id := range tenants {
		parsed, err := uuid.Parse(id)
		if err != nil || parsed == uuid.Nil || parsed.String() != id {
			errs = append(errs, fmt.Errorf("%s.allowed_tenants entry %q must be a lower-case tenant UUID", field, id))
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			errs = append(errs, fmt.Errorf("%s.allowed_tenants lists %q twice", field, id))
		}
		seen[id] = struct{}{}
	}
	return errs
}

func validateTenantSealLocalWrappers(wrappers []TenantSealLocalWrapper) []error {
	var errs []error
	seen := make(map[string]struct{}, len(wrappers))
	for index, wrapper := range wrappers {
		if wrapper.ID == "" || strings.TrimSpace(wrapper.ID) != wrapper.ID {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_local_wrappers[%d].id must be non-empty and trimmed", index))
		}
		if wrapper.File == "" {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_local_wrappers[%d].file must not be empty", index))
		}
		if _, duplicate := seen[wrapper.ID]; duplicate && wrapper.ID != "" {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_local_wrappers contains duplicate id %q", wrapper.ID))
		}
		errs = append(errs, validateWrapperAllowedTenants(fmt.Sprintf("secrets.tenant_seal_local_wrappers[%d]", index), wrapper.AllowedTenants)...)
		seen[wrapper.ID] = struct{}{}
	}
	return errs
}

func validateTenantSealPKCS11Wrappers(wrappers []TenantSealPKCS11Wrapper) []error {
	var errs []error
	seen := make(map[string]struct{}, len(wrappers))
	for index, wrapper := range wrappers {
		if wrapper.ID == "" || strings.TrimSpace(wrapper.ID) != wrapper.ID || len(wrapper.ID) > 128 {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_pkcs11_wrappers[%d].id must be 1 to 128 characters with no surrounding space", index))
		}
		if _, duplicate := seen[wrapper.ID]; duplicate && wrapper.ID != "" {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_pkcs11_wrappers contains duplicate id %q", wrapper.ID))
		}
		errs = append(errs, validateWrapperAllowedTenants(fmt.Sprintf("secrets.tenant_seal_pkcs11_wrappers[%d]", index), wrapper.AllowedTenants)...)
		seen[wrapper.ID] = struct{}{}
	}
	return errs
}

// validateTenantSealKMSWrappers checks the KMS wrapper allowlist (OD-10). The
// signer names its wrappers by ID alone, so an ID is a pkcs11 wrapper or a
// kms wrapper, never both.
func validateTenantSealKMSWrappers(wrappers []TenantSealKMSWrapper, pkcs11 []TenantSealPKCS11Wrapper) []error {
	var errs []error
	hsm := make(map[string]struct{}, len(pkcs11))
	for _, w := range pkcs11 {
		hsm[w.ID] = struct{}{}
	}
	seen := make(map[string]struct{}, len(wrappers))
	for index, wrapper := range wrappers {
		if wrapper.ID == "" || strings.TrimSpace(wrapper.ID) != wrapper.ID || len(wrapper.ID) > 128 {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_kms_wrappers[%d].id must be 1 to 128 characters with no surrounding space", index))
		}
		if _, duplicate := seen[wrapper.ID]; duplicate && wrapper.ID != "" {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_kms_wrappers contains duplicate id %q", wrapper.ID))
		}
		errs = append(errs, validateWrapperAllowedTenants(fmt.Sprintf("secrets.tenant_seal_kms_wrappers[%d]", index), wrapper.AllowedTenants)...)
		if _, both := hsm[wrapper.ID]; both && wrapper.ID != "" {
			errs = append(errs, fmt.Errorf("secrets.tenant_seal_kms_wrappers id %q is also a pkcs11 wrapper; the signer names each wrapper once", wrapper.ID))
		}
		seen[wrapper.ID] = struct{}{}
	}
	return errs
}

func validateACMEEAB(e ACMEExternalAccountBinding) []error {
	if !e.Required && len(e.Keys) == 0 {
		return nil
	}
	var errs []error
	if e.Required && len(e.Keys) == 0 {
		errs = append(errs, errors.New("protocols.acme_eab.keys is required when protocols.acme_eab.required is true"))
	}
	seen := map[string]bool{}
	for i, key := range e.Keys {
		label := fmt.Sprintf("protocols.acme_eab.keys[%d]", i)
		keyID := strings.TrimSpace(key.KeyID)
		if keyID == "" {
			errs = append(errs, fmt.Errorf("%s.key_id is required", label))
		} else if seen[keyID] {
			errs = append(errs, fmt.Errorf("%s.key_id %q is duplicated", label, keyID))
		}
		seen[keyID] = true
		hasInline := len(key.HMACKey) > 0
		hasFile := strings.TrimSpace(key.HMACKeyFile) != ""
		switch {
		case !hasInline && !hasFile:
			errs = append(errs, fmt.Errorf("%s.hmac_key or %s.hmac_key_file is required", label, label))
		case hasInline && hasFile:
			errs = append(errs, fmt.Errorf("%s must not set both hmac_key and hmac_key_file", label))
		case hasInline && len(key.HMACKey) < 16:
			errs = append(errs, fmt.Errorf("%s.hmac_key must be at least 16 bytes", label))
		}
		if _, err := key.NotAfterTime(); err != nil {
			errs = append(errs, fmt.Errorf("%s.not_after %q is invalid (want RFC 3339): %w", label, key.NotAfter, err))
		}
		if key.MaxOrders < 0 {
			errs = append(errs, fmt.Errorf("%s.max_orders must not be negative", label))
		}
		for j, identifier := range key.AllowedIdentifiers {
			if strings.TrimSpace(identifier) == "" {
				errs = append(errs, fmt.Errorf("%s.allowed_identifiers[%d] must not be empty; an empty entry silently widens the scope it looks like it narrows", label, j))
			}
		}
	}
	return errs
}

func validateSecretScanWebhooks(hooks []SecretScanWebhook) []error {
	var errs []error
	seen := map[string]bool{}
	for i, hook := range hooks {
		where := fmt.Sprintf("secrets.scan_webhooks[%d]", i)
		id := strings.TrimSpace(hook.ID)
		switch {
		case id == "" || strings.ContainsAny(id, "/?# "):
			errs = append(errs, fmt.Errorf("%s: id is required and must be a single path segment", where))
		case seen[id]:
			errs = append(errs, fmt.Errorf("%s: id %q is used twice", where, id))
		}
		seen[id] = true
		if _, err := uuid.Parse(strings.TrimSpace(hook.TenantID)); err != nil {
			errs = append(errs, fmt.Errorf("%s: tenant_id must be a UUID", where))
		}
		switch hook.Provider {
		case "github", "gitlab", "bitbucket":
		default:
			errs = append(errs, fmt.Errorf("%s: provider must be github, gitlab or bitbucket", where))
		}
		if err := validateCredentialRef(hook.SecretRef); err != nil {
			errs = append(errs, fmt.Errorf("%s: secret_ref: %w", where, err))
		}
		if ref := strings.TrimSpace(hook.CloneCredentialRef); ref != "" {
			if err := validateCredentialRef(ref); err != nil {
				errs = append(errs, fmt.Errorf("%s: clone_credential_ref: %w", where, err))
			}
			origin, err := url.Parse(hook.CloneOrigin)
			if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
				origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.Fragment != "" ||
				hook.CloneOrigin != "https://"+strings.ToLower(origin.Host) {
				errs = append(errs, fmt.Errorf("%s: clone_origin must be a canonical HTTPS origin when clone_credential_ref is set", where))
			}
		} else if hook.CloneOrigin != "" {
			errs = append(errs, fmt.Errorf("%s: clone_origin requires clone_credential_ref", where))
		}
		if user := strings.TrimSpace(hook.CloneCredentialUsername); user != "" &&
			(strings.TrimSpace(hook.CloneCredentialRef) == "" || len(user) > 128 || strings.ContainsAny(user, ":\r\n")) {
			errs = append(errs, fmt.Errorf("%s: clone_credential_username goes with a clone_credential_ref and is a user name of at most 128 characters", where))
		}
		if len(hook.ClonePrivateEgressCIDRs) > 0 && hook.CloneOrigin == "" {
			errs = append(errs, fmt.Errorf("%s: clone_private_egress_cidrs requires clone_origin", where))
		}
		for _, raw := range hook.ClonePrivateEgressCIDRs {
			if _, err := netsec.ParsePrivateEgressPrefix(raw); err != nil {
				errs = append(errs, fmt.Errorf("%s: clone_private_egress_cidrs: %w", where, err))
			}
		}
	}
	return errs
}

func validateSecretsMachineAuth(methods []MachineAuthMethod) []error {
	var errs []error
	for i, m := range methods {
		name := strings.TrimSpace(m.Name)
		if name == "" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].name is required", i))
			continue
		}
		switch name {
		case "kubernetes", "aws-iam", "gcp", "azure", "oidc", "jwt":
		default:
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].name %q is invalid (want kubernetes, aws-iam, gcp, azure, oidc, or jwt)", i, name))
			continue
		}
		if (name == "oidc" || name == "jwt") && strings.TrimSpace(m.PrincipalPrefix) == "" {
			for _, peer := range methods {
				if strings.TrimSpace(peer.Name) != "kubernetes" {
					continue
				}
				tenantID, peerTenantID := strings.TrimSpace(m.TenantID), strings.TrimSpace(peer.TenantID)
				if tenantID == "" || peerTenantID == "" || tenantID == peerTenantID {
					errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].principal_prefix is required when %s and kubernetes apply to the same tenant", i, name))
					break
				}
			}
		}
		// The inventory and preview keep config order, while login selects one
		// method by name. Reject overlapping reach so the verifier and authority
		// an operator reviews are exactly those used for the exchange. A blank
		// tenant_id applies to every tenant through a verified tenant claim.
		for j, prior := range methods[:i] {
			if strings.TrimSpace(prior.Name) != name {
				continue
			}
			if name == "aws-iam" && m.ServerID != "" && m.ServerID == prior.ServerID {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].server_id must be unique across aws-iam tenant methods; it matches secrets.machine_auth[%d]", i, j))
			}
			priorTenant := strings.TrimSpace(prior.TenantID)
			currentTenant := strings.TrimSpace(m.TenantID)
			if priorTenant == "" || currentTenant == "" || priorTenant == currentTenant {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].name %q overlaps secrets.machine_auth[%d] for at least one tenant; give each tenant one definition of this method", i, name, j))
				break
			}
		}
		errs = append(errs, validateMachineAuthBounds(i, name, m)...)
		hasScopes := false
		seenScopes := map[string]bool{}
		for j, rawScope := range m.Scopes {
			scope := strings.TrimSpace(rawScope)
			if scope == "" {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].scopes[%d] must not be empty", i, j))
				continue
			}
			hasScopes = true
			if scope != rawScope {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].scopes[%d] must not contain leading or trailing whitespace", i, j))
			}
			if seenScopes[scope] {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].scopes contains duplicate %q", i, scope))
			}
			seenScopes[scope] = true
		}
		hasScopesClaim := strings.TrimSpace(m.ScopesClaim) != ""
		if !hasScopes && !hasScopesClaim {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d] must set scopes or scopes_claim so a successful login has explicit least-privilege authority", i))
		}
		if hasScopes && hasScopesClaim {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d] must not set both scopes and scopes_claim; choose one permission authority", i))
		}
		if hasScopesClaim && name != "oidc" && name != "jwt" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].scopes_claim is supported only for oidc or jwt", i))
		}
		if m.AllowTokenReuse && name != "kubernetes" && name != "gcp" && name != "azure" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].allow_token_reuse is supported only for kubernetes, gcp or azure; an oidc or jwt token always logs in once", i))
		}
		switch {
		case m.ExchangeUses < 0 || m.ExchangeUses > MaxMachineAuthExchangeUses:
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].exchange_uses must be between 1 and %d (0 means 1)", i, MaxMachineAuthExchangeUses))
		case m.ExchangeUses > 1 && name == "aws-iam":
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].exchange_uses does not apply to aws-iam: the token exchange takes a JWT subject token", i))
		}
		if len(m.ExchangeAudiences) > 0 && name == "aws-iam" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].exchange_audiences does not apply to aws-iam: the token exchange takes a JWT subject token", i))
		}
		for j, rule := range m.ExchangeAudiences {
			if len(rule.Audiences) == 0 || slices.Contains(rule.Audiences, "") {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].exchange_audiences[%d].audiences must list at least one audience and no empty one", i, j))
			}
		}
		if name != "aws-iam" && m.ServerID != "" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].server_id applies only to aws-iam", i))
		}
		if name == "aws-iam" {
			if m.ServerID == "" || strings.TrimSpace(m.ServerID) != m.ServerID || len(m.ServerID) > 255 || strings.ContainsAny(m.ServerID, "\r\n\x00") {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].server_id is required for aws-iam and must be one non-empty HTTP header value", i))
			}
			if strings.TrimSpace(m.TenantID) == "" {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].tenant_id is required for aws-iam because STS has no trstctl tenant claim", i))
			}
			if len(m.AllowedAccounts) == 0 && len(m.AllowedARNs) == 0 {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d] aws-iam requires allowed_accounts or allowed_arns", i))
			}
			continue
		}
		if strings.TrimSpace(m.TenantID) == "" && strings.TrimSpace(m.TenantClaim) == "" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d] must set tenant_id or tenant_claim", i))
		}
		switch name {
		case "gcp":
			if len(m.AllowedProjects) == 0 {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].allowed_projects is required for gcp; Google's issuer and JWKS are shared across projects", i))
			}
			for j, project := range m.AllowedProjects {
				if strings.TrimSpace(project) == "" {
					errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].allowed_projects[%d] must not be empty", i, j))
				}
			}
		case "azure":
			if len(m.AllowedAzureTenants) == 0 && authmethod.AzureTenantFromIssuer(m.Issuer) == "" {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].allowed_azure_tenants or a tenant-specific issuer is required for azure", i))
			}
			for j, tenant := range m.AllowedAzureTenants {
				if id, err := uuid.Parse(tenant); err != nil || id == uuid.Nil {
					errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].allowed_azure_tenants[%d] must be a tenant UUID", i, j))
				}
			}
		case "oidc", "jwt", "kubernetes":
			if strings.TrimSpace(m.Issuer) == "" {
				errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].issuer is required for %s", i, name))
			}
		}
		if strings.TrimSpace(m.Audience) == "" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d].audience is required", i))
		}
		if strings.TrimSpace(m.JWKSFile) == "" && strings.TrimSpace(m.JWKSJSON) == "" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d] requires jwks_file or jwks_json", i))
		}
		if strings.TrimSpace(m.JWKSFile) != "" && strings.TrimSpace(m.JWKSJSON) != "" {
			errs = append(errs, fmt.Errorf("secrets.machine_auth[%d] must set only one of jwks_file or jwks_json", i))
		}
	}
	return errs
}

// fipsActive reports whether the FIPS 140-3 cryptographic module is active for this
// process. It is a package var so regulated-mode validation can be exercised in
// either FIPS state without building a FIPS binary; production reads the real
// boundary value (crypto.FIPSEnabled, the single AN-3 FIPS read).
var fipsActive = crypto.FIPSEnabled

// validateGovernanceConfig enforces the regulated CA-governance posture (PKIGOV-003).
// In the default/standard posture it imposes nothing (the individual controls stay
// independent). In "regulated" mode it FAILS STARTUP unless every regulated control
// is coherently present together, so a compliance deployment cannot half-enable the
// posture and silently drop a control:
//
//   - the OPA/Rego default-deny policy gate is on (ca.policy.enabled);
//   - distinct-approver four-eyes dual control is on with a >=2 approval threshold
//     (ca.policy.require_approval + a bound approval store via required_approvals);
//   - a default certificate profile is bound (ca.default_profile);
//   - revocation publication is configured (a CRL distribution point and/or an OCSP
//     responder URL), so issued leaves carry a checkable status pointer;
//   - and, when ca.require_fips is declared, the FIPS 140-3 module is active.
//
// Each missing piece yields an actionable error naming the field to set. A complete
// regulated config returns no error and boots.
func validateGovernanceConfig(c *Config) []error {
	var errs []error
	if err := c.CA.TenantDNSNamespaces.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("ca.tenant_dns_namespaces: %w", err))
	}
	if c.CA.CeremonyMinApprovals < 0 {
		errs = append(errs, errors.New("ca.ceremony_min_approvals must not be negative; 0 keeps the default floor of 1 approval"))
	}
	switch c.CA.RolloverDraftBandMonths {
	case 0, 36, 24, 12, 6, 3:
	default:
		errs = append(errs, errors.New("ca.rollover_draft_band_months must be 0 (off) or a CA calendar band: 36, 24, 12, 6 or 3"))
	}
	mode := c.CA.GovernanceModeValue()
	switch mode {
	case GovernanceStandard:
		return errs
	case GovernanceRegulated:
		// fall through to the coherence checks below.
	default:
		return append(errs, fmt.Errorf("ca.governance_mode %q is invalid (want %q or %q)", c.CA.GovernanceMode, GovernanceStandard, GovernanceRegulated))
	}

	if !c.CA.Policy.Enabled {
		errs = append(errs, errors.New("ca.governance_mode=regulated requires the OPA policy gate (set ca.policy.enabled=true / TRSTCTL_CA_POLICY_ENABLED=true)"))
	}
	if !c.CA.Policy.RequireApproval {
		errs = append(errs, errors.New("ca.governance_mode=regulated requires four-eyes dual control (set ca.policy.require_approval=true / TRSTCTL_CA_POLICY_REQUIRE_APPROVAL=true)"))
	} else if c.CA.Policy.RequiredApprovals != 0 && c.CA.Policy.RequiredApprovals < 2 {
		// 0 means the dual-control default of 2; an explicit 1 is single approval,
		// which is not four-eyes.
		errs = append(errs, fmt.Errorf("ca.governance_mode=regulated requires at least 2 distinct approvers (four-eyes); ca.policy.required_approvals=%d is single approval", c.CA.Policy.RequiredApprovals))
	}
	if strings.TrimSpace(c.CA.DefaultProfile) == "" {
		errs = append(errs, errors.New("ca.governance_mode=regulated requires a bound default certificate profile (set ca.default_profile / TRSTCTL_CA_DEFAULT_PROFILE)"))
	}
	if c.CA.PublicationBaseURL == "" && len(c.CA.CRLDistributionPoints) == 0 && len(c.CA.OCSPServers) == 0 {
		errs = append(errs, errors.New("ca.governance_mode=regulated requires revocation publication: set ca.publication_base_url or at least one of ca.crl_distribution_points or ca.ocsp_servers so issued certificates carry a status pointer"))
	}
	if c.CA.RequireFIPS && !fipsActive() {
		errs = append(errs, errors.New("ca.governance_mode=regulated with ca.require_fips=true requires the FIPS 140-3 module to be active: build with GOFIPS140=v1.0.0 (make fips-build) or run with GODEBUG=fips140=on"))
	}
	return errs
}

func validateAIModel(m AIModel) []error {
	var errs []error
	mode := m.ModeValue()
	switch mode {
	case AIModelOff:
		if m.AllowEgress {
			errs = append(errs, errors.New("ai.model.allow_egress is only valid when ai.model.mode is cloud"))
		}
	case AIModelLocal:
		runtime := strings.ToLower(strings.TrimSpace(m.Runtime))
		if runtime != AIModelRuntimeOllama && runtime != AIModelRuntimeVLLM {
			errs = append(errs, fmt.Errorf("ai.model.runtime %q is invalid for local mode (want %q or %q)", m.Runtime, AIModelRuntimeOllama, AIModelRuntimeVLLM))
		}
		if strings.TrimSpace(m.Provider) != "" {
			errs = append(errs, errors.New("ai.model.provider is only valid when ai.model.mode is cloud; use ai.model.runtime for local models"))
		}
		if m.AllowEgress {
			errs = append(errs, errors.New("ai.model.allow_egress is only valid when ai.model.mode is cloud"))
		}
		if strings.TrimSpace(m.Name) == "" {
			errs = append(errs, errors.New("ai.model.name is required when ai.model.mode is local"))
		}
		errs = append(errs, validateAIEndpoint("ai.model.endpoint", m.Endpoint, false)...)
	case AIModelCloud:
		if strings.TrimSpace(m.Provider) == "" {
			errs = append(errs, errors.New("ai.model.provider is required when ai.model.mode is cloud"))
		}
		if strings.TrimSpace(m.Runtime) != "" {
			errs = append(errs, errors.New("ai.model.runtime is only valid when ai.model.mode is local"))
		}
		if strings.TrimSpace(m.Name) == "" {
			errs = append(errs, errors.New("ai.model.name is required when ai.model.mode is cloud"))
		}
		if !m.AllowEgress {
			errs = append(errs, errors.New("ai.model.allow_egress=true is required when ai.model.mode is cloud"))
		}
		errs = append(errs, validateAIEndpoint("ai.model.endpoint", m.Endpoint, true)...)
	default:
		errs = append(errs, fmt.Errorf("ai.model.mode %q is invalid (want %q, %q, or %q)", m.Mode, AIModelOff, AIModelLocal, AIModelCloud))
	}
	return errs
}

func validateAIEndpoint(name, raw string, requireHTTPS bool) []error {
	var errs []error
	if strings.TrimSpace(raw) == "" {
		return []error{fmt.Errorf("%s is required when ai.model.mode is not off", name)}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return []error{fmt.Errorf("%s %q must be an absolute http(s) URL", name, raw)}
	}
	if u.User != nil {
		errs = append(errs, fmt.Errorf("%s must not include credentials in the URL", name))
	}
	if u.Fragment != "" {
		errs = append(errs, fmt.Errorf("%s must not include a fragment", name))
	}
	switch {
	case requireHTTPS:
		if u.Scheme != "https" {
			errs = append(errs, fmt.Errorf("%s %q must use https for cloud model egress", name, raw))
		}
	case u.Scheme == "https":
		// ok
	case u.Scheme == "http" && netsec.IsLoopbackHost(u.Hostname()):
		// ok: local Ollama/vLLM loopback endpoint
	default:
		errs = append(errs, fmt.Errorf("%s %q must use https unless it is a loopback local model endpoint", name, raw))
	}
	return errs
}

func (q ACMEQuota) validate() []error {
	var errs []error
	check := func(name string, v int) {
		if v <= 0 {
			errs = append(errs, fmt.Errorf("protocols.acme_quota.%s must be positive", name))
		}
	}
	check("max_nonces", q.MaxNonces)
	check("max_accounts", q.MaxAccounts)
	check("max_pending_orders", q.MaxPendingOrders)
	check("max_pending_authorizations", q.MaxPendingAuthorizations)
	check("max_pending_challenges", q.MaxPendingChallenges)
	check("max_pending_orders_per_account", q.MaxPendingOrdersPerAccount)
	check("max_pending_authorizations_per_account", q.MaxPendingAuthorizationsPerAccount)
	check("max_pending_challenges_per_account", q.MaxPendingChallengesPerAccount)
	check("max_pending_authorizations_per_eab", q.MaxPendingAuthorizationsPerEAB)
	check("max_pending_challenges_per_eab", q.MaxPendingChallengesPerEAB)
	check("max_new_orders_per_account", q.MaxNewOrdersPerAccount)
	check("max_account_mutations_per_account", q.MaxAccountMutationsPerAccount)
	check("max_account_mutations_per_tenant", q.MaxAccountMutationsPerTenant)
	check("max_new_nonces_per_source", q.MaxNewNoncesPerSource)
	check("max_new_accounts_per_source", q.MaxNewAccountsPerSource)
	check("max_new_orders_per_source", q.MaxNewOrdersPerSource)
	check("max_account_mutations_per_source", q.MaxAccountMutationsPerSource)
	check("source_window_seconds", q.SourceWindowSeconds)
	check("nonce_ttl_seconds", q.NonceTTLSeconds)
	check("state_ttl_seconds", q.StateTTLSeconds)
	return errs
}

func validateHAConfig(c *Config) []error {
	var errs []error
	// Multi-replica HA (RESIL-004 / SPINE-007): the durations must parse, so a typo in
	// the snapshot or campaign cadence fails fast at startup rather than silently
	// falling back to a default or busy-looping.
	if _, err := c.HA.SnapshotIntervalDuration(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.HA.LeaderCampaignIntervalDuration(); err != nil {
		errs = append(errs, err)
	}
	return errs
}

// federationPeerError names the peer's own settings in a NATS security error.
func federationPeerError(i int, err error) string {
	peer := fmt.Sprintf("federation.peers[%d].", i)
	return strings.NewReplacer("external nats.url", peer+"nats_url", "nats.url", peer+"nats_url",
		"nats.allow_plaintext_dev", peer+"allow_plaintext_dev", "nats.event_auth_key_file", peer+"nats_event_auth_key_file",
		"nats.tls_cert_file", peer+"nats_tls_cert_file", "nats.tls_key_file", peer+"nats_tls_key_file",
		"external NATS", peer[:len(peer)-1]+":").Replace(err.Error())
}

func validateFederationConfig(c *Config) []error {
	var errs []error
	if _, err := c.Federation.IntervalDuration(); err != nil {
		errs = append(errs, fmt.Errorf("federation.interval %q is invalid: %w", c.Federation.Interval, err))
	}
	if _, err := c.Federation.RPODuration(); err != nil {
		errs = append(errs, fmt.Errorf("federation.rpo %q is invalid: %w", c.Federation.RPO, err))
	}
	if _, err := c.Federation.RTODuration(); err != nil {
		errs = append(errs, fmt.Errorf("federation.rto %q is invalid: %w", c.Federation.RTO, err))
	}
	if !c.Federation.Enabled {
		return errs
	}
	if strings.TrimSpace(c.Federation.ClusterID) == "" {
		errs = append(errs, errors.New("federation.cluster_id is required when federation.enabled is true"))
	}
	if len(c.Federation.Peers) == 0 {
		errs = append(errs, errors.New("federation.peers requires at least one peer when federation.enabled is true"))
	}
	for i, peer := range c.Federation.Peers {
		if strings.TrimSpace(peer.ID) == "" {
			errs = append(errs, fmt.Errorf("federation.peers[%d].id is required", i))
		}
		if peer.ID == c.Federation.ClusterID {
			errs = append(errs, fmt.Errorf("federation.peers[%d].id must not equal federation.cluster_id", i))
		}
		seenTenants := map[string]bool{}
		for _, tenant := range peer.Tenants {
			if strings.TrimSpace(tenant) == "" || tenant != strings.TrimSpace(tenant) || seenTenants[tenant] {
				errs = append(errs, fmt.Errorf("federation.peers[%d].tenants must list each tenant id once, with no blank entry", i))
				break
			}
			seenTenants[tenant] = true
		}
		if strings.TrimSpace(peer.NATSURL) == "" {
			errs = append(errs, fmt.Errorf("federation.peers[%d].nats_url is required", i))
		} else if err := (NATS{Mode: NATSExternal, URL: peer.NATSURL,
			TLSCAFile: peer.NATSTLSCAFile, CredentialsFile: peer.NATSCredentialsFile,
			NKeySeedFile: peer.NATSNKeySeedFile, EventAuthKeyFile: peer.NATSEventAuthKeyFile, TLSCertFile: peer.NATSTLSCertFile,
			TLSKeyFile: peer.NATSTLSKeyFile, AllowPlaintextDev: peer.AllowPlaintextDev}).ValidateExternalSecurity(); err != nil {
			// The shared NATS check names the server's own settings.
			errs = append(errs, errors.New(federationPeerError(i, err)))
		}
	}
	for _, d := range []struct {
		name string
		val  time.Duration
	}{
		{"interval", mustDuration(c.Federation.IntervalDuration())},
		{"rpo", mustDuration(c.Federation.RPODuration())},
		{"rto", mustDuration(c.Federation.RTODuration())},
	} {
		if d.val <= 0 {
			errs = append(errs, fmt.Errorf("federation.%s must be positive", d.name))
		}
	}
	return errs
}

func validatePCASConfig(c *Config) []error {
	var errs []error
	parsePositive := func(name, value string, enabled bool) {
		if strings.TrimSpace(value) == "" {
			if enabled {
				errs = append(errs, fmt.Errorf("%s is required when enabled", name))
			}
			return
		}
		d, err := time.ParseDuration(value)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %q is invalid: %w", name, value, err))
			return
		}
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be positive", name))
		}
	}
	seenCoSigners := map[string]bool{}
	for i, cs := range c.PCAS.WorkloadCoSigners {
		label := fmt.Sprintf("pcas.workload_cosigners[%d]", i)
		if strings.TrimSpace(cs.TenantID) == "" || strings.TrimSpace(cs.IdentityID) == "" {
			errs = append(errs, fmt.Errorf("%s needs tenant_id and identity_id", label))
		}
		key := strings.TrimSpace(cs.TenantID) + "\x00" + strings.TrimSpace(cs.IdentityID)
		if seenCoSigners[key] {
			errs = append(errs, fmt.Errorf("%s repeats an identity that already has a co-signer", label))
		}
		seenCoSigners[key] = true
		address := strings.TrimSpace(cs.Address)
		switch {
		case address == "":
			errs = append(errs, fmt.Errorf("%s.address is required (unix:/path or host:port)", label))
		case strings.HasPrefix(address, "unix:"):
			if strings.TrimSpace(strings.TrimPrefix(address, "unix:")) == "" {
				errs = append(errs, fmt.Errorf("%s.address unix socket path is empty", label))
			}
		default:
			if strings.TrimSpace(cs.TLSCertFile) == "" || strings.TrimSpace(cs.TLSKeyFile) == "" ||
				strings.TrimSpace(cs.PeerCAFile) == "" || strings.TrimSpace(cs.PeerPinHex) == "" || strings.TrimSpace(cs.ServerName) == "" {
				errs = append(errs, fmt.Errorf("%s: a host:port co-signer needs tls_cert_file, tls_key_file, peer_ca_file, peer_pin_hex and server_name", label))
			}
		}
	}
	parsePositive("pcas.checkpoints.interval", c.PCAS.Checkpoints.Interval, c.PCAS.Checkpoints.Enabled)
	parsePositive("pcas.monitors.interval", c.PCAS.Monitors.Interval, c.PCAS.Monitors.Enabled)
	parsePositive("pcas.retirement.interval", c.PCAS.Retirement.Interval, c.PCAS.Retirement.Enabled)
	parsePositive("pcas.retirement.validity_window", c.PCAS.Retirement.ValidityWindow, c.PCAS.Retirement.Enabled)
	if c.PCAS.Checkpoints.Enabled {
		if strings.TrimSpace(c.PCAS.Checkpoints.SigningKeyHandle) == "" {
			errs = append(errs, errors.New("pcas.checkpoints.signing_key_handle is required when pcas.checkpoints.enabled is true"))
		}
		if strings.TrimSpace(c.PCAS.Checkpoints.SigningAlgorithm) == "" {
			errs = append(errs, errors.New("pcas.checkpoints.signing_algorithm is required when pcas.checkpoints.enabled is true"))
		}
	}
	for _, worker := range []struct {
		enabled bool
		topic   string
		name    string
	}{
		{c.PCAS.Recovery.Enabled, c.PCAS.Recovery.OutboxTopic, "pcas.recovery"},
		{c.PCAS.Federation.Enabled, c.PCAS.Federation.OutboxTopic, "pcas.federation"},
		{c.PCAS.KEM.Enabled, c.PCAS.KEM.OutboxTopic, "pcas.kem"},
	} {
		if !worker.enabled {
			continue
		}
		if strings.TrimSpace(worker.topic) == "" {
			errs = append(errs, fmt.Errorf("%s.outbox_topic is required when enabled", worker.name))
		}
	}
	return errs
}

func mustDuration(d time.Duration, _ error) time.Duration { return d }

// validate reports the configuration problems of an enabled plugin surface. It is
// the fail-closed gate (SUPPLY-004): with no directory there is nothing to load,
// and with no trusted key a module could not be provenance-verified — both are
// hard startup errors rather than a silently unverified plugin path. Unknown
// capability names are rejected so a typo cannot silently grant nothing (or, in a
// future vocabulary, the wrong thing).
func (p Plugins) validate() []error {
	var errs []error
	if strings.TrimSpace(p.Dir) == "" && strings.TrimSpace(p.CADir) == "" && strings.TrimSpace(p.DNSDir) == "" && strings.TrimSpace(p.ConnectorDir) == "" {
		errs = append(errs, errors.New("one of plugins.dir, plugins.ca_dir, plugins.dns_dir, or plugins.connector_dir is required when plugins.enabled is true"))
	}
	if len(p.TrustedKeyFiles) == 0 {
		errs = append(errs, errors.New("plugins.trusted_key_files requires at least one Ed25519 public key when plugins.enabled is true (SUPPLY-004: a plugin must be provenance-verified)"))
	}
	if strings.TrimSpace(p.HighWaterFile) == "" {
		errs = append(errs, errors.New("plugins.high_water_file is required when plugins.enabled is true (C0444: the control plane remembers the newest admitted module so a signed older one is refused)"))
	}
	if strings.TrimSpace(p.CADir) != "" && len(p.CABindings) == 0 {
		errs = append(errs, errors.New("plugins.ca_bindings requires a tenant and DNS namespace grant for every CA module"))
	}
	if strings.TrimSpace(p.CADir) == "" && len(p.CABindings) != 0 {
		errs = append(errs, errors.New("plugins.ca_bindings requires plugins.ca_dir"))
	}
	for name, binding := range p.CABindings {
		if strings.TrimSpace(name) == "" || strings.TrimSpace(binding.TenantID) == "" || strings.TrimSpace(binding.AuthorityID) == "" || len(binding.DNSSuffixes) == 0 {
			errs = append(errs, fmt.Errorf("plugins.ca_bindings.%s requires tenant_id, authority_id, and dns_suffixes", name))
		}
	}
	known := map[string]bool{"fs.read": true, "fs.write": true, "net.dial": true, "process.exec": true}
	for _, c := range p.Capabilities {
		if !known[strings.TrimSpace(c)] {
			errs = append(errs, fmt.Errorf("plugins.capabilities entry %q is not a known capability (want fs.read, fs.write, net.dial, or process.exec)", c))
		}
	}
	return errs
}

// isLoopbackHost reports whether host is a loopback hostname/IP (127.0.0.0/8, ::1,
// or "localhost"), for the OIDC endpoint http exemption (RFC 8252).

// secureProviderURL reports whether v is an https URL, or an http one of a loopback
// host.
func secureProviderURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && netsec.IsLoopbackHost(u.Hostname())))
}

// validate reports the configuration problems of an enabled OIDC block. It is the
// fail-closed gate: a missing client id/issuer, endpoints or signing keys that are
// neither set nor readable from the issuer, no session secret, or no way to resolve
// a tenant is a hard startup error rather than a silently degraded login.
func (o OIDC) validate() []error {
	var errs []error
	req := func(v, name string) {
		if strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("auth.oidc.%s is required when auth.oidc.enabled is true", name))
		}
	}
	req(o.Issuer, "issuer")
	req(o.ClientID, "client_id")
	req(o.RedirectURI, "redirect_uri")
	req(o.SessionSecretFile, "session_secret_file")
	pinned := strings.TrimSpace(o.JWKSFile) != "" || strings.TrimSpace(o.JWKSJSON) != ""
	published := strings.TrimSpace(o.JWKSURL) != ""
	if pinned && published {
		errs = append(errs, errors.New("auth.oidc.jwks_url excludes jwks_file and jwks_json; pin the keys or follow the provider, not both"))
	}
	if complete := strings.TrimSpace(o.AuthEndpoint) != "" && strings.TrimSpace(o.TokenEndpoint) != "" && (pinned || published); !complete &&
		strings.TrimSpace(o.Issuer) != "" && !secureProviderURL(o.Issuer) {
		errs = append(errs, fmt.Errorf("auth.oidc.issuer %q must be an absolute https URL, because the provider's discovery document is read from it "+
			"(http is allowed only for a loopback host); or set auth_endpoint, token_endpoint and jwks_url, jwks_file or jwks_json", o.Issuer))
	}
	if u, err := url.Parse(strings.TrimSpace(o.Issuer)); err == nil && u.Scheme == "http" && !netsec.IsLoopbackHost(u.Hostname()) {
		errs = append(errs, fmt.Errorf("auth.oidc.issuer %q uses http, which sends sign-in traffic in the clear; use the provider's https address "+
			"(http is allowed only for a loopback host)", o.Issuer))
	}
	// bytes.TrimSpace, not strings.TrimSpace(string(...)): converting the secret to
	// a string here would reintroduce exactly the unwipeable copy this field's type
	// exists to prevent (AN-8). Trimming preserves the previous semantics, where a
	// whitespace-only client_secret counts as unset.
	if len(bytes.TrimSpace(o.ClientSecret)) > 0 && strings.TrimSpace(o.ClientSecretRef) != "" {
		errs = append(errs, errors.New("auth.oidc.client_secret and auth.oidc.client_secret_ref are mutually exclusive"))
	}
	path, fileRef := strings.CutPrefix(strings.TrimSpace(o.ClientSecretRef), "file:")
	if fileRef && strings.TrimSpace(path) == "" {
		errs = append(errs, errors.New("auth.oidc.client_secret_ref file: needs a path"))
	}
	if credref.IsStored(o.ClientSecretRef) {
		if _, err := credref.Parse(o.ClientSecretRef); err != nil {
			errs = append(errs, fmt.Errorf("auth.oidc.client_secret_ref: %w", err))
		}
	}
	if strings.TrimSpace(o.ClientSecretRef) != "" && !fileRef && strings.TrimSpace(o.ClientSecretTenant) == "" {
		errs = append(errs, errors.New("auth.oidc.client_secret_tenant (the workspace whose secret store holds the secret) is required when auth.oidc.client_secret_ref is set"))
	}
	if strings.TrimSpace(o.ClientSecretTenant) != "" && strings.TrimSpace(o.ClientSecretRef) == "" {
		errs = append(errs, errors.New("auth.oidc.client_secret_ref is required when auth.oidc.client_secret_tenant is set"))
	}
	// Endpoints must be absolute https URLs (an http IdP endpoint would carry the
	// authorization code / token in the clear). A loopback host (127.0.0.1/::1/
	// localhost) is exempted from the https requirement — the IETF native-app BCP
	// (RFC 8252) treats loopback as a safe, non-network transport, which is also what
	// makes a local mock IdP and a `kind`/dev IdP usable.
	for _, e := range []struct{ v, name string }{
		{o.AuthEndpoint, "auth_endpoint"}, {o.TokenEndpoint, "token_endpoint"}, {o.RedirectURI, "redirect_uri"}, {o.JWKSURL, "jwks_url"},
	} {
		if strings.TrimSpace(e.v) == "" {
			continue
		}
		if !secureProviderURL(e.v) {
			errs = append(errs, fmt.Errorf("auth.oidc.%s %q must be an absolute https URL (http is allowed only for a loopback host)", e.name, e.v))
		}
	}
	if d, err := o.SessionTTLDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.oidc.session_ttl %q is invalid: %w", o.SessionTTL, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("auth.oidc.session_ttl must be positive"))
	}
	for _, scope := range o.Scopes {
		// RFC 6749 section 3.3: printable ASCII without a space, a quote or a backslash.
		if scope == "" || strings.ContainsFunc(scope, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
			errs = append(errs, fmt.Errorf("auth.oidc.scopes: %q is not one scope; give each scope as an item of its own", scope))
		}
	}
	errs = append(errs, validateTenantMappings("auth.oidc", o.TenantMappings, o.TenantClaim, o.AllowDefaultTenant, o.DefaultTenant)...)
	return errs
}

func (s SAML) validate() []error {
	var errs []error
	req := func(v, name string) {
		if strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("auth.saml.%s is required when auth.saml.enabled is true", name))
		}
	}
	req(s.EntityID, "entity_id")
	req(s.MetadataURL, "metadata_url")
	req(s.ACSURL, "acs_url")
	req(s.SessionSecretFile, "session_secret_file")
	if strings.TrimSpace(s.IDPMetadataFile) == "" && strings.TrimSpace(s.IDPMetadataXML) == "" {
		errs = append(errs, errors.New("auth.saml requires idp_metadata_file or idp_metadata_xml (the IdP signing metadata) when enabled"))
	}
	if s.SingleLogout {
		req(s.SLOURL, "slo_url")
	}
	for _, e := range []struct{ v, name string }{
		{s.EntityID, "entity_id"}, {s.MetadataURL, "metadata_url"}, {s.ACSURL, "acs_url"}, {s.SLOURL, "slo_url"},
	} {
		if strings.TrimSpace(e.v) == "" {
			continue
		}
		u, err := url.Parse(e.v)
		if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !netsec.IsLoopbackHost(u.Hostname()))) {
			errs = append(errs, fmt.Errorf("auth.saml.%s %q must be an absolute https URL (http is allowed only for a loopback host)", e.name, e.v))
		}
	}
	if d, err := s.SessionTTLDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.saml.session_ttl %q is invalid: %w", s.SessionTTL, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("auth.saml.session_ttl must be positive"))
	}
	if err := validateSAMLResponseBinding("auth.saml", s.ResponseBinding); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, validateTenantMappings("auth.saml", s.TenantMappings, s.TenantClaim, s.AllowDefaultTenant, s.DefaultTenant)...)
	return errs
}

// validateSAMLResponseBinding admits "", "post" and "artifact" (A76).
func validateSAMLResponseBinding(prefix, value string) error {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "post", "artifact":
		return nil
	}
	return fmt.Errorf("%s.response_binding %q must be \"post\" or \"artifact\"", prefix, value)
}

func (l LDAP) validate() []error {
	var errs []error
	req := func(v, name string) {
		if strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("auth.ldap.%s is required when auth.ldap.enabled is true", name))
		}
	}
	req(l.URL, "url")
	req(l.SessionSecretFile, "session_secret_file")
	if l.StartTLS && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(l.URL)), "ldap://") {
		errs = append(errs, errors.New("auth.ldap.start_tls needs an ldap:// url; an ldaps:// directory is TLS from the first byte"))
	}
	if l.Writeback.Enabled {
		// One role-group map is shared by every mapped tenant. A write from one
		// tenant would change a directory group that can authorize another.
		tenants := map[string]bool{}
		for _, mapping := range l.TenantMappings {
			if tenant := strings.TrimSpace(mapping.TenantID); tenant != "" {
				tenants[tenant] = true
			}
		}
		if l.AllowDefaultTenant && strings.TrimSpace(l.DefaultTenant) != "" {
			tenants[strings.TrimSpace(l.DefaultTenant)] = true
		}
		if len(tenants) > 1 {
			errs = append(errs, errors.New("auth.ldap.writeback refuses multiple tenants sharing one directory role-group map; disable writeback for multi-tenant LDAP login"))
		}
		if strings.TrimSpace(l.BindDN) == "" || strings.TrimSpace(l.BindPasswordFile) == "" {
			errs = append(errs, errors.New("auth.ldap.writeback needs bind_dn and bind_password_file: the service account writes the groups"))
		}
		if strings.TrimSpace(l.Writeback.BaseDN) == "" || !strings.Contains(l.Writeback.BaseDN, "=") {
			errs = append(errs, errors.New("auth.ldap.writeback.base_dn must be the DN suffix directory members live under"))
		}
		if len(l.Writeback.RoleGroups) == 0 {
			errs = append(errs, errors.New("auth.ldap.writeback.role_groups must map at least one role to a group DN"))
		}
		for role, dn := range l.Writeback.RoleGroups {
			if strings.TrimSpace(role) == "" || !strings.Contains(dn, "=") {
				errs = append(errs, fmt.Errorf("auth.ldap.writeback.role_groups[%q] must name a group DN", role))
			}
		}
	}
	if l.NestedGroups.Enabled {
		switch strings.ToLower(strings.TrimSpace(l.NestedGroups.Mode)) {
		case "", LDAPNestedGroupsRecursive, LDAPNestedGroupsInChain:
		default:
			errs = append(errs, fmt.Errorf("auth.ldap.nested_groups.mode %q must be \"recursive\" or \"in_chain\"", l.NestedGroups.Mode))
		}
		if l.NestedGroups.MaxDepth < 0 || l.NestedGroups.MaxDepth > 20 {
			errs = append(errs, errors.New("auth.ldap.nested_groups.max_depth must be between 1 and 20 (empty means 5)"))
		}
		if strings.TrimSpace(l.GroupSearchBaseDN) == "" {
			errs = append(errs, errors.New("auth.ldap.nested_groups needs group_search_base_dn"))
		}
	}
	if l.PasswordChange.Enabled {
		switch strings.ToLower(strings.TrimSpace(l.PasswordChange.Mode)) {
		case "", LDAPPasswordChangeExop:
		case LDAPPasswordChangeActiveDirectory:
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(l.URL)), "ldaps://") {
				errs = append(errs, errors.New("auth.ldap.password_change.mode active_directory needs an ldaps:// url: Active Directory accepts unicodePwd changes only over TLS"))
			}
		default:
			errs = append(errs, fmt.Errorf("auth.ldap.password_change.mode %q must be \"exop\" or \"active_directory\"", l.PasswordChange.Mode))
		}
	}
	req(l.GroupSearchBaseDN, "group_search_base_dn")
	req(l.GroupFilter, "group_filter")
	if strings.TrimSpace(l.GroupNameAttribute) == "" {
		errs = append(errs, errors.New("auth.ldap.group_name_attribute is required when auth.ldap.enabled is true"))
	}
	if strings.TrimSpace(l.UserDNTemplate) == "" {
		req(l.UserSearchBaseDN, "user_search_base_dn")
		req(l.UserFilter, "user_filter")
	}
	if strings.TrimSpace(l.BindPasswordFile) != "" && strings.TrimSpace(l.BindDN) == "" {
		errs = append(errs, errors.New("auth.ldap.bind_dn is required when auth.ldap.bind_password_file is set"))
	}
	if strings.TrimSpace(l.BindDN) != "" && strings.TrimSpace(l.BindPasswordFile) == "" {
		errs = append(errs, errors.New("auth.ldap.bind_password_file is required when auth.ldap.bind_dn is set"))
	}
	if strings.TrimSpace(l.URL) != "" {
		u, err := url.Parse(l.URL)
		if err != nil || u.Host == "" {
			errs = append(errs, fmt.Errorf("auth.ldap.url %q must be an absolute ldap:// or ldaps:// URL", l.URL))
		} else {
			switch u.Scheme {
			case "ldaps":
			case "ldap":
				if !l.StartTLS && !netsec.IsLoopbackHost(u.Hostname()) {
					errs = append(errs, fmt.Errorf("auth.ldap.url %q uses plaintext ldap://; use ldaps:// or auth.ldap.start_tls for non-loopback directories", l.URL))
				}
			default:
				errs = append(errs, fmt.Errorf("auth.ldap.url %q must use ldap:// or ldaps://", l.URL))
			}
		}
	}
	if d, err := l.SessionTTLDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.ldap.session_ttl %q is invalid: %w", l.SessionTTL, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("auth.ldap.session_ttl must be positive"))
	}
	if d, err := l.TimeoutDuration(); err != nil {
		errs = append(errs, fmt.Errorf("auth.ldap.timeout %q is invalid: %w", l.Timeout, err))
	} else if d <= 0 {
		errs = append(errs, errors.New("auth.ldap.timeout must be positive"))
	}
	errs = append(errs, validateTenantMappings("auth.ldap", l.TenantMappings, "", l.AllowDefaultTenant, l.DefaultTenant)...)
	return errs
}

func (s SCIM) validate() []error {
	var errs []error
	if len(s.Tokens) == 0 {
		errs = append(errs, errors.New("auth.scim.tokens requires at least one tenant-bound token when auth.scim.enabled is true"))
	}
	for i, tok := range s.Tokens {
		if attr := strings.TrimSpace(tok.SubjectAttribute); attr != "" && attr != "userName" && attr != "externalId" {
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].subject_attribute must be userName or externalId", i))
		}
		if strings.TrimSpace(tok.TenantID) == "" {
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].tenant_id is required", i))
		}
		if strings.TrimSpace(tok.TokenFile) == "" {
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].token_file is required", i))
		}
		if tok.WritebackConfigured() {
			errs = append(errs, validateSCIMWriteback(i, tok)...)
		}
		errs = append(errs, validateSCIMGroupRoles(i, tok.GroupRoles)...)
	}
	errs = append(errs, validateSCIMWritebackTenantsAreSingleToken(s.Tokens)...)
	return errs
}

// validateSCIMWritebackTenantsAreSingleToken refuses a tenant that has a writeback
// directory and more than one SCIM token. Writeback targets are keyed by tenant and a
// member records no provisioning token, so a second token for that tenant could plant
// a member whose later offboarding is written to the first token's directory with
// that directory's bearer, and a second writeback target would silently replace the
// first (C0397). One token per writeback tenant makes the directory unambiguous.
func validateSCIMWritebackTenantsAreSingleToken(tokens []SCIMToken) []error {
	count := map[string]int{}
	for _, tok := range tokens {
		count[strings.ToLower(strings.TrimSpace(tok.TenantID))]++
	}
	var errs []error
	for i, tok := range tokens {
		tenant := strings.ToLower(strings.TrimSpace(tok.TenantID))
		if tenant != "" && tok.WritebackConfigured() && count[tenant] > 1 {
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d]: tenant %s has writeback configured and %d tokens; a writeback tenant may have only one SCIM token, because a writeback is delivered by tenant and cannot tell which directory provisioned a member", i, tenant, count[tenant]))
		}
	}
	return errs
}

var scimGroupRoleName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)

// validateSCIMGroupRoles checks a token's group map: named groups, well-formed
// role names (a tenant custom role must still be defined when a group is
// pushed), and one group per role so a role's members are one group's members.
func validateSCIMGroupRoles(i int, groupRoles map[string]string) []error {
	var errs []error
	byRole := map[string]string{}
	groups := make([]string, 0, len(groupRoles))
	for group := range groupRoles {
		groups = append(groups, group)
	}
	sort.Strings(groups)
	for _, group := range groups {
		role := strings.TrimSpace(groupRoles[group])
		switch {
		case strings.TrimSpace(group) == "" || len(group) > 256:
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].group_roles: a group name is 1 to 256 characters", i))
		case !scimGroupRoleName.MatchString(role):
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].group_roles[%q]: %q is not a role name", i, group, role))
		case byRole[role] != "":
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].group_roles: groups %q and %q both map to %s; map one group per role", i, byRole[role], group, role))
		default:
			byRole[role] = group
		}
	}
	return errs
}

func validateSCIMWriteback(i int, tok SCIMToken) []error {
	var errs []error
	endpoint, tokenFile := strings.TrimSpace(tok.WritebackEndpoint), strings.TrimSpace(tok.WritebackTokenFile)
	if endpoint == "" || tokenFile == "" {
		errs = append(errs, fmt.Errorf("auth.scim.tokens[%d]: writeback_endpoint and writeback_token_file are set together", i))
	}
	prefixes, prefixErrs := tok.WritebackPrivatePrefixes()
	for _, err := range prefixErrs {
		errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].writeback_private_egress_cidrs %w", i, err))
	}
	if caFile := strings.TrimSpace(tok.WritebackCAFile); caFile != "" && !filepath.IsAbs(caFile) {
		errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].writeback_ca_file must be an absolute path", i))
	}
	if endpoint != "" {
		parsed, err := url.Parse(endpoint)
		switch {
		case err != nil || parsed.Host == "":
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].writeback_endpoint must be an absolute URL", i))
		case parsed.Scheme == "https":
			// A literal private address is known now: it must be listed, or
			// every delivery would be refused at dial. A host name is checked
			// where it resolves, at dial.
			if addr, err := netip.ParseAddr(parsed.Hostname()); err == nil && addr.Unmap().IsPrivate() && !prefixesContain(prefixes, addr.Unmap()) {
				errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].writeback_endpoint %s is a private address; list its network in auth.scim.tokens[%d].writeback_private_egress_cidrs", i, addr, i))
			}
		case parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()):
		default:
			errs = append(errs, fmt.Errorf("auth.scim.tokens[%d].writeback_endpoint must use https (http is accepted only for a loopback host)", i))
		}
	} else if len(tok.WritebackPrivateEgressCIDRs) > 0 || strings.TrimSpace(tok.WritebackCAFile) != "" {
		errs = append(errs, fmt.Errorf("auth.scim.tokens[%d]: writeback_private_egress_cidrs and writeback_ca_file apply only with writeback_endpoint", i))
	}
	return errs
}

// WritebackPrivatePrefixes parses the private networks the operator lets this
// token's writeback reach (A73): each must be an exact private network a
// tenant may be granted (the notifications' A223 rule), never loopback,
// link-local or a metadata address.
func (t SCIMToken) WritebackPrivatePrefixes() ([]netip.Prefix, []error) {
	var prefixes []netip.Prefix
	var errs []error
	for _, raw := range t.WritebackPrivateEgressCIDRs {
		prefix, err := netsec.ParseEgressAllowPrefix(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("entry %q is invalid: %w", raw, err))
			continue
		}
		if !tenantPrivatePrefix(prefix) {
			errs = append(errs, fmt.Errorf("entry %q is not a private network a directory may be granted", raw))
			continue
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, errs
}

func prefixesContain(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a ABAC) validate() []error {
	var errs []error
	if strings.TrimSpace(a.Module) == "" {
		errs = append(errs, errors.New("auth.abac.module is required when auth.abac.enabled is true"))
	}
	for k := range a.Environment {
		if strings.TrimSpace(k) == "" {
			errs = append(errs, errors.New("auth.abac.environment keys must be non-empty"))
		}
	}
	return errs
}

func (b Breakglass) validate() []error {
	var errs []error
	if b.OfflineKitFile != "" && !b.Enabled {
		errs = append(errs, errors.New("breakglass.enabled must be true when breakglass.offline_kit_file is set"))
	}
	if b.OfflineKitFile != "" && len(strings.TrimSpace(b.OfflineKitSHA256)) != 64 {
		errs = append(errs, errors.New("breakglass.offline_kit_sha256 must pin the exact public kit when offline_kit_file is set"))
	}
	if b.OfflineKitFile == "" && b.OfflineKitSHA256 != "" {
		errs = append(errs, errors.New("breakglass.offline_kit_file is required with offline_kit_sha256"))
	}
	if b.OfflineKitFile != "" && b.DeploymentID == "" {
		errs = append(errs, errors.New("breakglass.deployment_id is required with offline_kit_file"))
	}
	if strings.TrimSpace(b.CACertFile) == "" {
		errs = append(errs, errors.New("breakglass.ca_cert_file is required when breakglass.enabled is true"))
	}
	if strings.TrimSpace(b.PublicKeyFile) == "" {
		errs = append(errs, errors.New("breakglass.public_key_file is required when breakglass.enabled is true"))
	}
	if !b.OnlineEnabled {
		return errs
	}
	if !b.Enabled {
		errs = append(errs, errors.New("breakglass.enabled must be true when breakglass.online_enabled is true"))
	}
	if strings.TrimSpace(b.TenantID) == "" {
		errs = append(errs, errors.New("breakglass.tenant_id is required when breakglass.online_enabled is true"))
	}
	if strings.TrimSpace(b.SignerHandle) == "" {
		errs = append(errs, errors.New("breakglass.signer_handle is required when breakglass.online_enabled is true"))
	}
	if b.SingleOperator {
		if b.Threshold != 1 {
			errs = append(errs, errors.New("breakglass.threshold must be 1 when breakglass.single_operator is true"))
		}
	} else if b.Threshold < 2 {
		errs = append(errs, errors.New("breakglass.threshold must be at least 2 when breakglass.online_enabled is true"))
	}
	seen := map[string]bool{}
	for i, operator := range b.Operators {
		operator = strings.TrimSpace(operator)
		if operator == "" {
			errs = append(errs, fmt.Errorf("breakglass.operators[%d] must be non-empty", i))
			continue
		}
		if seen[operator] {
			errs = append(errs, fmt.Errorf("breakglass.operators contains duplicate %q", operator))
		}
		seen[operator] = true
	}
	if b.SingleOperator && len(seen) != 1 {
		errs = append(errs, errors.New("breakglass.operators must contain exactly one operator when breakglass.single_operator is true"))
	}
	if len(seen) < b.Threshold {
		errs = append(errs, fmt.Errorf("breakglass.operators must contain at least threshold=%d distinct operators", b.Threshold))
	}
	return errs
}

func validateTenantMappings(prefix string, mappings []TenantMapping, tenantClaim string, allowDefault bool, defaultTenant string) []error {
	var errs []error
	// There must be SOME way to resolve a tenant, otherwise every login fails closed:
	// a tenant claim, a mappings table, or an explicit allowed default.
	hasMapping := len(mappings) > 0 || strings.TrimSpace(tenantClaim) != "" || (allowDefault && strings.TrimSpace(defaultTenant) != "")
	if !hasMapping {
		errs = append(errs, fmt.Errorf("%s needs a tenant mapping when enabled: set tenant_claim, tenant_mappings, or allow_default_tenant+default_tenant — otherwise every login fails closed", prefix))
	}
	for i, m := range mappings {
		keys := 0
		for _, k := range []string{m.Subject, m.Claim, m.Group} {
			if strings.TrimSpace(k) != "" {
				keys++
			}
		}
		if keys != 1 {
			errs = append(errs, fmt.Errorf("%s.tenant_mappings[%d] must set exactly one of subject/claim/group", prefix, i))
		}
		if strings.TrimSpace(m.TenantID) == "" {
			errs = append(errs, fmt.Errorf("%s.tenant_mappings[%d].tenant_id is required", prefix, i))
		}
	}
	return errs
}

func validLevel(level string) bool {
	switch level {
	case "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}

// validateReconcileKeyDatesSince keeps a round's cloud KMS and managed_keys
// authorities on one key_dates_since (A168-L3): dates are compared only when
// both sides assert them for the same keys, so one side setting it alone, or
// two different moments, would read every covered key as disagreeing.
func validateReconcileKeyDatesSince(label string, s ReconcileSchedule) []error {
	values := map[string]bool{}
	kms := 0
	for _, a := range s.Authorities {
		if a.Source == nil || !cloudKMSDatesKind(a.Source.Kind) {
			continue
		}
		kms++
		since, err := a.Source.KeyDatesSinceTime()
		if err != nil {
			return nil // reported on the source itself
		}
		if since.IsZero() {
			values[""] = true
		} else {
			values[since.Format(time.RFC3339)] = true
		}
	}
	if kms > 1 && len(values) > 1 {
		return []error{fmt.Errorf("%s: every cloud KMS and managed_keys authority in a round must set the same key_dates_since, or none", label)}
	}
	return nil
}

// validateOpaqueTokenAudiences checks protocols.spiffe.opaque_token_audiences
// (M4-L3): at most 64 distinct, non-empty audiences of at most 512 bytes, and
// a published issuer, which an access token names.
func validateOpaqueTokenAudiences(s SPIFFEProtocol) []error {
	if len(s.OpaqueTokenAudiences) == 0 {
		return nil
	}
	var errs []error
	if strings.TrimSpace(s.OIDCIssuerURL) == "" {
		errs = append(errs, errors.New("protocols.spiffe.opaque_token_audiences needs protocols.spiffe.oidc_issuer_url: an access token names its issuer"))
	}
	if len(s.OpaqueTokenAudiences) > 64 {
		errs = append(errs, fmt.Errorf("protocols.spiffe.opaque_token_audiences lists %d audiences; at most 64", len(s.OpaqueTokenAudiences)))
	}
	seen := map[string]bool{}
	for i, aud := range s.OpaqueTokenAudiences {
		switch {
		case strings.TrimSpace(aud) == "" || aud != strings.TrimSpace(aud) || len(aud) > 512:
			errs = append(errs, fmt.Errorf("protocols.spiffe.opaque_token_audiences[%d] must be a non-empty audience of at most 512 bytes without surrounding spaces", i))
		case seen[aud]:
			errs = append(errs, fmt.Errorf("protocols.spiffe.opaque_token_audiences repeats %q", aud))
		}
		seen[aud] = true
	}
	return errs
}

// validateExchangeTenants checks protocols.spiffe.exchange_tenants (M4-L5):
// at most 256 tenants, each a tenant ID other than tenant_id and the others,
// in a trust domain of its own (lower-case letters, digits, '.', '-' and '_';
// at most 255 bytes) other than trust_domain and the others'.
func validateExchangeTenants(s SPIFFEProtocol) []error {
	if len(s.ExchangeTenants) == 0 {
		return nil
	}
	var errs []error
	if !s.Enabled {
		errs = append(errs, errors.New("protocols.spiffe.exchange_tenants needs protocols.spiffe.enabled"))
	}
	if len(s.ExchangeTenants) > 256 {
		errs = append(errs, fmt.Errorf("protocols.spiffe.exchange_tenants lists %d tenants; at most 256", len(s.ExchangeTenants)))
	}
	tenants := map[string]bool{strings.ToLower(strings.TrimSpace(s.TenantID)): true}
	domains := map[string]bool{strings.TrimSpace(s.TrustDomain): true}
	for i, t := range s.ExchangeTenants {
		where := fmt.Sprintf("protocols.spiffe.exchange_tenants[%d]", i)
		if _, err := uuid.Parse(t.TenantID); err != nil || t.TenantID != strings.TrimSpace(t.TenantID) {
			errs = append(errs, fmt.Errorf("%s.tenant_id %q must be a tenant ID", where, t.TenantID))
		} else if tenants[strings.ToLower(t.TenantID)] {
			errs = append(errs, fmt.Errorf("%s.tenant_id %q is protocols.spiffe.tenant_id or listed twice", where, t.TenantID))
		}
		tenants[strings.ToLower(t.TenantID)] = true
		if t.TrustDomain == "" || len(t.TrustDomain) > 255 || strings.Trim(t.TrustDomain, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "" ||
			strings.HasPrefix(t.TrustDomain, ".") || strings.HasSuffix(t.TrustDomain, ".") {
			errs = append(errs, fmt.Errorf("%s.trust_domain %q must be a trust domain name: lower-case letters, digits, '.', '-' and '_'", where, t.TrustDomain))
		} else if domains[t.TrustDomain] {
			errs = append(errs, fmt.Errorf("%s.trust_domain %q is protocols.spiffe.trust_domain or another tenant's", where, t.TrustDomain))
		}
		domains[t.TrustDomain] = true
	}
	return errs
}

// validateExchangeAllTenants checks protocols.spiffe.exchange_all_tenants
// (N5-L2): it needs the SPIFFE surface and a tenant_trust_domain_suffix that
// is a trust domain name short enough for <32 hex>.<suffix>, and no listed
// exchange tenant's trust domain may fall under the suffix.
func validateExchangeAllTenants(s SPIFFEProtocol) []error {
	if !s.ExchangeAllTenants {
		if s.TenantTrustDomainSuffix != "" {
			return []error{errors.New("protocols.spiffe.tenant_trust_domain_suffix needs protocols.spiffe.exchange_all_tenants")}
		}
		return nil
	}
	var errs []error
	if !s.Enabled {
		errs = append(errs, errors.New("protocols.spiffe.exchange_all_tenants needs protocols.spiffe.enabled"))
	}
	suffix := s.TenantTrustDomainSuffix
	if suffix == "" || len(suffix) > 255-33 || strings.Trim(suffix, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "" ||
		strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") {
		errs = append(errs, fmt.Errorf("protocols.spiffe.tenant_trust_domain_suffix %q must be a trust domain name of at most %d bytes", suffix, 255-33))
	}
	for i, t := range s.ExchangeTenants {
		if suffix != "" && strings.HasSuffix(t.TrustDomain, "."+suffix) {
			errs = append(errs, fmt.Errorf("protocols.spiffe.exchange_tenants[%d].trust_domain %q falls under tenant_trust_domain_suffix", i, t.TrustDomain))
		}
	}
	return errs
}

// setSSHUserCertificateRules reads the rules from their JSON form. A value that
// does not parse becomes one empty rule, which validation refuses.
func setSSHUserCertificateRules(getenv func(string) string, key string, dst *[]SSHUserCertificateRule) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return
	}
	var rules []SSHUserCertificateRule
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rules); err != nil {
		rules = []SSHUserCertificateRule{{}}
	}
	*dst = rules
}

func validateSSHUserCertificateRules(rules []SSHUserCertificateRule, principals []string) []error {
	var errs []error
	for i, rule := range rules {
		at := fmt.Sprintf("protocols.ssh_user_certificate_rules[%d]", i)
		if len(rule.Subjects) == 0 && len(rule.Roles) == 0 {
			errs = append(errs, fmt.Errorf("%s names nobody: set subjects or roles (the value is a JSON list of objects with subjects, roles, principals and max_ttl)", at))
		}
		if len(rule.Principals) == 0 {
			errs = append(errs, fmt.Errorf("%s.principals lists no login name", at))
		}
		for _, principal := range rule.Principals {
			if !slices.Contains(principals, principal) {
				errs = append(errs, fmt.Errorf("%s names %q, which protocols.ssh_user_principals does not list", at, principal))
			}
		}
		if rule.MaxTTL != "" {
			if ttl, err := time.ParseDuration(rule.MaxTTL); err != nil || ttl < time.Second || ttl > 24*time.Hour {
				errs = append(errs, fmt.Errorf("%s.max_ttl %q must be a duration up to 24h, such as 1h", at, rule.MaxTTL))
			}
		}
	}
	return errs
}
