// SPDX-License-Identifier: BUSL-1.1

// Package server is the composition root of the trstctl control plane (S7.7): it
// wires the configuration, datastore, event log, projections, orchestrator, and
// REST API into one serving process, provisions an issuing CA whose key lives in
// the out-of-process signer (AN-4), and shuts everything down in order. It is the
// integration seam — it introduces no new product capability, only the assembly
// of capabilities that already exist and are tested as packages.
package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/agent/drift"
	"trstctl.com/trstctl/internal/agent/enroll"
	"trstctl.com/trstctl/internal/agent/transport"
	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/breakglass"
	"trstctl.com/trstctl/internal/broker"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/cloudauth"
	"trstctl.com/trstctl/internal/codesign"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/decommission/release"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/hostaccounts"
	"trstctl.com/trstctl/internal/idemgc"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/lifecycle"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/observ/otlp"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/pamdiscovery"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/protocols/ari"
	sshca "trstctl.com/trstctl/internal/protocols/ssh"
	"trstctl.com/trstctl/internal/reportarchive"
	"trstctl.com/trstctl/internal/rotation"
	"trstctl.com/trstctl/internal/safefile"
	"trstctl.com/trstctl/internal/secretscan/validity"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/servicedependents"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/telemetry"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/tenantnames"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/tenantsignin"
	transitpkg "trstctl.com/trstctl/internal/transit"
	"trstctl.com/trstctl/internal/webui"
)

// SignerProvider yields the current connected signer client, or nil when no
// signer is healthy. The signing.Supervisor satisfies it.
type SignerProvider interface {
	Client() *signing.Client
}

// FederationWorker is the core-owned runtime contract for cross-cluster import
// workers. The implementation lives in ee/federation; core only starts, stops,
// and closes the worker when the licensed attach seam supplies one.
type FederationWorker interface {
	Run(context.Context) error
	Close() error
}

// FederationStallReporter is implemented by a federation worker that can say
// how many peers cannot import past an event right now, and how many of those
// have been stuck longer than the recovery point objective (C0428).
type FederationStallReporter interface {
	StallCounts() (stalled, rpoBreached int)
}

// FederationHoldReporter is implemented by a federation worker that can say
// how many source tenants its imports are passing over because their events
// cannot be read here (C0428).
type FederationHoldReporter interface {
	HeldTenantCount() int
}

// FederationCheckpointStore is what core hands the licensed federation worker
// for its peer cursors. store.Store implements it; the cursor queries and the
// worker are outside core.
type FederationCheckpointStore interface {
	SystemPool() *pgxpool.Pool
	// An imported event's external work is never queued on this cluster.
	AdvanceOutboxReconciliationCheckpoint(ctx context.Context, seq uint64) error
}

// FederationReadinessReporter is implemented by a federation worker that says
// in /readyz that an import is not keeping this cluster current.
type FederationReadinessReporter interface {
	ImportReadiness(context.Context) error
}

// FederationLagReporter is implemented by a federation worker that can say how
// far this cluster is behind its peers.
type FederationLagReporter interface {
	Behind() (events uint64, lasting time.Duration)
}

// FederationStatusReporter is implemented by a federation worker that can say,
// peer by peer, how far this cluster is behind and which organizations it passes
// over, and why.
type FederationStatusReporter interface {
	PeerStatus(context.Context) []api.SystemRegionPeer
}

// FederationFactory constructs the licensed federation worker from the server
// spine. Nil means no Enterprise HA/federation worker is mounted.
type FederationFactory func(context.Context, *events.Log, *projections.Projector, FederationCheckpointStore, *slog.Logger) (FederationWorker, error)

// BackgroundWorker is a licensed background loop mounted through the tagged EE
// attach seam. Core owns only lifecycle and supervision; the implementation lives
// outside core.
type BackgroundWorker interface {
	Name() string
	Run(context.Context) error
}

// Deps are the wired dependencies of the serving control plane. Tests inject an
// embedded store/log and an in-process signer; production wires the real ones.
// IdempotencyResultMigrator is the readiness wall that drains historical
// migration-only result codecs before the default HTTP surface opens.
type IdempotencyResultMigrator interface {
	MigrateAll(context.Context) ([]store.IdempotencyResultProtectionStatus, error)
}

type Deps struct {
	// ApplianceHSM is the licensed handling of keys in an appliance's HSM.
	ApplianceHSM ApplianceHSM

	// RehearsalCopy serves a restored copy that is only looked at: the console
	// says so and every change is refused.
	RehearsalCopy bool

	localAgent                      LocalAgent              // optional companion owned by this running installation
	eventProtection                 *eventProtectionRuntime // owned by the opened source, never recreated by Build
	FIPSRequired                    bool                    // resolved, fail-closed control-plane startup assertion
	MetricsTokenDigest              []byte                  // hash of operator scrape credential; absent disables /metrics
	ManagedOfferingProviderTenantID string                  // trusted Provider tenant for core hosted-tenant registration
	// TenantAuthFactory is supplied only by the licensed tenant-auth attach seam.
	TenantAuthFactory editionseam.TenantAuthFactory
	// PAMRecordingSearchFactory is attached only for licensed recording search.
	PAMRecordingSearchFactory editionseam.PAMRecordingSearchFactory
	// AuditComplianceFactory is attached only for licensed audit compliance.
	AuditComplianceFactory editionseam.AuditComplianceFactory
	// CBOMTLSProbeOpenSSL is a trusted local startup path, never tenant-authored.
	CBOMTLSProbeOpenSSL string
	// CBOMPrivateEgressCIDRs is the operator's ceiling for private TLS scans.
	// A tenant still needs an explicit CIDR request and egress:private.
	CBOMPrivateEgressCIDRs []string
	// SecretRepoPrivateEgressCIDRs is the operator ceiling for SCIM-independent
	// tenant repository clones; the source still needs egress:private admission.
	SecretRepoPrivateEgressCIDRs []string
	// ACMEDNS01PrivateEgressCIDRs is the operator ceiling for DNS-01 providers.
	ACMEDNS01PrivateEgressCIDRs []string
	// TenantPrivateEgressCIDRs caps tenant-authored private destinations.
	TenantPrivateEgressCIDRs      []string
	allowTestLoopbackTenantEgress bool
	allowTestCTLogLoopbackHTTP    bool
	// CBOMHostRoots are the operator-approved directories for served host-config scans.
	// An empty set refuses all tenant-selected control-plane file reads.
	CBOMHostRoots    []string
	cbomHostRootInfo map[string]os.FileInfo
	// CBOMPackageDatabases are the package databases a served host-config
	// scan reads the product versions that decide a default from (X2-L7);
	// nil means this host's own (dpkg's status file and apk's installed
	// database). A trusted startup or test setting, never tenant-authored.
	CBOMPackageDatabases []string
	// UpgradeRecoveryMode identifies which preflight instructions apply.
	UpgradeRecoveryMode string
	// BackupDirectory is the full-backup directory the served DR posture
	// reports on (epic J2). Empty means none is configured, which the API
	// serves as such rather than reporting an invented path as a missing
	// backup.
	BackupDirectory string
	// BackupVerifier re-reads the deployment key for each DR posture check.
	BackupVerifier func() (backup.VerifyReport, error)
	// RestoreDrill runs one restore drill and returns its attestation (J2).
	//
	// A function rather than a config struct because the drill needs the
	// PostgreSQL DSN to build a throwaway database, and handing the whole
	// configuration to the Server so it could reach one field would give every
	// other part of the Server the same reach. The composition root already
	// holds the config; it closes over what the drill needs and passes nothing
	// else. Nil means this deployment cannot drill, which the DR surface
	// reports rather than hides.
	RestoreDrill func(context.Context) (backup.DrillAttestation, error)
	// RestoreDrillInterval is how often it runs. Zero takes the default;
	// negative disables it.
	RestoreDrillInterval time.Duration
	RestoreDrillRPO      time.Duration
	RestoreDrillRTO      time.Duration
	Store                *store.Store
	Log                  *events.Log
	Signer               SignerProvider // may be nil → issuance is unavailable (fail closed)
	// CAKeyRetirementState answers whether a managed CA key (keyed by its CA
	// authority ID) has a VDEC retirement record and in which state. The core
	// families attach it at the untagged seam; nil means no retirement state is
	// served, so no CA is treated as destroyed.
	CAKeyRetirementState func(ctx context.Context, tenantID, keyID string) (status string, found bool, err error)
	// SignerMode is the topology the production composition actually opened:
	// "child" when this process supervises the isolated process, or "external"
	// when it connected to a separately deployed signer. Empty preserves the
	// child default for direct/test Build callers that supply a signer.
	SignerMode        string
	SignAuthorizer    *crypto.SignAuthorizer    // test/eval token provider; production should use SignTokenProvider
	SignTokenProvider signing.SignTokenProvider // independent approval-token source for dual-control signer handles
	// TenantApprovalProvider reaches a tenant's own sign approver for a CA key
	// the signer has bound to that tenant's approval (zero-trust operator mode).
	TenantApprovalProvider signing.TenantApprovalProvider
	// SignerKeyStoreDir is the local signer provisioning/keystore directory when
	// the deployment has one. Licensed APIs may use it through generic, file-based
	// provisioning seams; external signer deployments can leave it empty or point it
	// at their operator-managed shared directory.
	SignerKeyStoreDir string
	// AutoSignerTrust runs the signer's own one-shot AGID trust provisioning on
	// first boot. Set only by Run, only in child signer mode with
	// signer.auto_trust=auto; nil leaves the manual operator step.
	AutoSignerTrust *signerTrustOneShot
	// PrepareSignerTrust returns the core family's public verdict key for the
	// external signer's explicit first-boot ceremony.
	PrepareSignerTrust func() (string, []byte, error)
	// FirstRun carries the first-run settings (default organization and one-time
	// setup link). Nil leaves first run off: no default organization, no link,
	// and no /setup/status route.
	FirstRun *FirstRunSettings
	// AuthSessionSecretFile is the HMAC secret file for the browser session
	// cookie when no identity provider is configured (auth.session_secret_file).
	AuthSessionSecretFile string
	// AuthLocal switches on the local passphrase sign-in and the first-administrator
	// claim (auth.local). The zero value leaves them off.
	AuthLocal config.AuthLocal
	// PublicOrigin is server.public_origin: the one origin browsers use. The
	// first-administrator claim and local sign-in accept only it.
	PublicOrigin string
	// ManagedKeyFactory is supplied only by the tagged EE attach seam when the
	// Enterprise BYOK feature is licensed and configured. Nil leaves the
	// /api/v1/managed-keys/* surface unmounted, so Community receives 404.
	ManagedKeyFactory ManagedKeyServiceFactory
	// ManagedKeyCustody is the secret-free enabled/provider posture used by the
	// planning API. The composition root never passes provider credentials or paths.
	ManagedKeyCustody api.ManagedKeyCustodyConfiguration
	// KMIPFactory is supplied only by the tagged EE attach seam when the Enterprise
	// BYOK feature is licensed. Nil leaves the KMIP listener unmounted even if KMIP
	// config is present.
	KMIPFactory KMIPFactory
	// CommercialWriteGates are supplied only by the tagged EE attach seam. Each
	// refuses mutating HTTP requests for a licensed feature that is read-only
	// at request time (C0431).
	CommercialWriteGates []CommercialWriteGate
	// OfflineHSMCustody is supplied only by the tagged EE attach seam when the
	// license grants keys held in an HSM, and answers whether a new one may be
	// set up. Nil refuses an offline site that keeps its CA key in an HSM.
	OfflineHSMCustody func() bool
	// CodeSigning enables the served code-signing surface (CLM-06/F50): key-backed
	// artifact signing through a compile-time key resolver (PKCS#11/HSM when supplied,
	// software keys otherwise), keyless/Sigstore signing through configured Fulcio-style
	// attestors, and Rekor transparency-log publication through outbox.
	CodeSigning CodeSigningConfig
	EgressGuard *egress.Guard
	// ServiceNowBindings are operator-approved ITSM egress bindings. The served API
	// fails closed for ServiceNow ticket requests that do not match one of them.
	ServiceNowBindings     []api.ServiceNowBinding
	ApplicationTickets     []config.ApplicationTicketBinding
	CMDBCertificateExports []config.CMDBCertificateExportBinding
	// AlertObservers see every alert on the notification surface before its
	// channels (MSP-3: the Provider's PSA tickets). Core attaches none.
	AlertObservers []AlertObserver
	// OutboundEnvCredentialBindings bind each env:NAME credential reference that
	// API-authored discovery sources, cloud machine changes, audit feeds and
	// response integrations may name to one tenant, its integration kinds and
	// exact destination origins (CR-008). The API checks a declaration against
	// them and the workers check again before they read a value.
	OutboundEnvCredentialBindings []outboundcred.Binding
	// LegacyOutboundEnvCredentialRefs is the retired process-wide approval list
	// (outbound_env_credential_refs). It approves nothing; Build warns about it.
	LegacyOutboundEnvCredentialRefs []string
	// FederationFactory is supplied only by the tagged EE attach seam when the
	// Enterprise HA-support feature is licensed. Leader election, projection
	// checkpoints, and advisory locks remain core and free.
	FederationFactory FederationFactory
	// GovernanceFactory is supplied only by the tagged EE attach seam when the
	// Enterprise audit-compliance feature is licensed. Nil keeps compliance evidence
	// routes unmounted; plain history export and privacy mechanisms stay core.
	GovernanceFactory GovernanceFactory
	// BrokerIssuancePrecondition is supplied by the core attach seam (AGID). It is the feature-neutral
	// chain-bound issuance precondition attached to the broker via
	// broker.WithIssuancePrecondition; the broker consults it ONLY on its chain-bound
	// issuance path. Nil leaves the seam inert, so the free single-hop attested badge
	// (broker.Issue) is unaffected (INV-A10 zero removal). AGID-07b consumes this when it
	// wires the broker.
	BrokerIssuancePrecondition broker.IssuancePrecondition
	// BrokerTaskEnvelopeGate is supplied by the core attach seam (B-7).
	// It verifies an AGID-05 task envelope as a precondition of broker
	// issuance and returns the digest the credential binds. When nil,
	// a request carrying an envelope is REFUSED rather than silently issued
	// unscoped.
	BrokerTaskEnvelopeGate BrokerTaskEnvelopeGate
	// IssuanceAdmission is a feature-neutral pre-mint policy seam for served issuance
	// and renewal side effects. Nil leaves core behavior unchanged; tagged edition
	// attach code may supply a hook that admits or refuses only operations whose
	// observed-state inputs match its policy.
	IssuanceAdmission AdmissionHook
	// ProviderHandler is supplied only by the tagged EE attach seam when the Provider
	// plane is licensed. Nil keeps /provider/* dark with 404 instead of falling
	// through to the web UI.
	ProviderHandler http.Handler
	// ProviderHandlerFactory joins the licensed HTTP surface to the actual
	// assembled mutation spine, including every lifecycle projection, and to the
	// API's tenant services: the tenant baseline (which Provider tenant templates
	// apply) and customers' signed assurance reports. Core knows only this
	// factory and never imports the licensed implementation.
	ProviderHandlerFactory func(*orchestrator.Orchestrator, api.ProviderTenantServices) (http.Handler, error)
	// TenantServiceCheck admits current tenant work across API, agent, protocol and outbox entry points.
	TenantServiceCheck tenancy.ServiceCheck
	// ProviderWorkGate is supplied by the Provider seam: whether an operator may still work in a
	// customer.
	ProviderWorkGate api.ProviderWorkGate
	// TelemetryReporter is the opt-in usage reporter (COMP-04). Nil means telemetry
	// is off; Run only wires it when telemetry.enabled is explicitly true, and the
	// reporter payload is fixed to anonymized, bucketed, non-PII fields.
	TelemetryReporter         *telemetry.Reporter
	OutboxHandler             orchestrator.Handler // delivers outbox entries; defaults to a no-op success
	APIOptions                []api.Option         // auth/audit/etc.
	License                   *license.Manager     // offline edition state exposed by GET /v1/editions
	EnablePCAS                bool                 // PCAS: proof-carrying algorithm succession (internal/succession); the succession API/orchestrator wiring keys off this
	LicensedAPIOptionsFactory LicensedAPIOptionsFactory
	LicensedOutboxFactory     LicensedOutboxFactory
	// PQC host posture keeps migration logic outside the core agent channel.
	// Nil callbacks refuse the job instead of accepting an unverifiable effect.
	PQCPostureJobOpen                func(context.Context, string, string, string, []byte) ([]byte, error)
	PQCPostureJobResult              func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	PQCCertificateJobResult          func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	PQCCertificateRenewalJobResult   func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	PQCCertificateRollbackJobResult  func(context.Context, string, string, store.AgentJobResultClaim, *transport.ReportJobResultRequest, string, string) error
	PQCCertificateRollbackCandidates func() []PQCRollbackLifecycleCandidate
	LicensedBackgroundWorkers        []BackgroundWorker
	// ADCSForestPages records one page of a forest read that a relay returned.
	// Nil means this installation has no migration across forests, and a page is
	// refused.
	ADCSForestPages                      ADCSForestPageRecorder
	LicensedProjectionOptions            []projections.Option
	LicensedLeafSigner                   LicensedLeafSigner
	PreparedSubjectLeafSigner            PreparedSubjectLeafSigner
	LicensedCSRInspector                 LicensedCSRInspector
	LicensedCSRParser                    LicensedCSRParser
	LicensedSPIFFESVIDFactory            LicensedSPIFFESVIDFactory
	SignTimeout                          time.Duration // per-issuance signer deadline (slow → fail closed)
	CACommonName                         string
	CACertFile                           string              // authoritative persisted issuing-CA cert path; reused across restarts so the CA is stable (R3.2)
	CAPublicCertFile                     string              // optional certificate-only mirror for clients outside the private data volume
	TenantDNSNamespaces                  tenantnames.Grants  // deployment-owned DNS names the platform CA may certify for each tenant
	RecordedNames                        tenantnames.Source  // names recorded at run time beside them; nil without a source
	SignInSource                         tenantsignin.Source // sign-ins recorded at run time beside the settings file; nil without a source
	LeafProfile                          crypto.LeafProfile  // served-leaf RFC 5280/BR profile: CDP/AIA/policy + constraints (PKIGOV-001/002)
	HierarchyRevocationBaseURL           string
	PublicationBaseURL                   string   // explicit origin for the built-in issuing CA only
	PublicationHTTPAddr                  string   // plain-HTTP listener for CRL, OCSP and CA certificates only
	RevocationNotices                    []string // what to tell an operator whose certificates name no revocation address
	RecordingNotices                     []string // what to tell an operator whose privileged sessions cannot be recorded
	CAHierarchyRequireRevocationPointers bool
	// RegulatedGovernance is ca.governance_mode: regulated. The tenant
	// single-operator setting cannot be turned on under it.
	RegulatedGovernance bool
	DefaultProfile      string // certificate-profile name enforced on the served mint when it resolves (PKIGOV-002); empty = none
	// CACeremonyMinApprovals is the CA key-ceremony approval floor (config
	// ca.ceremony_min_approvals, raised to 2 by regulated governance; F264).
	CACeremonyMinApprovals int
	// CARolloverDraftBandMonths is ca.rollover_draft_band_months: the CA
	// calendar band at which an authority gets a drafted re-key ceremony
	// (A216); 0 drafts nothing.
	CARolloverDraftBandMonths int
	// APITokenMaxLifetime bounds served API tokens (auth.api_tokens.max_lifetime,
	// F267). nil uses the product default of 90 days; 0 means unlimited.
	APITokenMaxLifetime *time.Duration
	// PolicyModule is the OPA/Rego policy document gating the served issue/deploy/
	// revoke path (EXC-WIRE-03). Empty uses policy.BaseModule (default-deny, permit
	// revoke, require a bound profile to issue/deploy). The engine is fail-closed,
	// audited (AN-2), and runs on the policy bulkhead (AN-7). Set EnablePolicyGate to
	// turn enforcement on; with it off the served path keeps the prior behavior.
	PolicyModule string
	// EnablePolicyGate turns on the served default-deny policy gate. When true, every
	// served issue/deploy/revoke transition is denied unless the policy explicitly
	// allows it (fail closed). Off (the zero value) preserves the prior served
	// behavior so an upgrade does not silently start denying.
	EnablePolicyGate bool
	// ABACModule is a deny-only OPA/Rego overlay (package trstctl.abac) layered over
	// RBAC and the primary policy gate. It may inspect input.env, input.now_*,
	// input.actor_attrs, and resource metadata such as input.resource.env. It can
	// only deny; it never grants access beyond RBAC. EnableABAC compiles and wires it
	// fail-closed.
	ABACModule string
	// EnableABAC turns on the ABAC deny overlay. Invalid Rego or evaluator errors
	// deny rather than silently allowing. Off preserves prior RBAC/policy behavior.
	EnableABAC bool
	// ABACEnvironment is copied into input.env for every ABAC evaluation.
	ABACEnvironment map[string]string
	// BreakglassCACertDER and BreakglassPublicKeyDER pin verifier material for
	// break-glass reconciliation and for the online issuance audit check. The route
	// never trusts verifier material supplied by the caller.
	BreakglassCACertDER    []byte
	BreakglassPublicKeyDER []byte
	BreakglassOfflineKit   *signing.OfflineBreakglassKit
	// BreakglassTenantID is breakglass.tenant_id; when set, reconciliation refuses
	// every other tenant.
	BreakglassTenantID string
	// BreakglassIssuer/Ceremonies/Rotation are the production-assembled online
	// lifecycle. BreakglassOfflineIssuer is retained only for the standalone
	// offline service adapter; shipped assembly binds the interfaces below to a
	// persisted purpose-constrained signer handle.
	BreakglassIssuer        api.BreakglassIssuer
	BreakglassCeremonies    api.BreakglassCeremonyService
	BreakglassRotation      api.BreakglassRotationService
	BreakglassReconciler    api.BreakglassReconciler
	BreakglassOfflineIssuer *breakglass.Service
	// RequireApproval turns on served dual-control for privileged transitions (issue
	// and revoke): the transition is denied unless a DISTINCT approver has recorded an
	// approval (the served half of RED-004 / SEC-002). Backed by the store's issuance
	// approval tables under RLS (AN-1). Off (the zero value) keeps the prior behavior.
	RequireApproval bool
	// RequiredApprovals is the number of distinct approvals a privileged action needs
	// when RequireApproval is on. Zero defaults to 2 (dual control), matching
	// internal/approval.
	RequiredApprovals int
	AuditSigningKey   *jose.SigningKey // public + signer-RPC capability only; private audit key stays in trstctl-signer (AUD-63)
	// ComplianceSigner is an injected embedding/test signer. Production binds a
	// persistent, purpose-constrained handle in the isolated signer when nil.
	ComplianceSigner crypto.DigestSigner
	AuditRetention   time.Duration // licensed audit retention window; >0 with AuditArchiveDir configures the attached worker
	// AuditAnchorInterval is the licensed continuous anchoring cadence
	// (audit.anchor_interval); zero, or no served TSA, leaves it off.
	AuditAnchorInterval time.Duration
	AuditArchiveDir     string // cold-storage directory for signed audit archive bundles (R4.4)
	// ComplianceReportRetention is the opt-in report retention (A206); zero
	// keeps reports.
	ComplianceReportRetention time.Duration
	// ArchiveObjectStore, when set (audit.archive_object_store), receives signed
	// audit archive segments and new scheduled report artifacts under each
	// tenant's object prefix instead of AuditArchiveDir.
	ArchiveObjectStore objectstore.Store
	// PrivacyRetention enables the non-audit PII retention worker (PRIVACY-003).
	// It emits privacy.retention.enforced events and projects pseudonymization from
	// the event's cutoffs, so operational retention remains replayable (AN-2).
	PrivacyRetentionEnabled  bool
	PrivacyRetentionInterval time.Duration
	PrivacyRetentionPolicy   privacy.RetentionPolicy
	GovernancePolicySource   privacy.RetentionPolicySource
	// IdempotencyRetention bounds how long a completed idempotency key is kept
	// before the background GC sweep reclaims it (SPINE-002). Zero uses
	// idemgc.DefaultRetention. AN-5 holds within the window.
	IdempotencyRetention time.Duration
	// OutboxRetention bounds how long a delivered outbox row is kept before the
	// background purge sweep reclaims it (SPINE-003). Zero uses
	// outboxgc.DefaultRetention. At-least-once delivery (AN-6) is unaffected — only
	// already-delivered rows are reclaimed.
	OutboxRetention time.Duration
	// OutboxDeliveryTimeout is the per-message deadline for generic outbox
	// deliveries. Zero uses the orchestrator default. Timed-out rows are retried via
	// the normal outbox backoff/dead-letter path, and the served binary records a
	// timeout metric labeled by tenant and destination.
	OutboxDeliveryTimeout time.Duration
	// LifecycleRenewBefore enables the leader-only lifecycle scheduler. When >0, the
	// scheduler scans deployed X.509 identities and queues the existing ca.renew
	// outbox path for certificates expiring inside this window. Zero disables the
	// scheduler (tests can still drive manual renewal transitions).
	LifecycleRenewBefore time.Duration
	// LifecycleAlertBefore enables expiry alert sweeps for served notification
	// channels. When >0 and NotificationChannels is non-empty, the leader scheduler
	// finds active X.509 certificates expiring inside this window, enqueues a
	// notification.expiry outbox row, and stamps alerted_at in the same transaction.
	// The outbox worker then dispatches the alert through the configured notify
	// channels (Slack, Teams, email, PagerDuty, OpsGenie, webhook). Zero disables
	// expiry-alert sweeps.
	LifecycleAlertBefore time.Duration
	// OwnershipAttestationCadence makes owner accountability a steady-state
	// lifecycle authority and schedules one re-attestation notification per stale
	// verification edge. Zero disables it for source-compatible embedders; the
	// shipped Run composition always supplies the validated config value.
	OwnershipAttestationCadence time.Duration
	// OwnershipLapseStopsRenewal is lifecycle.ownership_lapse: stop.
	OwnershipLapseStopsRenewal bool
	// AgentClaimableJobKinds are the estate-touching job kinds agents may claim
	// over the channel (A1). Empty — the default — means the job ledger is served
	// but hands nothing out, which is correct until an agent-side executor for a
	// kind exists. Values outside the allowlist in AgentClaimableJobKinds are
	// dropped: an operator cannot move the control plane's own effects onto a host
	// by naming them here.
	AgentClaimableJobKinds []string
	// ProbeScannedCertificates has TLS discovery sweeps keep the public bytes of
	// the certificates they find and the revocation health scheduler probe CRL
	// and OCSP for certificates known only from scans (A211, opt-in).
	ProbeScannedCertificates bool
	// AgentMaxLiveClaimsPerAgent caps the leases one agent may hold at once (A66);
	// zero means no per-agent quota beyond the shared bulkhead.
	AgentMaxLiveClaimsPerAgent int
	// AgentUpgradePublisherKeyFile pins the Ed25519 public key every upgrade artifact
	// must be signed with (A68); empty accepts the sha256 pin alone.
	AgentUpgradePublisherKeyFile string
	// AgentReleasesDir holds the official agent releases to serve; empty means
	// the packaged folder, when it exists.
	AgentReleasesDir string
	// LifecycleLeafValidity is the reference leaf lifetime the CA calendar (H5)
	// measures a parent authority's remaining horizon against, so it can say
	// "this parent can no longer issue a full-length leaf" before anyone notices
	// their certificates quietly getting shorter. Zero selects
	// lifecycle.DefaultLeafValidity. It is a yardstick, not an issuance limit.
	LifecycleLeafValidity time.Duration
	// LifecycleInterval is the scheduler cadence. Zero selects a conservative default.
	LifecycleInterval time.Duration

	// MaintenanceWindows restrict when the renewal scheduler may queue work
	// (epic D6). Empty means unrestricted.
	MaintenanceWindows lifecycle.WindowSet

	// EndpointVerificationInterval is how often endpoints are re-probed to
	// confirm they are still serving what was deployed (epic D2). Zero selects
	// defaultEndpointVerificationInterval.
	//
	// This is the interval the epic's acceptance criterion is measured against:
	// a renewal that never lands live must be detected within one of these.
	EndpointVerificationInterval time.Duration
	// NotificationChannels are the operator-configured served notification sinks
	// (NOTIF-01/F29). They are driven only by notification.* outbox rows; the
	// scheduler never calls a channel directly, preserving AN-6 at-least-once delivery.
	NotificationChannels      []notify.Notifier
	CertificateOwnerNotices   bool
	CertificateResponseWindow time.Duration
	// NotificationTenantEgress is operator-owned configuration, never tenant input.
	NotificationTenantEgress []config.TenantPrivateEgress
	// notificationChannelOwner follows production-created channel credentials from
	// buildRunDeps through edition attachment and Build. It is deliberately private:
	// successful Build transfers ownership to the notification Dispatcher, while
	// every earlier failure closes through this one token.
	notificationChannelOwner *notificationChannelOwnership
	notificationTestBindings notify.ChannelTestBindings
	Logger                   *slog.Logger    // structured access log sink (R2.2); nil discards
	TraceExporter            observ.Exporter // completed-span sink (R2.2); nil is a no-op
	OTLPExporter             *otlp.Exporter
	Bulkhead                 *bulkhead.Set   // per-subsystem bounded pools (R2.3/AN-7); nil uses bulkhead.Default()
	RateLimiter              api.RateLimiter // per-tenant rate limiter (R2.3); nil disables rate limiting
	// SecurityHeaders configures the web-hardening response headers + CORS policy
	// applied to the whole served surface (SEC-003/WIRE-005). The zero value is
	// safe (headers on, HSTS off, same-origin-only CORS); Run sets TLS from the
	// server's TLS mode and AllowedOrigins from config.
	SecurityHeaders SecurityHeaders
	// TrustedProxies are the load balancers whose X-Forwarded-For names a
	// request's client (server.trusted_proxies, M1-L1). The zero value trusts
	// none.
	TrustedProxies netsec.TrustedProxies

	// Protocols enables/configures the served issuance-protocol endpoints
	// (EXC-WIRE-02): ACME, EST, SCEP, CMP (mounted on the TLS mux) and the SPIFFE
	// Workload API + SSH CA. Each enabled protocol mints through the signer-backed,
	// tenant-scoped, event-sourced, idempotent issuance seam — the running binary
	// then speaks the RFC protocol to stock clients. The zero value serves none. Run
	// fills this from config.Protocols.
	Protocols config.Protocols
	// ProtocolTenant is the platform default tenant a protocol binds when its own
	// TenantID is unset. Run passes the configured default tenant.
	ProtocolTenant string
	// AttestedIssuance enables the served workload attestation → X.509-SVID mint
	// (NHI-02/F30). The running binary constructs an attest.Verifier from all six
	// attesters, verifies the presented proof, signs through the out-of-process
	// issuing CA, and records the SVID as certificate.recorded. The zero value leaves
	// the route fail-closed with 503.
	AttestedIssuance AttestedIssuanceConfig
	// AgentBroker enables the served AI-agent / NHI identity broker (NHI-03/F61).
	// The running binary composes internal/broker with the policy engine, attesters,
	// signer-backed short-lived X.509-SVID issuance, and event-sourced certificate
	// inventory so grants show in the credential graph. The zero value leaves the
	// route fail-closed with 503.
	AgentBroker AgentBrokerConfig
	// EphemeralIssuance enables the served approval-gated JIT credential path
	// (NHI-04/F25/F33). A request must pass attestation, open/meet dual-control
	// approval, and then mint through the signer-backed CA. The zero value leaves
	// the route fail-closed with 503.
	EphemeralIssuance EphemeralIssuanceConfig
	// PAM enables the served JIT privileged-access broker (PAM-01/F33): attested
	// requests receive short-lived Postgres roles or SSH user certificates, and a
	// leader worker records automatic expiry. The zero value leaves the route
	// fail-closed with 503.
	PAM PAMConfig

	// ExternalCAs configures the served upstream-CA registry (CLM-03/F4): each entry
	// is a built-in CA plugin instance (Let's Encrypt/ACME, DigiCert, Sectigo, AD CS,
	// AWS PCA, GCP CAS, EJBCA, smallstep, ...), each bound to one tenant, and the
	// running binary exposes it under /api/v1/external-cas. Upstream credentials
	// live in these process configs/plugins as []byte where secret, never in tenant
	// JSON. Empty leaves the surface fail-closed.
	ExternalCAs []ExternalCA

	// UpstreamDV carries the unattended domain-validation seam for ACME
	// authorities configured with upstream_dns01 (epic B7). The external-CA
	// factories capture it during dependency construction; the Server fills it
	// once the DNS-01 automation exists, so an order arriving before that fails
	// closed rather than appearing to validate. Nil disables upstream DV, which
	// is the pre-B7 behavior: issuance only for already-authorized identifiers.
	UpstreamDV *upstreamDVHolder

	// ConnectorRegistry configures the trusted, in-process native deployment
	// connectors (CLM-05/F7/F27). When set, connector.deploy outbox rows whose
	// connector name is registered here are delivered by the running binary through
	// the connector SDK sandbox and recorded as event-sourced delivery receipts.
	// Empty leaves plugin-owned rows to the signed WASM surface; any row without a
	// loaded owner fails closed and stays pending.
	ConnectorRegistry *connector.Registry
	// ConnectorRightSize applies usage-backed entitlement reductions through a
	// tenant-bound external connector and verifies the effective scopes by readback.
	ConnectorRightSize RightSizeMutator
	// ConnectorRightSizeBindings are the operator's tenant/connector bindings
	// (connectors.right_size). The dispatcher reads which executor each names
	// and the relay credential resolver redeems a binding's token for a relay
	// attempt (A64).
	ConnectorRightSizeBindings []config.ConnectorRightSizeBinding

	// Plugins configures the served WASM-plugin surface (EXC-WIRE-05, closing
	// ARCH-007/SUPPLY-004): the directory of operator-supplied connector plugins, the
	// trusted Ed25519 keys that admit a signed module, optional content-digest pins,
	// and the capability grant they run under. The zero value leaves the surface OFF
	// (an otherwise unowned connector.deploy fails closed). When configured, Build
	// loads and PROVENANCE-VERIFIES every plugin at startup — an unsigned, wrong-key,
	// tampered, or unpinned module makes Build fail closed, so the binary never serves
	// an unverified plugin. Run fills this from config.Plugins.
	Plugins PluginConfig
	// ACMEValidators overrides the ACME domain-validation validators. Production
	// leaves it nil → the served ACME server uses acme.DefaultValidators() (real,
	// SSRF-guarded HTTP-01/DNS-01/TLS-ALPN-01, fail closed). It exists so the
	// end-to-end acceptance test can inject a loopback-capable validator that reaches
	// a test challenge server without weakening the production default.
	ACMEValidators *acme.Validators

	// OIDC configures the served browser SSO login + session + per-user → tenant
	// mapping (EXC-WIRE-01, closing SEC-001/WIRE-001/SURFACE-002/TENANT-004). When
	// OIDC.Enabled, Build wires api.WithAuth so the running binary serves /auth/login,
	// /auth/callback, /auth/me, /auth/logout and a session cookie authorizes API calls
	// under the SAME RBAC + RLS tenant scoping as an API token. Disabled (the zero
	// value) preserves the prior token-only behavior. An enabled-but-misconfigured
	// block makes Build fail closed. Run fills this from config.Auth.OIDC.
	OIDC config.OIDC
	// SAML configures the served SAML 2.0 SP login + session + per-user → tenant
	// mapping. Run fills this from config.Auth.SAML.
	SAML config.SAML
	// LDAP configures served LDAP / Active Directory username-password bind login
	// and group-to-role mapping. Run fills this from config.Auth.LDAP.
	LDAP config.LDAP
	// Kerberos configures served Kerberos/GSSAPI browser login (A79). Run
	// fills this from config.Auth.Kerberos.
	Kerberos config.Kerberos
	// NTLM configures served NTLM browser login through a domain-joined
	// helper (A80). Run fills this from config.Auth.NTLM.
	NTLM config.NTLM
	// SCIM configures served SCIM 2.0 provisioning under /scim/v2. Run fills this
	// from config.Auth.SCIM.
	SCIM config.SCIM
	// AuthHTTPClient performs the OIDC code→token exchange. Production leaves it nil
	// (a default 10s client). The end-to-end acceptance test injects a client that can
	// reach a loopback mock IdP, without weakening the production default.
	AuthHTTPClient *http.Client

	// EnableSecretsAPI turns on the served secrets/identity surface (GAP-006): the
	// secret store (CRUD + rotation, secretsdk/F64), one-time secret sharing
	// (secretshare/F60), the dynamic PKI secret (pkisecret/F67), and machine login
	// (authmethod/F58) under /api/v1/secrets/*. Off by default (fail closed): an
	// upgrade does not silently expose a new secrets surface. When on, a KEK is
	// REQUIRED (envelope encryption at rest); Build fails closed without one. Every
	// route is auth-gated, tenant-scoped under RLS (AN-1), idempotent (AN-5), and
	// event-sourced (AN-2); values are never logged or returned beyond their design
	// (AN-8). Run fills this from config.Secrets.EnableAPI.
	EnableSecretsAPI bool
	// KEK is the credential key-encryption key (seal.KeyWrapper) the secret store seals
	// values under at rest (R3.1/AN-8). It also seals connector.deploy outbox payloads
	// carrying private keys and the SCEP/CMP RA transport identity when those protocol
	// endpoints are enabled. These served surfaces need it retained for the process
	// lifetime. The plaintext secret never touches the store — only sealed blobs do.
	KEK sealKeyWrapper
	// TransitKeyringDir is where the transit keyring is sealed at rest. Empty
	// keeps the keyring in memory only, which means keys do not survive a
	// restart — see buildTransitService.
	TransitKeyringDir string
	// TenantCrypto routes every tenant-owned secret-bearing value through the
	// RLS-scoped tenant key-domain fence. Production Run always supplies it;
	// narrow embed tests may retain the legacy KEK-only composition.
	TenantCrypto tenantseal.Access
	// TenantRecoveryAccessFactory resolves only event-derived, operation-bound
	// key snapshots during an atomic read-model rebuild.
	TenantRecoveryAccessFactory func(string) (tenantseal.Access, error)
	// IdempotencyResultProtector is the tenant-bound outer envelope for every
	// cached mutation response. Production Run always sets it before Build. Nil is
	// retained only for narrow test/library compositions that do not claim the
	// default-binary readiness contract.
	IdempotencyResultProtector  orchestrator.ResultProtector
	IdempotencyResultMigrator   IdempotencyResultMigrator
	IdempotencyResultFleetReady bool
	// TenantKeyDomains is the CORE, tenant-scoped cryptographic custody
	// lifecycle. Production Run wires it from the same wrapper registry and
	// result-protection resolver used by every cached mutation response.
	TenantKeyDomains api.TenantKeyDomainLifecycle
	// TenantKeyDomainTenants (secrets.tenant_key_domain_tenants) and
	// TenantKeyDomainMinRotationInterval bound who may migrate or rotate a
	// tenant key domain and how often; both operations make every other
	// tenant wait. Production Run sets both from configuration.
	TenantKeyDomainTenants             []string
	TenantKeyDomainMinRotationInterval time.Duration
	// DeploymentKEK is the deployment KEK's served rotation (A198): nil in a
	// composition without a database and event log. Only principals of
	// DeploymentKEKOperatorTenantID (secrets.kek_operator_tenant_id) may rotate.
	DeploymentKEK                 *tenantseal.DeploymentRotation
	DeploymentKEKOperatorTenantID string
	// SecretsAuthSecret is the HMAC key the served machine-login token method
	// (authmethod.TokenMethod) verifies a workload token against (F58). It is []byte and
	// never logged (AN-8). When empty, the login route reports the method is not
	// configured (the secret store / share / pki sub-features still work). Run derives
	// it from a configured key file.
	SecretsAuthSecret []byte
	// SecretsAuthTokenTenantID and SecretsAuthTokenScopes make the builtin token
	// verifier an explicit, least-privilege tenant authority.
	SecretsAuthTokenTenantID string
	SecretsAuthTokenScopes   []string
	// SecretScanWebhooks are provider-native repository webhooks (P6).
	SecretScanWebhooks []config.SecretScanWebhook
	// SecretValidity (P14) checks found secrets where the scan found them;
	// nil leaves findings unchecked.
	SecretValidity *validity.Checker
	// MachineAuthMethods returns tenant-scoped workload login methods such as
	// Kubernetes SAT, AWS IAM, GCP, Azure, OIDC, and JWT. Empty keeps those methods
	// off while preserving the HMAC token method when SecretsAuthSecret is configured.
	MachineAuthMethods func(tenantID string) []authmethod.Method
	// UnboundedMachineAuth are the configured oidc and jwt methods that accept
	// every subject of their issuer: warned about at start and shown on the
	// system page.
	UnboundedMachineAuth []config.MachineAuthMethod
	// MachineCredentialUseLimit is each tenant's limit of live single-use
	// records the token exchange keeps (M4-L2; 0 means the default). The
	// login methods carry theirs from withMachineCredentialReplayGuardLimit.
	MachineCredentialUseLimit int
	// DynamicSecretProviders are the configured dynamic-secret providers exposed by
	// /api/v1/secrets/leases (F65). Empty keeps the route fail-closed.
	DynamicSecretProviders []dynsecret.Provider
	// TenantDynamicSecretProviders is the production tenant-bound registry. When
	// present it takes precedence over the legacy static slice above, which remains
	// for embedded compositions and existing tests.
	TenantDynamicSecretProviders DynamicSecretProviderRegistry
	// TenantAWSHoneyAccounts is the private operator registry behind AWS decoy
	// creation and CloudTrail monitoring. Its hidden lease providers are also
	// present in TenantDynamicSecretProviders for durable outbox execution.
	TenantAWSHoneyAccounts AWSHoneyAccountRegistry
	// SlackApp is trstctl's Slack app (N8); empty disables it.
	SlackApp config.SlackAppConfig
	// SecretRotators retain configured static-credential engines for library users
	// and a future durable worker. The served HTTP route refuses them before any
	// provider effect; only connector rotation is executable today (F37).
	SecretRotators map[string]rotation.Rotator
	// SecretSyncTargets are the configured external secret-sync destinations exposed
	// by /api/v1/secrets/syncs (F68). Empty keeps the route fail-closed.
	SecretSyncTargets map[string]*secretsync.Target
	// TenantSecretSyncTargets is the production tenant-bound registry. It prevents
	// target names and upstream credentials from crossing tenant boundaries.
	TenantSecretSyncTargets SecretSyncTargetRegistry
	// CloudTokenMinter is the shared locked-memory refresh cache used by
	// workload-federated secret-sync targets. Server Shutdown owns it.
	CloudTokenMinter *cloudauth.Minter
	// SecretScanGitleaksBin points at the pinned Gitleaks binary used by
	// POST /api/v1/secrets/scans (SEC-07/F39). Set an absolute path here or
	// through TRSTCTL_GITLEAKS_BIN before starting a served scan.
	SecretScanGitleaksBin string
	// SecretScanRoots lists operator-owned parents of UUID-named tenant scan
	// directories. Empty disables served local paths.
	SecretScanRoots []string
	// DriftRoots lists separate operator-owned parents of UUID-named tenant
	// drift directories. Empty disables tenant-declared local drift sources.
	DriftRoots []string
	// SecretScanner overrides the pinned Gitleaks runner for tests and embedded
	// compositions. Production leaves it nil so both the REST scan route and the
	// repository-scan outbox worker use the same pinned binary resolution.
	SecretScanner secretScanner
	// DynamicLeaseWorkerInterval controls the served dynamic leaseworker cadence.
	// Zero uses the production default.
	DynamicLeaseWorkerInterval time.Duration
	// DecoyLoginWatchInterval is how often the leader checks decoy database
	// logins for use (Q6). Zero uses the production default.
	DecoyLoginWatchInterval time.Duration
	// DeletedSecretRetention is how long a deleted application secret is kept
	// for restore (A236-L4). Run fills it from secrets.deleted_retention
	// (default 30 days); zero keeps none, so a deletion removes the value and
	// its history at once.
	DeletedSecretRetention time.Duration
	// MigrationCloudStorePropagationWindow is how long a cloud-store
	// migration member's load balancer may keep serving the old certificate
	// after the store serves the new one before its gate fails (A166-L3);
	// zero means 30 minutes.
	MigrationCloudStorePropagationWindow time.Duration
	// DecoyLoginWatchGapGrace is how long a decoy login may go unread before
	// its monitoring gap is recorded and alerted (Q6-L10). Zero uses the
	// production default.
	DecoyLoginWatchGapGrace time.Duration
	// DynamicSecretAccessInterval is how often the leader reads what new or
	// stale dynamic-secret leases reach (G2). Zero uses the production default.
	DynamicSecretAccessInterval time.Duration
	// SecretMoveClosureInterval is how often the leader closes moved
	// leaked-secret findings on evidence (P6). Zero uses the production default.
	SecretMoveClosureInterval time.Duration
	// ScopedSyncReconcileInterval is how often the leader reconciles auto
	// scoped secret syncs (A237). Zero uses the production default.
	ScopedSyncReconcileInterval time.Duration
	// SecretRotationSchedulerOff stops the leader from running due rotation
	// schedules itself; an operator then calls run-due from their own
	// scheduler. The overdue gauge is still sampled.
	SecretRotationSchedulerOff bool
	// SecretRotationSchedulerInterval is how often the leader looks for due
	// rotation schedules. Zero uses the production default.
	SecretRotationSchedulerInterval time.Duration

	// EnableAISurface turns on the served AI / RCA / NL-query / MCP surface (SURFACE-003;
	// F75/F76/F77/F78) under /api/v1/ai/* and /api/v1/mcp/*. OFF by default (fail closed):
	// an upgrade does not silently expose an AI surface. MCP investigation stays
	// read-only unless EnableMCPWriteTools is also set. All calls are tenant-scoped
	// under RLS (the tenant is the authenticated principal's, never a request field —
	// AN-1), auth-gated, and rate-limited. It mounts the tenant-then-RBAC-scoped
	// query.Engine (SF.7) behind a grounded RCA/NL-query answerer and MCP tool server.
	// Run fills this from config.AI.EnableAPI.
	EnableAISurface bool
	// AIModel is the OPTIONAL, opt-in AI model adapter (F76) the served AI surface reasons
	// through. Nil (the default) is AIR-GAPPED: AI reasoning is OFF, grounding + citations
	// still work, and nothing phones home (the product's "self-hosted / nothing phones
	// home" posture). When set, every prompt crosses the adapter's boundary redactor +
	// residual-entropy refuse-gate before any egress (AN-8 / SURFACE-004). Run leaves it
	// nil unless config.AI.Model opts into a local or cloud provider.
	AIModel *aimodel.Adapter
	// AIModelStatus is the non-secret status metadata the browser/API can show for the
	// configured model: mode, runtime/provider label, model name, endpoint host, and
	// egress class. The full endpoint URL is never echoed.
	AIModelStatus api.AIModelStatus
	// AIMCPIdentity is the workload identity the served MCP server presents (dogfooding
	// the F61 broker). Informational; empty is fine.
	AIMCPIdentity string
	// EnableMCPWriteTools exposes policy-gated MCP write tools. It defaults to false
	// so enabling the AI/MCP read surface never silently grants agent write power.
	EnableMCPWriteTools bool
	// AIRateMax / AIRateWindow bound the per-(caller,tool) MCP call rate
	// (enumeration-abuse protection). Zero selects a conservative default.
	AIRateMax    int
	AIRateWindow time.Duration

	// EnableAgentChannel turns on the served agent steady-state mTLS gRPC channel
	// (WIRE-004 / OPS-005): the running binary mounts an agent-facing gRPC listener at
	// AgentChannelAddr over mutual TLS, an enrolled agent connects to heartbeat its
	// inventory/status and renew its own certificate, and the AGENT CA key is custodied
	// in the signer (stable across restarts). Off (the zero value) leaves the channel
	// unserved (the bootstrap path still mints agent certs, but there is no steady-state
	// listener) so an upgrade does not silently open an agent port. Requires a signer;
	// Build fails closed if enabled without one. Run fills this from config.
	EnableAgentChannel bool
	// AgentChannelAddr is the listen address for the agent gRPC channel (default
	// :9443). Only honored when EnableAgentChannel is true.
	AgentChannelAddr string
	// AgentChannelPublicAddress is the operator-declared host:port agents dial.
	// It is intentionally distinct from the listen address because container and
	// load-balancer publication commonly rewrite the port.
	AgentChannelPublicAddress string
	// AgentHTTPRenewalAddr is the listen address for the embedded-agent HTTP renewal
	// mTLS listener (default :9444). Only honored when EnableAgentChannel is true,
	// because it uses the same signer-custodied agent CA and client certificates.
	AgentHTTPRenewalAddr string
	// ESTMTLSAddr is the listen address of the dedicated EST mutual-TLS listener
	// (re-enrollment by client certificate); empty keeps it off. ServerTLS is the
	// control-plane TLS policy that listener reuses for its own server identity.
	ESTMTLSAddr string
	ServerTLS   config.TLS
	// SignerPeer names the public certificate files of a signer reached over a network. The
	// system page reads their expiry; the keys beside them are never read.
	SignerPeer SignerPeerFiles
	// AgentCACertFile is where the agent CA certificate is persisted, so the agent CA
	// (whose key lives in the signer) is stable across restarts — an agent's pinned CA
	// does not change on a restart (WIRE-004; the AN-4 deviation the audit flagged).
	AgentCACertFile string
	// AgentHeartbeatInterval is the next-beat hint the channel returns to agents. Zero
	// selects a conservative default (30s).
	AgentHeartbeatInterval time.Duration
	// AgentClockSkewWarning is how far an agent's clock may be from the control
	// plane's before it is flagged (A194). Zero selects the default (2m).
	AgentClockSkewWarning time.Duration
	// AgentRenewExpiredFor is how long after its end an agent certificate may still be
	// renewed over the channel, and used for nothing else. Zero refuses it.
	AgentRenewExpiredFor time.Duration
	// AgentChannelServerName is the DNS SAN the agent-channel server certificate
	// carries (the service name agents set as --server-name). Loopback is always added
	// so a co-located agent / the acceptance test can verify a localhost connection.
	AgentChannelServerName string
}

// Server is the assembled control plane.
type Server struct {
	// claimableJobKinds are the job kinds that agents are handed.
	claimableJobKinds map[string]bool
	// rehearsalCopy delivers nothing, also at its stop.
	rehearsalCopy bool
	// firstRun is the leader-only first-run step; nil when first run is off.
	firstRun *firstRunner
	// ticketStatusCursors holds each ServiceNow schedule's place in its waiting
	// set between approval reads (ticketStatusCursor by tenant, source, table).
	ticketStatusCursors sync.Map
	metricsTokenDigest  []byte
	tenantServiceCheck  tenancy.ServiceCheck
	tenantServices      deferredTenantServices
	store               *store.Store
	log                 *events.Log
	// unboundedLogins are the login methods without subject or claim bounds.
	unboundedLogins  []api.UnboundedLoginMethod
	audit            *audit.Service
	reportArchive    reportarchive.Archive
	reportsFactory   func(editionseam.ScheduledReportDeps) editionseam.ScheduledReports
	reports          editionseam.ScheduledReports // the licensed report worker
	archiveHolds     *archiveLegalHoldDelivery
	outbox           *orchestrator.Outbox
	outboxWake       chan struct{}
	outboxDrainers   atomic.Int64
	outboxSubmitters atomic.Int64
	outboxChanges    atomic.Uint64     // committed enqueue notifications and completed event-key cleanups
	idemGC           *idemgc.Sweeper   // bounds idempotency_keys via the background retention sweep (SPINE-002)
	outboxGC         *outboxgc.Sweeper // bounds the outbox via the background delivered-row purge (SPINE-003)
	// blockedRenewalsSeen is where the last sweep over the renewals under way stopped.
	blockedRenewalsSeen atomic.Pointer[store.UnfinishedRenewal]
	// readDestination queues the read-only test of a destination.
	readDestination api.ConnectorTestEnqueuer
	obHandler       orchestrator.Handler

	tenantPrivateEgressCeiling []string
	allowTestCTLogLoopbackHTTP bool
	// awsHoneyAccounts are the AWS decoy account attachments; the leader
	// reads the trails they name (N4), and awsHoneyTrailClock paces that.
	awsHoneyAccounts   AWSHoneyAccountRegistry
	awsHoneyTrailClock awsHoneyTrailClock
	// awsHoneyTrailDays remembers the day folders each trail has read in full
	// (N4-L2).
	awsHoneyTrailDays awsHoneyTrailDays
	scimWriteback     api.SCIMWritebackHandler
	ldapWriteback     api.LDAPWritebackHandler
	// secretIntegrations is the secret.sync/dynsecret outbox receiver; the
	// served secret-sync reconciliation resolves it lazily because the API's
	// secrets backend is built before the dispatcher.
	secretIntegrations *secretIntegrationOutboxDispatcher
	// caKeyRetirementState lets the revocation authority resolver refuse a CA
	// whose signing key was destroyed by signed retirement (see Deps).
	caKeyRetirementState func(ctx context.Context, tenantID, keyID string) (string, bool, error)
	handler              http.Handler
	acmeDNS01            *servedACMEDNS01Automation
	acmeEmail            *servedACMEEmailMailer // P15: RFC 8823 challenge mail
	acmeEmailIntake      *acmeEmailIntake       // P15: the SMTP reply intake
	transit              *transitpkg.Service
	transitStore         *transitpkg.Store
	transitStateMu       sync.RWMutex
	transitStateFound    bool
	// transitShared is true when each tenant's keyring is a sealed row every
	// replica shares (A125) rather than a file this process checkpoints.
	transitShared bool
	// codeSignGate is the production adapter over the live OPA evaluator and
	// distinct-approver store assembled by configurePolicyGate.
	codeSignGate     codesign.Gate
	protocolGate     api.MutationGate
	codeSign         *servedCodeSigningService
	ctSubmit         *servedCTSubmissionService
	kmip             KMIPRuntime
	kmipStateMu      sync.RWMutex
	kmipListening    bool
	cloudTokenMinter *cloudauth.Minter
	tenantCrypto     tenantseal.Access
	// kek is the deployment key wrapper the tenant secret store seals under; the
	// ACME mount reads rotated EAB MAC keys through it (A54).
	kek sealKeyWrapper
	// deploymentKEK drives a recorded deployment KEK rotation (A198); the wake
	// channel lets a rotation request start it at once.
	deploymentKEK         *tenantseal.DeploymentRotation
	deploymentKEKWake     chan struct{}
	deploymentKEKWakeOnce sync.Once

	signer SignerProvider
	// signerTopology is explicit because both child and external runtimes expose
	// the same SignerProvider client. Inferring topology from that interface made
	// an external Compose signer appear as an in-process child in System health.
	signerTopology string
	caSigner       crypto.DigestSigner // a *signing.RemoteSigner — the CA key lives in the signer
	caCertDER      []byte
	caCertFile     string // persisted platform CA file; tenant SPIFFE CA files use this operator-owned directory
	// pkiSecretRecoveryDone is set once a sweep recovered every historical
	// PKI-secret leaf it could verify (A111).
	pkiSecretRecoveryDone atomic.Bool
	caHierarchy           *caHierarchyService
	ocspSigner            crypto.DigestSigner
	signAuthz             signing.SignTokenProvider
	signTO                time.Duration

	// Served agent steady-state channel (WIRE-004 / OPS-005): the agent CA key lives
	// in the signer (agentCASigner, AN-4) and is STABLE across restarts (a fixed
	// signer handle), so an agent's pinned CA does not change on a control-plane
	// restart. agentSvc is the heartbeat+renewal gRPC service; agentChannelAddr is the
	// listen address (default :9443). All three are unset (the channel does not serve)
	// when the agent channel is disabled or no signer is available — fail closed.
	agentCASigner  crypto.DigestSigner
	agentCACertDER []byte
	// ownCertificates feeds the metric for certificates the deployment signs for itself.
	ownCertificates ownCertificates
	agentSvc        agentChannelService
	// edgeDelegations is the edge delegation service the API serves, kept so a
	// host's edge journal from the agent channel reconciles through it (A219).
	edgeDelegations      *edgeDelegationService
	agentChannelAddr     string
	agentHTTPRenewalAddr string
	// publication is the public revocation and issuer-certificate routes alone,
	// for the plain-HTTP listener at publicationHTTPAddr (publication_http.go).
	publication *http.ServeMux
	// publicationOrigin is ca.publication_base_url; spiffeRevoc publishes the
	// status of the Workload API CA's certificates.
	publicationOrigin   string
	spiffeRevoc         *revocationService
	publicationHTTPAddr string
	estMTLSAddr         string
	serverTLS           config.TLS
	signerPeer          SignerPeerFiles
	// serving and agentServing hold the certificates the two listeners present now.
	serving                 atomic.Pointer[mtls.ServerCert]
	agentServing            atomic.Pointer[mtls.RenewingServerCertificate]
	agentHTTPRenewalHandler http.Handler
	agentChannelServerName  string        // SAN the agent verifies (server-name); from config
	agentHeartbeatInterval  time.Duration // next-beat hint and stale-heartbeat threshold base
	agentClockSkewWarning   time.Duration // A194: clock drift that flags an agent
	agentRenewExpiredFor    time.Duration
	// probeScannedCertificates has the revocation scheduler probe certificates
	// known only from scans (A211, agent_channel.probe_scanned_certificates).
	probeScannedCertificates bool
	// agentUpgradePublisherKeyDER is the pinned upgrade publisher key (A68), loaded
	// from Deps.AgentUpgradePublisherKeyFile; nil accepts the sha256 pin alone.
	agentUpgradePublisherKeyDER []byte
	agentReleases               fleet.Releases
	// upgradeVerifyGrace overrides campaignVerifyGrace in tests.
	upgradeVerifyGrace time.Duration
	agentMetrics       *agentChannelMetrics
	agentEnroll        *enroll.Authority // the agent bootstrap-enrollment authority (signs through the agent CA when the channel is on)

	// revoc is the served revocation surface (EXC-REVOKE-01): the OCSP responder,
	// the CRL endpoint, and the CRL freshness scheduler, all signing through the
	// signer (AN-4). It is nil when no issuing CA is provisioned (revocation, like
	// issuance, is then unavailable rather than served by an in-process key).
	revoc *revocationService
	// managedRevocs holds per-tenant, per-authority signing responders. A CA
	// rotation creates a new authority ID, so predecessor status stays available.
	managedRevocMu sync.RWMutex
	managedRevocs  map[string]*revocationService

	// orch and idem are retained so the served issuance protocols (EXC-WIRE-02) can
	// record minted certs as events (AN-2) and dedupe retried enrollments (AN-5)
	// through the SAME orchestrator + idempotency the API mint uses.
	orch *orchestrator.Orchestrator
	idem *orchestrator.Idempotency
	// recovery is what the start and the periodic sweep left waiting.
	recovery recoveryWaits
	// defaultProfile is the served certificate-profile binding (PKIGOV-002) the
	// protocol issuer enforces, mirroring the API mint.
	defaultProfile string

	// protocols holds the served issuance-protocol servers (EXC-WIRE-02): ACME, EST,
	// SCEP, CMP, SSH (mounted on the HTTP mux) and the SPIFFE Workload API (served
	// over a UDS by RunSPIFFE). It is nil when no issuing CA is provisioned (protocol
	// serving is then unavailable, like revocation) or when all protocols are
	// disabled. Every protocol mints through the signer-backed, tenant-scoped,
	// event-sourced, idempotent issuance seam (protocolIssuer).
	protocols *servedProtocols
	// Production binds the private Workload API socket before HTTP readiness.
	// RunSPIFFE takes ownership of this listener after worker startup.
	spiffeBoundListener  net.Listener
	spiffeRuntimeFailure chan<- error
	// protocolProfile is non-nil only for the explicit eval preset. It owns the
	// event-replayed activation gate exposed to the first-run wizard.
	protocolProfile *evalProtocolProfileControl
	// attestedIssuance is the served verifier + short-lived X.509-SVID issuer
	// (NHI-02/F30). It is nil unless explicitly configured; the API delegate then
	// returns 503 so upgrades do not silently expose a new minting path.
	attestedIssuance *attestedIssuerService
	// agentBroker is the served policy-gated AI/MCP agent identity broker
	// (NHI-03/F61). Nil makes the API delegate fail closed with 503.
	agentBroker *agentBrokerService
	// ephemeralIssuer is the served approval-gated ephemeral/JIT credential issuer
	// (NHI-04/F25/F33). Nil makes the API delegate fail closed with 503.
	ephemeralIssuer *ephemeralIssuerService
	// pam is the served just-in-time privileged-access broker (PAM-01/F33). Nil
	// makes the API delegate fail closed with 503.
	pam              *pamService
	eventKeyDelivery *eventKeyDelivery
	// protoRA is the SCEP/CMP RA identity: three CA-issued certificates, one
	// job each, renewed while the server runs (C0153, C0156; protocol_ra.go).
	protoRA           *protocolRAState
	mProtocolRAExpiry *observ.Gauge

	// leafProfile is the served issuing CA's RFC 5280 / BR profile (PKIGOV-001):
	// CDP/AIA/policy pointers and key/EKU/validity constraints stamped on every leaf
	// the served path mints. The zero value preserves the legacy leaf shape (plus an
	// always-present Subject Key Identifier).
	leafProfile               crypto.LeafProfile
	dnsNames                  tenantnames.Book
	licensedLeafSigner        LicensedLeafSigner
	preparedSubjectLeafSigner PreparedSubjectLeafSigner
	licensedCSRInspector      LicensedCSRInspector
	licensedCSRParser         LicensedCSRParser
	licensedSPIFFESVIDFactory LicensedSPIFFESVIDFactory

	// plugins is the served WASM-plugin surface (ARCH-007/SUPPLY-004): operator-
	// supplied connector plugins loaded from a directory, each only after its
	// detached signature verifies against the configured trust policy, and run
	// capability-sandboxed on the plugin host's bounded pool (AN-7). It is nil when
	// the plugin surface is not configured, in which case an otherwise unowned
	// connector.deploy fails closed. Wired into the issuance dispatcher's deploy path.
	plugins *PluginManager

	// connectorRegistry is the trusted native connector registry (CLM-05/F7/F27).
	// It is operator-configured in Deps and is used only by the outbox dispatcher;
	// deployment remains outbox-driven, tenant-scoped, and event-sourced.
	connectorRegistry *connector.Registry
	// externalCAs is the served external-CA registry. Provider calls are delivered
	// by the outbox dispatcher so upstream issue/poll/download side effects are
	// durable and retried with provider idempotency.
	externalCAs *externalCARegistry
	// adcsDecisionApprovals is how many approvals an AD CS decision needs (N1).
	adcsDecisionApprovals int
	// mdmCheckInApprovals is how many approvals an MDM device check-in needs (N9).
	mdmCheckInApprovals int
	// notifications is the served notification dispatcher. It fans notification.*
	// outbox rows to operator-configured channels; nil preserves the prior no-channel
	// behavior for notification rows while still letting producers enqueue intents.
	notifications *notify.Dispatcher
	// channelInSettings says that the process settings bring a notification channel.
	channelInSettings bool
	// slack is trstctl's Slack app (N8); nil when it is not configured.
	slack *slackAppServer
	// notificationTenantChannels resolves tenant-authored channels at delivery
	// time into their family's notifier with the tenant's own credential (A98).
	notificationTenantChannels *notify.StoreChannelResolver
	tenantNotificationEgress   tenantNotificationEgress
	applicationTickets         *applicationTickets
	cmdbExports                *certificateCIExporter
	// observerEvents posts rotation and rollback events to external observers
	// (A180); tests point its client at a stand-in observer.
	observerEvents            *observerEventDelivery
	licensedBackgroundWorkers []BackgroundWorker
	// serviceNowBindings is the operator's approved ITSM egress allow-list. The
	// CMDB scheduler resolves the private-egress grant from it at RUN time
	// rather than from a copy taken when the schedule was configured, so
	// narrowing the grant takes effect on the next sync instead of on the next
	// time somebody happens to re-save the schedule.
	serviceNowBindings []api.ServiceNowBinding
	// outboundCredentials are the operator's env credential bindings (CR-008),
	// shared by the API's declaration checks and the workers' run-time checks.
	outboundCredentials *outboundcred.Bindings
	// decoyLoginWatchInterval paces RunDecoyLoginWatch (Q6).
	decoyLoginWatchInterval time.Duration
	// deletedSecretRetention is how long RunDeletedSecretRetention keeps a
	// deleted application secret (A236-L4).
	deletedSecretRetention time.Duration
	// decoyWatchGapGrace and decoyWatchFailures track decoy logins the watcher
	// cannot read, until a monitoring gap is recorded (Q6-L10).
	decoyWatchGapGrace time.Duration
	decoyWatchFailures decoyWatchFailureLog
	// decoyAuthLogs remembers where each provider's jsonlog read stopped (Q6-L6).
	decoyAuthLogs decoyAuthLogCursors
	// dynamicSecretAccessInterval paces RunDynamicSecretAccessWatch (G2).
	dynamicSecretAccessInterval time.Duration
	// secretMoveClosureInterval paces RunSecretMoveClosure (P6).
	secretMoveClosureInterval time.Duration
	// scopedSyncReconcileInterval paces RunScopedSyncReconciler (A237).
	scopedSyncReconcileInterval time.Duration
	// secretRotationScheduler* pace and gate RunSecretRotationScheduler.
	secretRotationSchedulerOff      bool
	secretRotationSchedulerInterval time.Duration
	mRotationSchedulesOverdue       *observ.Gauge
	scopedSyncReconcileState        api.ScopedSyncReconcileState
	scopedSyncReconcileMu           sync.Mutex

	logger    *slog.Logger
	registry  *observ.Registry
	tracer    *observ.Tracer
	readiness *observ.Readiness
	// startedAt stamps process start for the B-5 system readout's uptime.
	startedAt time.Time
	// replica is this process among the replicas of its deployment.
	replica    replicaRole
	bulk       *bulkhead.Set
	mBulkheads *observ.BulkheadMetrics
	otlp       *otlp.Exporter
	otlpAudit  *otlp.AuditStreamer
	egress     *egress.Guard
	telemetry  *telemetry.Reporter
	federation FederationWorker

	// Audit retention worker (R4.4); nil unless retention + archive are configured.
	retention editionseam.AuditRetentionWorker
	anchoring editionseam.AuditAnchoring
	// anchorOffReason is set when anchoring is licensed; see auditAnchoringStatus.
	anchorOffReason *string
	mRetRuns        *observ.Counter
	mRetArchived    *observ.Counter
	mRetPruned      *observ.Counter
	mRetRetained    *observ.Counter
	mRetFailures    *observ.Counter
	mRetLastOK      *observ.Gauge

	// Non-audit personal-data retention worker (PRIVACY-003); nil unless enabled.
	privacyRetention         *orchestrator.PrivacyRetentionWorker
	privacyRetentionInterval time.Duration
	mPrivacyRetRuns          *observ.Counter
	mPrivacyRetRows          *observ.Counter
	mPrivacyRetFailures      *observ.Counter
	mPrivacyRetLastOK        *observ.Gauge

	// Signer telemetry (SF.3): the out-of-process signer can't serve its own
	// /metrics (AN-4), so the control plane samples its health/restarts here.
	mSigner *observ.SignerMetrics
	// signerSample is the monitor's last sample; only its goroutine uses it.
	signerSample signerSample

	// Per-feature telemetry (COVER-009): served issuance/revocation/deployment/
	// discovery/ingest operations emit a non-sensitive feature/action/outcome signal,
	// wired into the API via api.WithFeatureObserver. No tenant or secret labels.
	featureMetrics *observ.FeatureMetrics

	// Audit append failures are process-wide. /metrics exposes only the count,
	// never the tenant or event payload; any increase needs operator attention.
	mAuditAppendFailures         *observ.Counter
	mAuditAppendFailuresMu       sync.Mutex
	mAuditAppendFailuresObserved int64

	// Idempotency-key GC telemetry (SPINE-002): rows reclaimed by the sweep.
	mIdemPurged *observ.Counter

	// Outbox GC telemetry (SPINE-003): delivered rows reclaimed by the purge sweep.
	mOutboxPurged             *observ.Counter
	mOutboxDeliveryTimeouts   *observ.CounterVec
	mOutboxCircuitTransitions *observ.CounterVec

	// Tailing projection worker + lag gauge (SPINE-009): a durable consumer that
	// projects events appended out of band and surfaces projection lag.
	tailWorker          *projections.TailWorker
	mProjLag            *observ.Gauge
	mReadinessShed      *observ.GaugeVec
	mStorePool          *observ.GaugeVec
	mOutboxReconcileLag *observ.Gauge
	mOutboxDeadLetter   *observ.GaugeVec
	// outboxDeadLetterSeen tracks label tuples previously reported non-zero so a
	// drained bucket is zeroed on the next sample instead of going stale.
	outboxDeadLetterSeen map[string][2]string
	// outboxDeadLetterMu serializes samples: readiness reads run concurrently.
	outboxDeadLetterMu sync.Mutex
	// Event-log durability gauges (RESIL-004): desired vs observed JetStream
	// replicas for the source-of-truth stream, so an under-replicated external log is
	// visible in /readyz and /metrics.
	mEventLogReplicasDesired *observ.Gauge
	mEventLogReplicasActual  *observ.Gauge
	mEventLogStorage         *observ.GaugeVec
	mEventLogStorageLimit    *observ.GaugeVec

	// proj is the projector the snapshot worker writes read-model snapshots through
	// (SPINE-007 / EXC-SCALE-01), retained from Build so RunSnapshotWorker can capture
	// a snapshot at the current checkpoint on the leader's cadence.
	proj *projections.Projector
	// snapshotInterval is how often the leader writes a read-model snapshot; <=0
	// disables the periodic snapshot worker (boot then always does a full checkpoint
	// catch-up). Run fills it from config.HA.SnapshotInterval.
	snapshotInterval time.Duration
	// mSnapshots counts read-model snapshots written by the snapshot worker (SPINE-007),
	// so the snapshot cadence is observable.
	mSnapshots        *observ.Counter
	mSnapshotFailures *observ.Counter
	mSnapshotTooLarge *observ.Gauge
	mSnapshotLastOK   *observ.Gauge

	// CRL freshness scheduler telemetry (EXC-REVOKE-01): CRLs regenerated by the
	// background freshness sweep, so the served CRL's freshness is observable.
	mCRLRegen    *observ.Counter
	mCRLFailures *observ.Counter
	mCRLLastOK   *observ.Gauge

	// Lifecycle automation telemetry (JOURNEY-002): identities queued for served
	// renewal, expiry notifications enqueued, and scheduler failures.
	lifecycleRenewBefore        time.Duration
	postureEvaluator            api.PosturePolicyEvaluator
	lifecycleAlertBefore        time.Duration
	lifecycleLeafValidity       time.Duration
	ownershipAttestationCadence time.Duration
	lifecycleInterval           time.Duration
	// endpointVerificationInterval is how often endpoints are re-probed (D2).
	// Zero uses defaultEndpointVerificationInterval.
	endpointVerificationInterval time.Duration
	// restoreDrill runs one drill; nil means this deployment cannot drill (J2).
	// restoreDrillInterval is zero for the default and negative when disabled.
	// lastRestoreDrill stays nil until one has run, which is what lets the DR
	// surface tell "never drilled" from "drilled and found nothing wrong".
	restoreDrill         func(context.Context) (backup.DrillAttestation, error)
	restoreDrillInterval time.Duration
	restoreDrillRPO      time.Duration
	restoreDrillRTO      time.Duration
	restoreDrillSigner   *jose.SigningKey
	auditResultSigner    *jose.SigningKey // signs a completed access review's result
	restoreDrillRunMu    sync.Mutex
	restoreDrillMu       sync.Mutex
	lastRestoreDrill     *backup.DrillAttestation
	// maintenanceWindows restrict when the scheduler may renew (D6). Empty
	// means unrestricted — an operator who configured no windows did not ask
	// for a freeze.
	maintenanceWindows lifecycle.WindowSet
	mLifecycleQueued   *observ.Counter
	mLifecycleAlerts   *observ.Counter
	// revokedInServiceUntil is the Unix time up to which revocations have been announced.
	revokedInServiceUntil atomic.Int64
	// expiredInServiceUntil is the same for certificates that expired in service.
	expiredInServiceUntil atomic.Int64
	// endedInServiceUntil is the same for certificates in service that ended unannounced.
	endedInServiceUntil atomic.Int64
	// sweepPositions is where each bounded sweep of a tenant stopped (sweepPage).
	sweepPositions     sync.Map
	mLifecycleFailures *observ.Counter
	mLifecycleLastOK   *observ.Gauge
	mRenewalsFailing   *observ.Gauge
	mUninstalled       *observ.Gauge
	mTokensEnding      *observ.Gauge
	mCAClientExpiry    *observ.GaugeVec
	caClientCerts      map[string]string // files of the certificates shown to external CAs, by CA
	mRenewalsOverdue   *observ.Gauge
	mServedExpired     *observ.Gauge

	// Fleet-health telemetry (OPS-002): aggregate, low-cardinality gauges/counters
	// for enrollment, heartbeat, and missed-heartbeat thresholds.
	mAgentEnrollments *observ.CounterVec
	mAgentsTotal      *observ.Gauge
	mAgentsStale      *observ.Gauge
	mAgentsSkewed     *observ.Gauge
	// Application-secret crash recovery is tenant-isolated. A custody outage
	// leaves only that tenant's commands fenced, degrades readiness, and increments
	// this unlabeled gauge without exposing tenant or secret names.
	mApplicationSecretReconcileBlocked  *observ.Gauge
	mApplicationSecretReconcileDegraded *observ.Gauge

	// api is the assembled REST surface, retained so a wiring assertion (e.g. the
	// GAP-006 secrets surface) can confirm the running binary actually mounts a
	// capability. It is the same *api.API behind the served mux.
	api *api.API

	// machineCredentialUseLimit bounds each tenant's live single-use records
	// the token exchange keeps (M4-L2).
	machineCredentialUseLimit int
}

// Build assembles the control plane over the given dependencies in dependency
// order: it catches the projections up from the event log, constructs the
// orchestrator and API, mounts /healthz + the API + the web UI, and provisions an
// issuing CA whose key is generated inside the signer (never in-process). It does
// not start an HTTP listener — call Handler (tests) or Run (production).
func resolveSignTokenProvider(d Deps) signing.SignTokenProvider {
	if d.SignTokenProvider != nil {
		return d.SignTokenProvider
	}
	if d.SignAuthorizer != nil {
		return d.SignAuthorizer
	}
	if source, ok := d.Signer.(interface {
		SignTokenProvider() signing.SignTokenProvider
	}); ok {
		return source.SignTokenProvider()
	}
	return nil
}

func Build(ctx context.Context, d Deps) (_ *Server, err error) {
	notificationOwner := ensureNotificationChannelOwnership(&d)
	defer notificationOwner.closeOnError(&err)
	if d.RehearsalCopy {
		// No agent may lease or claim work of the original installation.
		d.EnableAgentChannel = false
	}
	if d.CBOMTLSProbeOpenSSL != "" {
		if err := tlsprobe.ValidateOpenSSLExecutable(d.CBOMTLSProbeOpenSSL); err != nil {
			return nil, fmt.Errorf("server: CBOM native TLS probe: %w", err)
		}
	}
	for _, raw := range d.CBOMPrivateEgressCIDRs {
		if _, err := netsec.ParseEgressAllowPrefix(raw); err != nil {
			return nil, fmt.Errorf("server: CBOM private egress ceiling: %w", err)
		}
	}
	for _, raw := range d.SecretRepoPrivateEgressCIDRs {
		if _, err := netsec.ParsePrivateEgressPrefix(raw); err != nil {
			return nil, fmt.Errorf("server: repository clone private egress ceiling: %w", err)
		}
	}
	for _, raw := range d.ACMEDNS01PrivateEgressCIDRs {
		if _, err := netsec.ParsePrivateEgressPrefix(raw); err != nil {
			return nil, fmt.Errorf("server: DNS-01 private egress ceiling: %w", err)
		}
	}
	for _, raw := range d.TenantPrivateEgressCIDRs {
		prefix, err := netsec.ParsePrivateEgressPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("server: tenant private egress ceiling: %w", err)
		}
		if prefix.Addr().IsLoopback() && !d.allowTestLoopbackTenantEgress {
			return nil, errors.New("server: tenant private egress ceiling must exclude loopback networks")
		}
	}
	approvedCBOMRoots, err := safefile.HostRoots(d.CBOMHostRoots)
	if err != nil {
		return nil, fmt.Errorf("server: CBOM host roots: %w", err)
	}
	d.CBOMHostRoots = approvedCBOMRoots
	d.cbomHostRootInfo = make(map[string]os.FileInfo, len(approvedCBOMRoots))
	for _, root := range approvedCBOMRoots {
		info, statErr := os.Stat(root)
		if statErr != nil {
			return nil, fmt.Errorf("server: CBOM host root changed during startup: %w", statErr)
		}
		d.cbomHostRootInfo[root] = info
	}
	if d.Store == nil || d.Log == nil {
		return nil, errors.New("server: store and log are required")
	}
	if err := d.TenantDNSNamespaces.Validate(); err != nil {
		return nil, fmt.Errorf("server: tenant DNS namespaces: %w", err)
	}
	approvedRoots, err := drift.ApprovedRoots(d.DriftRoots)
	if err != nil {
		return nil, fmt.Errorf("server: drift roots: %w", err)
	}
	d.DriftRoots = approvedRoots
	if lifecycle, ok := d.TenantKeyDomains.(*tenantseal.Lifecycle); ok {
		lifecycle.BindRecordingObjects(d.ArchiveObjectStore)
	}
	if d.DeploymentKEK != nil {
		d.DeploymentKEK.BindRecordingObjects(d.ArchiveObjectStore)
	}
	d.Store.BindCanonicalEventSource(d.Log)
	if err := d.Store.BootstrapRestoreAdmission(ctx); err != nil {
		return nil, fmt.Errorf("server: bootstrap restore admission: %w", err)
	}
	var built *Server
	err = d.Store.WithRestoreActivity(ctx, store.RestoreControlTenantID, uuid.NewString(),
		"build", "server-build", func(admitted context.Context) error {
			var buildErr error
			built, buildErr = buildAdmitted(admitted, d)
			return buildErr
		})
	return built, err
}

func buildAdmitted(ctx context.Context, d Deps) (_ *Server, err error) {
	if err := requireTenantAuthAttachment(d); err != nil {
		return nil, err
	}
	notificationOwner := ensureNotificationChannelOwnership(&d)
	var s *Server
	defer func() {
		if err == nil {
			// configureOutboxHandler always creates the dispatcher for a valid
			// Store-backed server. It is now the sole successful-path owner.
			notificationOwner.transferToDispatcher()
			return
		}
		if d.Bulkhead == nil && s != nil && s.bulk != nil {
			// No Server is returned to own Shutdown on failure. Close only the
			// pools this Build allocated; injected pools remain caller-owned.
			s.bulk.Close()
		}
		if d.CloudTokenMinter != nil {
			d.CloudTokenMinter.Close()
		}
		if s != nil && s.notifications != nil {
			// The dispatcher was constructed before a later Build step failed.
			// Hand ownership to it, then close it exactly once here because no
			// Server will be returned for Shutdown to own.
			notificationOwner.transferToDispatcher()
			s.notifications.Close()
			return
		}
		notificationOwner.closeUntransferred()
	}()
	if d.Store == nil || d.Log == nil {
		return nil, errors.New("server: store and log are required")
	}
	licensedTenantCheck := d.TenantServiceCheck
	d.notificationTestBindings, err = notificationOwner.bindTests(d.KEK)
	if err != nil {
		return nil, fmt.Errorf("server: bind shared notification destinations: %w", err)
	}
	d.TenantServiceCheck = func(ctx context.Context, tenantID string) error {
		if err := d.Store.RequireLiveTenantService(ctx, tenantID); err != nil {
			return err
		}
		return licensedTenantCheck.Check(ctx, tenantID)
	}
	if d.RestoreDrill != nil && d.AuditSigningKey == nil {
		return nil, errors.New("server: restore drill requires the isolated audit-evidence signer")
	}
	outboundCredentials, err := outboundcred.New(d.OutboundEnvCredentialBindings)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	warnRetiredOutboundEnvCredentialRefs(d.Logger, d.LegacyOutboundEnvCredentialRefs, outboundCredentials)
	if tp := resolveSignTokenProvider(d); tp != nil && d.Signer != nil {
		if c := d.Signer.Client(); c != nil {
			// The signer wants this authorization to destroy, zeroize or revoke a
			// dual-control or hierarchy key (C0518).
			c.SetLifecycleTokenProvider(tp)
		}
	}
	if d.TenantApprovalProvider != nil && d.Signer != nil {
		if c := d.Signer.Client(); c != nil {
			c.SetTenantApprovalProvider(d.TenantApprovalProvider)
		}
	}
	// Every service built below keeps the logger it is given, so it is set
	// before any of them.
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s = &Server{
		logger:                    logger,
		rehearsalCopy:             d.RehearsalCopy,
		metricsTokenDigest:        append([]byte(nil), d.MetricsTokenDigest...),
		tenantServiceCheck:        d.TenantServiceCheck,
		machineCredentialUseLimit: d.MachineCredentialUseLimit,
		store:                     d.Store,
		log:                       d.Log,
		reportArchive:             reportarchive.Archive{Dir: reportarchive.Dir{Root: d.AuditArchiveDir}, Objects: d.ArchiveObjectStore},
		outboxWake:                make(chan struct{}, 1),
		signer:                    d.Signer,
		signerTopology:            d.SignerMode,
		caCertFile:                d.CACertFile,
		signAuthz:                 resolveSignTokenProvider(d),
		signTO:                    d.SignTimeout,
		obHandler:                 d.OutboxHandler,
		caKeyRetirementState:      d.CAKeyRetirementState,
		leafProfile:               d.LeafProfile,
		dnsNames:                  platformNames(d.TenantDNSNamespaces, d.RecordedNames),
		licensedLeafSigner:        d.LicensedLeafSigner,
		preparedSubjectLeafSigner: d.PreparedSubjectLeafSigner,
		licensedCSRInspector:      d.LicensedCSRInspector,
		licensedCSRParser:         d.LicensedCSRParser,
		licensedSPIFFESVIDFactory: d.LicensedSPIFFESVIDFactory,
		licensedBackgroundWorkers: d.LicensedBackgroundWorkers,
		serviceNowBindings:        d.ServiceNowBindings,
		outboundCredentials:       outboundCredentials,
		registry:                  observ.NewRegistry(),
		egress:                    d.EgressGuard,
		telemetry:                 d.TelemetryReporter,
		cloudTokenMinter:          d.CloudTokenMinter,
		tenantCrypto:              d.TenantCrypto,
		kek:                       d.KEK,
		restoreDrillSigner:        d.AuditSigningKey, auditResultSigner: d.AuditSigningKey, deploymentKEK: d.DeploymentKEK,
		decoyLoginWatchInterval: d.DecoyLoginWatchInterval, deletedSecretRetention: d.DeletedSecretRetention, decoyWatchGapGrace: d.DecoyLoginWatchGapGrace, dynamicSecretAccessInterval: d.DynamicSecretAccessInterval, secretMoveClosureInterval: d.SecretMoveClosureInterval, scopedSyncReconcileInterval: d.ScopedSyncReconcileInterval,
		secretRotationSchedulerOff: d.SecretRotationSchedulerOff, secretRotationSchedulerInterval: d.SecretRotationSchedulerInterval,
	}
	s.warnUnboundedLogins(d.UnboundedMachineAuth)
	s.tenantPrivateEgressCeiling = append([]string(nil), d.TenantPrivateEgressCIDRs...)
	s.allowTestCTLogLoopbackHTTP = d.allowTestCTLogLoopbackHTTP
	s.agentMetrics = newAgentChannelMetrics(s.registry)
	s.mAgentEnrollments = s.registry.CounterVec("trstctl_agent_enrollments_total",
		"Agent bootstrap enrollment attempts by result.", []string{"result"})
	for _, result := range []string{"success", "failed"} {
		s.mAgentEnrollments.WithLabelValues(result)
	}
	if s.signTO <= 0 {
		s.signTO = 10 * time.Second
	}
	if d.eventProtection != nil {
		// A durable privacy preparation must finish before restore. Its
		// completion still uses the ordinary preappend projection checks.
		// Build has not exposed any mutation workers at this point.
		d.eventProtection.attachAdmissionProjector(projections.New(d.Store,
			projections.WithCanonicalEventSource(d.Log)))
	}
	privacyRecoveryErr := recoverPreparedPrivacySubjectErasures(ctx, d)
	if d.eventProtection != nil {
		d.eventProtection.attachAdmissionProjector(nil)
	}
	if privacyRecoveryErr != nil {
		return nil, privacyRecoveryErr
	}
	// Historical root rows predate event sourcing. Promote one only after the
	// isolated signer returns the exact tenant/key/public/auth tuple; otherwise
	// a rebuild could erase trust authority or recreate it from SQL alone.
	rootRecovery := context.WithValue(ctx, verifiedRootRecoveryAdmissionContextKey{}, true)
	if err := agidstore.RecoverLegacyRootAnchorEvents(rootRecovery, d.Store, d.Log, s.agidRootAnchors()); err != nil {
		return nil, fmt.Errorf("server: reconcile agent root source authority: %w", err)
	}
	proj, err := catchUpReadModel(ctx, d)
	if err != nil {
		return nil, err
	}
	s.proj = proj
	if d.eventProtection != nil {
		d.eventProtection.attachAdmissionProjector(proj)
	}
	orch, idem, err := s.configureMutationSpine(ctx, d, proj)
	if err != nil {
		return nil, err
	}
	if err := s.recoverPQCCertificateRollbackLifecycle(ctx, d.PQCCertificateRollbackCandidates); err != nil {
		return nil, err
	}
	if err := configureProviderCommandSurface(&d, orch, &s.tenantServices); err != nil {
		return nil, err
	}
	if err := s.configureAgentEnrollment(ctx, d); err != nil {
		return nil, err
	}
	// Signed CA modules need the exact managed authority before plugin loading.
	// Build this once: API and plugin issuance must share the same signer map.
	s.caHierarchy, _ = s.buildCAHierarchyService(d).(*caHierarchyService)
	if err := s.configurePluginSurface(ctx, d); err != nil {
		return nil, err
	}
	a, auditSvc, err := s.configureAPI(ctx, d, orch, idem)
	if err != nil {
		return nil, err
	}
	if err := reconcileCrashFences(ctx, d, a, orch, &s.recovery); err != nil {
		return nil, err
	}
	if err := s.configureKMIPSurface(ctx, d, kmipClientDirectory(orch)); err != nil {
		return nil, err
	}
	if err := s.configureIssuanceSurfaces(ctx, d, orch, idem); err != nil {
		return nil, err
	}
	// A nil concrete pointer inside the API interface would advertise a
	// control that returns 404 on a server with explicit protocol toggles.
	if s.protocolProfile != nil {
		a.AttachProtocolProfileControl(s.protocolProfile)
	}
	if err := s.configureObservability(ctx, d, proj, auditSvc, orch); err != nil {
		return nil, err
	}
	if err := s.configureFederation(ctx, d, proj); err != nil {
		return nil, err
	}
	s.configureRootMux(d, a)
	return s, nil
}

// Recovery must finish before projection replay so it cannot restore a read model
// containing subject data whose erasure was already durably prepared.
func recoverPreparedPrivacySubjectErasures(ctx context.Context, d Deps) error {
	privacyRecovery := orchestrator.NewOrchestrator(
		d.Log,
		d.Store,
		orchestrator.NewOutbox(d.Store),
		historyRewriteOrchestratorOptions(d.Store, d.AuditSigningKey)...,
	)
	completed, err := privacyRecovery.RecoverPrivacySubjectErasurePreparations(ctx)
	if err != nil {
		return fmt.Errorf("server: recover prepared privacy subject erasures before read-model restore: %w", err)
	}
	if completed > 0 && d.Logger != nil {
		d.Logger.Warn("completed privacy subject erasures interrupted after durable preparation", slog.Int("completed", completed))
	}
	return nil
}

// configureProviderCommandSurface attaches Provider commands to the assembled
// orchestrator so they use the same lifecycle projector as core mutations.
func configureProviderCommandSurface(d *Deps, orch *orchestrator.Orchestrator, services api.ProviderTenantServices) error {
	if d.ProviderHandlerFactory == nil {
		return nil
	}
	handler, err := d.ProviderHandlerFactory(orch, services)
	if err != nil {
		return fmt.Errorf("server: assemble Provider command surface: %w", err)
	}
	if handler == nil {
		return errors.New("server: Provider handler factory returned no handler")
	}
	d.ProviderHandler = handler
	return nil
}

// startRecoveryMayWait says whether a recovery step that failed may be left to the periodic sweep.
// What it could not finish stays as a crash left it: access stays denied and the command stays
// reserved. A control plane that does not start renews nothing for anybody, so only a fault that
// concerns all of it, such as a database or an event log that does not answer, stops the start.
func startRecoveryMayWait(err error) bool {
	return errors.Is(err, store.ErrPrivacySubjectErasurePreparationActive) || errors.Is(err, store.ErrIdempotencyConflict)
}

// reconcileCrashFences is the startup stage that heals commands a crash left
// fenced between append and project: application-secret mutations first, then
// approved certificate and code-signing targets. A custody block, an active
// privacy erasure preparation or a command that contradicts its record leaves
// only the affected commands fenced and is logged, not fatal; any other failure stops Build.
func reconcileCrashFences(ctx context.Context, d Deps, a *api.API, orch *orchestrator.Orchestrator, waits *recoveryWaits) error {
	_, err := orch.ReconcileCloudMachineChanges(ctx)
	if err = waits.settle(d.Logger, "cloud_machine_changes", err); err != nil {
		if !startRecoveryMayWait(err) {
			return fmt.Errorf("server: recover cloud machine changes: %w", err)
		}
		if d.Logger != nil {
			d.Logger.Warn("cloud machine changes could not be finished at the start; they are tried again", slog.String("error", err.Error()))
		}
	}

	healed, err := orch.ReconcilePendingAgentRemovals(ctx)
	if err = waits.settle(d.Logger, "agent_removals", err); err != nil {
		if !startRecoveryMayWait(err) {
			return fmt.Errorf("server: reconcile agent removal commands: %w", err)
		}
		if d.Logger != nil {
			d.Logger.Warn("the removal of an agent could not be finished at the start; its certificates remain denied", slog.String("error", err.Error()))
		}
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled agent removal commands missed by an append/project crash", slog.Int("healed", healed))
	}
	healed, err = orch.ReconcilePendingTenantMemberOffboards(ctx)
	if err = waits.settle(d.Logger, "member_removals", err); err != nil {
		if !startRecoveryMayWait(err) {
			return fmt.Errorf("server: reconcile member offboard commands: %w", err)
		}
		if d.Logger != nil {
			d.Logger.Warn("the removal of a person could not be finished at the start; the person remains denied", slog.String("error", err.Error()))
		}
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled member offboard commands missed by an append/project crash", slog.Int("healed", healed))
	}
	healed, err = orch.ReconcilePendingTenantMemberUpserts(ctx)
	if err = waits.settle(d.Logger, "member_changes", err); err != nil {
		if !startRecoveryMayWait(err) {
			return fmt.Errorf("server: reconcile member upsert commands: %w", err)
		}
		if d.Logger != nil {
			d.Logger.Warn("the change of a person's role could not be finished at the start; sign-ins of that person wait for it", slog.String("error", err.Error()))
		}
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled member upsert commands missed by an append/project crash", slog.Int("healed", healed))
	}
	healed, err = orch.ReconcilePendingMachineAuthMethodCommands(ctx)
	if err = waits.settle(d.Logger, "machine_sign_in_methods", err); err != nil {
		if !startRecoveryMayWait(err) {
			return fmt.Errorf("server: reconcile machine-auth method commands: %w", err)
		}
		if d.Logger != nil {
			d.Logger.Warn("the change of a machine sign-in method could not be finished at the start; its logins remain denied", slog.String("error", err.Error()))
		}
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled machine-auth method commands missed by an append/project crash", slog.Int("healed", healed))
	}
	healed, err = orch.ReconcilePendingAPITokenRevocations(ctx)
	if err = waits.settle(d.Logger, "api_token_revocations", err); err != nil {
		if !startRecoveryMayWait(err) {
			return fmt.Errorf("server: reconcile API-token revocation commands: %w", err)
		}
		if d.Logger != nil {
			d.Logger.Warn("the revocation of an API token could not be finished at the start; the token remains denied", slog.String("error", err.Error()))
		}
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled API-token revocations missed by an append/project crash", slog.Int("healed", healed))
	}
	if d.Store != nil && d.Log != nil {
		healed, err = release.NewCoordinator(d.Store, d.Log).ReconcilePending(ctx)
		if err = waits.settle(d.Logger, "ca_dependent_releases", err); err != nil {
			if !startRecoveryMayWait(err) {
				return fmt.Errorf("server: reconcile CA dependent-release commands: %w", err)
			}
			if d.Logger != nil {
				d.Logger.Warn("the release of a CA's dependents could not be finished at the start; the ceremony stays reserved", slog.String("error", err.Error()))
			}
		} else if healed > 0 && d.Logger != nil {
			d.Logger.Warn("reconciled CA dependent releases missed by an append/project crash", slog.Int("healed", healed))
		}
		healed, err = reconcilePendingCACeremonyCancels(ctx, d.Store, d.Log)
		if err = waits.settle(d.Logger, "ca_ceremony_cancellations", err); err != nil {
			if !startRecoveryMayWait(err) {
				return fmt.Errorf("server: reconcile CA ceremony cancellation commands: %w", err)
			}
			if d.Logger != nil {
				d.Logger.Warn("the cancellation of a CA ceremony could not be finished at the start; the ceremony stays reserved", slog.String("error", err.Error()))
			}
		} else if healed > 0 && d.Logger != nil {
			d.Logger.Warn("reconciled CA ceremony cancellations missed by an append/project crash", slog.Int("healed", healed))
		}
		healed, err = reconcilePendingWorkloadAttesterTrustCommands(ctx, d.Store, d.Log)
		if err = waits.settle(d.Logger, "attester_trust", err); err != nil {
			if !startRecoveryMayWait(err) {
				return fmt.Errorf("server: reconcile attester trust commands: %w", err)
			}
			if d.Logger != nil {
				d.Logger.Warn("a change of attester trust could not be finished at the start; the old trust remains denied", slog.String("error", err.Error()))
			}
		} else if healed > 0 && d.Logger != nil {
			d.Logger.Warn("reconciled attester trust commands missed by an append/project crash", slog.Int("healed", healed))
		}
		healed, err = reconcilePendingIdentityTerminals(ctx, d.Store, d.Log)
		if err = waits.settle(d.Logger, "identity_ends", err); err != nil {
			if !startRecoveryMayWait(err) {
				return fmt.Errorf("server: reconcile terminal identity commands: %w", err)
			}
			if d.Logger != nil {
				d.Logger.Warn("the end of an identity could not be finished at the start; signing for it remains denied", slog.String("error", err.Error()))
			}
		} else if healed > 0 && d.Logger != nil {
			d.Logger.Warn("reconciled terminal identity commands missed by an append/project crash", slog.Int("healed", healed))
		}
		healed, err = reconcilePendingCertificateRevocationAuthority(ctx, d.Store, d.Log)
		if err = waits.settle(d.Logger, "certificate_revocations", err); err != nil {
			if !startRecoveryMayWait(err) {
				return fmt.Errorf("server: reconcile certificate revocation authority: %w", err)
			}
			if d.Logger != nil {
				d.Logger.Warn("a revocation could not be finished at the start; the status answers of its authority wait for it", slog.String("error", err.Error()))
			}
		} else if healed > 0 && d.Logger != nil {
			d.Logger.Warn("reconciled certificate revocation authority missed by an append/project crash", slog.Int("healed", healed))
		}
	}
	if healed, reconcileErr := a.ReconcileApplicationSecretMutationFences(ctx); reconcileErr != nil {
		if !errors.Is(reconcileErr, api.ErrApplicationSecretMutationReconcileBlocked) && !startRecoveryMayWait(reconcileErr) {
			return fmt.Errorf("server: reconcile application-secret mutation fences: %w", reconcileErr)
		}
		if d.Logger != nil {
			d.Logger.Warn("the start could not complete some earlier changes of secrets; each holds its own secret and is tried again",
				slog.Int("blocked", a.ApplicationSecretMutationReconcileBlockedCount()))
		}
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled application-secret commands missed by an append/project crash", slog.Int("healed", healed))
	}
	healed, reconcileErr := reconcileApprovedTargetEventFences(ctx, d.Store, d.Log, d.KEK, orch)
	if reconcileErr = waits.settle(d.Logger, "approved_commands", reconcileErr); reconcileErr != nil {
		if !startRecoveryMayWait(reconcileErr) {
			return fmt.Errorf("server: reconcile approved target event fences: %w", reconcileErr)
		}
		if d.Logger != nil {
			d.Logger.Warn("an approved certificate or code-signing command could not be finished at the start; it stays reserved", slog.String("error", reconcileErr.Error()))
		}
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled approved certificate/code-signing commands missed by an append/project crash",
			slog.Int("healed", healed))
	}
	return nil
}

func catchUpReadModel(ctx context.Context, d Deps) (*projections.Projector, error) {
	options := append([]projections.Option(nil), d.LicensedProjectionOptions...)
	options = append(options, ownershipProjectionOptions(d.OwnershipAttestationCadence)...)
	if d.TenantCrypto != nil {
		access := d.TenantCrypto
		options = append(options,
			projections.WithApplicationSecretReceiptVerifier(func(verifyCtx context.Context, tenantID string, mutation projections.ApplicationSecretMutation) error {
				return tenantseal.AuthenticateApplicationSecretMutationContainers(verifyCtx, access, tenantID, mutation)
			}),
			projections.WithRewrapPairVerifier(func(verifyCtx context.Context, tenantID string, before, after, aad []byte) (bool, error) {
				return tenantseal.VerifyRewrapPair(verifyCtx, access, tenantID, before, after, aad)
			}),
		)
	}
	if d.TenantRecoveryAccessFactory != nil {
		factory := d.TenantRecoveryAccessFactory
		options = append(options,
			projections.WithApplicationSecretRecoveryVerifierFactory(func(operationID string) (func(context.Context, string, projections.ApplicationSecretMutation) error, error) {
				access, err := factory(operationID)
				if err != nil {
					return nil, err
				}
				return func(verifyCtx context.Context, tenantID string, mutation projections.ApplicationSecretMutation) error {
					return tenantseal.AuthenticateApplicationSecretMutationContainers(verifyCtx, access, tenantID, mutation)
				}, nil
			}),
			projections.WithRewrapRecoveryPairVerifierFactory(func(operationID string) (func(context.Context, string, []byte, []byte, []byte) (bool, error), error) {
				access, err := factory(operationID)
				if err != nil {
					return nil, err
				}
				return func(verifyCtx context.Context, tenantID string, before, after, aad []byte) (bool, error) {
					return tenantseal.VerifyRewrapPair(verifyCtx, access, tenantID, before, after, aad)
				}, nil
			}),
		)
	}
	if d.eventProtection != nil {
		options = append(options, d.eventProtection.projectionOptions()...)
	}
	if d.AuditSigningKey != nil {
		options = append(options, projections.WithRestoreDrillVerificationKeys(d.AuditSigningKey.JWKS()))
	}
	options = append(options, projections.WithCanonicalEventSource(d.Log))
	proj := projections.New(d.Store, options...)
	if _, err := proj.RestoreFromSnapshot(ctx, d.Log); err != nil {
		return nil, fmt.Errorf("server: restore read model from snapshot: %w", err)
	}
	if err := liftReadableQuarantines(ctx, proj, d.Log, d.Logger); err != nil {
		return nil, err
	}
	if err := proj.ProjectCatchUp(ctx, d.Log); err != nil {
		if errors.Is(err, store.ErrPendingEventKeyDestructionResidue) {
			return nil, fmt.Errorf("server: project event log: %w; preserve PostgreSQL and NATS and follow docs/troubleshooting.md#pending-event-key-destruction-replay-recovery (external datastores: trstctl --rebuild)", err)
		}
		if errors.Is(err, store.ErrAuditFeedBatchConflict) {
			return nil, fmt.Errorf("server: project event log: %w; preserve PostgreSQL and NATS and follow docs/troubleshooting.md#audit-feed-batch-replay-recovery (external datastores: trstctl --rebuild)", err)
		}
		return nil, fmt.Errorf("server: project event log: %w", err)
	}
	if err := logStoppedOrganizations(ctx, d.Store, d.Logger); err != nil {
		return nil, fmt.Errorf("server: read stopped organizations: %w", err)
	}
	if err := d.Store.ValidateSecretRotationScheduleStartupAuthority(ctx,
		func(resolveCtx context.Context, tenantID string) (string, uint64, error) {
			authority, err := orchestrator.ResolveLiveTenantRegistrationAuthority(
				resolveCtx, d.Log, d.Store, tenantID)
			return authority.EventID, authority.EventSequence, err
		}); err != nil {
		return nil, fmt.Errorf("server: validate secret rotation scheduler startup authority: %w", err)
	}
	return proj, nil
}

func (s *Server) configureMutationSpine(
	ctx context.Context,
	d Deps,
	proj *projections.Projector,
) (*orchestrator.Orchestrator, *orchestrator.Idempotency, error) {
	if err := s.configureTenantNotificationEgress(d); err != nil {
		return nil, nil, err
	}
	if d.IdempotencyResultMigrator != nil {
		statuses, err := d.IdempotencyResultMigrator.MigrateAll(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("server: migrate historical idempotency results before readiness: %w", err)
		}
		if d.Logger != nil {
			var sealed int64
			for _, status := range statuses {
				sealed += status.SealedRowV1
			}
			d.Logger.Info("historical idempotency results satisfy tenant protection readiness",
				slog.Int("tenants", len(statuses)),
				slog.Int64("sealed_results", sealed),
			)
		}
	}
	s.mOutboxDeliveryTimeouts = s.registry.CounterVec(
		"trstctl_outbox_delivery_timeouts_total",
		"Outbox deliveries that exceeded their per-message deadline, per destination family.",
		[]string{"destination"},
	)
	s.mOutboxCircuitTransitions = s.registry.CounterVec(
		"trstctl_outbox_circuit_transitions_total",
		"Outbox circuit breaker state transitions, per destination family.",
		[]string{"destination", "from", "to"},
	)
	outboxOptions := []orchestrator.Option{
		orchestrator.WithExcludedDestinations(store.EventKeyPreparationDestination, store.EventKeyDestructionDestination),
		orchestrator.WithAgentOnlyDestinations(agentOnlyDestinations()...),
		// Each listed destination runs wholly inside the handler call, so a
		// returned error proves it stopped. See callBoundedOutboxDestinations
		// for the one-line reason per destination.
		orchestrator.WithCallBoundedDestinations(callBoundedOutboxDestinationNames()...),
		orchestrator.WithTenantServiceCheck(d.TenantServiceCheck),
		// An order whose worker dies before it asks for a certificate goes on by itself.
		orchestrator.WithResumableDestinations(ca.DestinationExternalCAIssue),
		orchestrator.WithDeliveryTimeout(d.OutboxDeliveryTimeout),
		// Both have worker pools of their own, so a long run delays no other work.
		orchestrator.WithDestinationDeliveryTimeout("discovery.run", discoveryRunDeadline),
		orchestrator.WithDestinationDeliveryTimeout(pamdiscovery.ScanDestination, pamDiscoveryTimeout+30*time.Second),
		orchestrator.WithDeliveryTimeoutObserver(func(m orchestrator.Message) {
			s.recordOutboxDeliveryTimeoutMetric(m.Destination)
		}),
		orchestrator.WithCircuitObserver(func(tr orchestrator.CircuitTransition) {
			s.recordOutboxCircuitTransitionMetric(tr)
			// An opened circuit means repeated external failures that the
			// console only shows on the connector health page. The operator
			// log keeps the exact tenant route; public metrics keep only its
			// family. No error text or payload is copied into this log entry.
			if tr.To == orchestrator.CircuitOpen && s.logger != nil {
				s.logger.Warn("outbox circuit opened after repeated delivery failures",
					slog.String("tenant_id", tr.TenantID), slog.String("destination", tr.Destination),
					slog.String("effect_lane", tr.Lane),
					slog.Int("failures", tr.Failures), slog.Time("open_until", tr.OpenUntil))
			}
		}),
	}
	if d.OutboxDeliveryTimeout <= 0 {
		for _, destination := range callBoundedOutboxDestinationNames() {
			outboxOptions = append(outboxOptions, orchestrator.WithDestinationDeliveryTimeout(destination, callBoundedDeliveryTimeout))
		}
	}
	if d.OutboxDeliveryTimeout <= 0 && slices.ContainsFunc(d.ExternalCAs, func(c ExternalCA) bool { return c.UpstreamDNS01 }) {
		// The delivery waits for DNS before it asks the CA.
		outboxOptions = append(outboxOptions, orchestrator.WithDestinationDeliveryTimeout(ca.DestinationExternalCAIssue, externalCAValidationDeliveryTimeout),
			orchestrator.WithWaitingDestination(ca.DestinationExternalCAIssue, externalCAOrdersPerAuthority, externalCAOrdersPerTenant, externalCAWorkingDeliveries))
	}
	if d.RehearsalCopy {
		outboxOptions = append(outboxOptions, orchestrator.WithDeliveryRefused())
	}
	s.outbox = orchestrator.NewOutbox(d.Store, outboxOptions...)
	orchOptions := historyRewriteOrchestratorOptions(d.Store, d.AuditSigningKey)
	if d.eventProtection != nil {
		orchOptions = append(orchOptions, orchestrator.WithEventProtectionSourcePolicy(&d.eventProtection.policy), orchestrator.WithEventProtectionDestructionAuthority(d.eventProtection.authority))
	}
	orchOptions = append(orchOptions, orchestrator.WithProjector(proj))
	orchOptions = append(orchOptions, orchestrator.WithTenantCommandService(d.Store.BeginTenantService, d.TenantServiceCheck))
	if d.EnableAgentChannel {
		orchOptions = append(orchOptions, orchestrator.WithClaimableAgentJobKinds(d.AgentClaimableJobKinds))
		orchOptions = append(orchOptions, orchestrator.WithScannedCertificateChains(d.ProbeScannedCertificates))
		orchOptions = append(orchOptions, orchestrator.WithAgentHeartbeatInterval(d.AgentHeartbeatInterval))
	}
	if d.OwnershipAttestationCadence > 0 {
		orchOptions = append(orchOptions, orchestrator.WithOwnershipAttestationCadence(d.OwnershipAttestationCadence))
		if d.OwnershipLapseStopsRenewal {
			orchOptions = append(orchOptions, orchestrator.WithOwnershipLapseStoppingRenewal())
		}
	}
	// Stamp each connector side effect's per-row agent-role demand from the
	// shipped vantage census at enqueue (epic A3), and from the relay plugin
	// census for plugin-backed connectors (A63). Without a registry the family
	// census still answers, and a plugin a relay carries still routes to it.
	orchOptions = append(orchOptions,
		orchestrator.WithSideEffectRoleClassifier(connectorSideEffectRoleClassifier(d.ConnectorRegistry, relayPluginCarrierFor(d.Store))))
	// A first issuance that would generate the subject key in the control
	// plane is refused before anything is recorded while the tenant has that
	// turned off (owner decision 2026-10-24).
	orchOptions = append(orchOptions, orchestrator.WithControlPlaneKeygenGuard(controlPlaneKeygenGuard(d.Store)))
	// A first issuance the mint's certificate profile would refuse for a
	// reason that needs no key is refused before anything is recorded. The
	// check reads the served mint's own configuration when it runs.
	orchOptions = append(orchOptions, orchestrator.WithIssuanceAdmissionGuard(s.issuanceAdmissionGuard))
	orchOptions = append(orchOptions, orchestrator.WithIssuanceRequestCSRInspector(func(der []byte) (crypto.CSRInfo, error) {
		info, _, err := inspectSubjectCSR(der, s.licensedCSRParser, s.licensedCSRInspector)
		return info, err
	}))
	idem := orchestrator.NewIdempotency(
		d.Store,
		orchestrator.WithResultProtector(d.IdempotencyResultProtector),
	)
	orchOptions = append(orchOptions, orchestrator.WithDurableIdempotency(idem))
	if d.Signer != nil {
		// A finished PQC pilot's readiness report is signed inside the isolated
		// signer under its own pqc-readiness-report key (M1, A28/A29).
		orchOptions = append(orchOptions, orchestrator.WithPQCPilotReportSigner(pqcPilotReportSigner(d.Signer)))
	}
	orchOptions = append(orchOptions, orchestrator.WithTwoPersonRules(d.RequireApproval))
	orch := orchestrator.NewOrchestrator(
		d.Log,
		d.Store,
		s.outbox,
		orchOptions...,
	)
	s.orch, s.idem, s.defaultProfile = orch, idem, d.DefaultProfile
	if err := s.configureApplicationTickets(d); err != nil {
		return nil, nil, err
	}
	if err := s.configureCMDBCertificateExports(d); err != nil {
		return nil, nil, err
	}
	// Issuance refuses a key the tenant recorded as compromised with one
	// indexed lookup; revocations an older build projected record theirs here.
	if recorded, unreadable, err := d.Store.BackfillCompromisedSubjectKeys(ctx); err != nil {
		return nil, nil, fmt.Errorf("server: record the subject keys of keyCompromise revocations: %w", err)
	} else if (recorded > 0 || unreadable > 0) && d.Logger != nil {
		d.Logger.Info("recorded the subject keys of earlier keyCompromise revocations",
			slog.Int("recorded", recorded), slog.Int("without_readable_key", unreadable))
	}
	if healed, err := orch.ReconcileOutbox(ctx, d.Log); err != nil {
		return nil, nil, fmt.Errorf("server: reconcile outbox side effects: %w", err)
	} else if healed > 0 && d.Logger != nil {
		d.Logger.Warn("reconciled outbox side effects missed by an append-then-project crash", slog.Int("healed", healed))
	}
	s.idemGC = idemgc.New(d.Store, d.IdempotencyRetention)
	s.outboxGC = outboxgc.New(d.Store, d.OutboxRetention)
	return orch, idem, nil
}

func (s *Server) configureAgentEnrollment(ctx context.Context, d Deps) error {
	if d.EnableAgentChannel {
		if d.Signer == nil || d.Signer.Client() == nil {
			return errors.New("server: agent channel enabled but no signer is available (the agent CA must be custodied in the signer, AN-4)")
		}
		if err := d.Store.WithCAProvisionLock(ctx, func(ctx context.Context) error {
			return s.provisionAgentCA(ctx, d.Signer.Client(), d.AgentCACertFile)
		}); err != nil {
			return fmt.Errorf("server: provision agent CA in signer: %w", err)
		}
		if s.agentCASigner == nil || len(s.agentCACertDER) == 0 {
			return errors.New("server: agent channel enabled but the agent CA could not be provisioned")
		}
	}
	s.agentReleases = releaseFolders(d.AgentReleasesDir, fleet.PackagedReleasesDir)
	if d.AgentUpgradePublisherKeyFile != "" {
		raw, err := os.ReadFile(d.AgentUpgradePublisherKeyFile) // #nosec G304 -- operator-configured key file path (CWE-22)
		if err != nil {
			return fmt.Errorf("server: agent_channel.upgrade_publisher_key_file: %w", err)
		}
		key, err := crypto.ParsePublicKeyPEM(raw)
		if err != nil || key.Algorithm != crypto.Ed25519 {
			return fmt.Errorf("server: agent_channel.upgrade_publisher_key_file must be one Ed25519 PUBLIC KEY PEM block: %v", err)
		}
		s.agentUpgradePublisherKeyDER = key.DER
	}
	var authority *enroll.Authority
	var err error
	if s.agentCASigner != nil && len(s.agentCACertDER) > 0 {
		authority, err = enroll.NewAuthorityWithIssuer(agentCAIssuer{caSigner: s.agentCASigner, caCertDER: s.agentCACertDER}, storeTokenStore{st: d.Store, workGate: d.ProviderWorkGate}, enroll.WithTenantServiceCheck(d.TenantServiceCheck), enroll.WithTenantServiceWork(d.Store.BeginTenantService), enroll.WithClientCertificateBinding(agentCertificateBinding(d.Store, d.Log)), enroll.WithCertificateRecorded(agentCertificateRecorded(d.Store, d.Log)), enroll.WithSubjectKeyGuard(agentKeyGuard(d.Store)), enroll.WithPinRequiredNames(spiffeEntryPinRequired(d.Protocols.SPIFFE)))
	} else {
		authority, err = enroll.NewAuthority("trstctl Agent Enrollment CA", storeTokenStore{st: d.Store, workGate: d.ProviderWorkGate}, enroll.WithTenantServiceCheck(d.TenantServiceCheck), enroll.WithTenantServiceWork(d.Store.BeginTenantService), enroll.WithClientCertificateBinding(agentCertificateBinding(d.Store, d.Log)), enroll.WithCertificateRecorded(agentCertificateRecorded(d.Store, d.Log)), enroll.WithSubjectKeyGuard(agentKeyGuard(d.Store)), enroll.WithPinRequiredNames(spiffeEntryPinRequired(d.Protocols.SPIFFE)))
	}
	if err != nil {
		return fmt.Errorf("server: create enrollment authority: %w", err)
	}
	s.agentEnroll = authority
	return nil
}

func (s *Server) configureAPI(ctx context.Context, d Deps, orch *orchestrator.Orchestrator, idem *orchestrator.Idempotency) (*api.API, *audit.Service, error) {
	lineage := agentLineage{store: d.Store, log: d.Log, orch: orch, outbox: s.outbox, logger: s.logger}
	ea := enrollAuthority{a: s.agentEnroll, peerCheck: agentRenewalPeerCheck(lineage), lineage: lineage}
	// Per-feature telemetry (COVER-009): register the feature metrics on the shared
	// registry (set in Build before this runs) and wire the served API to emit a
	// non-sensitive feature/action/outcome signal on each high-risk feature operation.
	if s.registry == nil {
		s.registry = observ.NewRegistry()
	}
	s.featureMetrics = observ.NewFeatureMetrics(s.registry)
	// N8: the Slack app's API routes, posting and decisions; built before the
	// API options and the outbox dispatcher that use it.
	slackApp, err := newSlackAppServer(s, d.SlackApp)
	if err != nil {
		return nil, nil, err
	}
	s.slack = slackApp
	s.claimableJobKinds = AgentClaimableJobKinds(d.AgentClaimableJobKinds)
	defaults := s.baseAPIOptions(d, ea)
	defaults = append(defaults, api.WithOrderedRolloutAgents(s))
	defaults = append(defaults, api.WithCloudMachineChanges(s))
	if d.AuditSigningKey != nil {
		defaults = append(defaults, api.WithPQCCampaignClosureSigner(d.AuditSigningKey))
	}
	// Construct the managed-CA service before attaching PCAS routes so their
	// exact-authority leaf bridge is available during route composition. Keep
	// the public CA API option in its existing position below.
	var hierarchySvc api.CAHierarchyService
	var pcasLeafIssuer editionseam.PCASLeafIssuer
	if s.caHierarchy != nil {
		hierarchySvc = s.caHierarchy
		pcasLeafIssuer = s.caHierarchy
	}
	// Remediation is part of Core; authentication, RBAC and policy still apply.
	defaults = append(defaults, api.WithRemediation())
	if d.LicensedAPIOptionsFactory != nil {
		licensedOpts, err := d.LicensedAPIOptionsFactory(LicensedAPIOptionsDeps{
			Store: d.Store, Log: d.Log, Outbox: s.outbox, Projector: s.proj, SignerKeyStoreDir: d.SignerKeyStoreDir,
			AGIDEvidenceCustody: s.agidEvidenceCustody(),
			AGIDRootAnchors:     s.agidRootAnchors(),
			AGIDAttestors:       s.agidAttestors(),
			AGIDIssuingCA:       s.agidIssuingCA(),
			DefaultProfile:      d.DefaultProfile, RequiredApprovals: d.RequiredApprovals,
			KEMCustody: s.kemCustody(), PCASLeafIssuer: pcasLeafIssuer,
			TLSPostureDeployer: d.ConnectorRegistry,
			OutboxIntegrityKey: d.KEK,
			TenantCrypto:       d.TenantCrypto,
			ArtifactSigner:     artifactSigner(d), PrivateEgressCeiling: d.TenantPrivateEgressCIDRs,
			PAMRecordings: pamRecordingsSeam{srv: s}, RegulatedGovernance: d.RegulatedGovernance,
		})
		if err != nil {
			return nil, nil, err
		}
		defaults = append(defaults, licensedOpts...)
	}
	auditSvc := s.appendAuditAPIOptions(d, &defaults)
	if d.RateLimiter != nil {
		defaults = append(defaults, api.WithRateLimiter(d.RateLimiter))
	}
	if err := configureBreakglassAPIOptions(d, &defaults); err != nil {
		return nil, nil, err
	}
	defaults = append(defaults, api.WithPrivacyRetentionPolicy(d.PrivacyRetentionPolicy))
	defaults = append(defaults, api.WithPrivacyRetentionPolicySource(d.GovernancePolicySource))
	if err := s.configurePolicyGate(d, orch, &defaults); err != nil {
		return nil, nil, err
	}
	// configurePolicyGate initializes the server's real bulkhead set. Attach
	// operational read models only after that point so the Jobs and queues API
	// receives the live pool provider instead of permanently capturing the
	// truthful-but-wrong served=false fallback during startup.
	s.appendOperationalReadModels(d, &defaults)
	authOptions, scimConfig, ldapWritebackConfig, err := buildBrowserAuthWithDirectory(d)
	if err != nil {
		return nil, nil, err
	}
	s.attachSCIMWriteback(d, scimConfig)
	s.attachLDAPWriteback(d, ldapWritebackConfig)
	defaults = append(defaults, authOptions...)
	// Effect-free review evidence is a platform primitive, not a native-secret-
	// store feature. Wire the KEK's keyed-digest seam even when that optional API
	// is disabled so F38 temporary access remains independently reviewable.
	if mac, ok := d.KEK.(secretCommandMAC); ok {
		defaults = append(defaults, api.WithCommandMAC(mac.KeyedDigest))
	}
	if s.proj != nil {
		defaults = append(defaults, api.WithProjector(s.proj))
	}
	if d.EnableSecretsAPI {
		if d.KEK == nil {
			return nil, nil, errors.New("server: secrets API enabled but no KEK provided (envelope encryption at rest is required)")
		}
		defaults = append(defaults, api.WithSecrets(s.buildSecretsBackend(d)))
	}
	if err := s.appendTransitAPIOptions(d, &defaults); err != nil {
		return nil, nil, err
	}
	codeSigningConfig := d.CodeSigning
	if codeSigningConfig.Gate == nil {
		codeSigningConfig.Gate = s.codeSignGate
	}
	if cs, err := newServedCodeSigningService(codeSigningConfig, d.Store, d.Log, d.KEK, s.outbox, s.wakeOutbox, d.TenantCrypto); err != nil {
		return nil, nil, fmt.Errorf("server: configure code-signing: %w", err)
	} else if cs != nil {
		s.codeSign = cs
		defaults = append(defaults, api.WithCodeSigning(cs))
	}
	if d.Store != nil && d.Log != nil && s.outbox != nil {
		ctSubmit, err := newServedCTSubmissionService(d.Store, d.Log, s.outbox)
		if err != nil {
			return nil, nil, fmt.Errorf("server: configure CT submission: %w", err)
		}
		s.ctSubmit = ctSubmit
		ctSubmit.tenantPrivateEgressCeiling = append([]string(nil), d.TenantPrivateEgressCIDRs...)
		ctSubmit.allowTestCTLogLoopbackHTTP = d.allowTestCTLogLoopbackHTTP
		defaults = append(defaults, api.WithCTSubmission(ctSubmit))
	}
	if hierarchySvc != nil {
		if managed, ok := hierarchySvc.(*caHierarchyService); ok {
			managed.publishLastList = s.publishLastAuthorityCRL
		}
		defaults = append(defaults, api.WithCAHierarchy(hierarchySvc))
	}
	if edgeSvc := s.buildEdgeDelegationService(d, orch); edgeSvc != nil {
		// A219: a host's edge journal from the agent channel reconciles
		// through the same service.
		s.edgeDelegations = edgeSvc
		defaults = append(defaults, api.WithEdgeDelegations(edgeSvc))
		// P12: factory batches stand on the edge delegations.
		defaults = append(defaults, api.WithFactoryBatches(&factoryBatchService{edge: edgeSvc, store: d.Store, orch: orch}))
	}
	if externalCAs, err := s.buildExternalCAService(d, idem); err != nil {
		return nil, nil, err
	} else if externalCAs != nil {
		defaults = append(defaults, api.WithExternalCAs(externalCAs))
	}
	defaults = append(defaults, api.WithManagedKeyCustody(d.ManagedKeyCustody), api.WithDriftRoots(d.DriftRoots))
	s.appendProtocolQualificationOptions(d, &defaults)
	if mk, err := buildManagedKeyService(d, idem, s.outbox, orch); err != nil {
		return nil, nil, fmt.Errorf("server: configure managed-key lifecycle: %w", err)
	} else if mk != nil {
		defaults = append(defaults, api.WithManagedKeys(mk))
	}
	if d.EnableAISurface {
		defaults = append(defaults, api.WithAISurface(s.buildAISurfaceBackend(d)))
	}
	complianceAuditSvc := auditSvc
	if d.AuditSigningKey == nil {
		complianceAuditSvc = nil
	}
	if complianceSvc, err := s.buildComplianceEvidenceService(ctx, d, complianceAuditSvc); err != nil {
		return nil, nil, err
	} else if complianceSvc != nil {
		defaults = append(defaults, api.WithComplianceEvidence(complianceSvc))
	}
	// The Provider console is shipped in every web artifact, while its API is
	// attached only at the licensed EE seam. Publish that exact attachment bit
	// through the public auth bootstrap so the browser can fail closed without
	// probing the intentionally dark /provider/v1 namespace.
	defaults = append(defaults, api.WithProviderPlaneAvailable(d.ProviderHandler != nil))
	if d.FirstRun != nil {
		s.firstRun = newFirstRunner(d)
		defaults = append(defaults, api.WithSetupStatus(s.firstRun.Status))
	}
	defaults = append(defaults, api.WithPlatformCACertificate(func() []byte { return s.caCertDER }))
	defaults = append(defaults, api.WithManagedOfferingProviderTenantID(d.ManagedOfferingProviderTenantID), api.WithDefaultProfileName(d.DefaultProfile), api.WithRevocationNotices(d.RevocationNotices), api.WithRecordingNotices(d.RecordingNotices), api.WithWorkloadIdentities(s))
	defaults = append(defaults, api.WithTenantAdmission(func(ctx context.Context, allowUnassignedNames bool) error {
		return admitSecondTenant(ctx, d.Store, platformNames(d.TenantDNSNamespaces, d.RecordedNames), allowUnassignedNames)
	}))
	defaults = append(defaults, api.WithComplianceReportArchive(d.AuditArchiveDir), api.WithComplianceReportObjectStore(d.ArchiveObjectStore))
	defaults = append(defaults, api.WithFirstIssuanceRetry(s), eventProtectionAPIOption(d, orch), s.auditArchiveAPIOption(d, orch), secretScanHooksAPIOption(d), secretScanHookCloneCredentialsAPIOption(d), api.WithSecretRepoPrivateEgressCeiling(d.SecretRepoPrivateEgressCIDRs), api.WithTenantPrivateEgressCeiling(d.TenantPrivateEgressCIDRs))
	if d.allowTestLoopbackTenantEgress {
		defaults = append(defaults, api.WithTenantPrivateEgressLoopbackForTests())
	}
	if d.allowTestCTLogLoopbackHTTP {
		defaults = append(defaults, api.WithCTLogLoopbackHTTPForTests())
	}
	a := api.New(d.Store, idem, orch, append(defaults, d.APIOptions...)...)
	s.api = a
	s.tenantServices.api.Store(a)
	return a, auditSvc, nil
}

// appendTransitAPIOptions keeps Transit service construction and its tenant-safe
// runtime posture reader together as one reviewable startup stage.
func (s *Server) appendTransitAPIOptions(d Deps, options *[]api.Option) error {
	transitSvc, err := s.buildTransitService(d)
	if err != nil {
		return err
	}
	if transitSvc != nil {
		*options = append(*options, api.WithTransit(transitSvc))
	}
	kmipEnabled := d.Protocols.KMIP.Enabled
	kmipTenantID := d.Protocols.KMIP.TenantID
	// A197: with client registrations on, the listener serves every tenant
	// that enrolls a client.
	kmipRegistrations := d.Protocols.KMIP.Enabled && d.Protocols.KMIP.ClientRegistrations
	*options = append(*options, api.WithKMIPClientRegistrations(func() bool { return kmipRegistrations && s.kmip != nil }))
	*options = append(*options, api.WithTransitPosture(func(_ context.Context, tenantID string) api.TransitRuntimePosture {
		return s.transitRuntimePosture(kmipEnabled, kmipRegistrations, kmipTenantID, tenantID)
	}))
	return nil
}

// appendAuditAPIOptions keeps audit construction and its lazy TSA dependency in
// one named startup stage so configureAPI remains reviewable as features grow.
func (s *Server) appendAuditAPIOptions(d Deps, options *[]api.Option) *audit.Service {
	if d.Log == nil {
		return nil
	}
	auditSvc := audit.NewService(d.Log, d.AuditSigningKey, audit.WithCheckpoints(d.Store), audit.WithPrivacyErasures(d.Store))
	s.audit = auditSvc
	*options = append(*options, api.WithAudit(auditSvc), api.WithAssurance(s.assuranceAssembler(d.Store, auditSvc)))
	anchorInterval, anchorOff := auditAnchorCadence(d)
	if d.AuditComplianceFactory != nil {
		runtime := d.AuditComplianceFactory(editionseam.AuditComplianceDeps{
			Audit: auditSvc, Log: d.Log, Signer: d.AuditSigningKey, Checkpoints: d.Store,
			Timestamper: auditTimestamper{srv: s}, Retention: d.AuditRetention, ArchiveDir: d.AuditArchiveDir,
			ArchiveStore: d.ArchiveObjectStore, AnchorInterval: anchorInterval, Tenants: d.Store,
			AnchorOffReason: anchorOff, Registry: s.registry, Logger: s.logger,
		})
		s.retention = runtime.Retention
		s.anchoring, s.anchorOffReason, s.reportsFactory = runtime.Anchoring, &anchorOff, runtime.Reports
		*options = append(*options, api.WithAuditAnchor(runtime.Anchor))
	}
	var anchors api.AuditAnchorReader
	if d.Store != nil {
		anchors = d.Store
	}
	*options = append(*options, api.WithAuditAnchoring(s.auditAnchoringStatus, anchors))
	return auditSvc
}

// appendProtocolQualificationOptions keeps the protocol readiness sources in
// one named startup stage instead of growing configureAPI for every protocol.
func (s *Server) appendProtocolQualificationOptions(d Deps, options *[]api.Option) {
	s.appendCMPQualificationOption(d, options)
	s.appendSCEPIssuerOption(d, options)
	s.appendTSAQualificationOption(d, options)
	// A145: TSA certificate rotation and revocation resolve the served TSA at
	// call time, like auditTimestamper; protocols mount after the API.
	*options = append(*options, api.WithTSACertificates(s))
	s.appendSPIFFEQualificationOption(d, options)
}

// baseAPIOptions is the always-on half of the served API surface: the options
// that do not depend on a license, a flag, or a constructor that can fail.
// Named stage of configureAPI.
func (s *Server) baseAPIOptions(d Deps, ea enrollAuthority) []api.Option {
	return []api.Option{
		api.WithTenantServiceCheck(d.TenantServiceCheck),
		api.WithProviderWorkGate(d.ProviderWorkGate),
		api.WithPlatformNames(platformNames(d.TenantDNSNamespaces, d.RecordedNames), d.RecordedNames),
		// J2: the DR posture surface reports on this directory. An empty value
		// is meaningful — the API then serves "not configured" rather than
		// reporting a path nobody chose as a missing backup.
		api.WithBackupDirectory(d.BackupDirectory),
		api.WithBackupVerifier(d.BackupVerifier),
		// A246-L1: the upgrade preflight, read against this deployment's own
		// database with the running binary's migrations.
		api.WithUpgradePreflight(func(ctx context.Context) (any, error) {
			if s.store == nil {
				return nil, errors.New("server: no datastore to check")
			}
			plan, err := s.store.UpgradePlan(ctx)
			if err != nil {
				return nil, fmt.Errorf("read the upgrade plan: %w", err)
			}
			now := time.Now()
			return servedUpgradePreflight(plan, d.UpgradeRecoveryMode, d.BackupDirectory, d.BackupVerifier, now), nil
		}),
		// J2: the last drill's attestation, or nil when none has run. The API
		// distinguishes the two; a zero attestation would read as a perfect one.
		api.WithRestoreDrill(s.LastRestoreDrill),
		api.WithRestoreDrillSigningKey(d.AuditSigningKey),
		api.WithAgentEnrollment(ea), api.WithAgentEnrollmentConnection(d.AgentChannelPublicAddress, d.AgentChannelServerName),
		api.WithAgentEnrollmentRenewal(d.EnableAgentChannel && s.agentCASigner != nil && len(s.agentCACertDER) > 0),
		api.WithAgentHeartbeatInterval(d.AgentHeartbeatInterval),
		api.WithAgentClockSkewWarning(s.clockSkewWarning()),
		api.WithAgentClaimQuota(d.AgentMaxLiveClaimsPerAgent),
		api.WithAgentUpgradePublisherKey(s.agentUpgradePublisherKeyDER),
		api.WithAgentReleases(s.agentReleases),
		api.WithAgentEnroller(ea), api.WithAgentEnrollmentObserver(s.observeAgentEnrollment),
		api.WithAttestedIssuer(s),
		api.WithAttestationPrincipalResolver(s),
		api.WithCMDBRunNow(s),
		api.WithApplicationTickets(s.applicationTickets),
		api.WithCMDBCertificateExports(s.cmdbExports),
		api.WithSSHWorkflow(s),
		api.WithSSHUserCertificateRules(d.Protocols.SSHUserCertificateRules),
		api.WithSSHTrustFleet(sshTrustFleetSurface(d, s.orch)),
		s.slackAPIOption(),
		api.WithADCSDecisions(s),
		api.WithMDMCheckIns(s),
		api.WithKeyVaultDisable(s),
		api.WithOIDCIssuer(s),
		api.WithTokenIntrospector(s), // M4-L3
		api.WithWorkloadJWTKeys(s),
		api.WithPKISecretLeafRecovery(s),
		api.WithManagedCALeafRecovery(s),
		api.WithCertificateTakeBack(s),
		api.WithBroker(s),
		api.WithCertificateRevocationAuthority(s.certificateRevocationAuthority),
		api.WithHierarchyRevocationLinks(d.HierarchyRevocationBaseURL != ""),
		api.WithPlatformPublication(d.PublicationBaseURL != "" || len(d.LeafProfile.IssuingCertificateURL) > 0,
			d.PublicationBaseURL != "" || len(d.LeafProfile.CRLDistributionPoints)+len(d.LeafProfile.OCSPServers) > 0),
		api.WithEphemeralIssuer(s),
		api.WithPAM(s),
		s.pamRecordingSearchOption(d),
		api.WithAccessReviewResults(s),
		api.WithEventLog(d.Log),
		api.WithLicense(d.License),
		api.WithFIPSRequired(d.FIPSRequired),
		api.WithRegulatedGovernance(d.RegulatedGovernance),
		api.WithApprovalsRequired(twoPersonApprovals(d.RequiredApprovals, d.RegulatedGovernance)),
		api.WithFeatureObserver(s.featureMetrics.Hook()),
		api.WithCBOM(s.buildCBOMService(d)),
		api.WithNotificationChannels(notificationChannelNames(d.NotificationChannels)...),
		api.WithNotificationTestBindings(d.notificationTestBindings),
		api.WithNotificationEndpointValidator(s.tenantNotificationEgress.validate),
		api.WithNotificationOutbox(s.outbox),
		api.WithExpiryOwners(func() *notify.ExpiryOwners {
			if s.notifications == nil {
				return nil
			}
			return s.notifications.ExpiryOwners()
		}),
		api.WithContactResolver(func() *notify.ExpiryOwners {
			if s.notifications == nil {
				return notify.NewContactResolver(s.store, nil)
			}
			return s.notifications.ContactResolver(s.store)
		}),
		api.WithServiceNowBindings(d.ServiceNowBindings...),
		api.WithOutboundEnvCredentialBindings(s.outboundCredentials),
		api.WithACMEDNS01CAAResolver(validationDNSFor(d.Protocols.ACMEValidation).caa),
		api.WithACMEDNS01PrivateEgressCeiling(d.ACMEDNS01PrivateEgressCIDRs),
		api.WithACMEDNS01TXTResolver(validationDNSFor(d.Protocols.ACMEValidation).net),
		api.WithACMEDNS01CNAMEResolver(validationDNSFor(d.Protocols.ACMEValidation).net),
		api.WithACMEARIPosture(s.ACMEARIPosture),
		api.WithACMEARIRefresher(s.RefreshExternalARI),
		api.WithLifecycleAutomationPlan(s),
		api.WithPlatformIssuingCAID(IssuingCAID()),
		api.WithOperationsHealth(s),
		api.WithValidityReadiness(s),
		api.WithTenantKeyDomainLifecycle(d.TenantKeyDomains),
		api.WithTenantKeyDomainPolicy(s.tenantKeyDomainPolicy(d)),
		api.WithDeploymentKEK(s.deploymentKEKAPI(d)),
		api.WithTenantCrypto(d.TenantCrypto),
		api.WithOwnershipAttestationCadence(d.OwnershipAttestationCadence),
		api.WithPublicOrigin(d.PublicOrigin),
		api.WithOwnershipLapseStopsRenewal(d.OwnershipLapseStopsRenewal),
		api.WithAPITokenMaxLifetime(apiTokenMaxLifetime(d)),
	}
}

// apiTokenMaxLifetime resolves the served API token lifetime limit (F267).
func apiTokenMaxLifetime(d Deps) time.Duration {
	if d.APITokenMaxLifetime == nil {
		return config.DefaultAPITokenMaxLifetime
	}
	return *d.APITokenMaxLifetime
}

// appendOperationalReadModels attaches the read-only operator views (the B-1…B-6
// endpoints). Each is wired only when its provider exists, so an unwired
// subsystem answers "not served" rather than 404 — and none of them can mutate
// state. Named stage of configureAPI.
func (s *Server) appendOperationalReadModels(d Deps, defaults *[]api.Option) {
	if s.outbox != nil {
		*defaults = append(*defaults, api.WithOutboxCircuitStatus(s.outbox.CircuitStates))
	}
	// B-1: expose AN-7 pool pressure through the served API. The snapshot is
	// counters and subsystem names only — no tenant or credential data.
	if s.bulk != nil {
		*defaults = append(*defaults, api.WithBulkheadStats(s.bulk.Stats))
	}
	// B-4: signing operations joined to their transparency-log state.
	if d.Store != nil {
		*defaults = append(*defaults, api.WithCodeSigningIdentities(s.CodeSigningIdentities), api.WithCodeSigningCounts(s.CodeSigningCounts), api.WithCodeSigningRekorBundles(s.CodeSigningRekorBundle))
	}
	// B-2: the SSH fleet view over discovered standing keys.
	if d.Store != nil {
		*defaults = append(*defaults, api.WithSSHFleet(s.SSHFleetInventory), api.WithSSHHostTrust(s.SSHHostTrust))
	}
	// B-6: the connector catalog reports each connector's live sandbox grant
	// and replay contract from the registry, not from a description beside it.
	// API construction precedes configureIssuanceSurfaces, which stores the same
	// registry on s. Use the supplied dependency while assembling this view.
	if d.ConnectorRegistry != nil {
		*defaults = append(*defaults, api.WithConnectorRegistry(d.ConnectorRegistry))
	}
	{
		// A74/A75: the shipped grant census answers for families an enrolled
		// agent executes, whatever this process enabled.
		*defaults = append(*defaults, api.WithConnectorGrantCensus(NativeConnectorGrantNames))
	}
	// H5: the CA console needs the same reference leaf validity the horizon
	// scheduler uses, so the "renew/re-key by" date it shows and the alert an
	// operator receives are answering the same question.
	*defaults = append(*defaults, api.WithCALeafValidity(s.lifecycleLeafValidity))
	*defaults = append(*defaults, api.WithSubjectCSRInspector(func(der []byte) (crypto.CSRInfo, error) {
		info, _, err := inspectSubjectCSR(der, s.licensedCSRParser, s.licensedCSRInspector)
		return info, err
	}))
	// B4: the ACME external-account-binding operator surface. Read at request
	// time because protocol construction follows API construction, and because
	// the usage counters it exposes are live.
	*defaults = append(*defaults, api.WithACMEEAB(s.acmeEABPosture, s.setACMEEABDisabled, s.updateACMEEABPolicy, s.rotateACMEEABCredential))
	// F5: one effect-free, tenant-bound readiness/execute/recovery plan over the
	// late-bound ACME mount. This prevents the browser from inventing readiness
	// from a same-origin fetch that cannot see profile or EAB authority.
	*defaults = append(*defaults, api.WithACMEOperatorPlan(s.acmeOperatorPlan))
	*defaults = append(*defaults, api.WithACMEAdmin(s.acmeAccounts, s.acmeAccountOrders, s.deactivateACMEAccount))
	// F69: preview and execute read the same late-bound provider/outbox/resolver
	// runtime used by served ACME orders. Attaching the Server pointer here is
	// safe even though protocol construction follows API construction.
	*defaults = append(*defaults, api.WithACMEDNS01Qualification(s))
	// A1: job-ledger queue depth and claim health, read at request time because
	// the counters are only useful fresh.
	*defaults = append(*defaults, api.WithAgentJobPosture(s.agentJobPosture))
	*defaults = append(*defaults, api.WithAgentJobClaimability(s.agentJobClaimable))
	// D5/F27: target tests run at the deploy vantage. Host/network targets use an
	// explicitly enabled connector.test agent; cloud stores use the bounded
	// control-plane outbox worker. An unavailable agent path keeps the honest
	// local answer rather than queueing work nothing will claim.
	*defaults = append(*defaults, api.WithADCSPosture(s.adcsPostureView))
	*defaults = append(*defaults, api.WithADCSDrift(s.adcsDriftView))
	s.readDestination = s.connectorTestEnqueuer(AgentClaimableJobKinds(d.AgentClaimableJobKinds))
	*defaults = append(*defaults, api.WithConnectorTestEnqueuer(s.readDestination))
	// B-5: the console's system readout reuses the same probes as /readyz, so
	// the two can never disagree about whether the spine can serve trustworthy
	// projected state.
	*defaults = append(*defaults, api.WithTrustSourceTester(testTrustSourceProof))
	*defaults = append(*defaults, api.WithSystemReadout(func() api.SystemReadout {
		return s.systemReadout(context.Background())
	}))
	if d.Store != nil {
		*defaults = append(*defaults, api.WithIdempotencyResultProtection(
			idempotencyResultProtectionReadout(d.Store, d.IdempotencyResultFleetReady),
		))
	}
	if s.plugins != nil {
		*defaults = append(*defaults, api.WithACMEDNS01Providers(s.acmeDNS01PluginCatalog()...))
	}
}

func configureBreakglassAPIOptions(d Deps, defaults *[]api.Option) error {
	breakglassReconciler, err := buildBreakglassReconciler(d)
	if err != nil {
		return err
	}
	if breakglassReconciler != nil {
		*defaults = append(*defaults, api.WithBreakglass(breakglassReconciler))
	}
	breakglassIssuer, err := buildBreakglassIssuer(d, breakglassReconciler)
	if err != nil {
		return err
	}
	if breakglassIssuer != nil {
		*defaults = append(*defaults, api.WithBreakglassIssuer(breakglassIssuer))
	}
	if breakglassDependencyPresent(d.BreakglassCeremonies) {
		*defaults = append(*defaults, api.WithBreakglassCeremonies(d.BreakglassCeremonies))
	}
	if breakglassDependencyPresent(d.BreakglassRotation) {
		*defaults = append(*defaults, api.WithBreakglassRotation(d.BreakglassRotation))
	}
	return nil
}

func notificationChannelNames(channels []notify.Notifier) []string {
	names := make([]string, 0, len(channels))
	for _, ch := range channels {
		if ch == nil || ch.Name() == "" {
			continue
		}
		names = append(names, ch.Name())
	}
	return names
}

func (s *Server) buildTransitService(d Deps) (*transitpkg.Service, error) {
	if d.Log == nil {
		return nil, nil
	}
	s.transit = transitpkg.NewService(audit.NewAuditor(d.Log))
	// A125: with the database and tenant key protection in place, each
	// tenant's keyring is a sealed row every replica shares, so a key created
	// or rotated on one replica works on all of them and survives restarts. A
	// keyring a previous version checkpointed to keyring_dir is imported once
	// for tenants that have no row; the file is left as the operator's copy.
	if d.Store != nil && (d.TenantCrypto != nil || d.KEK != nil) {
		sealer := transitTenantSealer{access: d.TenantCrypto, legacy: d.KEK}
		if err := s.transit.SetSharedPersistence(d.Store, sealer); err != nil {
			return nil, fmt.Errorf("server: shared transit keyring: %w", err)
		}
		// A126: each create and rotate is a lifecycle fact in the event log,
		// recorded after its material is saved and projected for the
		// versions listing.
		s.transit.SetFactRecorder(transitFactRecorder{log: d.Log, store: d.Store, projector: projections.New(d.Store, projections.WithCanonicalEventSource(d.Log))})
		if file := transitpkg.NewStore(d.TransitKeyringDir, d.KEK); file != nil {
			importCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
			imported, err := transitpkg.ImportFileKeyring(importCtx, file, d.Store, sealer)
			cancel()
			if err != nil {
				// The same rule as a file that cannot be opened: refusing to
				// start keeps the operator's sealed copy and every ciphertext
				// recoverable.
				return nil, fmt.Errorf("server: import the sealed transit keyring file: %w", err)
			}
			if len(imported) > 0 && d.Logger != nil {
				d.Logger.Info("imported the transit keyring file into the shared keyring", "tenants", len(imported))
			}
		}
		s.transitStateMu.Lock()
		s.transitShared = true
		s.transitStateMu.Unlock()
		return s.transit, nil
	}
	// Durability for the transit keyring. Without it every key vanished on
	// restart and anything encrypted with it became permanently undecryptable —
	// a data-loss bug wearing the costume of a cache.
	//
	// Persistence needs the deployment KEK: key material is sealed at rest or it
	// is not written at all. NewStore returns nil when either the directory or
	// the wrapper is missing, so an unconfigured deployment keeps the old
	// in-memory behavior rather than silently writing keys in the clear.
	s.transitStore = transitpkg.NewStore(d.TransitKeyringDir, d.KEK)
	if s.transitStore != nil {
		found, err := s.transitStore.HasState()
		if err != nil {
			return nil, fmt.Errorf("server: inspect sealed transit keyring: %w", err)
		}
		if err := s.transitStore.Load(s.transit); err != nil {
			// A keyring that EXISTS but cannot be opened must not be replaced by an
			// empty one and started anyway: the service would come up healthy,
			// mint fresh keys, and every existing ciphertext would silently become
			// undecryptable. Refusing to start is the recoverable failure — the
			// operator still has the sealed file and can fix the KEK.
			return nil, fmt.Errorf("server: open sealed transit keyring: %w", err)
		}
		s.transitStateMu.Lock()
		s.transitStateFound = found
		s.transitStateMu.Unlock()
	}
	if s.transitStore != nil {
		// Checkpoint after every create/rotate rather than relying on a periodic
		// flush: a key that works until the next restart and then silently does
		// not is exactly the failure this persistence exists to prevent.
		s.transit.SetPersist(func() error {
			if err := s.transitStore.Save(s.transit); err != nil {
				return err
			}
			s.transitStateMu.Lock()
			s.transitStateFound = true
			s.transitStateMu.Unlock()
			return nil
		})
	}
	return s.transit, nil
}

func (s *Server) transitRuntimePosture(kmipEnabled, kmipRegistrations bool, kmipTenantID, tenantID string) api.TransitRuntimePosture {
	s.transitStateMu.RLock()
	stateFound, shared := s.transitStateFound, s.transitShared
	s.transitStateMu.RUnlock()
	s.kmipStateMu.RLock()
	listening := s.kmipListening
	s.kmipStateMu.RUnlock()
	tenantBound := kmipEnabled && (kmipRegistrations || (strings.TrimSpace(kmipTenantID) != "" && kmipTenantID == tenantID))
	address := ""
	if tenantBound && s.kmip != nil {
		address = s.kmip.Addr()
	}
	return api.TransitRuntimePosture{
		Served: s.transit != nil, PersistenceConfigured: s.transitStore != nil || shared,
		SealedStateFound: stateFound, Shared: shared, KMIPConfigured: tenantBound,
		KMIPServed: tenantBound && s.kmip != nil, KMIPListening: tenantBound && listening,
		KMIPTenantBound: tenantBound, KMIPAddress: address, KMIPClientRegistrations: kmipRegistrations,
	}
}

// SaveTransitKeyring seals the current keyring. Callers invoke it after a key is
// created or rotated, so a restart between the mutation and the next checkpoint
// cannot lose the key that was just minted.
func (s *Server) SaveTransitKeyring() error {
	if s == nil || s.transitStore == nil {
		return nil
	}
	return s.transitStore.Save(s.transit)
}

func (s *Server) configurePolicyGate(d Deps, orch *orchestrator.Orchestrator, defaults *[]api.Option) error {
	s.bulk = d.Bulkhead
	if s.bulk == nil {
		s.bulk = bulkhead.Default()
	}
	// AN-7 for the signer round-trip itself: route every signer RPC through the
	// operator's bulkheads.signing pool. Without this hook the pool started,
	// --print-config and the support bundle echoed its limits back, and NOTHING
	// ever submitted work to it (AUD-6) — the operator's cap on concurrent
	// pressure against the isolated signer bound nothing. The submitted task is
	// waited on synchronously: Submit either queues it (bounded) or rejects fast
	// with the structured bulkhead error the caller can act on.
	if pool := s.bulk.Pool(bulkhead.SubsystemSigning); pool != nil {
		admit := func(call func() error) error {
			done := make(chan error, 1)
			if err := pool.Submit(func() { done <- call() }); err != nil {
				return err
			}
			return <-done
		}
		if setter, ok := d.Signer.(interface {
			SetAdmission(func(func() error) error)
		}); ok {
			setter.SetAdmission(admit)
		} else if d.Signer != nil && d.Signer.Client() != nil {
			d.Signer.Client().SetAdmission(admit)
		}
	}
	s.mBulkheads = observ.NewBulkheadMetrics(s.registry)
	gate, approvals, err := buildMutationGate(d, s.bulk, s.outbox, orch)
	if engine, ok := gate.Policy.(*policy.LiveEngine); ok && d.Store != nil {
		engine.SetInputCompleter(policyInputCompleter(d.Store, orch, d.DefaultProfile))
	}
	if err != nil {
		return err
	}
	*defaults = append(*defaults, api.WithMutationGate(gate))
	s.protocolGate = gate
	s.codeSignGate = codeSigningGateFromMutationGate(gate)
	if posture, ok := gate.Policy.(api.PosturePolicyEvaluator); ok && gate.Policy != nil {
		// A47: the scheduler remediates posture findings with the same tenant
		// module the rogue listing evaluates.
		s.postureEvaluator = posture
	}
	if gate.ABAC != nil {
		*defaults = append(*defaults, api.WithABACDenyOverlay(gate.ABAC, gate.ABACEnvironment, gate.ABACNow))
	}
	if approvals != nil {
		*defaults = append(*defaults, api.WithApprovals(approvals))
	}
	return nil
}

func (s *Server) observeAgentEnrollment(result string) {
	if s.mAgentEnrollments == nil {
		return
	}
	switch result {
	case "success", "failed":
	default:
		result = "failed"
	}
	s.mAgentEnrollments.WithLabelValues(result).Inc()
}

func (s *Server) configureIssuanceSurfaces(ctx context.Context, d Deps, orch *orchestrator.Orchestrator, idem *orchestrator.Idempotency) error {
	if err := s.provisionIssuingCA(ctx, d); err != nil {
		return err
	}
	s.connectorRegistry = d.ConnectorRegistry
	ensureCRL, publishCRL, err := s.configureRevocationSurface(ctx, d)
	if err != nil {
		return err
	}
	if d.PublicationBaseURL != "" {
		if s.revoc == nil {
			return errors.New("ca.publication_base_url requires a built-in signing and revocation service")
		}
		if err := s.configurePlatformPublication(ctx, d.PublicationBaseURL); err != nil {
			return err
		}
	}
	if d.Store != nil && d.Log != nil && s.outbox != nil {
		s.acmeDNS01 = newServedACMEDNS01Automation(d.Store, d.Log, s.outbox, d.KEK, s.plugins, d.TenantCrypto)
		dns := validationDNSFor(d.Protocols.ACMEValidation)
		s.acmeDNS01.cnameResolver, s.acmeDNS01.caaResolver = dns.net, dns.caa
		s.acmeDNS01.txtResolvers = []acme.Resolver{dns.net}
		s.acmeDNS01.zones = &acme.AuthoritativeDNS{Resolver: strings.TrimSpace(d.Protocols.ACMEValidation.Resolver)}
		s.acmeDNS01.resolverNamed = s.acmeDNS01.zones.Resolver != ""
		s.acmeDNS01.privateEgressCeiling = append([]string(nil), d.ACMEDNS01PrivateEgressCIDRs...)
		if d.Protocols.ACMEEmail.From != "" {
			s.acmeEmail = &servedACMEEmailMailer{store: d.Store, outbox: s.outbox, wake: s.wakeOutbox, cfg: d.Protocols.ACMEEmail,
				tenantID: d.Protocols.ACME.TenantID, resolver: integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}}
			s.acmeEmailIntake = newACMEEmailIntake(d.Protocols.ACMEEmail)
			if s.acmeEmailIntake != nil && s.registry != nil {
				counter := s.registry.CounterVec("trstctl_acme_email_refusals_not_retained_total",
					"ACME email replies refused without a retained per-reply event by fixed outcome.", []string{"outcome"})
				for _, outcome := range []string{acme.EmailReplyRefusedMalformed, acme.EmailReplyRefusedSPF,
					acme.EmailReplyRefusedDKIM, acme.EmailReplyRefusedError,
					acme.EmailReplyRefusedUnmatched, acme.EmailReplyRefusedWrongResponse} {
					counter.WithLabelValues(outcome)
				}
				s.acmeEmailIntake.unretainedRefusals = counter
			}
		}
		// Close the late-binding seam: from here an ACME authority configured
		// with upstream_dns01 can actually publish challenge records (B7).
		d.UpstreamDV.set(s.acmeDNS01, d.Log)
	}
	if err := s.configureOutboxHandler(d, orch, idem, ensureCRL, publishCRL); err != nil {
		return err
	}
	// Enrollment and the control-plane TLS identity are independent of
	// the optional agent channel and its separate signing authority.
	s.estMTLSAddr = strings.TrimSpace(d.ESTMTLSAddr)
	s.serverTLS = d.ServerTLS
	s.signerPeer = d.SignerPeer
	if err := s.configureProtocolSurfaces(ctx, d); err != nil {
		return err
	}
	if err := s.configureAttestedIssuanceSurface(d, idem); err != nil {
		return err
	}
	if err := s.configureAgentBrokerSurface(d); err != nil {
		return err
	}
	if err := s.configureEphemeralIssuanceSurface(d, idem); err != nil {
		return err
	}
	if err := s.configurePAMSurface(d); err != nil {
		return err
	}
	return s.configureAgentChannelSurface(d, idem)
}

func (s *Server) provisionIssuingCA(ctx context.Context, d Deps) error {
	if d.Signer == nil || d.Signer.Client() == nil {
		return nil
	}
	return d.Store.WithCAProvisionLock(ctx, func(ctx context.Context) error {
		if err := s.provisionCA(ctx, d.Signer.Client(), d.CACommonName, d.CACertFile, d.CAPublicCertFile); err != nil {
			return fmt.Errorf("server: provision CA in signer: %w", err)
		}
		return nil
	})
}

func (s *Server) configureRevocationSurface(ctx context.Context, d Deps) (func(context.Context, string) error, func(context.Context, string) error, error) {
	if s.caSigner != nil && len(s.caCertDER) > 0 {
		ocspSigner := s.ocspSigner
		if ocspSigner == nil && d.Signer != nil && d.Signer.Client() != nil {
			var err error
			ocspSigner, err = s.provisionOCSPResponderSigner(ctx, d.Signer.Client(), IssuingCAID())
			if err != nil {
				return nil, nil, fmt.Errorf("server: provision OCSP responder signer: %w", err)
			}
			s.ocspSigner = ocspSigner
		}
		s.revoc = newRevocationService(d.Store, d.Log, s.proj, IssuingCAID(), s.caSigner, s.caCertDER, ocspSigner)
		if s.revoc != nil {
			s.revoc.ocspMetrics = observ.NewOCSPMetrics(s.registry)
			s.revoc.fullCRLURLs = func(tenantID string) []string {
				return platformFullCRLScopes(s.leafProfile, tenantID)
			}
			root := crypto.IsSelfSignedCA(s.caCertDER)
			s.revoc.wholeFullList = func() bool { return root && s.builtInCAIsOneOrganizations() }
		}
	}
	if s.revoc == nil {
		return nil, nil, nil
	}
	ensureCRL := func(ctx context.Context, tenantID string) error { return s.revoc.ensureCRL(ctx, tenantID) }
	publishCRL := func(ctx context.Context, tenantID string) error {
		// These trusted writers commit certificate.revoked and its CA ledger
		// before publication. Rebuilding unrelated projections here can consume
		// every outbox attempt while the public CRL still omits that revocation.
		if err := s.revoc.publishDueCRL(ctx, tenantID); err != nil {
			return err
		}
		// A publication queued by a certificate's recording is also the first
		// chance to provision the responder that the certificate names.
		return s.revoc.ensureOCSPResponder(ctx, tenantID)
	}
	return ensureCRL, publishCRL, nil
}

func (s *Server) configureOutboxHandler(d Deps, orch *orchestrator.Orchestrator, idem *orchestrator.Idempotency, ensureCRL, publishCRL func(context.Context, string) error) error {
	if err := s.configureEventKeyDelivery(d, orch); err != nil {
		return err
	}
	if len(d.NotificationChannels) > 0 || d.Store != nil {
		s.channelInSettings = len(d.NotificationChannels) > 0
		s.notifications = notify.NewDispatcher(d.NotificationChannels...)
		s.notifications.SetPublicOrigin(d.PublicOrigin)
		s.notifications.SetChannelTestBindings(d.notificationTestBindings)
		if d.Store != nil {
			s.notifications.SetPolicyResolver(notify.NewStorePolicyResolver(d.Store))
			s.notifications.SetOwnerDirectory(d.Store)
			s.notifications.SetNames(d.Store, s.api.ReaderSight)
			if d.CertificateOwnerNotices {
				s.notifications.EnableExpiryOwnersWithRoles(d.Store, d.OwnershipAttestationCadence, d.CertificateResponseWindow, s.api.ExpiryRoleRegistry())
			}
			tenantChannels := notify.NewStoreChannelResolver(d.Store)
			tenantChannelSeal := integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}
			tenantChannels.SetCredentialResolver(tenantChannelSeal)
			tenantChannels.SetEndpointOpener(tenantChannelSeal)
			tenantChannels.SetChannelFactory(s.tenantNotificationEgress.factory(d.EgressGuard, orch))
			s.notificationTenantChannels = tenantChannels
			s.notifications.SetChannelResolver(tenantChannels)
			s.notifications.SetThresholdDedupLedger(notify.NewStoreThresholdDedupLedger(d.Store, d.Log))
			s.notifications.SetDeliveryReceiptLedger(notify.NewStoreDeliveryReceiptLedger(d.Store, d.Log))
		}
	}
	var licensed LicensedOutboxHandler
	if d.LicensedOutboxFactory != nil {
		var err error
		// C0052: chain-bound agent issuance is judged by the served lifecycle
		// policy when the policy gate is on; nil keeps the built-in base engine.
		// The gate is assembled later in Build, so the workers reach it
		// through the server at evaluation time.
		var licensedPolicy editionseam.LicensedPolicyEngine
		if d.EnablePolicyGate {
			licensedPolicy = servedLifecyclePolicy{s}
		}
		licensed, err = d.LicensedOutboxFactory(LicensedOutboxDeps{
			PolicyEngine: licensedPolicy,
			Store:        d.Store, Log: d.Log, Idempotency: idem, DefaultProfile: d.DefaultProfile,
			Orchestrator:          orch,
			OutboundHTTPClient:    outboundEndpointClient(d.EgressGuard),
			AgentEnrollment:       licensedAgentEnrollment(s.agentEnroll),
			AgentServer:           d.AgentChannelPublicAddress,
			AgentServerName:       d.AgentChannelServerName,
			IssueProtocolLeaf:     s.protocolLeafIssuer(d, orch, idem, ensureCRL, publishCRL),
			TLSPostureDeployer:    d.ConnectorRegistry,
			OutboxIntegrityKey:    d.KEK,
			TenantCrypto:          d.TenantCrypto,
			FeatureObserver:       s.featureObserver(),
			SignerKeyStoreDir:     d.SignerKeyStoreDir,
			AGIDEvidenceCustody:   s.agidEvidenceCustody(),
			AGIDReachabilityKeys:  newAutoTrustReachabilityKeys(s.agidReachabilityKeys(), d.AutoSignerTrust, d.SignerKeyStoreDir, d.Logger),
			Minter:                s.successionMinter(),
			IssuanceGate:          s.issuanceGate(),
			KEMCustody:            s.kemCustody(),
			ManagedKeyCustody:     s.managedKeyCustody(),
			GatedDestruction:      s.gatedDestruction(),
			DestructionAuthorizer: s.signAuthz,
			Transit:               s.transit,
		})
		if err != nil {
			return err
		}
	}
	s.awsHoneyAccounts = d.TenantAWSHoneyAccounts
	secretIntegrations := &secretIntegrationOutboxDispatcher{
		dynamicProviders:         d.TenantDynamicSecretProviders,
		attachProviders:          s.attachSSHCertificateProviders,
		awsHoneyAccounts:         d.TenantAWSHoneyAccounts,
		recordAWSHoney:           orch.CreateAWSHoneyToken,
		fallbackDynamicProviders: d.DynamicSecretProviders,
		syncTargets:              d.TenantSecretSyncTargets,
		fallbackSyncTargets:      d.SecretSyncTargets,
		kek:                      d.KEK,
		tenantCrypto:             d.TenantCrypto,
		store:                    d.Store,
		log:                      d.Log,
		idem:                     idem,
	}
	if s.api != nil {
		secretIntegrations.scheduleLeaseExpiry = s.api.ScheduleDynamicLeaseExpiry
		secretIntegrations.staticRotation = s.api.AdvanceStaticSecretRotation
		secretIntegrations.staticRotationFailure = s.api.FailStaticSecretRotation
		secretIntegrations.observeMovedSecretDelivery = s.api.ObserveMovedSecretDelivery
	}
	secretIntegrations.wakePAMRevocations = func() {
		if s.pam != nil {
			s.pam.wakeRevocations()
		}
	}
	secretIntegrations.discoveryScan = func(ctx context.Context, m orchestrator.Message) error {
		if s.pam == nil {
			return api.ErrPAMUnavailable
		}
		return s.pam.deliverAccountDiscovery(ctx, m)
	}
	secretIntegrations.discoveryScanFailure = func(ctx context.Context, m orchestrator.Message) error {
		if s.pam == nil {
			return api.ErrPAMUnavailable
		}
		return s.pam.failAccountDiscovery(ctx, m)
	}
	secretIntegrations.recordingUpload = func(ctx context.Context, m orchestrator.Message) error {
		if s.pam == nil {
			return api.ErrPAMUnavailable
		}
		return s.pam.deliverRecordingUpload(ctx, m)
	}
	secretIntegrations.recordingUploadFailure = func(ctx context.Context, m orchestrator.Message) error {
		if s.pam == nil {
			return api.ErrPAMUnavailable
		}
		return s.pam.failRecordingUpload(ctx, m)
	}
	s.secretIntegrations = secretIntegrations
	var tenantKeyDomains *tenantKeyDomainSealOutboxDispatcher
	if d.TenantKeyDomains != nil {
		tenantKeyDomains = &tenantKeyDomainSealOutboxDispatcher{
			idem: idem, lifecycle: d.TenantKeyDomains,
		}
	}
	connectorPlugins := connectorPluginDeployerFromManager(s.plugins)
	var authorityIssue authorityIssueFunc
	if s.caHierarchy != nil {
		authorityIssue = s.caHierarchy.issueLeafForExactAuthorityWithValidity
	}
	if d.Store != nil {
		credentials := integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}
		s.observerEvents = newObserverEventDelivery(d.Store, credentials.ResolveConfiguredTenantCredential)
		s.attachScheduledReports(d, orch)
		s.archiveHolds = &archiveLegalHoldDelivery{orch: orch, objects: d.ArchiveObjectStore}
	}
	switch {
	case s.obHandler != nil:
	case s.caSigner != nil:
		s.obHandler = &issuanceDispatcher{logger: s.logger, cloudStorePropagationWindow: d.MigrationCloudStorePropagationWindow, decoyValues: s.api.DecoySecretValues, movedSecretValues: s.api.MovedSecretValues, pamSignIns: s.collectPAMSignIns, applicationTickets: s.applicationTickets, cmdbExports: s.cmdbExports, observerEvents: s.observerEvents, reportExpiry: &reportExpiryDelivery{s.reports}, archiveHolds: s.archiveHolds, parseSubjectCSR: s.licensedCSRParser, inspectHybridSubjectCSR: s.licensedCSRInspector, issue: s.issueLeafWithValidity, authorityIssue: authorityIssue, chainPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.caCertDER}), orch: orch, idem: idem, outbox: s.outbox, store: d.Store, caKeyRetirementState: d.CAKeyRetirementState, revocationProbeNow: s.queueRevocationProbeNow, audit: s.audit, admission: d.IssuanceAdmission, log: d.Log, defaultProfile: d.DefaultProfile, leafProfile: s.leafProfile, ensureCRL: ensureCRL, publishCRL: publishCRL, publishAuthorityCRL: s.publishManagedAuthorityCRL, plugins: connectorPlugins, connectorRegistry: s.connectorRegistry, connectorRightSize: d.ConnectorRightSize, rightSizeBindings: rightSizeBindingMap(d.ConnectorRightSizeBindings), connectorPayloadKey: d.KEK, tenantCrypto: d.TenantCrypto, externalCAs: s.externalCAs, notifications: s.notifications, ticketChannels: s.notificationTenantChannels, slackApprovals: s.slackApprovalPoster(), transparency: d.CodeSigning.TransparencyHandler, codeSign: s.codeSign, secretRepoScanner: secretScannerFromDeps(d), repoCredentials: integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}.resolve, repoHookClones: repositoryHookClones(d.SecretScanWebhooks), repoPrivateEgressCeiling: append([]string(nil), d.SecretRepoPrivateEgressCIDRs...), dns01: s.acmeDNS01, acmeEmail: s.acmeEmail, licensed: licensed, cloudReplacementPrepare: s.api.PrepareCloudReplacement, attackPathEndpoints: s.api.AttackPathEndpoints, secretIntegrations: secretIntegrations, tenantKeyDomains: tenantKeyDomains, scimWriteback: s.scimWriteback, ldapWriteback: s.ldapWriteback, validity: d.SecretValidity, egress: d.EgressGuard, outboundCredentials: s.outboundCredentials, serviceNowBindings: s.serviceNowBindings, alertObservers: d.AlertObservers}
	default:
		s.obHandler = &issuanceDispatcher{logger: s.logger, cloudStorePropagationWindow: d.MigrationCloudStorePropagationWindow, decoyValues: s.api.DecoySecretValues, movedSecretValues: s.api.MovedSecretValues, pamSignIns: s.collectPAMSignIns, applicationTickets: s.applicationTickets, cmdbExports: s.cmdbExports, observerEvents: s.observerEvents, reportExpiry: &reportExpiryDelivery{s.reports}, archiveHolds: s.archiveHolds, parseSubjectCSR: s.licensedCSRParser, inspectHybridSubjectCSR: s.licensedCSRInspector, authorityIssue: authorityIssue, orch: orch, idem: idem, outbox: s.outbox, store: d.Store, caKeyRetirementState: d.CAKeyRetirementState, revocationProbeNow: s.queueRevocationProbeNow, audit: s.audit, admission: d.IssuanceAdmission, log: d.Log, publishAuthorityCRL: s.publishManagedAuthorityCRL, plugins: connectorPlugins, connectorRegistry: s.connectorRegistry, connectorRightSize: d.ConnectorRightSize, rightSizeBindings: rightSizeBindingMap(d.ConnectorRightSizeBindings), connectorPayloadKey: d.KEK, tenantCrypto: d.TenantCrypto, externalCAs: s.externalCAs, notifications: s.notifications, ticketChannels: s.notificationTenantChannels, slackApprovals: s.slackApprovalPoster(), transparency: d.CodeSigning.TransparencyHandler, codeSign: s.codeSign, secretRepoScanner: secretScannerFromDeps(d), repoCredentials: integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}.resolve, repoHookClones: repositoryHookClones(d.SecretScanWebhooks), repoPrivateEgressCeiling: append([]string(nil), d.SecretRepoPrivateEgressCIDRs...), dns01: s.acmeDNS01, acmeEmail: s.acmeEmail, licensed: licensed, cloudReplacementPrepare: s.api.PrepareCloudReplacement, attackPathEndpoints: s.api.AttackPathEndpoints, secretIntegrations: secretIntegrations, tenantKeyDomains: tenantKeyDomains, scimWriteback: s.scimWriteback, ldapWriteback: s.ldapWriteback, validity: d.SecretValidity, egress: d.EgressGuard, outboundCredentials: s.outboundCredentials, serviceNowBindings: s.serviceNowBindings, alertObservers: d.AlertObservers}
	}
	if dispatcher, ok := s.obHandler.(*issuanceDispatcher); ok {
		dispatcher.driftRoots = append([]string(nil), d.DriftRoots...)
		dispatcher.tenantPrivateEgressCeiling = append([]string(nil), d.TenantPrivateEgressCIDRs...)
		dispatcher.allowTestCTLogLoopbackHTTP = d.allowTestCTLogLoopbackHTTP
	}
	return nil
}

func (s *Server) featureObserver() func(feature, action, outcome string, seconds float64) {
	if s.featureMetrics == nil {
		return nil
	}
	return s.featureMetrics.Hook()
}

// successionMinter returns the out-of-process signer as a PCAS succession minter for
// the licensed-outbox seam (INT-04), or nil when no signer is configured — in which
// case a PCAS handler mints nothing and fails closed. The control plane never obtains
// key material: minting crosses the signer transport (claims 1/12/49).
func (s *Server) successionMinter() SuccessionMinter {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) agidRootAnchors() editionseam.AgentRootAnchorProvisioner {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) agidAttestors() editionseam.AgentAttestorProvisioner {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) agidIssuingCA() editionseam.AgentIssuingCAReader {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) agidReachabilityKeys() editionseam.AgentReachabilityKeyProvisioner {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) agidEvidenceCustody() *signing.Client {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) managedKeyCustody() ManagedKeyCustody {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) gatedDestruction() GatedDestruction {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

// issuanceGate returns the out-of-process signer as an AGID chain-bound issuance gate for
// the outbox seam (AGID-INT-WIRE), or nil when no signer is configured — in which
// case the AGID chain-bound path fails closed (brokerstore.ErrNoSignerGate) and mints
// nothing. The control plane never obtains key material: the gated issuance crosses the
// signer transport (the signer verifies the chain and mints inside the boundary; only
// public material returns).
func (s *Server) issuanceGate() IssuanceGate {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) kemCustody() KEMCustody {
	if s.signer == nil {
		return nil
	}
	return s.signer.Client()
}

func (s *Server) protocolLeafIssuer(d Deps, orch *orchestrator.Orchestrator, idem *orchestrator.Idempotency, ensureCRL, publishCRL func(context.Context, string) error) ProtocolLeafIssuer {
	return func(ctx context.Context, tenantID, protocol, idempotencyKey string, csrDER []byte, origin custody.KeyOrigin) ([]byte, error) {
		issuer := &protocolIssuer{
			issue: s.IssueLeafWithProfile, issueLicensed: s.IssueLicensedLeafWithProfile,
			inspectLicensedCSR: s.licensedCSRInspector, parseLicensedCSR: s.licensedCSRParser,
			orch: orch, idem: idem, store: d.Store, log: d.Log, caID: IssuingCAID(),
			defaultProfile: d.DefaultProfile, leafProfile: s.leafProfile,
			ensureCRL: ensureCRL, publishCRL: publishCRL,
			tenantCrypto: d.TenantCrypto, upstream: s.protocolUpstream,
			hierarchy: s.caHierarchy, managedStatus: s.managedCARevocationService,
		}
		return issuer.issueProtocolLeafWithOrigin(ctx, tenantID, protocol, idempotencyKey, csrDER, 0, origin)
	}
}

func (s *Server) configureProtocolSurfaces(ctx context.Context, d Deps) error {
	if s.caSigner == nil || len(s.caCertDER) == 0 {
		return nil
	}
	if err := errors.Join(d.Protocols.ValidateTenantBindings(d.ProtocolTenant)...); err != nil {
		return fmt.Errorf("server: served protocol tenant binding: %w", err)
	}
	if err := ensureEvalTenantRegistration(ctx, d); err != nil {
		return err
	}
	protocols, err := s.buildServedProtocols(ctx, d.Protocols, d.ProtocolTenant, d.KEK, d.ACMEValidators)
	if err != nil {
		return fmt.Errorf("server: build served protocols: %w", err)
	}
	s.protocols = protocols
	profile, err := newEvalProtocolProfileControl(ctx, d.Protocols, protocols, d.Log)
	if err != nil {
		return err
	}
	s.protocolProfile = profile
	return nil
}

func (s *Server) configurePluginSurface(ctx context.Context, d Deps) error {
	pluginConfig := d.Plugins
	if strings.TrimSpace(pluginConfig.CADir) != "" && d.Signer != nil && d.Signer.Client() != nil {
		pluginConfig.CAIssuer = s
	}
	plugins, err := NewPluginManager(ctx, pluginConfig, d.Log)
	if err != nil {
		return fmt.Errorf("server: load plugins: %w", err)
	}
	s.plugins = plugins
	return nil
}

func (s *Server) configureAttestedIssuanceSurface(d Deps, idem *orchestrator.Idempotency) error {
	svc, err := newAttestedIssuerService(attestedIssuerDeps{
		Config: d.AttestedIssuance, Store: d.Store, Log: d.Log, Orch: s.orch,
		CASigner: s.caSigner, CACertDER: s.caCertDER, CAID: IssuingCAID(), LeafProfile: s.leafProfile,
		Idempotency: idem,
		Audit:       attestedIssuanceAuditor(d.Log),
	})
	if err != nil {
		return err
	}
	s.attestedIssuance = svc
	return nil
}

func (s *Server) configureAgentBrokerSurface(d Deps) error {
	svc, err := newAgentBrokerService(agentBrokerDeps{
		Config: d.AgentBroker, Store: d.Store, Log: d.Log, Orch: s.orch, RegulatedGovernance: d.RegulatedGovernance,
		CASigner: s.caSigner, CACertDER: s.caCertDER, CAID: IssuingCAID(), LeafProfile: s.leafProfile,
		Audit: brokerAuditor(d.Log),
		// Feature-neutral: forward the chain-bound issuance precondition the attach
		// seam may have set. Nil leaves the broker's
		// chain-bound seam inert and the free single-hop badge unaffected (INV-A10).
		IssuancePrecondition: d.BrokerIssuancePrecondition,
		TaskEnvelopeGate:     d.BrokerTaskEnvelopeGate,
	})
	if err != nil {
		return err
	}
	s.agentBroker = svc
	return nil
}

func (s *Server) configureEphemeralIssuanceSurface(d Deps, idem *orchestrator.Idempotency) error {
	svc, err := newEphemeralIssuerService(ephemeralIssuerDeps{
		Config: d.EphemeralIssuance, Store: d.Store, Log: d.Log, Orch: s.orch,
		Idem: idem, Outbox: s.outbox,
		CASigner: s.caSigner, CACertDER: s.caCertDER, CAID: IssuingCAID(), LeafProfile: s.leafProfile,
		Audit: attestedIssuanceAuditor(d.Log), RegulatedGovernance: d.RegulatedGovernance,
	})
	if err != nil {
		return err
	}
	s.ephemeralIssuer = svc
	return nil
}

func (s *Server) configurePAMSurface(d Deps) error {
	var sshCA *sshca.CA
	var sshSurface *sshProtocol
	if s.protocols != nil && s.protocols.ssh != nil {
		sshSurface = s.protocols.ssh
		sshCA = sshSurface.CA()
	}
	svc, err := newPAMService(pamDeps{
		ApproverNoticesByName:               notify.AddressesRecipients(d.NotificationChannels),
		RegulatedGovernance:                 d.RegulatedGovernance,
		DesktopJobEnabled:                   AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionDesktop],
		ADDesktopJobEnabled:                 AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionADDesktop],
		NetDeviceJobEnabled:                 AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionNetDevice],
		WebJobEnabled:                       AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionWeb],
		WindowsDependentInventoryEnabled:    AgentClaimableJobKinds(d.AgentClaimableJobKinds)[servicedependents.InventoryDestination],
		WindowsLocalAccountInventoryEnabled: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[hostaccounts.InventoryDestination],
		Config:                              d.PAM, Store: d.Store, Log: d.Log, Orch: s.orch, SSHCA: sshCA, SSHProtocol: sshSurface,
		SSHWorkflowAvailable: s.SSHWorkflowAvailable,

		CommandRuleJobKinds: map[string]bool{accessgateway.KindSessionClickHouseRules: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionClickHouseRules] && s.bulk.Pool(bulkhead.SubsystemGatewayCommands) != nil, accessgateway.KindSessionMongoRules: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionMongoRules] && s.bulk.Pool(bulkhead.SubsystemGatewayCommands) != nil, accessgateway.KindSessionRedisRules: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionRedisRules] && s.bulk.Pool(bulkhead.SubsystemGatewayCommands) != nil, accessgateway.KindSessionMySQLRules: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionMySQLRules] && s.bulk.Pool(bulkhead.SubsystemGatewayCommands) != nil, accessgateway.KindSessionRules: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionRules] && s.bulk.Pool(bulkhead.SubsystemGatewayCommands) != nil, accessgateway.KindSessionSSHRules: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionSSHRules] && s.bulk.Pool(bulkhead.SubsystemGatewayCommands) != nil, accessgateway.KindSessionNetDeviceRules: AgentClaimableJobKinds(d.AgentClaimableJobKinds)[accessgateway.KindSessionNetDeviceRules] && s.bulk.Pool(bulkhead.SubsystemGatewayCommands) != nil},
		Audit:               attestedIssuanceAuditor(d.Log), Providers: d.TenantDynamicSecretProviders,
		KEK: d.KEK, Outbox: s.outbox, WakeOutbox: s.wakeOutbox, TenantCrypto: d.TenantCrypto,
		AgentCAPEM: func() []byte {
			if len(s.agentCACertDER) == 0 {
				return nil
			}
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.agentCACertDER})
		},
		RecordingObjects: d.ArchiveObjectStore, RecordingSigner: d.AuditSigningKey, AuditSigner: d.AuditSigningKey,
		// Bound late: the API that holds the secrets is assembled separately.
		SecretReader: func(ctx context.Context, tenantID, name string) ([]byte, int, error) {
			if s.api == nil {
				return nil, 0, errors.New("server: the secrets API is not served")
			}
			return s.api.CurrentApplicationSecret(ctx, tenantID, name)
		},
		AccountRotation: pamAccountRotation{
			check: func(ctx context.Context, tenantID, providerID, key, currentAccount string) error {
				if s.api == nil {
					return errors.New("server: the secrets API is not served")
				}
				return s.api.CheckVaultedAccountRotation(ctx, tenantID, providerID, key, currentAccount)
			},
			queue: func(ctx context.Context, tenantID, providerID, key, currentAccount, requestID string,
				revealedAt time.Time, revealedVersion int) (string, error) {
				if s.api == nil {
					return "", errors.New("server: the secrets API is not served")
				}
				return s.api.QueueVaultedAccountRotation(ctx, tenantID, providerID, key, currentAccount, requestID, revealedAt, revealedVersion)
			},
			retire: func(ctx context.Context, tenantID, commandID string) error {
				if s.api == nil {
					return errors.New("server: the secrets API is not served")
				}
				_, err := s.api.RetryStaticRotationRetirement(ctx, tenantID, commandID)
				return err
			},
			reaches: func(ctx context.Context, tenantID, providerID, key, currentAccount, shown string) (bool, string) {
				if s.api == nil {
					return true, ""
				}
				return s.api.VaultedRotationReaches(ctx, tenantID, providerID, key, currentAccount, shown)
			},
			native: func(tenantID, providerID, role string) bool {
				return s.api != nil && s.api.NativeWindowsAccountBound(tenantID, providerID, role)
			},
			afterSession: func(ctx context.Context, tenantID, providerID, key, sessionID string, startedAt time.Time) (string, error) {
				if s.api == nil {
					return "", errors.New("server: the secrets API is not served")
				}
				return s.api.QueueSessionAccountRotation(ctx, tenantID, providerID, key, sessionID, startedAt)
			},
		},
	})
	if err != nil {
		return err
	}
	s.pam = svc
	return nil
}

func (s *Server) configureAgentChannelSurface(d Deps, idem *orchestrator.Idempotency) error {
	if !d.EnableAgentChannel || s.agentCASigner == nil || len(s.agentCACertDER) == 0 {
		return nil
	}
	s.agentChannelAddr = d.AgentChannelAddr
	if s.agentChannelAddr == "" {
		s.agentChannelAddr = ":9443"
	}
	s.agentHTTPRenewalAddr = d.AgentHTTPRenewalAddr
	if s.agentHTTPRenewalAddr == "" {
		s.agentHTTPRenewalAddr = ":9444"
	}
	s.agentChannelServerName = d.AgentChannelServerName
	s.agentHeartbeatInterval = d.AgentHeartbeatInterval
	s.agentClockSkewWarning = d.AgentClockSkewWarning
	s.agentRenewExpiredFor = d.AgentRenewExpiredFor
	s.probeScannedCertificates = d.ProbeScannedCertificates
	agentSvc := &agentService{
		applianceHSM:       d.ApplianceHSM,
		tenantServiceCheck: d.TenantServiceCheck,
		logger:             s.logger,
		store:              d.Store, log: d.Log, orch: s.orch, idem: idem, caSigner: s.agentCASigner,
		caCertDER: s.agentCACertDER, beatInterval: d.AgentHeartbeatInterval, renewExpiredFor: d.AgentRenewExpiredFor,
		clockSkewWarning: s.clockSkewWarning(),
		metrics:          s.agentMetrics,
		// A1: nothing is claimable until an operator enables a kind AND an
		// agent-side executor for it exists. Empty is the honest default.
		claimableJobKinds: s.claimableJobKinds,
		maxLiveClaims:     d.AgentMaxLiveClaimsPerAgent,
		recordGrace:       resultRecordGrace,
		outbox:            s.outbox,
		// The redemption resolver seals with the SAME KEK and tenant custody the
		// issuance dispatcher sealed with — constructed from the same Deps, so
		// the two sides of the seal cannot drift apart (epic A3).
		relayCredentials: &relayCredentialResolver{store: d.Store, kek: d.KEK, tenantCrypto: d.TenantCrypto, rightSizeBindings: rightSizeBindingMap(d.ConnectorRightSizeBindings),
			pamGatewayCredential: s.pamGatewayCredential(), dependentRotationCredential: s.api.OpenDependentRotationCredential, windowsLocalRotationCredentials: s.api.OpenWindowsLocalRotationCredentials},
		gatewayBoundHosts:         s.pamGatewayBoundHosts(),
		controlPlaneServerName:    s.agentChannelServerName,
		withholdGatewayUpgrade:    s.pamWithholdGatewayUpgrade(),
		signGatewayServerCSR:      s.signGatewayServerCSR,
		tenantSignReceipt:         s.tenantSignReceiptLookup(),
		signGatewaySSHKey:         s.pamSignGatewaySSHKey(),
		storeRecordingChunk:       s.pamStoreRecordingChunk(),
		evaluatePAMCommand:        s.pamEvaluateCommand(),
		recordGatewaySessionEnded: s.pamRecordGatewaySessionEnded(),
		// D5: an agent's dry-run plan becomes a delivery receipt an operator can
		// read on the Connectors page. Control-plane previews write the same
		// event-sourced receipt through the outbox dispatcher.
		recordDryRun:                            s.dryRunReceipt,
		recordRollback:                          s.rollbackReceipt,
		recordRightSize:                         s.relayRightSizeResult,
		recordADCSInventory:                     s.recordADCSInventory,
		recordRevocationHealth:                  s.recordRevocationHealth,
		recordMigrationResult:                   s.recordMigrationResult,
		openPQCPostureJob:                       d.PQCPostureJobOpen,
		recordPQCPostureResult:                  d.PQCPostureJobResult,
		recordPQCCertificateResult:              d.PQCCertificateJobResult,
		recordPQCCertificateRenewalResult:       d.PQCCertificateRenewalJobResult,
		recordPQCCertificateRollbackResult:      d.PQCCertificateRollbackJobResult,
		completePQCCertificateRollbackLifecycle: s.completePQCCertificateRollbackLifecycle,
		recordCMDBSync:                          s.recordCMDBSync,
		recordCMDBSyncFailure:                   s.recordCMDBSyncFailure,
		recordMDMSync:                           s.recordMDMSync,
		recordADCSDatabase:                      s.recordADCSDatabase,
		adcsForestPages:                         d.ADCSForestPages,
		recordSSHCollection:                     s.recordSSHCollection,
		recordInspectionDiscovery:               s.recordInspectionDiscovery,
		recordDiscoveryScan:                     s.recordDiscoveryScan,
		recordTicketSync:                        s.recordTicketSync,
		recordTicketSyncFailure:                 s.recordTicketSyncFailure,
		recordEndpointVerification:              s.recordEndpointVerificationSweep,
		recordDeployVerification:                s.recordDeployVerification,
		// B2: the CSR that comes back UP from a host-generated renewal is signed
		// through the SAME issuance dispatcher the control plane's own mints go
		// through, so the profile gate, the CA and the certificate record cannot
		// diverge for agent-originated requests.
		platformCADER:         s.caCertDER,
		signSubjectCSR:        s.signAgentSubjectCSR,
		recoverJobCertificate: s.recoverAgentJobCertificate,
		completeHostRenewal:   s.completeHostRenewal,
		keyHomeSigned:         s.keyHomeSigned,
		rolloutJobReport:      s.rolloutJobReport,
		parkKeyHomeJob:        s.parkKeyHomeJob,
		keyHomeFailed:         s.keyHomeFailed,
		handOutSealedCopy:     s.handOutSealedCopy,
		claimedRolloutJob:     s.claimedRolloutJob,
		// B3: the Workload API moved to the hosts; this is the node API it calls.
		issueWorkloadSVID:   s.issueWorkloadSVID,
		syncWorkloadEntries: s.syncWorkloadEntries,
		// A219: a host's edge journal reconciles through the edge delegation
		// service the reconcile route uses.
		reconcileEdgeJournal: s.reconcileEdgeJournal,
		renewEdgeDelegation:  s.renewEdgeDelegation,
	}
	wrapped, err := newBulkheadedAgentService(agentSvc, s.bulk.Pool(bulkhead.SubsystemAgent), s.agentMetrics, s.bulk.Pool(bulkhead.SubsystemGatewayCommands))
	if err != nil {
		return err
	}
	s.agentSvc = wrapped
	return nil
}

func (s *Server) configureObservability(ctx context.Context, d Deps, proj *projections.Projector, auditSvc *audit.Service, orch *orchestrator.Orchestrator) error {
	if s.registry == nil {
		s.registry = observ.NewRegistry()
	}
	s.otlp = d.OTLPExporter
	if s.otlp != nil {
		s.otlpAudit = otlp.NewAuditStreamer(d.Log, s.otlp)
	}
	s.tracer = observ.NewTracer(observ.CombineExporters(d.TraceExporter, s.otlp))
	s.mAuditAppendFailures = s.registry.CounterVec("trstctl_audit_append_failures_total", "Audit event appends that failed or were not acknowledged in this process; verify the event log before assuming a record is absent.", nil).WithLabelValues()
	s.mAuditAppendFailuresObserved = auditsink.DroppedEvents()
	s.mAuditAppendFailures.Add(float64(s.mAuditAppendFailuresObserved))
	s.mIdemPurged = s.registry.CounterVec("trstctl_idempotency_keys_purged_total", "Completed idempotency keys reclaimed by the retention sweep.", nil).WithLabelValues()
	s.mOutboxPurged = s.registry.CounterVec("trstctl_outbox_delivered_purged_total", "Delivered outbox rows reclaimed by the retention sweep.", nil).WithLabelValues()
	s.publishOwnCertificates(s.registry)
	s.mProtocolRAExpiry = s.registry.Gauge("trstctl_protocol_ra_certificate_expiry_timestamp_seconds", "Unix time at which the earliest SCEP/CMP RA certificate in use expires. Zero when neither protocol is served.")
	s.mProjLag = s.registry.Gauge("trstctl_projection_lag_events", "Number of events the read model is behind the head of the event log.")
	s.mReadinessShed = s.registry.GaugeVec("trstctl_readiness_probe_shed", "1 while a datastore-reading readiness probe is being shed by load (readiness answers degraded, still 200); 0 otherwise.", []string{"check"})
	s.mStorePool = s.registry.GaugeVec("trstctl_store_pool_connections", "PostgreSQL connections per store pool and state (max, total, acquired, idle).", []string{"pool", "state"})
	s.tailWorker = projections.NewTailWorker(d.Log, proj, s.mProjLag.Set, 0)
	s.mOutboxReconcileLag = s.registry.Gauge("trstctl_outbox_reconciliation_lag_events", "Number of events after the last boot reconciliation checkpoint.")
	// /metrics is unauthenticated on the API listener, so no series names a tenant
	// (F270): the gauge sums tenants per destination family, and the per-tenant rows stay
	// behind the authenticated, tenant-scoped API and the runbook's system query.
	s.mOutboxDeadLetter = s.registry.GaugeVec("trstctl_outbox_deadletter_depth", "Dead-lettered (permanently failed) outbox rows awaiting operator sweep or replay, summed across tenants per destination family.", []string{"destination"})
	s.outboxDeadLetterSeen = map[string][2]string{}
	s.mEventLogReplicasDesired = s.registry.Gauge("trstctl_event_log_replicas_desired", "Configured JetStream replica count required for the source-of-truth event stream.")
	s.mEventLogReplicasActual = s.registry.Gauge("trstctl_event_log_replicas_actual", "Observed JetStream replica count on the source-of-truth event stream.")
	// Absent until NATS has answered: a limit of zero would read as a full log.
	s.mEventLogStorage = s.registry.GaugeVec("trstctl_event_log_storage_bytes", "Disk that the event log and the indexes beside it take on the NATS server.", nil)
	s.mEventLogStorageLimit = s.registry.GaugeVec("trstctl_event_log_storage_limit_bytes", "Disk that the event log may take. Absent when the NATS server names no limit for trstctl's account.", nil)
	s.mAgentsTotal = s.registry.Gauge("trstctl_agents_total", "Total agents currently known to the control plane.")
	s.mAgentsStale = s.registry.Gauge("trstctl_agents_stale_total", "Agents whose last heartbeat is older than two heartbeat intervals.")
	s.mAgentsSkewed = s.registry.Gauge("trstctl_agents_clock_skewed_total", "Agents whose newest heartbeat carried a clock reading further from the control plane's than agent_channel.clock_skew_warning.")
	s.recovery.observe(s.registry.GaugeVec("trstctl_recovery_commands_waiting",
		"Stored commands that recovery left as they were, by step. What each protects stays denied or reserved.", []string{"step"}))
	s.mApplicationSecretReconcileBlocked = s.registry.Gauge(
		"trstctl_application_secret_reconcile_blocked",
		"Durable application-secret commands whose crash recovery is blocked by tenant cryptographic custody.")
	s.mApplicationSecretReconcileDegraded = s.registry.Gauge(
		"trstctl_application_secret_reconcile_degraded",
		"Whether the most recent application-secret crash-recovery pass was custody-blocked or failed structurally (1 degraded, 0 healthy).")
	if s.api != nil {
		s.mApplicationSecretReconcileBlocked.Set(float64(s.api.ApplicationSecretMutationReconcileBlockedCount()))
		if s.api.ApplicationSecretMutationReconcileDegraded() {
			s.mApplicationSecretReconcileDegraded.Set(1)
		}
	}
	if err := s.sampleEventLogReplicas(ctx); err != nil {
		s.logger.Warn("event-log replica metrics sample failed", slog.String("error", err.Error()))
	}
	if err := s.sampleEventLogStorage(ctx); err != nil {
		s.logger.Info("this NATS account may not read its own storage use, so trstctl_event_log_storage_bytes is not published", slog.String("error", err.Error()))
	}
	if err := s.sampleOutboxReconciliationLag(ctx); err != nil {
		s.logger.Warn("outbox reconciliation lag metrics sample failed", slog.String("error", err.Error()))
	}
	if err := s.sampleAgentFleetHealth(ctx); err != nil {
		s.logger.Warn("agent fleet-health metrics sample failed", slog.String("error", err.Error()))
	}
	s.proj = proj
	if proj != nil {
		rereads := s.registry.CounterVec("trstctl_projection_history_rereads_total",
			"Catch-ups of the read model that read the whole event log again, because what the process had kept of it could not be trusted.",
			[]string{"reason"})
		proj.OnCatchUpReread(func(reason string) { rereads.WithLabelValues(reason).Inc() })
	}
	s.mSnapshots = s.registry.CounterVec("trstctl_read_model_snapshots_written_total", "Read-model snapshots written by the periodic snapshot worker.", nil).WithLabelValues()
	s.mSnapshotLastOK = s.registry.Gauge("trstctl_read_model_snapshot_last_success_timestamp_seconds", "Unix timestamp of the last successful read-model snapshot.")
	s.mSnapshotTooLarge = s.registry.Gauge("trstctl_read_model_snapshot_too_large", "1 while the read model is too large for a snapshot, so that a rebuild replays the whole event log.")
	s.mSnapshotFailures = s.registry.CounterVec("trstctl_read_model_snapshot_failures_total", "Read-model snapshot attempts that failed.", nil).WithLabelValues()
	s.mCRLRegen = s.registry.CounterVec("trstctl_crl_regenerated_total", "CRLs regenerated by the served CRL freshness scheduler.", nil).WithLabelValues()
	s.mCRLLastOK = s.registry.Gauge("trstctl_crl_last_regenerated_timestamp_seconds", "Unix timestamp of the last successful CRL regeneration.")
	s.mCRLFailures = s.registry.CounterVec("trstctl_crl_regeneration_failures_total", "CRL freshness scheduler sweeps that failed.", nil).WithLabelValues()
	s.lifecycleRenewBefore = d.LifecycleRenewBefore
	// N1: an AD CS decision waits on as many approvals as other privileged actions.
	s.adcsDecisionApprovals = d.RequiredApprovals
	// N9: so does an MDM device check-in.
	s.mdmCheckInApprovals = d.RequiredApprovals
	s.lifecycleAlertBefore = d.LifecycleAlertBefore
	s.lifecycleLeafValidity = d.LifecycleLeafValidity
	s.ownershipAttestationCadence = d.OwnershipAttestationCadence
	s.lifecycleInterval = d.LifecycleInterval
	s.endpointVerificationInterval = d.EndpointVerificationInterval
	s.restoreDrill = d.RestoreDrill
	s.restoreDrillInterval = d.RestoreDrillInterval
	s.restoreDrillRPO = d.RestoreDrillRPO
	s.restoreDrillRTO = d.RestoreDrillRTO
	s.maintenanceWindows = d.MaintenanceWindows
	s.mLifecycleQueued = s.registry.CounterVec("trstctl_lifecycle_renewals_queued_total", "Identities queued by the lifecycle renewal scheduler.", nil).WithLabelValues()
	s.mLifecycleAlerts = s.registry.CounterVec("trstctl_lifecycle_expiry_alerts_queued_total", "Expiry notifications queued by the lifecycle scheduler.", nil).WithLabelValues()
	s.mLifecycleLastOK = s.registry.Gauge("trstctl_lifecycle_scheduler_last_success_timestamp_seconds", "Unix timestamp of the last successful lifecycle scheduler sweep.")
	s.mLifecycleFailures = s.registry.CounterVec("trstctl_lifecycle_scheduler_failures_total", "Lifecycle scheduler sweeps that failed.", nil).WithLabelValues()
	s.mRenewalsFailing = s.registry.Gauge("trstctl_lifecycle_renewals_failing", "Managed certificates whose last renewal failed.")
	s.mUninstalled = s.registry.Gauge("trstctl_installations_failed", "Sites where an agent could not install the new certificate, as Home lists them.")
	s.mTokensEnding = s.registry.Gauge("trstctl_api_tokens_ending", "API tokens to replace now: they end within 14 days, or a quarter of their life if that is shorter.")
	for _, external := range d.ExternalCAs {
		if external.ClientCertFile != "" {
			if s.caClientCerts == nil {
				s.caClientCerts = map[string]string{}
				s.mCAClientExpiry = s.registry.GaugeVec("trstctl_external_ca_client_certificate_expiry_timestamp_seconds", "Unix time at which the certificate that this deployment shows to an external CA ends.", []string{"external_ca"})
			}
			s.caClientCerts[external.ID] = external.ClientCertFile
		}
	}
	if d.License != nil {
		if end := d.License.Info().ExpiresAt; end != nil {
			s.registry.Gauge("trstctl_license_expiry_timestamp_seconds", "Unix time at which the license ends.").Set(float64(end.Unix()))
		}
	}
	s.mRotationSchedulesOverdue = s.registry.Gauge("trstctl_secret_rotation_schedules_overdue", "Enabled secret rotation schedules, across tenants, whose due time passed more than ten minutes ago without a run.")
	s.mRenewalsOverdue = s.registry.Gauge("trstctl_lifecycle_renewals_overdue", "Managed certificates in service with under a sixth of their lifetime left and no replacement.")
	s.mServedExpired = s.registry.Gauge("trstctl_lifecycle_certificates_expired", "Managed certificates that have expired and are still in service.")
	s.configureAuditRetentionMetrics()
	s.configurePrivacyRetentionWorker(d, orch)
	s.readiness = observ.NewReadiness(s.tracer, s.readinessChecks(ctx, d)...)
	if s.startedAt.IsZero() {
		s.startedAt = time.Now().UTC()
	}
	return nil
}

func (s *Server) configureFederation(ctx context.Context, d Deps, proj *projections.Projector) error {
	if d.FederationFactory == nil {
		s.federation = nil
		return nil
	}
	worker, err := d.FederationFactory(ctx, d.Log, proj, d.Store, s.logger)
	if err != nil {
		return fmt.Errorf("server: configure federation: %w", err)
	}
	s.federation = worker
	if worker != nil && d.eventProtection != nil {
		// C0428: both features on is allowed, but the operator must know the
		// consequence before a failover relies on it.
		s.logger.Warn("federation and tenant event-field protection are both configured",
			slog.String("meaning", "a tenant that turns on event-field protection seals its events under a key only its own cluster holds; a cluster importing from this one cannot open them, holds that tenant and keeps importing the others, so a protected tenant's state is not on the peer after a failover"),
			slog.String("signal", "trstctl_federation_tenants_held and the federation_import readiness check on the importing cluster"))
	}
	return nil
}

func (s *Server) configureAuditRetentionMetrics() {
	if s.retention == nil {
		return
	}
	s.mRetRuns = s.registry.CounterVec("trstctl_audit_retention_runs_total", "Audit retention runs that archived at least one segment.", nil).WithLabelValues()
	s.mRetArchived = s.registry.CounterVec("trstctl_audit_records_archived_total", "Audit records archived to cold storage by the retention worker.", nil).WithLabelValues()
	s.mRetPruned = s.registry.CounterVec("trstctl_audit_records_pruned_total", "Compatibility metric; always zero because logical audit retention never deletes the shared AN-2 source.", nil).WithLabelValues()
	s.mRetRetained = s.registry.CounterVec("trstctl_audit_source_records_retained_total", "Archived audit records whose AN-2 source envelopes were retained for rebuild and DR.", nil).WithLabelValues()
	s.mRetFailures = s.registry.CounterVec("trstctl_audit_retention_failures_total", "Audit retention runs that failed.", nil).WithLabelValues()
	s.mRetLastOK = s.registry.Gauge("trstctl_audit_retention_last_success_timestamp_seconds", "Unix timestamp of the last successful audit retention run.")
}

func (s *Server) configurePrivacyRetentionWorker(d Deps, orch *orchestrator.Orchestrator) {
	if !d.PrivacyRetentionEnabled {
		return
	}
	interval := d.PrivacyRetentionInterval
	if interval <= 0 {
		interval = privacy.DefaultRetentionInterval
	}
	s.privacyRetention = orchestrator.NewPrivacyRetentionWorker(orch, d.Store, d.PrivacyRetentionPolicy, d.GovernancePolicySource)
	s.privacyRetentionInterval = interval
	s.mPrivacyRetRuns = s.registry.CounterVec("trstctl_privacy_retention_runs_total", "Non-audit PII retention runs recorded.", nil).WithLabelValues()
	s.mPrivacyRetRows = s.registry.CounterVec("trstctl_privacy_retention_rows_anonymized_total", "Rows pseudonymized by non-audit PII retention.", nil).WithLabelValues()
	s.mPrivacyRetFailures = s.registry.CounterVec("trstctl_privacy_retention_failures_total", "Non-audit PII retention runs that failed.", nil).WithLabelValues()
	s.mPrivacyRetLastOK = s.registry.Gauge("trstctl_privacy_retention_last_success_timestamp_seconds", "Unix timestamp of the last successful non-audit PII retention run.")
}

func (s *Server) readinessChecks(ctx context.Context, d Deps) []observ.Check {
	checks := []observ.Check{
		// The db check runs on the store's dedicated probe pool, so a saturated
		// request pool (correctly shedding load with a 503) cannot make PostgreSQL
		// read as unreachable and drop the replica out of rotation (DP2-054).
		{Name: "db", Probe: d.Store.ProbePing},
		// The event-log probe also samples outbox reconciliation lag and dead-letter
		// depth through the request pool, so it takes the same backpressure budget;
		// a NATS ping failure itself still fails readiness.
		{Name: "nats", Probe: readyDespiteBackpressure("nats", func(ctx context.Context) error { return s.probeEventLog(ctx) }, s.readinessShedGauge("nats"))},
		// The datastore-reading probes read through the shared request pool; a
		// pool-acquire or statement timeout there is AN-7 load shedding, not
		// unreadiness, so it is tolerated (the db check above still proves the
		// datastore itself is reachable). A genuine failure still fails the probe.
		{Name: "projection", Probe: readyDespiteBackpressure("projection", s.probeProjectionTail, s.readinessShedGauge("projection"))},
		{Name: "secret_sync_recovery_authority", Probe: readyDespiteBackpressure("secret_sync_recovery_authority", d.Store.RequireSecretSyncReceiverRecoveryAuthorized, s.readinessShedGauge("secret_sync_recovery_authority"))},
		// A149: what a restart can leave unservable while everything above is
		// up — the SSH revocation list and audit history reads.
		{Name: "ssh_krl", Probe: s.probeSSHKRL},
		{Name: "audit_read", Probe: s.probeAuditRead},
		{Name: "organizations", Probe: readyDespiteBackpressure("organizations", stoppedOrganizationsProbe(d.Store,
			s.registry.Gauge("trstctl_projection_quarantined_tenants", "Organizations stopped because a record of their history cannot be applied.")), s.readinessShedGauge("organizations"))},
	}
	if d.FederationFactory != nil {
		// The worker is built after these checks, so the probe asks for it
		// when it runs.
		checks = append(checks, observ.Check{Name: "federation_import", Probe: func(ctx context.Context) error {
			if reporter, ok := s.federation.(FederationReadinessReporter); ok {
				return reporter.ImportReadiness(ctx)
			}
			return nil
		}})
	}
	if d.eventProtection != nil {
		checks = append(checks, observ.Check{Name: "event_key_custody", Probe: d.eventProtection.probeCurrentCustody})
	}
	if s.api != nil {
		checks = append(checks, observ.Check{
			Name: "application_secret_reconciliation", Probe: readyDespiteBackpressure("application_secret_reconciliation", s.api.ApplicationSecretMutationReconcileHealth, s.readinessShedGauge("application_secret_reconciliation")),
		})
	}
	if d.Signer == nil {
		return checks
	}
	checks = append(checks, observ.Check{Name: "signer", Probe: func(ctx context.Context) error {
		// A hung signer held /readyz for the 10-second RPC
		// limit. Readiness answers within its own bound.
		hctx, cancel := context.WithTimeout(ctx, signerReadinessTimeout)
		defer cancel()
		c := d.Signer.Client()
		if c == nil || !c.Healthy(hctx) {
			return errors.New("signer unreachable or not answering")
		}
		return nil
	}}, managedKeyProvidersCheck(d.Signer))
	s.mSigner = observ.NewSignerMetrics(s.registry)
	s.sampleSigner(ctx)
	return checks
}

func (s *Server) configureRootMux(d Deps, a *api.API) {
	s.publicationHTTPAddr = d.PublicationHTTPAddr
	apiLimit := clientLimitForPool(s.bulk, bulkhead.SubsystemAPI)
	publicLimit := clientLimitForPool(s.bulk, bulkhead.SubsystemPublicHTTP)
	revocationLimit := clientLimitForPool(s.bulk, bulkhead.SubsystemRevocationHTTP)
	apiHandler := apiLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemAPI, a))
	publicHandler := publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, a))
	heavyHandler := apiHandler
	if s.bulk.Pool(bulkhead.SubsystemQuery) != nil {
		heavyHandler = bulkheadHandler(s.bulk, bulkhead.SubsystemQuery, a)
	}
	cbomHandler := apiHandler
	if s.bulk.Pool(bulkhead.SubsystemCBOM) != nil {
		cbomHandler = bulkheadHandler(s.bulk, bulkhead.SubsystemCBOM, a)
	}
	mux := http.NewServeMux()
	consoleAssets := webui.Assets()
	if d.RehearsalCopy {
		consoleAssets = webui.MarkRehearsalCopy(consoleAssets)
	}
	consoleHandler := webui.Handler(consoleAssets)
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /readyz", s.readiness.Handler())
	mux.Handle("GET /metrics", publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, s.metricsHandler())))
	mux.Handle("/api/v1/graph", heavyHandler)
	mux.Handle("/api/v1/graph/", heavyHandler)
	mux.Handle("/api/v1/risk/", heavyHandler)
	mux.Handle("/api/v1/cbom/", cbomHandler)
	// History-backed reads use the bounded query pool, leaving API capacity for
	// ordinary requests while their finite event views are assembled.
	mux.Handle("GET /api/v1/audit/events", heavyHandler)
	mux.Handle("GET /api/v1/audit/export", heavyHandler)
	mux.Handle("GET /api/v1/reports/evidence/", heavyHandler)
	mux.Handle("GET /api/v1/mdm/{mdm}/devices/{id}/trace", heavyHandler)
	// Preview and apply share one admission slot, taken before the API worker
	// decodes their (up to 41 MiB) JSON body.
	switchingImports := switchingImportAdmission(apiHandler)
	mux.Handle("POST /api/v1/switching/imports/preview", switchingImports)
	mux.Handle("POST /api/v1/switching/imports", switchingImports)
	mux.Handle("/api/", apiHandler)
	mux.Handle("/v1/", apiHandler)
	// Agent builds are large and slow to fetch, so they have places of their
	// own and never keep a sign-in or a token exchange waiting.
	mux.Handle("GET "+fleet.ReleasePath+"{version}/{file}", agentDownloads(s.bulk,
		releaseDownloads(s.agentReleases, downloadMinBytesPerSecond, downloadGrace)))
	mux.Handle("/auth/", publicHandler)
	// Only the status route: /setup itself is the console page that claims the install.
	mux.Handle("GET /setup/status", publicHandler)
	mux.Handle("POST /setup/claim", publicHandler)
	mux.Handle("/enroll/", publicHandler)
	mux.Handle("/scim/", publicHandler)
	if s.revoc != nil || s.caHierarchy != nil {
		revMux := http.NewServeMux()
		if s.revoc != nil {
			s.revoc.routes(revMux)
		}
		if s.spiffeRevoc != nil {
			s.spiffeRevoc.spiffeRoutes(revMux)
		}
		s.managedCARoutes(revMux)
		revHandler := revocationLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemRevocationHTTP, revMux))
		mux.Handle("/ocsp/", revHandler)
		mux.Handle("/crl/", revHandler)
		mux.Handle("/aia/", revHandler)
		s.publication = http.NewServeMux()
		s.publication.Handle("/ocsp/", revHandler)
		s.publication.Handle("/crl/", revHandler)
		s.publication.Handle("/aia/", revHandler)
	}
	// Public like /crl/ and /ocsp/: each agent's current public keys, for the
	// customer's authorization server to check the agent's client assertions.
	mux.Handle(agentKeySetPrefix, publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, s.agentKeySetHandler())))
	// M4: OAuth token exchange (RFC 8693) and the key its JWT-SVIDs verify against.
	mux.Handle("POST /oauth2/token", publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, s.tokenExchangeHandler(d.MachineAuthMethods))))
	// N8: Slack's install redirect, button presses and /trstctl command, each
	// checked against the app's signing secret (the redirect against its state).
	if s.slack != nil {
		s.slack.routes(mux, func(h http.Handler) http.Handler {
			return publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, h))
		})
	}
	mux.Handle("GET /oauth2/jwks", publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, s.tokenExchangeJWKSHandler())))
	// N5: each tenant's published OpenID issuer, which clouds trust those tokens through.
	mux.Handle("GET /oidc/{tenant}/.well-known/openid-configuration", publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, s.oidcIssuerDocumentHandler())))
	mux.Handle("GET /oidc/{tenant}/jwks.json", publicLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemPublicHTTP, s.oidcIssuerJWKSHandler())))
	if s.protocols != nil {
		s.protocols.routes(mux, s.bulk)
	}
	if s.publication != nil {
		s.protocols.routesSCEPPlainHTTP(s.publication, s.bulk)
	}
	registerProtocolNamespaceFallbacks(mux, s.protocols)
	if d.ProviderHandler != nil {
		mux.Handle("/provider/", apiLimit.wrap(bulkheadHandler(s.bulk, bulkhead.SubsystemAPI, d.ProviderHandler)))
	} else {
		// The API says whether the provider plane needs a license or is not there.
		mux.Handle("/provider/", apiHandler)
	}
	// Exact /provider is the provider console SPA entry. Its child namespace is
	// a separate API plane and remains dark unless the licensed handler above is
	// attached. Without this exact pattern net/http redirects /provider to
	// /provider/, where the API namespace correctly answers 404, making the
	// shipped provider console impossible to open in every edition.
	mux.Handle("/provider", consoleHandler)
	// Exact /ssh is the browser's SSH Trust workspace; only its children belong
	// to the SSH machine protocol. Registering /ssh/ for /ssh/ca and /ssh/krl
	// makes net/http redirect a bare /ssh to /ssh/ unless this exact pattern is
	// present. That redirect bypasses the SPA fallback and turns bookmarks and
	// refreshes into a protocol 404 even though in-app navigation works.
	mux.Handle("/ssh", consoleHandler)
	mux.Handle("/", consoleHandler)
	mw := observ.NewMiddleware(observ.Options{
		Logger: s.logger, Tracer: s.tracer, Registry: s.registry,
		RoutePattern: func(r *http.Request) string {
			_, pattern := mux.Handler(r)
			return pattern
		},
	})
	// The client behind each request is resolved once, before anything keys a
	// limit or a usage record on it (M1-L1).
	s.agentHTTPRenewalHandler = securityHeadersMiddleware(d.SecurityHeaders, mw.Handler(d.TrustedProxies.Middleware(bulkheadHandler(s.bulk, bulkhead.SubsystemAPI, a.AgentRenewalHandler()))))
	s.handler = securityHeadersMiddleware(d.SecurityHeaders, mw.Handler(d.TrustedProxies.Middleware(compressLargeAnswers(wrapRehearsalCopy(wrapCommercialWriteGates(mux, d.CommercialWriteGates), d.RehearsalCopy)))))
}

// issuingCAHandle is the stable signer handle for the issuing CA key. Using a
// fixed handle (rather than a random one) lets a restarted, persistent signer
// hand back the same key — so the CA is not silently rotated (R3.2).
const issuingCAHandle = "issuing-ca"

var errPrivilegedSignerAuthorizationRequired = errors.New("server: privileged signer handle requires an independent sign authorization token provider")

// provisionCA establishes the issuing CA whose key lives inside the signer (AN-4;
// the private key never enters the control plane's address space). It is stable
// across restarts (R3.2): if a persisted CA cert exists at caCertFile AND the
// signer still holds the CA key, both are reused. Otherwise it generates the key
// under the fixed handle, self-signs, and persists the cert for future boots.
// When caPublicCertFile is set, the exact public certificate is also published
// there so a less-privileged client need not mount the private data volume.
func (s *Server) provisionCA(ctx context.Context, c *signing.Client, cn, caCertFile, caPublicCertFile string) error {
	if cn == "" {
		cn = "trstctl Issuing CA"
	}

	// Read public state before inspecting or generating the key. Malformed state
	// may be operator-recoverable, so never overwrite it and hide the damage.
	var persistedDER []byte
	if caCertFile != "" {
		pemBytes, err := os.ReadFile(caCertFile) // #nosec G304 -- operator-configured local file path from deployment config (CWE-22)
		if err == nil {
			blk, rest := pem.Decode(pemBytes)
			if blk == nil || blk.Type != "CERTIFICATE" || len(rest) != 0 {
				return fmt.Errorf("issuing CA certificate %q is invalid; refusing to overwrite it: restore the certificate that matches signer handle %q", caCertFile, issuingCAHandle)
			}
			persistedDER = blk.Bytes
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read issuing CA certificate %q: %w", caCertFile, err)
		}
	}

	// Reuse path: persisted cert + a signer that still has the exact CA key. Bind
	// the reloaded key to the CA-signing purpose so the signer's persisted per-key
	// constraint (SIGNER-002/003) is satisfied across a restart.
	remote, handleErr := s.signerForPrivilegedHandle(ctx, c, issuingCAHandle, signing.PurposeCASign)
	if handleErr == nil && len(persistedDER) > 0 {
		persistedDER, err := s.ownCACertificate(ctx, "issuing CA", issuingCAHandle, caCertFile, remote, persistedDER)
		if err != nil {
			return err
		}
		s.caSigner = remote
		s.caCertDER = persistedDER
		return publishCAPublicCert(caCertFile, caPublicCertFile, persistedDER)
	}
	if handleErr != nil && status.Code(handleErr) != codes.NotFound {
		return fmt.Errorf("inspect signer-held issuing CA handle %q: %w", issuingCAHandle, handleErr)
	}
	if handleErr == nil {
		return fmt.Errorf("signer handle %q exists but issuing CA certificate %q is missing; refusing implicit trust replacement: restore the certificate. If this is a further replica of a running deployment, copy the files the replicas share from the first one (docs/operations.md, section \"What replicas share\"). Rotate the CA only if the certificate is lost", issuingCAHandle, caCertFile)
	}
	if len(persistedDER) > 0 {
		return fmt.Errorf("issuing CA certificate %q exists but signer handle %q is missing; refusing to generate a replacement key: restore signer custody or perform an explicit CA rotation", caCertFile, issuingCAHandle)
	}

	// Fresh path: generate the CA key under the fixed handle, bound to the
	// CA-signing purpose so the signer refuses to use it for anything else
	// (SIGNER-002/003: a caller with socket access cannot coerce the CA key into
	// signing SSH/code-signing/leaf-impersonating material), then self-sign and
	// persist.
	remote, err := s.generatePrivilegedKeyHandle(ctx, c, crypto.ECDSAP256, issuingCAHandle,
		[]signing.KeyPurpose{signing.PurposeCASign}, signing.PurposeCASign)
	if err != nil {
		return err
	}
	caDER, err := s.newOwnCACertificate(ctx, "issuing CA", issuingCAHandle, cn, remote)
	if err != nil {
		return err
	}
	s.caSigner = remote
	s.caCertDER = caDER
	if caCertFile != "" {
		if err := writeCertPEM(caCertFile, caDER); err != nil {
			return fmt.Errorf("persist CA cert: %w", err)
		}
	}
	return publishCAPublicCert(caCertFile, caPublicCertFile, caDER)
}

func publishCAPublicCert(caCertFile, caPublicCertFile string, caDER []byte) error {
	if caPublicCertFile == "" || (caCertFile != "" && filepath.Clean(caPublicCertFile) == filepath.Clean(caCertFile)) {
		return nil
	}
	if err := writeCertPEM(caPublicCertFile, caDER); err != nil {
		return fmt.Errorf("publish public CA cert: %w", err)
	}
	return nil
}

// writeCertPEM atomically writes a certificate (DER) PEM-encoded to path (0644 in
// a 0755 dir). The CA certificate is public, so it is not a secret. Atomic rename
// prevents a restart from observing a truncated trust anchor after a crash.
func writeCertPEM(path string, der []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- served CA certificate directory; the PEM is public material (CWE-276)
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*") // #nosec G304 -- same operator-configured directory as the target certificate (CWE-22)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o644); err != nil { // #nosec G306 -- served CA certificate PEM is public material (CWE-276)
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(pemBytes); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func (s *Server) signerForPrivilegedHandle(ctx context.Context, c *signing.Client, handle string, purpose signing.KeyPurpose) (*signing.RemoteSigner, error) {
	if s.signAuthz == nil {
		return nil, errPrivilegedSignerAuthorizationRequired
	}
	return c.SignerForDualControlHandle(ctx, handle, purpose, s.signAuthz)
}

func (s *Server) generatePrivilegedKeyHandle(ctx context.Context, c *signing.Client, algorithm crypto.Algorithm, handle string, allowedPurposes []signing.KeyPurpose, declaredPurpose signing.KeyPurpose) (*signing.RemoteSigner, error) {
	if s.signAuthz == nil {
		return nil, errPrivilegedSignerAuthorizationRequired
	}
	return c.GenerateDualControlKeyHandle(ctx, algorithm, handle, allowedPurposes, declaredPurpose, s.signAuthz)
}

// Handler returns the assembled HTTP handler (for httptest and for Run).
func (s *Server) Handler() http.Handler { return s.handler }

// AirGapEnabled reports whether the assembled server retained an enforcing
// product-wide outbound egress guard.
func (s *Server) AirGapEnabled() bool {
	return s != nil && s.egress != nil && s.egress.Enabled()
}

// CACertPEM returns the issuing CA certificate, or nil when no CA is provisioned.
func (s *Server) CACertPEM() []byte {
	if s.caCertDER == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.caCertDER})
}

// OutOfProcessSigning reports whether the issuing CA key is held by the
// out-of-process signer (a *signing.RemoteSigner) rather than in-process. The
// control plane never signs in-process; this is the AN-4 assertion.
func (s *Server) OutOfProcessSigning() bool {
	_, remote := s.caSigner.(*signing.RemoteSigner)
	return s.caSigner != nil && remote
}

// IssueLeaf signs an end-entity certificate from a CSR using the CA key in the
// signer, and returns it PEM-encoded. It FAILS CLOSED — returning an error,
// never an in-process-signed certificate — when the signer is unavailable, slow,
// or returns a signature that does not verify.
func (s *Server) IssueLeaf(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
	return s.IssueLeafWithProfile(ctx, csrDER, ttl, s.leafProfile)
}

// IssueLeafWithProfile signs an end-entity certificate under the supplied
// per-issuance leaf profile. Served API/protocol paths pass the active tenant
// certificate-profile constraints here so the signer emits exactly the EKUs that
// were validated, not the legacy default set.
func (s *Server) IssueLeafWithProfile(ctx context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error) {
	issued, err := s.issueLeafWithValidity(ctx, csrDER, ttl, leafProfile)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.DER}), nil
}

func (s *Server) issueLeafWithValidity(ctx context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) (crypto.IssuedLeaf, error) {
	if s.caSigner == nil || s.caCertDER == nil {
		return crypto.IssuedLeaf{}, errors.New("server: issuance unavailable — no out-of-process signer (fail closed)")
	}
	if err := s.admitPlatformCSR(ctx, csrDER); err != nil {
		return crypto.IssuedLeaf{}, err
	}
	// A mathematically valid signature from an expired CA is still an unusable
	// credential. Make issuer-lifetime enforcement a property of the served
	// boundary, not an optional profile knob that a caller can forget to set.
	leafProfile.ClampTTLToIssuer = true
	// The platform issuing CA signs no timeStamping leaf: its own TSA
	// certificate anchors the audit trail (CR-052).
	leafProfile.RefuseTimeStamping = true
	// The signer must be reachable and serving before we attempt to sign.
	if s.signer != nil {
		if err := s.signerAnswers(ctx); err != nil {
			return crypto.IssuedLeaf{}, err
		}
	}
	// Bound the signing operation so a slow signer fails closed instead of
	// hanging the request.
	type result struct {
		issued crypto.IssuedLeaf
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		// Sign under the served issuing profile (PKIGOV-001/002): the leaf carries
		// the configured CDP/AIA/policy pointers + an always-present SKI, and any
		// profile constraints (validity/EKU/DNS-suffix) are enforced before signing.
		issued, err := signSubjectLifecycleLeaf(ctx, s.caCertDER, s.caSigner, csrDER, ttl, leafProfile, s.licensedCSRParser, s.licensedCSRInspector, s.preparedSubjectLeafSigner)
		ch <- result{issued, err}
	}()
	select {
	case <-time.After(s.signTO):
		return crypto.IssuedLeaf{}, errSignTimeout
	case <-ctx.Done():
		return crypto.IssuedLeaf{}, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return crypto.IssuedLeaf{}, fmt.Errorf("server: issuance failed: %w", r.err)
		}
		return r.issued, nil
	}
}

// IssueLicensedLeaf signs an end-entity certificate through a proprietary
// edition extension while keeping the CA signature in the out-of-process signer.
func (s *Server) IssueLicensedLeaf(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
	return s.IssueLicensedLeafWithProfile(ctx, csrDER, ttl, s.leafProfile)
}

// IssueLicensedLeafWithProfile is IssueLicensedLeaf with an explicit served leaf
// profile, matching IssueLeafWithProfile for tenant profile enforcement.
func (s *Server) IssueLicensedLeafWithProfile(ctx context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error) {
	if s.preparedSubjectLeafSigner != nil {
		return s.IssueLeafWithProfile(ctx, csrDER, ttl, leafProfile)
	}
	if s.caSigner == nil || s.caCertDER == nil {
		return nil, errors.New("server: licensed issuance unavailable — no out-of-process signer (fail closed)")
	}
	if err := s.admitPlatformCSR(ctx, csrDER); err != nil {
		return nil, err
	}
	// Post-quantum algorithms share the same issuer-time boundary as classical
	// issuance. The attach seam may change the leaf algorithm, never CA validity rules.
	leafProfile.ClampTTLToIssuer = true
	leafProfile.RefuseTimeStamping = true // CR-052, as in issueLeafWithValidity
	if s.licensedLeafSigner == nil {
		return nil, errors.New("server: licensed issuance unavailable — no licensed signer extension (fail closed)")
	}
	if s.signer != nil {
		if err := s.signerAnswers(ctx); err != nil {
			return nil, err
		}
	}
	type result struct {
		der []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		der, err := s.licensedLeafSigner(s.caCertDER, s.caSigner, csrDER, ttl, leafProfile)
		ch <- result{der, err}
	}()
	select {
	case <-time.After(s.signTO):
		return nil, errSignTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("server: licensed issuance failed: %w", r.err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.der}), nil
	}
}

// RevocationServed reports whether the served revocation surface (OCSP + CRL +
// scheduler) is active — i.e. an issuing CA is provisioned so OCSP/CRL sign
// through the signer. It is the EXC-REVOKE-01 wiring assertion.
func (s *Server) RevocationServed() bool { return s.revoc != nil }

// ServedProtocols reports the protocol surfaces the running binary serves
// (EXC-WIRE-02): the subset of {acme,est,scep,cmp,tsa,ssh,spiffe} actually mounted,
// in a stable order. Empty when no issuing CA is provisioned or all protocols are
// disabled. It is the EXC-WIRE-02 wiring assertion (and is logged at startup).
func (s *Server) ServedProtocols() []string {
	if s.protocols == nil || (s.protocols.activation != nil && !s.protocols.activation.Active()) {
		return nil
	}
	return append([]string(nil), s.protocols.names...)
}

// sshProtocolForTest returns the served SSH protocol surface, or nil when SSH is not
// served. Exported (test-only) so the acceptance test can drive the served SSH CA.
func (s *Server) sshProtocolForTest() *sshProtocol {
	if s.protocols == nil {
		return nil
	}
	return s.protocols.ssh
}

// OCSPResponse produces a signed OCSP response (DER) for an OCSP request (DER)
// under tenantID, by driving the exact served responder path. It is exported so
// the assembled-server acceptance test can exercise the served OCSP code without
// an HTTP round-trip. Returns an error when revocation is not served.
func (s *Server) OCSPResponse(ctx context.Context, tenantID string, reqDER []byte) ([]byte, error) {
	if s.revoc == nil {
		return nil, errors.New("server: revocation not served (no issuing CA)")
	}
	return s.revoc.respondOCSP(ctx, tenantID, reqDER)
}

// GenerateCRL generates, signs, persists, and returns the next CRL (DER) for
// tenantID, driving the exact served CRL path. Exported for the acceptance test.
// Returns an error when revocation is not served.
func (s *Server) GenerateCRL(ctx context.Context, tenantID string) ([]byte, error) {
	if s.revoc == nil {
		return nil, errors.New("server: revocation not served (no issuing CA)")
	}
	return s.revoc.generateCRL(ctx, tenantID)
}

// RegenerateDueCRLs runs a single CRL freshness sweep (the scheduler's per-tick
// body) and returns how many CRLs were regenerated. Exported so the acceptance
// test can drive the scheduler deterministically rather than waiting on the
// ticker. A no-op (0, nil) when revocation is not served.
func (s *Server) RegenerateDueCRLs(ctx context.Context) (int, error) {
	if s.revoc == nil {
		return 0, nil
	}
	return s.revoc.regenerateDue(ctx)
}

// health is the liveness answer: the process serves requests. It says nothing about the
// signer, PostgreSQL or NATS. Those are readiness: an orchestrator that restarts the
// control plane because one of them is down adds a second outage and heals nothing.
func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// dispatchInterval is how often the running dispatcher sweeps the outbox for due
// entries.
const dispatchInterval = time.Second

// outboxDispatchFamily maps one disjoint destination family to its own bounded
// worker pool. The last entry is the compatibility/"other" lane: it excludes
// every named prefix, so one row can never be claimed by two family sweeps.
type outboxDispatchFamily struct {
	pool         string
	scope        orchestrator.DestinationScope
	eventKeyKind uint8
}

var outboxDispatchFamilies = func() []outboxDispatchFamily {
	named := []outboxDispatchFamily{
		{pool: bulkhead.SubsystemOutboxPAMDiscovery, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"pam.discovery."}}},
		{pool: bulkhead.SubsystemOutboxDiscovery, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"discovery."}}},
		{pool: bulkhead.SubsystemOutboxCloudMachine, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"cloud.machine."}}},
		{pool: bulkhead.SubsystemOutboxExternalCAIssue, scope: orchestrator.DestinationScope{IncludeDestinations: []string{ca.DestinationExternalCAIssue}}},
		{pool: bulkhead.SubsystemOutboxExternalCA, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"external-ca."},
			ExcludeDestinations: []string{ca.DestinationExternalCAIssue}}},
		{pool: bulkhead.SubsystemOutboxConnectors, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"connector."}}},
		{pool: bulkhead.SubsystemOutboxSecrets, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"dynsecret."}}},
		{pool: bulkhead.SubsystemOutboxSecretSync, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"secret.sync"}}},
		{pool: bulkhead.SubsystemOutboxManagedKeys, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"managedkey."}}},
		{pool: bulkhead.SubsystemOutboxTransparency, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"transparency."}}},
		{pool: bulkhead.SubsystemOutboxCodeSigning, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"codesign."}}},
		{pool: bulkhead.SubsystemOutboxNotifications, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"notification."}}},
		{pool: bulkhead.SubsystemOutboxTenantSeal, scope: orchestrator.DestinationScope{IncludePrefixes: []string{store.TenantKeyDomainSealDestination}}},
		{pool: bulkhead.SubsystemOutboxFleet, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"incident.fleet_reissuance."}}},
		{pool: bulkhead.SubsystemOutboxCMDBExports, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"cmdb.certificate_export"}}},
		{pool: bulkhead.SubsystemOutboxAuditFeeds, scope: orchestrator.DestinationScope{IncludePrefixes: []string{"audit.feed."}}},
		{pool: bulkhead.SubsystemOutboxEventKeyPreparation, scope: orchestrator.DestinationScope{IncludeDestinations: []string{store.EventKeyPreparationDestination}}, eventKeyKind: 1},
		{pool: bulkhead.SubsystemOutboxEventKeyDestruction, scope: orchestrator.DestinationScope{IncludeDestinations: []string{store.EventKeyDestructionDestination}}, eventKeyKind: 2},
	}
	excluded := make([]string, 0, 8)
	exactExcluded := make([]string, 0, 2)
	for _, family := range named {
		excluded = append(excluded, family.scope.IncludePrefixes...)
		exactExcluded = append(exactExcluded, family.scope.IncludeDestinations...)
	}
	return append(named, outboxDispatchFamily{
		pool:  bulkhead.SubsystemOutbox,
		scope: orchestrator.DestinationScope{ExcludePrefixes: excluded, ExcludeDestinations: exactExcluded},
	})
}()

// RunDispatcher runs the outbox dispatcher continuously until ctx is canceled,
// delivering due entries (issuance, deployment, notifications) on a short
// interval — so external effects happen while the process runs, not only at
// shutdown. Per-entry failures are recorded on the row for retry inside Dispatch;
// only a transient store/transport fault returns from Dispatch, and the next tick
// retries. It is meant to run in its own goroutine.
func (s *Server) RunDispatcher(ctx context.Context) {
	t := time.NewTicker(dispatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sweepOutbox(ctx)
		case <-s.outboxWake:
			s.dispatchOnce(ctx)
		}
	}
}

// sweepOutbox is the periodic sweep. A sweep is a claim for every worker of every
// family, some sixty transactions a second in an idle deployment, so it first asks once
// whether there is anything to claim.
func (s *Server) sweepOutbox(ctx context.Context) {
	open, err := s.outbox.HasOpenWork(ctx)
	s.dispatchFamilies(ctx, open || err != nil)
}

// wakeOutbox asks the normal bounded dispatcher worker to sweep promptly after a
// request persists new outbox work. It never performs delivery on the request
// goroutine, and the single buffered signal coalesces bursts without backpressure.
func (s *Server) wakeOutbox() {
	if s == nil || s.outboxWake == nil {
		return
	}
	s.outboxChanges.Add(1)
	select {
	case s.outboxWake <- struct{}{}:
	default:
	}
}

// dispatchOnce submits one scoped sweep per external-effect family. Each family
// has its own bounded worker pool, so blocked connector calls shed only connector
// ticks while external-CA, secret, managed-key, transparency/code-signing,
// notification, and unrelated work keep moving (AN-7). Concurrent sweeps are safe
// because the scopes are disjoint and claims use FOR UPDATE SKIP LOCKED.
//
// Older embedded compositions and focused tests may provide only the legacy
// SubsystemOutbox pool. In that case retain the old one-task/unscoped behavior;
// production Configs always installs every family pool.
func (s *Server) dispatchOnce(ctx context.Context) { s.dispatchFamilies(ctx, true) }

// dispatchFamilies is dispatchOnce, or with claim false only what the families do
// besides claiming: event-key destruction cleans up after its deliveries.
func (s *Server) dispatchFamilies(ctx context.Context, claim bool) {
	// While Drain owns the family sweeps, more ticks would only refill the live
	// pools with duplicate searches. Count a submission that crossed its start
	// so the drain can still wait for any work it hands to a pool.
	s.outboxSubmitters.Add(1)
	defer s.outboxSubmitters.Add(-1)
	if s.outboxDrainers.Load() > 0 {
		return
	}
	if !s.hasOutboxFamilyPool() && s.eventKeyDelivery == nil {
		if !claim {
			return
		}
		run := func() { _, _ = s.outbox.Dispatch(ctx, s.obHandler) }
		if s.bulk == nil || s.bulk.Pool(bulkhead.SubsystemOutbox) == nil {
			run()
			return
		}
		_ = s.bulk.Submit(bulkhead.SubsystemOutbox, run)
		return
	}

	for _, family := range outboxDispatchFamilies {
		family := family
		sweeps := s.outboxFamilyConcurrency(family)
		if family.pool == bulkhead.SubsystemOutboxExternalCAIssue && s.bulk.Pool(family.pool) != nil {
			sweeps = 1 // each claim starts the next sweep
		}
		if !claim {
			sweeps = 0
			if family.eventKeyKind == 2 {
				sweeps = 1
			}
		}
		for range sweeps {
			run := func() { _, _ = s.dispatchOutboxFamily(ctx, family) }
			pool := family.pool
			if s.bulk.Pool(pool) == nil {
				pool = bulkhead.SubsystemOutbox
			}
			if family.pool == bulkhead.SubsystemOutboxExternalCAIssue && s.bulk.Pool(pool) != nil {
				run = s.fanOutExternalIssue(ctx, family, pool)
			}
			if s.bulk.Pool(pool) == nil {
				run()
				continue
			}
			_ = s.bulk.Submit(pool, run)
		}
	}
}

// fanOutExternalIssue is one sweep of the external CA orders, which starts
// another for each row it claims: an order may wait for hours, and the sweeps
// that would otherwise all look at once are more than the pool usually needs.
func (s *Server) fanOutExternalIssue(ctx context.Context, family outboxDispatchFamily, pool string) func() {
	var run func()
	run = func() {
		_, _ = s.outbox.DispatchScopedFanOut(ctx, s.obHandler, family.scope, func() {
			// A full pool has sweeps queued already.
			_ = s.bulk.Submit(pool, run)
		})
	}
	return run
}

// outboxFamilyConcurrency is the single source of truth for live and shutdown
// delivery fan-out. Deployment configuration may set a family to one worker; a
// hard-coded sweep count would silently bypass that receiver's AN-7 limit during
// Drain. Missing family pools inherit the compatibility outbox pool, and a
// pool-less focused composition remains serial.
func (s *Server) outboxFamilyConcurrency(family outboxDispatchFamily) int {
	if s == nil || s.bulk == nil {
		return 1
	}
	pool := s.bulk.Pool(family.pool)
	if pool == nil {
		pool = s.bulk.Pool(bulkhead.SubsystemOutbox)
	}
	if pool == nil {
		return 1
	}
	workers := pool.Stats().Workers
	if workers < 1 {
		return 1
	}
	return workers
}

func (s *Server) hasOutboxFamilyPool() bool {
	if s.bulk == nil {
		return false
	}
	for _, family := range outboxDispatchFamilies[:len(outboxDispatchFamilies)-1] {
		if s.bulk.Pool(family.pool) != nil {
			return true
		}
	}
	return false
}

// retentionInterval is how often the audit retention worker sweeps for records
// past the retention window. Archival is a slow, low-urgency maintenance task, so
// the cadence is hourly (the window itself is typically days to years).
const retentionInterval = time.Hour

// RunRetention runs the audit retention worker on the retention cadence until ctx
// is canceled (R4.4). It is a no-op when retention/archive are not configured, so
// it is always safe to start in its own goroutine. It sweeps once on start so a
// freshly booted, long-overdue deployment archives promptly rather than waiting a
// full interval.
func (s *Server) RunRetention(ctx context.Context) {
	if s.retention == nil {
		return
	}
	// RunRetentionOnce logs and records its own errors; the loop ignores the return
	// and the next tick retries (same pattern as the outbox dispatcher).
	_, _ = s.RunRetentionOnce(ctx)
	t := time.NewTicker(retentionInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.RunRetentionOnce(ctx)
		}
	}
}

// RunPrivacyRetention runs the non-audit PII retention worker on its configured
// cadence until ctx is canceled. It sweeps once on start so overdue terminal
// personal data is pseudonymized promptly after boot.
func (s *Server) RunPrivacyRetention(ctx context.Context) {
	if s.privacyRetention == nil {
		return
	}
	_, _ = s.RunPrivacyRetentionOnce(ctx)
	interval := s.privacyRetentionInterval
	if interval <= 0 {
		interval = privacy.DefaultRetentionInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.RunPrivacyRetentionOnce(ctx)
		}
	}
}

// idemGCInterval is how often the idempotency-key GC sweep runs (SPINE-002).
// Reclaiming expired keys is a low-urgency maintenance task and the retention
// window is days, so an hourly cadence keeps the table bounded without pressure.
const idemGCInterval = time.Hour

// applicationSecretReconcileInterval bounds how long a tenant custody recovery
// can remain unnoticed after startup. The sweep is metadata/ciphertext-only and
// serialized inside the API; a tenant outage cannot block another tenant's pass.
const applicationSecretReconcileInterval = 15 * time.Second

// RunApplicationSecretMutationReconciler periodically retries durable commands
// stranded by a process crash. Custody-unavailable commands remain fenced and
// degrade readiness; structural store/event-log failures are logged and retried.
func (s *Server) RunApplicationSecretMutationReconciler(ctx context.Context) {
	if s.api == nil {
		return
	}
	s.reconcileApplicationSecretMutationsOnce(ctx)
	ticker := time.NewTicker(applicationSecretReconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.reconcileApplicationSecretMutationsOnce(ctx)
		}
	}
}

func (s *Server) reconcileApplicationSecretMutationsOnce(ctx context.Context) {
	if s.orch != nil {
		_, err := s.orch.ReconcileCloudMachineChanges(ctx)
		if err = s.recovery.settle(s.logger, "cloud_machine_changes", err); err != nil && s.logger != nil {
			s.logger.Warn("cloud machine change recovery incomplete", slog.String("error", err.Error()))
		}

		healed, err := s.orch.ReconcilePendingAgentRemovals(ctx)
		if err = s.recovery.settle(s.logger, "agent_removals", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("agent removal recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending agent removals", slog.Int("healed", healed))
		}
		healed, err = s.orch.ReconcilePendingTenantMemberOffboards(ctx)
		if err = s.recovery.settle(s.logger, "member_removals", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("member offboard recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending member offboards", slog.Int("healed", healed))
		}
		healed, err = s.orch.ReconcilePendingTenantMemberUpserts(ctx)
		if err = s.recovery.settle(s.logger, "member_changes", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("member role recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending member role commands", slog.Int("healed", healed))
		}
		healed, err = s.orch.ReconcilePendingMachineAuthMethodCommands(ctx)
		if err = s.recovery.settle(s.logger, "machine_sign_in_methods", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("machine-auth method recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending machine-auth method commands", slog.Int("healed", healed))
		}
		healed, err = s.orch.ReconcilePendingAPITokenRevocations(ctx)
		if err = s.recovery.settle(s.logger, "api_token_revocations", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("API-token revocation recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending API-token revocations", slog.Int("healed", healed))
		}
		if s.caHierarchy != nil {
			healed, err = release.NewCoordinator(s.caHierarchy.store, s.caHierarchy.log).ReconcilePending(ctx)
			if err = s.recovery.settle(s.logger, "ca_dependent_releases", err); err != nil {
				if s.logger != nil {
					s.logger.Warn("CA dependent-release recovery sweep incomplete", slog.String("error", err.Error()))
				}
			} else if healed > 0 && s.logger != nil {
				s.logger.Warn("reconciled pending CA dependent releases", slog.Int("healed", healed))
			}
			healed, err = reconcilePendingCACeremonyCancels(ctx, s.caHierarchy.store, s.caHierarchy.log)
			if err = s.recovery.settle(s.logger, "ca_ceremony_cancellations", err); err != nil {
				if s.logger != nil {
					s.logger.Warn("CA ceremony cancellation recovery sweep incomplete", slog.String("error", err.Error()))
				}
			} else if healed > 0 && s.logger != nil {
				s.logger.Warn("reconciled pending CA ceremony cancellations", slog.Int("healed", healed))
			}
		}
		healed, err = reconcilePendingWorkloadAttesterTrustCommands(ctx, s.store, s.log)
		if err = s.recovery.settle(s.logger, "attester_trust", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("attester trust recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending attester trust commands", slog.Int("healed", healed))
		}
		healed, err = reconcilePendingIdentityTerminals(ctx, s.store, s.log)
		if err = s.recovery.settle(s.logger, "identity_ends", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("terminal identity recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending terminal identity commands", slog.Int("healed", healed))
		}
		healed, err = reconcilePendingCertificateRevocationAuthority(ctx, s.store, s.log)
		if err = s.recovery.settle(s.logger, "certificate_revocations", err); err != nil {
			if s.logger != nil {
				s.logger.Warn("certificate revocation authority recovery sweep incomplete", slog.String("error", err.Error()))
			}
		} else if healed > 0 && s.logger != nil {
			s.logger.Warn("reconciled pending certificate revocation authority", slog.Int("healed", healed))
		}
	}
	healed, err := s.api.ReconcileApplicationSecretMutationFences(ctx)
	if s.mApplicationSecretReconcileBlocked != nil {
		s.mApplicationSecretReconcileBlocked.Set(float64(s.api.ApplicationSecretMutationReconcileBlockedCount()))
	}
	if s.mApplicationSecretReconcileDegraded != nil {
		degraded := 0.0
		if s.api.ApplicationSecretMutationReconcileDegraded() {
			degraded = 1
		}
		s.mApplicationSecretReconcileDegraded.Set(degraded)
	}
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("application-secret crash recovery sweep incomplete",
				slog.Int("blocked", s.api.ApplicationSecretMutationReconcileBlockedCount()),
				slog.String("error", err.Error()))
		}
		return
	}
	if healed > 0 && s.logger != nil {
		s.logger.Info("application-secret crash recovery sweep completed commands", slog.Int("healed", healed))
	}
}

// RunIdempotencyGC reclaims completed idempotency keys past the retention window
// on a fixed cadence until ctx is canceled (SPINE-002), keeping idempotency_keys
// bounded for a high-volume fleet. AN-5 holds within the window. It sweeps once on
// start so a long-running deployment reclaims promptly, then on each tick; a sweep
// error is logged and the next tick retries (same pattern as the outbox dispatcher
// and the audit retention worker). It is meant to run in its own goroutine.
func (s *Server) RunIdempotencyGC(ctx context.Context) {
	if s.idemGC == nil {
		return
	}
	s.idemGCOnce(ctx)
	t := time.NewTicker(idemGCInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.idemGCOnce(ctx)
		}
	}
}

// idemGCOnce runs a single idempotency-key reclamation sweep and records the
// count. Errors are logged, not returned: the loop retries on the next tick.
func (s *Server) idemGCOnce(ctx context.Context) {
	n, err := s.idemGC.Sweep(ctx)
	if err != nil {
		s.logger.Warn("idempotency-key gc sweep failed", slog.String("error", err.Error()))
		return
	}
	if n > 0 {
		if s.mIdemPurged != nil {
			s.mIdemPurged.Add(float64(n))
		}
		s.logger.Info("idempotency-key gc reclaimed expired keys", slog.Int64("reclaimed", n))
	}
}

// outboxGCInterval is how often the outbox delivered-row purge runs (SPINE-003).
// Reclaiming delivered rows is a low-urgency maintenance task and the retention
// window is hours-to-days, so an hourly cadence keeps the table bounded without
// pressure (same cadence as the idempotency-key GC).
const outboxGCInterval = time.Hour

// RunOutboxGC reclaims delivered outbox rows past the retention window on a fixed
// cadence until ctx is canceled (SPINE-003), keeping the outbox table bounded for a
// high-volume fleet. At-least-once delivery (AN-6) is unaffected — only already-
// delivered rows are reclaimed. It sweeps once on start so a long-running deployment
// reclaims promptly, then on each tick; a sweep error is logged and the next tick
// retries (same pattern as the idempotency-key GC and the audit retention worker).
// It is meant to run in its own goroutine.
func (s *Server) RunOutboxGC(ctx context.Context) {
	if s.outboxGC == nil {
		return
	}
	s.outboxGCOnce(ctx)
	t := time.NewTicker(outboxGCInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.outboxGCOnce(ctx)
		}
	}
}

// outboxGCOnce runs a single outbox delivered-row reclamation sweep and records the
// count. Errors are logged, not returned: the loop retries on the next tick.
func (s *Server) outboxGCOnce(ctx context.Context) {
	n, err := s.outboxGC.Sweep(ctx)
	if err != nil {
		s.logger.Warn("outbox gc sweep failed", slog.String("error", err.Error()))
		return
	}
	if n > 0 {
		if s.mOutboxPurged != nil {
			s.mOutboxPurged.Add(float64(n))
		}
		s.logger.Info("outbox gc reclaimed delivered rows", slog.Int64("reclaimed", n))
	}
}

// RunVaultScratchGC removes expired wrapping shares and per-token scratch
// values in bounded batches. One pass runs on startup and the worker retries
// every minute while this node leads maintenance.
func (s *Server) RunVaultScratchGC(ctx context.Context) {
	if s.store == nil {
		return
	}
	s.vaultScratchGCOnce(ctx)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.vaultScratchGCOnce(ctx)
		}
	}
}

func (s *Server) vaultScratchGCOnce(ctx context.Context) {
	removed, err := s.store.SweepExpiredVaultScratch(ctx, time.Now().UTC(), 4096)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("sealed scratch retention sweep failed", slog.String("error", err.Error()))
		}
		return
	}
	if removed > 0 && s.logger != nil {
		s.logger.Info("sealed scratch retention sweep completed", slog.Int64("removed", removed))
	}
}

// RunOutboxReceiptReconciliation retires source-verified, replayed outbox
// intents through the orchestrator. The projected intermediate state prevents
// another external call while this single bounded worker awaits its next tick.
func (s *Server) RunOutboxReceiptReconciliation(ctx context.Context) {
	if s.outbox == nil {
		return
	}
	const interval = time.Second
	// What a stopped replica left unanswered changes rarely.
	const settleEvery = 15
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for tick := 0; ; tick++ {
		if _, err := s.outbox.ReconcileObservedReceipts(ctx); err != nil && ctx.Err() == nil {
			s.logger.Warn("outbox source receipt reconciliation failed", slog.String("error", err.Error()))
		}
		if tick%settleEvery == 0 && s.orch != nil {
			if _, err := s.orch.SettleRecordedIssuances(ctx); err != nil && ctx.Err() == nil {
				s.logger.Warn("settling recorded certificate requests failed", slog.String("error", err.Error()))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunProjectionTail runs the tailing projection worker until ctx is canceled
// (SPINE-009): a durable consumer that projects any event appended out of band and
// keeps the projection-lag gauge current. The worker is submitted to the
// projections bulkhead (SPINE-005), so the advertised projection worker/queue
// knobs bound ownership of the served tail instead of being documentation-only
// capacity. A tail error (e.g. a poison event leaving the durable cursor stuck) is
// logged and the loop re-enters after a short backoff; the lag gauge plateaus,
// which is the operator's divergence signal. It is meant to run in its own
// goroutine.
func (s *Server) RunProjectionTail(ctx context.Context) {
	if s.tailWorker == nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if err := s.runProjectionTailOnce(ctx); err != nil && ctx.Err() == nil {
			msg := "projection tail worker stopped; retrying"
			if errors.Is(err, bulkhead.ErrRejected) {
				msg = "projection tail bulkhead saturated; retrying"
			} else if errors.Is(err, store.ErrPendingEventKeyDestructionResidue) {
				msg = "projection tail refused pending event key destruction residue; preserve PostgreSQL and NATS, follow docs/troubleshooting.md#pending-event-key-destruction-replay-recovery"
			} else if errors.Is(err, store.ErrAuditFeedBatchConflict) {
				msg = "projection tail refused audit feed batch replay; preserve PostgreSQL and NATS, follow docs/troubleshooting.md#audit-feed-batch-replay-recovery (external datastores: trstctl --rebuild)"
			}
			s.logger.Warn(msg, slog.String("error", err.Error()))
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}

func (s *Server) runProjectionTailOnce(ctx context.Context) error {
	if s.bulk == nil || s.bulk.Pool(bulkhead.SubsystemProjections) == nil {
		return s.tailWorker.Run(ctx)
	}

	errCh := make(chan error, 1)
	if err := s.bulk.Submit(bulkhead.SubsystemProjections, func() {
		errCh <- s.tailWorker.Run(ctx)
	}); err != nil {
		return err
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

const federationStallSampleInterval = 15 * time.Second

// sampleFederationStalls publishes the worker's stalled-peer counts so a peer
// whose import has stopped is an alertable signal, not only a log line (C0428).
func (s *Server) sampleFederationStalls(ctx context.Context, reporter FederationStallReporter, every time.Duration) {
	stalled := s.registry.Gauge("trstctl_federation_peers_stalled",
		"Federation peers whose import cannot move past a source event right now.")
	breached := s.registry.Gauge("trstctl_federation_peers_rpo_breached",
		"Stalled federation peers whose stall has outlasted the configured recovery point objective.")
	held := s.registry.Gauge("trstctl_federation_tenants_held",
		"Source tenants a federation import is passing over because their events cannot be read on this cluster.")
	holds, _ := reporter.(FederationHoldReporter)
	lag, _ := reporter.(FederationLagReporter)
	behind := s.registry.Gauge("trstctl_federation_events_behind",
		"Events that federation peers hold and this cluster has not imported yet.")
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		n, late := reporter.StallCounts()
		stalled.Set(float64(n))
		breached.Set(float64(late))
		if holds != nil {
			held.Set(float64(holds.HeldTenantCount()))
		}
		if lag != nil {
			events, _ := lag.Behind()
			behind.Set(float64(events))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunFederation imports configured peer event logs into the local log and projects
// them until ctx is canceled. It is a leader-only worker under Run, so one replica
// owns peer imports while all replicas can serve the replicated read model.
func (s *Server) RunFederation(ctx context.Context) {
	if s.federation == nil {
		return
	}
	if reporter, ok := s.federation.(FederationStallReporter); ok && s.registry != nil {
		go s.sampleFederationStalls(ctx, reporter, federationStallSampleInterval)
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if err := s.federation.Run(ctx); err != nil && ctx.Err() == nil {
			s.logger.Warn("federation worker stopped; retrying", slog.String("error", err.Error()))
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}

// RunOTLPAuditStream exports event-sourced audit records to the configured
// OTLP collector until ctx is canceled. It is a leader-only worker under Run, so
// HA deployments do not duplicate the same event stream from every replica. The
// exporter carries stream sequence attributes, so downstream SIEMs can dedupe on
// restart and alert on gaps.
func (s *Server) RunOTLPAuditStream(ctx context.Context) {
	if s.otlpAudit == nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if err := s.otlpAudit.Run(ctx); err != nil && ctx.Err() == nil {
			s.logger.Warn("otlp audit streamer stopped; retrying", slog.String("error", err.Error()))
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		return
	}
}

func (s *Server) probeEventLog(ctx context.Context) error {
	err := s.log.Ping(ctx)
	if sampleErr := s.sampleEventLogReplicas(ctx); sampleErr != nil && err == nil {
		err = sampleErr
	}
	if err == nil {
		// Reading the account is a separate NATS permission that serving does not need.
		_ = s.sampleEventLogStorage(ctx)
	}
	if sampleErr := s.sampleOutboxReconciliationLag(ctx); sampleErr != nil && err == nil {
		err = sampleErr
	}
	if sampleErr := s.sampleOutboxDeadLetterDepth(ctx); sampleErr != nil && err == nil {
		err = sampleErr
	}
	return err
}

// sampleOutboxDeadLetterDepth refreshes the destination-family dead-letter
// gauge (OPS-DLQ-001). Buckets that drained since the last sample are zeroed so
// the alert clears when an operator sweeps or replays the rows.
func (s *Server) sampleOutboxDeadLetterDepth(ctx context.Context) error {
	if s.store == nil || s.mOutboxDeadLetter == nil {
		return nil
	}
	depths, err := s.store.OutboxDeadLetterDepth(ctx)
	if err != nil {
		return err
	}
	byDestination := map[string]float64{}
	for _, d := range depths {
		byDestination[outboxMetricDestination(d.Destination)] += float64(d.Depth)
	}
	s.outboxDeadLetterMu.Lock()
	defer s.outboxDeadLetterMu.Unlock()
	current := map[string][2]string{}
	for destination, depth := range byDestination {
		current[destination] = [2]string{"", destination}
		s.mOutboxDeadLetter.WithLabelValues(destination).Set(depth)
	}
	for key, labels := range s.outboxDeadLetterSeen {
		if _, ok := current[key]; !ok {
			s.mOutboxDeadLetter.WithLabelValues(labels[1]).Set(0)
		}
	}
	s.outboxDeadLetterSeen = current
	return nil
}

func (s *Server) sampleEventLogReplicas(ctx context.Context) error {
	if s.log == nil {
		return nil
	}
	status, err := s.log.StreamReplicaStatus(ctx)
	if err != nil {
		return err
	}
	if s.mEventLogReplicasDesired != nil {
		s.mEventLogReplicasDesired.Set(float64(status.Desired))
	}
	if s.mEventLogReplicasActual != nil {
		s.mEventLogReplicasActual.Set(float64(status.Actual))
	}
	return nil
}

// sampleEventLogStorage publishes how full the event log's storage is. The log keeps
// every event for good and trstctl changes nothing once it is full.
func (s *Server) sampleEventLogStorage(ctx context.Context) error {
	if s.log == nil || s.mEventLogStorage == nil {
		return nil
	}
	use, err := s.log.StorageUse(ctx)
	if err != nil {
		return err
	}
	s.mEventLogStorage.WithLabelValues().Set(float64(use.Bytes))
	if use.LimitBytes > 0 {
		s.mEventLogStorageLimit.WithLabelValues().Set(float64(use.LimitBytes))
	}
	return nil
}

func (s *Server) sampleOutboxReconciliationLag(ctx context.Context) error {
	if s.log == nil || s.store == nil {
		return nil
	}
	head, err := s.log.LastSequence(ctx)
	if err != nil {
		return err
	}
	reconciled, err := s.store.OutboxReconciliationCheckpoint(ctx)
	if err != nil {
		return err
	}
	lag := uint64(0)
	if head > reconciled {
		lag = head - reconciled
	}
	if s.mOutboxReconcileLag != nil {
		s.mOutboxReconcileLag.Set(float64(lag))
	}
	return nil
}

const defaultAgentHeartbeatInterval = 30 * time.Second

func (s *Server) agentStaleBefore() time.Time {
	interval := s.agentHeartbeatInterval
	if interval <= 0 {
		interval = defaultAgentHeartbeatInterval
	}
	return time.Now().Add(-2 * interval)
}

// clockSkewWarning is the clock drift that flags an agent (A194).
func (s *Server) clockSkewWarning() time.Duration {
	if s.agentClockSkewWarning > 0 {
		return s.agentClockSkewWarning
	}
	return config.DefaultAgentClockSkewWarning
}

func (s *Server) sampleAgentFleetHealth(ctx context.Context) error {
	if s.store == nil || s.mAgentsTotal == nil || s.mAgentsStale == nil {
		return nil
	}
	health, err := s.store.AgentFleetHealth(ctx, s.agentStaleBefore(), s.clockSkewWarning())
	if err != nil {
		return err
	}
	s.mAgentsTotal.Set(float64(health.Total))
	s.mAgentsStale.Set(float64(health.Stale))
	if s.mAgentsSkewed != nil {
		s.mAgentsSkewed.Set(float64(health.ClockSkewed))
	}
	return nil
}

const agentFleetMonitorInterval = 30 * time.Second

// RunAgentFleetMonitor keeps the low-cardinality fleet-health gauges fresh for
// alerting. It reads only aggregate counts from the agents read model; heartbeats
// themselves remain event-sourced and projected by the agent channel.
func (s *Server) RunAgentFleetMonitor(ctx context.Context) {
	if err := s.sampleAgentFleetHealth(ctx); err != nil && s.logger != nil {
		s.logger.Warn("agent fleet-health metrics sample failed", slog.String("error", err.Error()))
	}
	t := time.NewTicker(agentFleetMonitorInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.sampleAgentFleetHealth(ctx); err != nil && s.logger != nil {
				s.logger.Warn("agent fleet-health metrics sample failed", slog.String("error", err.Error()))
			}
		}
	}
}

// renewalHealthInterval is how often the renewal gauges are read. A large
// estate waits longer between reads, so they take a few percent of one
// connection's time at most.
const (
	renewalHealthInterval = 30 * time.Second
	renewalHealthDuty     = 30
	endingTokensInterval  = 10 * time.Minute
)

func (s *Server) sampleEndingTokens(ctx context.Context) error {
	if s.store == nil || s.mTokensEnding == nil {
		return nil
	}
	count, err := s.store.APITokensEndingSoon(ctx, time.Now())
	if err != nil {
		return err
	}
	s.mTokensEnding.Set(float64(count))
	return nil
}

func (s *Server) sampleRenewalHealth(ctx context.Context) error {
	if s.store == nil || s.mRenewalsFailing == nil {
		return nil
	}
	health, err := s.store.RenewalHealth(ctx, time.Now())
	if err != nil {
		return err
	}
	s.mRenewalsFailing.Set(float64(health.Failing))
	s.mUninstalled.Set(float64(health.Uninstalled))
	s.mRenewalsOverdue.Set(float64(health.Overdue))
	s.mServedExpired.Set(float64(health.Expired))
	return nil
}

// sampleExternalCAClients notes when the certificates end that this deployment shows to
// external CAs. Their operator replaces the files; the next request uses the new one.
func (s *Server) sampleExternalCAClients() (err error) {
	for ca, file := range s.caClientCerts {
		der, found, readErr := readCertPEM(file)
		if readErr == nil && !found {
			readErr = fmt.Errorf("%s: %w", file, os.ErrNotExist)
		}
		if readErr == nil {
			var end time.Time
			if _, end, readErr = crypto.CertValidity(der); readErr == nil {
				s.mCAClientExpiry.WithLabelValues(ca).Set(float64(end.Unix()))
			}
		}
		if readErr != nil {
			err = errors.Join(err, fmt.Errorf("client certificate for external CA %q: %w", ca, readErr))
		}
	}
	return err
}

// RunRenewalHealthMonitor keeps the renewal gauges fresh on every replica, so
// an alert does not depend on which one leads or on the scheduler running. It
// also looks, less often, at the credentials that people have to replace.
func (s *Server) RunRenewalHealthMonitor(ctx context.Context) {
	var tokensCounted time.Time
	for {
		start := time.Now()
		if err := s.sampleRenewalHealth(ctx); err != nil && ctx.Err() == nil && s.logger != nil {
			s.logger.Warn("renewal-health metrics sample failed", slog.String("error", err.Error()))
		}
		if start.Sub(tokensCounted) >= endingTokensInterval {
			tokensCounted = start
			if err := errors.Join(s.sampleEndingTokens(ctx), s.sampleExternalCAClients()); err != nil && ctx.Err() == nil && s.logger != nil {
				s.logger.Warn("looking for credentials that end soon failed", slog.String("error", err.Error()))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(max(renewalHealthInterval, renewalHealthDuty*time.Since(start))):
		}
	}
}

// SetSnapshotInterval configures how often RunSnapshotWorker writes a read-model
// snapshot (SPINE-007). Run calls it from config.HA.SnapshotInterval; <=0 disables
// the worker. It is a plain setter so the production composition and a test can both
// drive the cadence.
func (s *Server) SetSnapshotInterval(d time.Duration) { s.snapshotInterval = d }

// RunSnapshotWorker periodically captures a read-model snapshot at the current
// projection checkpoint until ctx is canceled (SPINE-007 / EXC-SCALE-01), so a later
// cold boot / DR restore rehydrates from it and replays ONLY the tail — making boot
// constant-time w.r.t. the lifetime event count. It is a LEADER-ONLY worker (gated by
// leader election in Run, RESIL-004): a single replica writes snapshots so concurrent
// captures cannot race. It is a no-op when the interval is <=0 (snapshots disabled).
// A capture error is logged and the next tick retries (same pattern as the other
// background workers). It is meant to run in its own goroutine.
//
// A capture holds back projection while it reads every row. On a large installation it
// therefore comes less often than the interval, and where the read model no longer fits
// into a snapshot, once a day.
func (s *Server) RunSnapshotWorker(ctx context.Context) {
	if s.proj == nil || s.snapshotInterval <= 0 {
		return
	}
	wait := s.snapshotInterval
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		start := time.Now()
		if s.snapshotOnce(ctx) {
			wait = max(s.snapshotInterval, snapshotDuty*time.Since(start))
		} else {
			wait = max(s.snapshotInterval, snapshotTooLargeRetry)
		}
	}
}

const (
	// snapshotDuty is how many times longer than a capture the worker waits after it.
	snapshotDuty = 50
	// snapshotTooLargeRetry is long because an installation rarely becomes small again.
	snapshotTooLargeRetry = 24 * time.Hour
)

// snapshotOnce writes one read-model snapshot and records the count. Errors are
// logged, not returned: the log is the source of truth (AN-2), so a failed snapshot
// only forgoes the boot accelerator — the next tick retries and boot still falls back
// to a full catch-up if no snapshot is available. It reports false when the read model
// is too large for a snapshot.
func (s *Server) snapshotOnce(ctx context.Context) bool {
	n, err := s.proj.Snapshot(ctx)
	if s.mSnapshotTooLarge != nil {
		s.mSnapshotTooLarge.Set(0)
	}
	if errors.Is(err, store.ErrSnapshotTooLarge) {
		if s.mSnapshotTooLarge != nil {
			s.mSnapshotTooLarge.Set(1)
		}
		s.logger.Warn("this installation is too large for a snapshot of its read model; nothing is lost, but a rebuild of the read model replays the whole event log",
			slog.String("detail", err.Error()), slog.Duration("next_attempt_in", snapshotTooLargeRetry))
		return false
	}
	if err != nil {
		if s.mSnapshotFailures != nil {
			s.mSnapshotFailures.Inc()
		}
		s.logger.Warn("read-model snapshot failed", slog.String("error", err.Error()))
		return true
	}
	if n > 0 {
		if s.mSnapshots != nil {
			s.mSnapshots.Add(float64(n))
		}
		if s.mSnapshotLastOK != nil {
			s.mSnapshotLastOK.Set(float64(time.Now().Unix()))
		}
		s.logger.Info("read-model snapshot written", slog.Int("tenants", n))
	}
	return true
}

// RunCRLScheduler runs the served CRL freshness scheduler until ctx is canceled
// (EXC-REVOKE-01): it regenerates each tenant's CRL ahead of its nextUpdate (and
// generates a first one on demand), so the CRL the CDP serves is never stale. CRLs
// are signed through the out-of-process signer (AN-4). It is a no-op when no
// issuing CA is provisioned (revocation is not served), so it is always safe to
// start in its own goroutine. A sweep error is logged and the next tick retries
// (the same pattern as the outbox dispatcher and the other background workers).
func (s *Server) RunCRLScheduler(ctx context.Context) {
	if s.revoc == nil && s.caHierarchy == nil {
		return
	}
	report := func(_ string, n int, err error) {
		if err != nil {
			if s.mCRLFailures != nil {
				s.mCRLFailures.Inc()
			}
			s.logger.Warn("crl scheduler sweep failed", slog.String("error", err.Error()))
			return
		}
		if n > 0 {
			if s.mCRLRegen != nil {
				s.mCRLRegen.Add(float64(n))
			}
			if s.mCRLLastOK != nil {
				s.mCRLLastOK.Set(float64(time.Now().Unix()))
			}
			s.logger.Info("crl scheduler regenerated CRLs", slog.Int("regenerated", n))
		}
	}
	var managedDone chan struct{}
	if s.caHierarchy != nil {
		managedDone = make(chan struct{})
		go func() {
			defer close(managedDone)
			sweep := func() {
				n, err := s.regenerateDueManagedCRLs(ctx)
				report("managed CA CRL scheduler sweep", n, err)
			}
			sweep()
			ticker := time.NewTicker(crlSchedulerInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					sweep()
				}
			}
		}()
	}
	if s.spiffeRevoc != nil {
		spiffeDone := make(chan struct{})
		go func() {
			defer close(spiffeDone)
			s.spiffeRevoc.runScheduler(ctx, report)
		}()
		defer func() { <-spiffeDone }()
	}
	if s.revoc != nil {
		s.revoc.runScheduler(ctx, report)
	} else {
		<-ctx.Done()
	}
	if managedDone != nil {
		<-managedDone
	}
}

const (
	defaultLifecycleSchedulerInterval       = time.Minute
	lifecycleARIRenewalReasonPrefix         = "scheduled renewal from ARI window "
	lifecycleUpstreamARIRenewalReasonPrefix = "scheduled renewal from upstream ARI window "
	lifecycleFixedRenewalReasonPrefix       = "scheduled renewal before "
	lifecycleRevokedRenewalReasonPrefix     = "scheduled replacement of a revoked certificate that is still served: "
	lifecycleTransitionOriginScheduler      = "lifecycle_scheduler"
)

func (s *Server) lifecycleSweepInterval() time.Duration {
	if s.lifecycleInterval > 0 {
		return s.lifecycleInterval
	}
	return defaultLifecycleSchedulerInterval
}

// RunLifecycleScheduler runs the leader-only certificate renewal scheduler until
// ctx is canceled (JOURNEY-002/F6/NOTIF-01). It does not sign certificates or send
// notifications directly. It scans deployed X.509 identities with active served
// certificates expiring within the configured renewal window and queues the normal
// deployed->renewing lifecycle transition; the outbox then mints the successor
// through ca.renew. It also scans active certificates inside the alert window and
// queues notification.expiry rows; the outbox then fans them to configured notify
// channels. Retained revocation/retirement authority also stops idle issuance
// work, including when new renewal starts are disabled. A sweep error is logged
// and the next tick retries.
func (s *Server) RunLifecycleScheduler(ctx context.Context) {
	if s.orch == nil || s.store == nil {
		return
	}
	if s.federation != nil {
		// A cluster that imports from a peer is passive: the peer renews and
		// delivers. Turning federation off promotes it.
		s.logger.Warn("automatic renewal is held while this cluster imports from a federation peer; to promote this cluster, set federation.enabled=false and restart")
		return
	}
	for {
		started := time.Now()
		_, _ = s.RunLifecycleOnce(ctx)
		next := time.NewTimer(s.nextLifecycleSweep(ctx, started))
		select {
		case <-ctx.Done():
			next.Stop()
			return
		case <-next.C:
		}
	}
}

// RunLifecycleOnce performs one lifecycle-scheduler sweep and returns how many
// identities were moved to renewing. Expiry alerts are also enqueued when configured,
// but are counted on their own metric so callers that care about renewal behavior keep
// the old return contract. Exported for served-path tests.
func (s *Server) RunLifecycleOnce(ctx context.Context) (int, error) {
	return s.runLifecycleOnceAt(ctx, time.Now().UTC())
}

// runLifecycleOnceAt separates the renewal evaluation clock from certificate
// facts. Source tests can evaluate a real leaf later in its lifetime without
// rewriting signed validity or changing the host clock. Alert workers retain
// their own clocks, as they do in an ordinary sweep.
func (s *Server) runLifecycleOnceAt(ctx context.Context, renewalAt time.Time) (int, error) {
	if s.orch == nil || s.store == nil {
		return 0, nil
	}
	now := renewalAt.UTC()
	_, ariDiscoveryErr := s.discoverExternalARICandidates(ctx, now)
	var sweepErrors []error
	if ariDiscoveryErr != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("external ARI discovery: %w", ariDiscoveryErr))
	}
	if ariDiscoveryErr != nil && s.logger != nil {
		s.logger.Warn("external ACME ARI discovery failed", slog.String("error", ariDiscoveryErr.Error()))
	}
	// Stopping issuance remains active during maintenance windows and when
	// automatic renewal is disabled. Only idle work is canceled; live leases
	// retain their original completion/report path until they finish or expire.
	stoppedTenants, err := s.store.TenantsWithStoppedIdentityWork(ctx, now)
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("stopped identity work candidates: %w", err))
	}
	for _, tenant := range stoppedTenants {
		if _, err := s.orch.ReconcileStoppedIdentityWork(ctx, tenant, now); err != nil {
			sweepErrors = append(sweepErrors, fmt.Errorf("stopped identity work tenant %s: %w", tenant, err))
		}
	}
	// Before renewals: a site that was taken back is renewed by its original again.
	if err := s.settleReplacements(ctx, now); err != nil {
		sweepErrors = append(sweepErrors, err)
	}
	if err := s.failUnfinishedRenewals(ctx, now); err != nil {
		sweepErrors = append(sweepErrors, err)
	}
	if err := s.holdBlockedRenewals(ctx); err != nil {
		sweepErrors = append(sweepErrors, err)
	}
	// Before renewals: the warning is about the certificate installed now.
	unconfirmed, err := s.runUnconfirmedInstallNoticesAt(ctx, now)
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("unconfirmed installations: %w", err))
	}
	queued := 0
	if s.lifecycleRenewBefore > 0 {
		// D6: a closed maintenance window DEFERS renewals, it never drops them.
		//
		// The deferral is recorded rather than silent. A change freeze that
		// quietly stopped renewals would look exactly like a scheduler working
		// correctly, right up until certificates started expiring — and expiry
		// is the more expensive of the two failures by a wide margin. An
		// operator has to be able to see that work is being held and when it
		// will resume.
		if reason := s.maintenanceWindows.DeferralReason(now); reason != "" {
			s.recordRenewalDeferral(ctx, now, reason)
		} else {
			cutoff := now.Add(s.lifecycleRenewBefore)
			tenants, err := s.store.TenantsWithRenewalIdentityCandidates(ctx, cutoff, now)
			if err != nil {
				sweepErrors = append(sweepErrors, fmt.Errorf("renewal candidates: %w", err))
			}
			for _, tenant := range tenants {
				ready, err := s.lifecycleTenantReady(ctx, tenant, "renewal")
				if err != nil {
					sweepErrors = append(sweepErrors, err)
					continue
				}
				if !ready {
					continue
				}
				n, err := s.queueTenantLifecycleRenewals(ctx, tenant, cutoff, now)
				queued += n
				if err != nil {
					if tenantErr := s.lifecycleTenantError("renewal", tenant, err); tenantErr != nil {
						sweepErrors = append(sweepErrors, tenantErr)
					}
				}
			}
			// A47: tenant posture rules that ask for remediation queue a
			// renewal for the managed identities whose served certificate
			// fires them, under the same automation switch and maintenance
			// deferral as expiry-driven renewals.
			remediated, err := s.runPostureRemediationOnce(ctx, now)
			if err != nil {
				sweepErrors = append(sweepErrors, fmt.Errorf("posture remediation: %w", err))
			}
			queued += remediated
			// A100: tenant nhi_posture rules that ask for revoke or right_size
			// act on the NHIs that fire them, under the same switch and
			// deferral. A failed row is logged; it does not stop the sweep.
			if _, err := s.runNHIPostureAutomationOnce(ctx, now); err != nil && s.logger != nil {
				s.logger.Warn("NHI posture automation sweep incomplete", slog.String("error", err.Error()))
			}
		}
	}
	alerted, err := s.runLifecycleAlertsOnce(ctx)
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("expiry alerts: %w", err))
	}
	recovered, err := s.runRenewalRecoveryNoticesAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("renewal recovery notices: %w", err))
	}
	alerted += recovered + unconfirmed
	if err := s.runTicketSweepAt(ctx, time.Now().UTC()); err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("tickets: %w", err))
	}
	reminded, err := s.runFailingRenewalRemindersAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("failing renewal reminders: %w", err))
	}
	alerted += reminded
	leftRecords, err := s.runLeftValidationRecordNoticesAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("validation record notices: %w", err))
	}
	alerted += leftRecords
	offline, err := s.runOfflineAgentNoticesAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("offline agent notices: %w", err))
	}
	alerted += offline
	ended, err := s.runEndedInServiceNoticesAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("ended certificates: %w", err))
	}
	alerted += ended
	served, err := s.runRevokedInServiceNoticesAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("revoked certificates in service: %w", err))
	}
	alerted += served
	if err := s.startIncidentTracking(ctx); err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("incident tracking: %w", err))
	}
	compromised, err := s.runKeyCompromiseNoticesAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("key compromise notices: %w", err))
	}
	alerted += compromised
	expired, err := s.runExpiredInServiceNoticesAt(ctx, time.Now().UTC())
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("expired certificates in service: %w", err))
	}
	alerted += expired
	// The CA calendar runs on the same sweep but its own clock: leaf expiry is
	// measured in days, a trust anchor's in months (H5). Its alerts count toward
	// the same metric so a stalled horizon sweep is as visible as a stalled leaf
	// sweep.
	horizonAlerts, err := s.runCAHorizonAlertsOnce(ctx)
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("CA horizon alerts: %w", err))
	}
	// A216: an authority inside the configured rollover band gets a drafted
	// re-key ceremony that custodians approve and a person executes. A draft
	// that could not be opened is logged and retried on the next sweep.
	if _, err := s.RunCARolloverDraftsOnce(ctx); err != nil && s.logger != nil {
		s.logger.Warn("CA rollover drafts incomplete", slog.String("error", err.Error()))
	}
	ownershipAlerts, err := s.runOwnershipReattestationOnce(ctx)
	if err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("ownership reattestation: %w", err))
	}
	if _, err := s.runOwnerRoleRemindersOnce(ctx, now); err != nil {
		sweepErrors = append(sweepErrors, fmt.Errorf("ownership acceptance reminders: %w", err))
	}
	s.runRiskAcceptanceExpiryOnce(ctx, now)
	s.runProfilePostureOnce(ctx)
	s.runPKISecretInventoryRecoveryOnce(ctx)
	sweepErr := errors.Join(sweepErrors...)
	s.observeLifecycleSweep(queued, alerted+horizonAlerts+ownershipAlerts, sweepErr)
	return queued, sweepErr
}

// lifecycleTenantReady keeps scheduled tenant work within the tenant's current
// service state. A refused tenant is logged and retried on a later sweep.
func (s *Server) lifecycleTenantReady(ctx context.Context, tenant, stage string) (bool, error) {
	if err := s.store.RequireLiveTenantService(ctx, tenant); err != nil {
		if tenantErr := s.lifecycleTenantError(stage, tenant, err); tenantErr != nil {
			return false, tenantErr
		}
		return false, nil
	}
	return true, nil
}

func (s *Server) lifecycleTenantError(stage, tenant string, err error) error {
	if errors.Is(err, tenancy.ErrServiceUnavailable) {
		if s.logger != nil {
			s.logger.Warn("lifecycle tenant work deferred", slog.String("stage", stage),
				slog.String("tenant_id", tenant), slog.String("reason", tenancy.RefusalReason(err)))
		}
		return nil
	}
	return fmt.Errorf("%s tenant %s: %w", stage, tenant, err)
}

// queueTenantLifecycleRenewals is the expiry stage of the lifecycle sweep for one
// tenant: it queues a renewal for each managed identity whose served certificate
// is due before cutoff (fixed window or ARI), and returns how many it queued. The
// caller records the sweep metric, including on error.
//
// An identity that cannot be renewed is reported and the ones after it are still
// renewed: a sweep that ended there would let every certificate behind it run out.
func (s *Server) queueTenantLifecycleRenewals(ctx context.Context, tenant string, cutoff, now time.Time) (int, error) {
	candidates, err := s.store.ListRenewalIdentityCandidates(ctx, tenant, cutoff, now)
	if err != nil {
		return 0, err
	}
	queued := 0
	var failures store.RowFailures
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		if _, ok := seen[candidate.Identity.ID]; ok {
			continue
		}
		seen[candidate.Identity.ID] = struct{}{}
		done, err := s.queueLifecycleRenewal(ctx, tenant, candidate, cutoff, now)
		if err != nil {
			if stop := failures.Keep(ctx, "identity "+candidate.Identity.ID, err); stop != nil {
				return queued, stop
			}
			continue
		}
		if done {
			queued++
		}
	}
	return queued, failures.Err()
}

// queueLifecycleRenewal queues the renewal of one identity when it is due and
// nothing holds it, and says whether it did.
func (s *Server) queueLifecycleRenewal(ctx context.Context, tenant string, candidate store.RenewalIdentityCandidate, cutoff, now time.Time) (bool, error) {
	ident := candidate.Identity
	// Resolve the certificate actually served by this identity before
	// applying ARI or the fixed renewal window.
	servedCertificate, predecessor, eligible, err := s.lifecycleServedRenewalCertificate(ctx, tenant, candidate)
	if err != nil || !eligible {
		return false, err
	}
	// A run of an ordered rollout that was taken back holds automatic renewal
	// until a person starts one.
	rollout, ordered, err := s.store.OrderedRolloutForIdentity(ctx, tenant, ident.ID)
	if err != nil || (ordered && rollout.HeldWhy != "") {
		return false, err
	}
	// B4-8: an operator rollback holds automatic renewal on that target until
	// an operator resumes it; alerts still fire, nothing redeploys on its own.
	if pausedTarget, paused := orchestrator.RenewalPausedTarget(ident); paused {
		s.logger.Info("lifecycle renewal held: paused by an operator rollback", slog.String("tenant_id", tenant), slog.String("identity_id", ident.ID), slog.String("target_id", pausedTarget))
		return false, nil
	}
	reason, due, err := s.lifecycleRenewalReasonForCertificate(ctx, tenant, servedCertificate, now, cutoff)
	if err == nil && !due && ordered {
		reason, due, err = orderedRolloutRenewalReason(rollout, servedCertificate, now)
	}
	if err != nil || !due {
		return false, err
	}
	// A renewal that nothing can carry out is not started: the owner hears why.
	if block, err := s.renewalBlock(ctx, tenant, ident); err != nil || block.Blocked() {
		if err == nil {
			if store.IsKeyStorageBlock(block.Code) {
				s.readKeyStorageAgain(ctx, tenant, ident, time.Now())
			}
			err = s.warnBlockedRenewal(ctx, tenant, ident, servedCertificate, block)
		}
		return false, err
	}
	if waits, err := s.failedRenewalWaits(ctx, tenant, ident, servedCertificate, now); err != nil || waits {
		return false, err
	}
	if waits, err := s.readKeyStorageBeforeOrder(ctx, tenant, ident, servedCertificate.Fingerprint); err != nil || waits {
		return false, err
	}
	payload, err := json.Marshal(transitionTrigger{
		IdentityID:             ident.ID,
		To:                     string(orchestrator.StateRenewing),
		Reason:                 reason,
		Origin:                 lifecycleTransitionOriginScheduler,
		PredecessorFingerprint: predecessor,
	})
	if err != nil {
		return false, err
	}
	err = s.orch.TransitionWithSideEffectPayload(ctx, tenant, ident.ID, orchestrator.StateRenewing, reason, payload)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, store.ErrIdentityEnrollmentConflict):
		s.logger.Warn("lifecycle renewal held by destination binding conflict", slog.String("tenant_id", tenant), slog.String("identity_id", ident.ID), slog.String("reason", err.Error()))
		return false, nil
	case errors.Is(err, store.ErrOwnershipNotReady):
		s.logger.Warn("lifecycle renewal held: nobody confirmed the owner record in time and lifecycle.ownership_lapse is stop", slog.String("tenant_id", tenant), slog.String("identity_id", ident.ID), slog.String("reason", err.Error()))
		return false, nil
	case errors.Is(err, orchestrator.ErrInvalidTransition), errors.Is(err, orchestrator.ErrRenewalWorkPending):
		return false, nil
	}
	return false, err
}

// lifecycleServedRenewalCertificate uses the signed connector timeline when
// one exists. The legacy owner/SAN match is allowed only for identities with
// no delivery history; a failed or unverified rollout never becomes the
// unattended renewal predecessor.
//
// It returns the certificate in service, whose dates decide whether a renewal is
// due, and the fingerprint the renewal replaces in the inventory. The two differ
// only when the last host renewal was signed but ended before its host changed.
func (s *Server) lifecycleServedRenewalCertificate(ctx context.Context, tenant string, candidate store.RenewalIdentityCandidate) (served store.Certificate, predecessor string, eligible bool, err error) {
	none := store.Certificate{}
	identityID := candidate.Identity.ID
	fingerprint, deployed, err := s.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenant, identityID)
	if err != nil {
		return none, "", false, err
	}
	// What was installed last and never confirmed is what runs out on that host,
	// so it is what the next renewal replaces.
	site, unconfirmed, err := s.unconfirmedInstallation(ctx, tenant, identityID)
	if err != nil {
		return none, "", false, err
	}
	if unconfirmed {
		eligible = candidate.Certificate.Fingerprint == site.Fingerprint
		return candidate.Certificate, site.Fingerprint, eligible, nil
	}
	// The query selects a revoked certificate only while its endpoint serves it.
	revoked := candidate.Certificate.Status == "revoked"
	// A certificate that waits to be delivered is the one wanted at the target: it is renewed at
	// its own time, so an outage does not stop renewal and does not renew at every check.
	waiting, isWaiting, err := s.store.IdentityWaitingDelivery(ctx, tenant, identityID)
	if err != nil {
		return none, "", false, err
	}
	if isWaiting {
		return candidate.Certificate, waiting.Fingerprint, candidate.Certificate.Fingerprint == waiting.Fingerprint, nil
	}
	uninstalled, found := store.UninstalledRenewal{}, false
	if !deployed && !revoked {
		hasHistory, err := s.store.HasConnectorDeliveryHistoryForIdentity(ctx, tenant, identityID)
		if err != nil {
			return none, "", false, err
		}
		if hasHistory {
			if uninstalled, found, err = s.store.UninstalledRenewalForIdentity(ctx, tenant, identityID); err != nil || !found {
				return none, "", false, err
			}
		}
	}
	unverified, err := s.store.HasUnverifiedConnectorDeliveryAfterConfirmedServe(ctx, tenant, identityID)
	if err != nil || unverified {
		return none, "", false, err
	}
	if revoked {
		return candidate.Certificate, candidate.Certificate.Fingerprint, true, nil
	}
	if found {
		return uninstalled.Served, uninstalled.Signed.Fingerprint, true, nil
	}
	if !deployed || fingerprint == candidate.Certificate.Fingerprint {
		return candidate.Certificate, candidate.Certificate.Fingerprint, true, nil
	}
	certificate, err := s.store.GetCertificateByFingerprint(ctx, tenant, fingerprint)
	if err != nil {
		return none, "", false, err
	}
	return certificate, certificate.Fingerprint, true, nil
}

// runOwnershipReattestationOnce is bounded twice: tenant discovery selects only
// due owners and each tenant page is capped. QueueOwnershipReattestation repeats
// the predicate under a row lock, so two leader replicas racing one sweep still
// append and enqueue one immutable request per verification edge.
func (s *Server) runOwnershipReattestationOnce(ctx context.Context) (int, error) {
	if s.ownershipAttestationCadence <= 0 || s.store == nil || s.orch == nil || s.outbox == nil {
		return 0, nil
	}
	now := time.Now().UTC()
	tenants, err := s.store.TenantsWithOwnershipReattestationCandidates(ctx, now, s.ownershipAttestationCadence)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenantID := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenantID, "ownership reattestation")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ready {
			continue
		}
		owners, err := s.store.ListOwnershipReattestationCandidates(ctx, tenantID, now, s.ownershipAttestationCadence, 200)
		if err != nil {
			if tenantErr := s.lifecycleTenantError("ownership reattestation", tenantID, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
			continue
		}
		var failures store.RowFailures
		var stop error
		for _, owner := range owners {
			inserted, err := s.orch.QueueOwnershipReattestation(ctx, tenantID, owner.ID, s.ownershipAttestationCadence)
			if err != nil {
				if stop = failures.Keep(ctx, "owner "+owner.ID, err); stop != nil {
					break
				}
				continue
			}
			if inserted {
				queued++
			}
		}
		if stop == nil {
			stop = failures.Err()
		}
		if stop != nil {
			if tenantErr := s.lifecycleTenantError("ownership reattestation", tenantID, stop); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
	}
	return queued, errors.Join(errs...)
}

// runOwnerRoleRemindersOnce repeats, once, each request to accept a role in an owner record
// that nobody answered for three days. Each tenant page is capped; the reminder is recorded in
// the same transaction that queues it, so a second leader asks nobody twice.
func (s *Server) runOwnerRoleRemindersOnce(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.orch == nil || s.outbox == nil {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithUnansweredRoles(ctx, now.Add(-orchestrator.OwnerRoleReminderAfter))
	if err != nil {
		return 0, err
	}
	resolver := notify.NewContactResolver(s.store, nil)
	if s.notifications != nil {
		resolver = s.notifications.ContactResolver(s.store)
	}
	reminded := 0
	var errs []error
	for _, tenantID := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenantID, "ownership acceptance reminders")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ready {
			continue
		}
		n, err := s.orch.RemindOwnerRoles(ctx, tenantID, now, resolver)
		reminded += n
		if err != nil {
			if tenantErr := s.lifecycleTenantError("ownership acceptance reminders", tenantID, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
	}
	return reminded, errors.Join(errs...)
}

// runCAHorizonAlertsOnce sweeps every tenant's CA authorities for year-scale
// expiry horizons and leaf-validity compression. Unlike leaf expiry alerting it
// has no configurable window to switch it off: an expiring root is not an
// operator preference, and the thresholds are policy in internal/lifecycle.
func (s *Server) runCAHorizonAlertsOnce(ctx context.Context) (int, error) {
	if s.notifications == nil || s.store == nil || s.outbox == nil || s.log == nil || s.orch == nil {
		return 0, nil
	}
	// A tail projector can stamp an appended horizon decision after its command
	// transaction fails. Heal the retained outbox command before the candidate
	// query sees that stamp and skips the band for the rest of this process's life.
	if _, err := s.orch.ReconcileOutbox(ctx, s.log); err != nil {
		return 0, fmt.Errorf("server: reconcile horizon notification intents: %w", err)
	}
	tenants, err := s.store.TenantsWithCAHorizonCandidates(ctx)
	if err != nil {
		return 0, err
	}
	m := lifecycle.NewManager(s.store, nil, s.outbox, s.idem, s.log, lifecycle.Config{LeafValidity: s.lifecycleLeafValidity})
	alerted := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "CA horizon alerts")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ready {
			continue
		}
		n, err := m.AlertCAHorizon(ctx, tenant)
		if err != nil {
			if tenantErr := s.lifecycleTenantError("CA horizon alerts", tenant, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
		alerted += n
	}
	return alerted, errors.Join(errs...)
}

func (s *Server) runLifecycleAlertsOnce(ctx context.Context) (int, error) {
	return s.runLifecycleAlertsAt(ctx, time.Now().UTC())
}

func (s *Server) runLifecycleAlertsAt(ctx context.Context, now time.Time) (int, error) {
	if s.lifecycleAlertBefore <= 0 || s.notifications == nil || s.store == nil || s.outbox == nil || s.log == nil {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithAlertableCertificates(ctx, now, now.Add(s.lifecycleAlertBefore))
	if err != nil {
		return 0, err
	}
	m := lifecycle.NewManager(s.store, nil, s.outbox, s.idem, s.log, lifecycle.Config{AlertBefore: s.lifecycleAlertBefore, RenewBefore: s.lifecycleRenewBefore, ExpiryOwners: s.notifications.ExpiryOwners()})
	alerted := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "expiry alerts")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ready {
			continue
		}
		if err := s.orch.RecheckExpiryRecoveries(ctx, tenant, now); err != nil {
			if tenantErr := s.lifecycleTenantError("expiry recovery", tenant, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
		if owners := s.notifications.ExpiryOwners(); owners != nil {
			if err := m.ResolveExpiryContacts(ctx, tenant, now); err != nil {
				if tenantErr := s.lifecycleTenantError("first expiry contacts", tenant, err); tenantErr != nil {
					errs = append(errs, tenantErr)
				}
			}
			if err := s.orch.EscalateExpiryResponsesWithRoles(ctx, tenant, owners, now, s.api.ExpiryRoleRegistry()); err != nil {
				if tenantErr := s.lifecycleTenantError("expiry responses", tenant, err); tenantErr != nil {
					errs = append(errs, tenantErr)
				}
			}
		}
		n, err := m.AlertExpiringAt(ctx, tenant, now)
		if err != nil {
			if tenantErr := s.lifecycleTenantError("expiry alerts", tenant, err); tenantErr != nil {
				errs = append(errs, tenantErr)
			}
		}
		alerted += n
	}
	return alerted, errors.Join(errs...)
}

func lifecycleRenewalReason(cert store.Certificate, now, fixedCutoff time.Time) (string, bool) {
	if cert.NotAfter == nil {
		return "", false
	}
	notAfter := cert.NotAfter.UTC()
	if cert.NotBefore != nil {
		notBefore := cert.NotBefore.UTC()
		info := ari.RenewalInfo{SuggestedWindow: ari.SuggestWindow(notBefore, notAfter, now, false)}
		if ari.RenewNow(info, now) {
			return fmt.Sprintf(lifecycleARIRenewalReasonPrefix+"%s..%s",
				info.SuggestedWindow.Start.Format(time.RFC3339),
				info.SuggestedWindow.End.Format(time.RFC3339)), true
		}
		// A lead covering the leaf's whole remaining lifetime at issuance is
		// already open for each fresh successor. Reapplying it would loop.
		// The constructor anchor is exact for our own CA. For a selected external
		// CA, the first immutable issuance record is a receipt, not the CA's
		// constructor clock. Its time is still enough to prove this leaf was
		// returned during an issuance command, unlike an inventory scan. The
		// signed ARI window continues to decide when it actually renews.
		anchor := cert.ValidityAnchor
		if anchor == nil && cert.Source == "issued" && cert.IssuanceIdempotencyKey != "" &&
			!cert.CreatedAt.IsZero() {
			anchor = &cert.CreatedAt
		}
		if anchor != nil &&
			!anchor.Before(notBefore) && anchor.Before(notAfter) &&
			fixedCutoff.Sub(now) >= notAfter.Sub(*anchor) {
			return "", false
		}
	}
	if notAfter.Before(fixedCutoff) {
		return lifecycleFixedRenewalReasonPrefix + notAfter.Format(time.RFC3339), true
	}
	return "", false
}

func (s *Server) observeLifecycleSweep(queued, alerted int, err error) {
	if err != nil {
		if s.mLifecycleFailures != nil {
			s.mLifecycleFailures.Inc()
		}
		if s.logger != nil {
			s.logger.Warn("lifecycle scheduler sweep failed", slog.String("error", err.Error()))
		}
	}
	if queued > 0 {
		if s.mLifecycleQueued != nil {
			s.mLifecycleQueued.Add(float64(queued))
		}
		if s.logger != nil {
			s.logger.Info("lifecycle scheduler queued renewals", slog.Int("queued", queued))
		}
	}
	if alerted > 0 {
		if s.mLifecycleAlerts != nil {
			s.mLifecycleAlerts.Add(float64(alerted))
		}
		if s.logger != nil {
			s.logger.Info("lifecycle scheduler queued expiry alerts", slog.Int("alerts", alerted))
		}
	}
	if err == nil && s.mLifecycleLastOK != nil {
		s.mLifecycleLastOK.Set(float64(time.Now().Unix()))
	}
}

// signerMonitorInterval is how often the control plane samples the out-of-process
// signer's health and restart count for the SF.3 metrics.
const signerMonitorInterval = 5 * time.Second

// RunSignerMonitor periodically samples the signer's health/restarts into the
// shared metrics registry until ctx is canceled (SF.3). It is a no-op when no
// signer is configured, so it is always safe to start in its own goroutine, and
// it stops promptly on shutdown (the graceful-shutdown contract).
func (s *Server) RunSignerMonitor(ctx context.Context) {
	if s.mSigner == nil {
		return
	}
	t := time.NewTicker(signerMonitorInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sampleSigner(ctx)
		}
	}
}

// sampleSigner records one signer telemetry sample: whether a healthy signer
// client is currently available, and the supervisor's cumulative restart count
// when the provider exposes one. The health probe is time-bounded so a hung
// signer cannot stall the sampler.
func (s *Server) sampleSigner(ctx context.Context) {
	if s.mSigner == nil {
		return
	}
	up := false
	if s.signer != nil {
		if c := s.signer.Client(); c != nil {
			hctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			up = c.Healthy(hctx)
			cancel()
		}
	}
	var restarts uint64
	if r, ok := s.signer.(interface{ Restarts() uint64 }); ok {
		restarts = r.Restarts()
	}
	s.mSigner.Observe(up, restarts)
	s.logSignerChange(up, restarts)
}

// signerSample is the last signer sample the monitor logged a change from.
type signerSample struct {
	seen     bool
	up       bool
	restarts uint64
}

// logSignerChange writes one line when the signer stops answering, answers
// again or was restarted. Nothing can be signed while it is down, so these
// belong in the log an operator reads after a failed issuance, not only in the
// metrics.
func (s *Server) logSignerChange(up bool, restarts uint64) {
	last := s.signerSample
	s.signerSample = signerSample{seen: true, up: up, restarts: restarts}
	if s.logger == nil || !last.seen {
		return
	}
	if restarts > last.restarts {
		attrs := []any{slog.Uint64("restarts", restarts)}
		if r, ok := s.signer.(interface{ LastExit() signing.ExitSummary }); ok {
			exit := r.LastExit()
			attrs = append(attrs, slog.String("kind", string(exit.Kind)), slog.String("cause", exit.Summary), slog.Time("stopped_at", exit.At))
		}
		s.logger.Warn("signer process stopped and was restarted; interrupted signing requests are retried", attrs...)
	}
	switch {
	case last.up && !up:
		s.logger.Error("signer is not answering; nothing can be signed until it does")
	case !last.up && up:
		s.logger.Info("signer is answering again")
	}
}

func (s *Server) sampleBulkheads() {
	if s.mBulkheads == nil || s.bulk == nil {
		return
	}
	s.mBulkheads.Observe(s.bulk.Stats())
}

// readinessShedGauge is the per-check gauge a shed probe flips while readiness
// answers degraded for it (nil when metrics are not wired).
func (s *Server) readinessShedGauge(check string) *observ.Gauge {
	if s.mReadinessShed == nil {
		return nil
	}
	return s.mReadinessShed.WithLabelValues(check)
}

// sampleStorePools exports every store pool's live usage on each scrape so an
// operator can see the five-pool connection budget being consumed.
func (s *Server) sampleStorePools() {
	if s.mStorePool == nil || s.store == nil {
		return
	}
	for name, st := range s.store.PoolStats() {
		s.mStorePool.WithLabelValues(name, "max").Set(float64(st.Max))
		s.mStorePool.WithLabelValues(name, "total").Set(float64(st.Total))
		s.mStorePool.WithLabelValues(name, "acquired").Set(float64(st.Acquired))
		s.mStorePool.WithLabelValues(name, "idle").Set(float64(st.Idle))
	}
}

func (s *Server) metricsHandler() http.Handler {
	registryHandler := s.registry.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(s.metricsTokenDigest) == 0 {
			http.NotFound(w, r)
			return
		}
		if !s.metricsAuthorized(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
			http.Error(w, "metrics scrape credential required", http.StatusUnauthorized)
			return
		}
		s.sampleAuditAppendFailures()
		s.sampleBulkheads()
		s.sampleStorePools()
		registryHandler.ServeHTTP(w, r)
	})
}

func (s *Server) sampleAuditAppendFailures() {
	if s.mAuditAppendFailures == nil {
		return
	}
	s.mAuditAppendFailuresMu.Lock()
	defer s.mAuditAppendFailuresMu.Unlock()
	current := auditsink.DroppedEvents()
	if current > s.mAuditAppendFailuresObserved {
		s.mAuditAppendFailures.Add(float64(current - s.mAuditAppendFailuresObserved))
		s.mAuditAppendFailuresObserved = current
	}
}

// RunRetentionOnce performs one audit retention pass and records its outcome as
// metrics. It is exported so the assembled server can be driven through a single
// archive/checkpoint cycle in tests. A nil worker (retention not configured) is a
// no-op. Errors are logged, not fatal — the next sweep retries.
func (s *Server) RunRetentionOnce(ctx context.Context) (audit.Summary, error) {
	if s.retention == nil {
		return audit.Summary{}, nil
	}
	sum, err := s.retention.RunOnce(ctx)
	// A later tenant may fail after earlier signed segments were durably sealed.
	// Count those committed segments even when the overall sweep fails, or the
	// counters permanently disagree with the archive and checkpoint history.
	if s.mRetArchived != nil {
		s.mRetArchived.Add(float64(sum.RecordsArchived))
		s.mRetPruned.Add(float64(sum.RecordsPruned))
		s.mRetRetained.Add(float64(sum.RecordsSourceRetained))
		if sum.SegmentsArchived > 0 {
			s.mRetRuns.Inc()
		}
	}
	if err != nil {
		if s.mRetFailures != nil {
			s.mRetFailures.Inc()
		}
		s.logger.Error("audit retention run failed", slog.String("error", err.Error()))
		return sum, err
	}
	if s.mRetLastOK != nil {
		s.mRetLastOK.Set(float64(time.Now().Unix()))
	}
	if sum.RecordsArchived > 0 {
		s.logger.Info("audit retention archived records and retained AN-2 source envelopes",
			slog.Int("records", sum.RecordsArchived), slog.Int("tenants", sum.TenantsProcessed))
	}
	return sum, nil
}

// RunPrivacyRetentionOnce performs one non-audit PII retention pass and records
// its outcome as metrics. A nil worker is a no-op.
func (s *Server) RunPrivacyRetentionOnce(ctx context.Context) (orchestrator.PrivacyRetentionSummary, error) {
	if s.privacyRetention == nil {
		return orchestrator.PrivacyRetentionSummary{}, nil
	}
	sum, err := s.privacyRetention.RunOnce(ctx)
	if err != nil {
		if s.mPrivacyRetFailures != nil {
			s.mPrivacyRetFailures.Inc()
		}
		s.logger.Error("privacy retention run failed", slog.String("error", err.Error()))
		return sum, err
	}
	if s.mPrivacyRetLastOK != nil {
		s.mPrivacyRetLastOK.Set(float64(time.Now().Unix()))
	}
	if s.mPrivacyRetRuns != nil {
		s.mPrivacyRetRuns.Add(float64(sum.RunsRecorded))
	}
	if s.mPrivacyRetRows != nil {
		s.mPrivacyRetRows.Add(float64(sum.RowsAnonymized))
	}
	if sum.RowsAnonymized > 0 {
		s.logger.Info("privacy retention pseudonymized stale personal data",
			slog.Int("rows", sum.RowsAnonymized), slog.Int("tenants", sum.TenantsProcessed))
	}
	return sum, nil
}

// DispatchIssuanceOnce attempts one pending command owned by the built-in CA
// issuance lane. A live diagnostic creates one durable command and calls this
// once, so its latency includes claim, signer-backed delivery, and durable
// finalization, but not a second empty-queue shutdown sweep. External-CA issuance
// and every unrelated effect family are deliberately excluded.
func (s *Server) DispatchIssuanceOnce(ctx context.Context) (bool, error) {
	if s == nil || s.outbox == nil || s.obHandler == nil {
		return false, errors.New("server: issuance dispatcher is unavailable")
	}
	scope := orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}}
	return s.outbox.DispatchOneScoped(ctx, s.obHandler, scope)
}

const drainPollInterval = 25 * time.Millisecond

type outboxDrainWorker struct {
	initialized     bool
	busy            bool
	lastN           int
	quietGeneration uint64
	wake            uint64
	idleDelay       time.Duration
	nextPoll        time.Time
	err             error
}

// A long delivery can leave dozens of unrelated workers polling empty queues
// against the same database pool it needs. Space out only those empty polls.
// A committed wake, useful work or the final quiet check bypasses the delay.
func (w outboxDrainWorker) shouldScan(active bool, generation, wake uint64, now time.Time) bool {
	if !w.initialized || w.lastN != 0 {
		return true
	}
	if !active {
		return w.quietGeneration != generation
	}
	return w.wake != wake || !now.Before(w.nextPoll)
}

func (w *outboxDrainWorker) finish(n int, err error, generation, wake uint64, now time.Time) {
	previousDelay := w.idleDelay
	*w = outboxDrainWorker{
		initialized: true, lastN: n, quietGeneration: generation, wake: wake, err: err,
	}
	if n == 0 {
		// Keep polling even without a wake. A parent can wait for a child
		// committed by another family before the parent itself returns.
		w.idleDelay = min(200*time.Millisecond, max(drainPollInterval, 2*previousDelay))
		w.nextPoll = now.Add(w.idleDelay)
	}
}

// Drain delivers pending outbox entries through the configured handler. Families
// sweep concurrently during shutdown as well: a slow connector cannot delay the
// final notification or external-CA sweep until its own family deadline expires.
// Each DispatchScoped call still delivers serially within its family and preserves
// tenant/destination fairness, leases, delivery timeouts, and terminal callbacks.
// A legacy composition with no family pools keeps its historical serial drain.
func (s *Server) Drain(ctx context.Context) error {
	if !s.hasOutboxFamilyPool() && s.eventKeyDelivery == nil {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := s.outbox.Dispatch(ctx, s.obHandler)
			if err != nil {
				return err
			}
			if n == 0 {
				if !s.backgroundOutboxActive() {
					return nil
				}
				// Another dispatcher can hold a committed claim that this sweep
				// cannot see. Wait for its handler and finalize transaction.
				timer := time.NewTimer(10 * time.Millisecond)
				select {
				case <-ctx.Done():
					if !timer.Stop() {
						<-timer.C
					}
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
	}

	// A cross-family child must still be dispatched while its parent handler
	// waits. When no handler is active, an empty scan stays valid until another
	// delivery finishes. Repeating empty scans would require slow SQL workers
	// to happen to be between queries at the same instant.
	s.outboxDrainers.Add(1)
	defer s.outboxDrainers.Add(-1)
	drainCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	states := make([]outboxDrainWorker, 0)
	for _, family := range outboxDispatchFamilies {
		for range s.outboxFamilyConcurrency(family) {
			states = append(states, outboxDrainWorker{})
		}
	}
	var (
		stateMu sync.Mutex
		wg      sync.WaitGroup
		index   int
	)
	for _, family := range outboxDispatchFamilies {
		family := family
		for range s.outboxFamilyConcurrency(family) {
			workerIndex := index
			index++
			wg.Add(1)
			go func() {
				defer wg.Done()
				for drainCtx.Err() == nil {
					stateMu.Lock()
					active, generation, wake := s.outboxActivity()
					scan := states[workerIndex].shouldScan(active, generation, wake, time.Now())
					if scan {
						states[workerIndex].busy = true
					}
					stateMu.Unlock()
					if scan {
						n, err := s.dispatchOutboxFamily(drainCtx, family)
						stateMu.Lock()
						// Use the start generation: the snapshot can predate a
						// child enqueue committed while this query was running.
						states[workerIndex].finish(n, err, generation, wake, time.Now())
						stateMu.Unlock()
						if err != nil {
							return
						}
						if n > 0 {
							continue
						}
					}
					timer := time.NewTimer(drainPollInterval)
					select {
					case <-drainCtx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
				}
			}()
		}
	}

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			cancel()
			wg.Wait()
			return ctx.Err()
		case <-ticker.C:
			stateMu.Lock()
			active, generation, _ := s.outboxActivity()
			allQuiet := len(states) > 0 && !active
			var dispatchErr error
			for _, state := range states {
				dispatchErr = errors.Join(dispatchErr, state.err)
				if !state.initialized || state.busy || state.lastN != 0 ||
					state.quietGeneration != generation {
					allQuiet = false
				}
			}
			// A pooled cleanup may predate these drain worker states. Its own
			// non-queued sweep must finish before this barrier can report quiet.
			if s.backgroundOutboxActive() || s.eventKeyDelivery != nil && s.eventKeyDelivery.cleanup.Active() {
				allQuiet = false
			}
			stateMu.Unlock()
			if dispatchErr != nil {
				cancel()
				wg.Wait()
				return dispatchErr
			}
			if allQuiet {
				cancel()
				wg.Wait()
				return nil
			}
		}
	}
}

// outboxActivity includes live and drain dispatchers, including the two
// separately admitted event-key outboxes. Either can invalidate an empty scan.
func (s *Server) outboxActivity() (bool, uint64, uint64) {
	active, finished := s.outbox.DeliveryActivity()
	if keys := s.eventKeyDelivery; keys != nil {
		preparing, prepared := keys.preparationOutbox.DeliveryActivity()
		destroying, destroyed := keys.destructionOutbox.DeliveryActivity()
		active = active || preparing || destroying
		finished += prepared + destroyed
	}
	wake := s.outboxChanges.Load()
	return active, finished + wake, wake
}

// backgroundOutboxActive observes dispatch jobs submitted to the bounded live
// worker pools. A row they claimed is invisible to Drain's SKIP LOCKED sweep;
// Submitted-Completed-Panicked remains nonzero until the worker returns.
func (s *Server) backgroundOutboxActive() bool {
	if s.outboxSubmitters.Load() > 0 {
		return true
	}
	if s.bulk == nil {
		return false
	}
	for _, family := range outboxDispatchFamilies {
		if pool := s.bulk.Pool(family.pool); pool != nil {
			stats := pool.Stats()
			if stats.Submitted > stats.Completed+stats.Panicked {
				return true
			}
		}
	}
	return false
}

// Shutdown drains the subsystem pools and the outbox, then closes the event log
// and datastore in order — the graceful drain that completes in-flight work
// without loss (R2.3 / AN-7).
func (s *Server) Shutdown(ctx context.Context) error {
	return s.shutdown(ctx, true)
}

// wakeWaitingNotices sends the notices that waited for a channel when this control plane
// has one in its settings.
func (s *Server) wakeWaitingNotices(ctx context.Context) {
	if s.outbox == nil || !s.channelInSettings {
		return
	}
	if err := s.outbox.WakeNoReceiverWaits(ctx); err != nil && ctx.Err() == nil {
		s.logger.Warn("notices that waited for a notification channel go out within ten minutes", "error", err.Error())
	}
}

// endLongReads ends the requests that wait for something to happen, so that
// stopping the HTTP server does not wait for them.
func (s *Server) endLongReads() {
	if s.pam != nil && s.pam.browser != nil {
		s.pam.browser.stop()
	}
}

// shutdownForRun leaves the datastore open until Run has settled and released
// its lifetime restore-admission session. Run closes the store immediately
// after that outer callback returns.
func (s *Server) shutdownForRun(ctx context.Context) error {
	return s.shutdown(ctx, false)
}

func (s *Server) shutdown(ctx context.Context, closeStore bool) error {
	var errs []error
	if s.api != nil {
		s.api.Stop()
	}
	// Drain the outbox BEFORE closing the pools, not after.
	//
	// Pool.Close does more than stop accepting work: it closes the queue and waits
	// for workers, after which every Submit returns ReasonClosed. Every signer call
	// goes through the signing pool's admission hook, so closing first meant the
	// final sweep could not sign — a queued certificate, a CRL, an OCSP response
	// would fail during the graceful shutdown that exists to complete them.
	//
	// Nothing new can arrive in the meantime: serveRuntime shuts the HTTP server
	// down and waits for in-flight handlers before calling this, so the drain has
	// the pools to itself. Closing them after the sweep still satisfies the AN-7
	// graceful drain — it just does the draining first, which is the order the
	// comment here always claimed.
	// An order that waits for DNS goes on after the start instead.
	s.outbox.StopWaiting()
	// What could not be delivered stays queued, so the stop is still clean.
	if !s.rehearsalCopy {
		if err := s.Drain(ctx); err != nil && s.logger != nil {
			s.logger.Warn("drain outbox: stopped before everything queued was delivered; the rest is delivered after the next start", "error", err.Error())
		}
	}
	// After the drain, which records what it delivered.
	s.completeReadModel(ctx)
	if s.bulk != nil {
		s.bulk.Close()
	}
	if s.notifications != nil {
		s.notifications.Close()
	}
	// Release the WASM plugin runtimes and their bounded pool (ARCH-007).
	if s.plugins != nil {
		if err := s.plugins.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("close plugins: %w", err))
		}
	}
	if s.transit != nil {
		s.transit.Destroy()
	}
	if s.protocols != nil {
		s.protocols.Close()
	}
	if s.kmip != nil {
		s.kmip.Close()
	}
	if s.cloudTokenMinter != nil {
		s.cloudTokenMinter.Close()
	}
	if s.otlp != nil {
		if err := s.otlp.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close otlp exporter: %w", err))
		}
	}
	if s.federation != nil {
		if err := s.federation.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close federation: %w", err))
		}
	}
	if s.log != nil {
		if err := s.log.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close event log: %w", err))
		}
	}
	if closeStore && s.store != nil {
		s.store.Close()
	}
	return errors.Join(errs...)
}

// recordRenewalDeferral records that a sweep was held by a maintenance window
// (epic D6).
//
// An event rather than a log line, because the question an operator asks is
// "why has nothing renewed since Friday" and a log line is not where they will
// look. The reason names when the window next opens, so the answer is
// actionable rather than merely true.
//
// Deliberately at most one per sweep rather than one per deferred certificate:
// a freeze holds the whole sweep, and a thousand events saying the same thing
// would bury the one that matters.
func (s *Server) recordRenewalDeferral(ctx context.Context, now time.Time, reason string) {
	if s.log == nil || s.store == nil {
		return
	}
	// The deferral is a system-wide fact, so it is recorded once per tenant
	// that had work to hold — a tenant with nothing due does not need telling
	// that nothing happened.
	tenants, err := s.store.TenantsWithRenewalIdentityCandidates(ctx, now.Add(s.lifecycleRenewBefore), now)
	if err != nil {
		return
	}
	for _, tenant := range tenants {
		payload, merr := json.Marshal(map[string]any{
			"reason":      reason,
			"deferred_at": now.UTC(),
			"window_open": s.maintenanceWindows.NextOpen(now).UTC(),
		})
		if merr != nil {
			continue
		}
		_, _ = s.log.Append(ctx, events.Event{
			Type: "lifecycle.renewal.deferred", TenantID: tenant, Data: payload,
		})
	}
}

// attachLDAPWriteback wires LDAP directory writeback (A83): the licensed config
// queues member changes and its worker applies them to the directory's role
// groups.
func (s *Server) attachLDAPWriteback(d Deps, cfg *api.LDAPWritebackConfig) {
	if cfg == nil || cfg.NewWriteback == nil {
		return
	}
	s.orch.OnMemberChange(cfg.MemberChanged)
	s.ldapWriteback = cfg.NewWriteback(api.LDAPWritebackDeps{Store: d.Store, Orchestrator: s.orch})
}

// attachSCIMWriteback wires directory writeback (A73): the licensed config
// queues the rows and its worker delivers them.
func (s *Server) attachSCIMWriteback(d Deps, scimConfig *api.SCIMConfig) {
	if scimConfig == nil || scimConfig.NewWriteback == nil {
		return
	}
	s.orch.OnMemberChange(scimConfig.MemberChanged)
	s.scimWriteback = scimConfig.NewWriteback(api.SCIMWritebackDeps{Store: d.Store, Orchestrator: s.orch, HTTPClient: d.AuthHTTPClient})
}

// tenantKeyDomainPolicy is who may migrate or rotate a tenant key domain.
func (s *Server) tenantKeyDomainPolicy(d Deps) api.TenantKeyDomainPolicy {
	policy := api.TenantKeyDomainPolicy{
		OperatorTenantID: d.DeploymentKEKOperatorTenantID, Tenants: d.TenantKeyDomainTenants,
		MinRotationInterval: d.TenantKeyDomainMinRotationInterval,
	}
	if s.store != nil {
		policy.TenantCountUpToTwo = s.store.TenantCountUpToTwo
	}
	return policy
}

// signerReadinessTimeout bounds the signer's readiness probe, so /readyz
// reports a hung signer promptly instead of after the signer RPC limit.
const signerReadinessTimeout = 2 * time.Second

// artifactSigner is the audit evidence key as a licensed route may use it, or nil.
func artifactSigner(d Deps) api.PQCCampaignClosureSigner {
	if d.AuditSigningKey == nil {
		return nil
	}
	return d.AuditSigningKey
}
