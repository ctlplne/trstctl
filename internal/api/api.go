// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/projections"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/assurance"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/privacy"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/reportarchive"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
	"trstctl.com/trstctl/internal/tenantnames"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/tenantsignin"
)

const (
	specPath                 = "/api/v1/openapi.json"
	defaultRESTJSONBodyLimit = 1 << 20 // 1 MiB caps the shared authenticated REST JSON surface.
)

// API is the REST surface. It holds the read store, the idempotency recorder
// (AN-5), and the lifecycle orchestrator, resolves the tenant and principal per
// request, and enforces RBAC (F8) on every guarded route.
type API struct {
	stopping      chan struct{} // closed by Stop
	stopOnce      sync.Once
	graphListings graph.ListingCache
	// nhiTotals keeps the totals of large inventories for the Home page.
	nhiTotals nhiSummaries
	// verifiedScans keeps recent proofs of native scan rows against the event
	// log for sealed rotations (see service_account_scan_source_cache.go).
	verifiedScans       verifiedScanSources
	guardedPatterns     map[string]bool
	subjectCSRInspector func([]byte) (crypto.CSRInfo, error)
	tenantServiceCheck  tenancy.ServiceCheck
	providerWorkGate    ProviderWorkGate
	platformNames       tenantnames.Book
	recordedNames       tenantnames.Source
	signInSource        tenantsignin.Source
	ruleRoles           map[string]map[string]bool
	signInBuild         OrganizationSignInBuilder
	store               *store.Store
	// driftRoots are operator-approved local trees for served drift discovery.
	driftRoots []string
	log        *events.Log
	// usage notes authenticated API-token use for usage posture (M1).
	usage *credentialUsageRecorder
	// decoyReaders suppresses repeat Kubernetes decoy reads across batches (C0324).
	decoyReaders recentDecoyReaders
	// secretScanHooks resolves provider-native scan webhooks (P6).
	secretScanHooks SecretScanHookLookup
	// secretScanHookClone names a hook's private clone credential (OD-1).
	secretScanHookClone SecretScanHookCloneCredential
	// Operator ceiling for source-approved private HTTPS repository clones.
	secretRepoPrivateCeiling  []string
	dns01PrivateEgressCeiling []string

	tenantPrivateEgressCeiling    []string
	ctLogLoopbackHTTPForTests     bool
	allowTestLoopbackTenantEgress bool
	// policyVersionMemo memoizes the policy-version projection against the
	// event-log head so GET /api/v1/policy/versions stops replaying the whole
	// log per request.
	policyVersionMemo headMemo[*policyVersionState]
	// policyModuleText holds the few withheld policy module texts read back
	// from the event log (C0097).
	policyModuleText policyModuleTextCache
	// mdmTelemetryMemo memoizes the MDM SCEP challenge telemetry fold the same
	// way (F5/V21) — its cost grew with the very traffic it reports on.
	mdmTelemetryMemo headMemo[mdmSCEPTelemetryResponse]
	// One audit-window result is reused across retries at the same event head.
	// Old due edges are evicted so hourly schedules cannot grow this cache forever.
	scheduledAuditMemo headMemo[scheduledAuditSummary]
	fleetHydration     tenantInflight
	idem               *orchestrator.Idempotency
	orch               *orchestrator.Orchestrator
	tenantFn           func(*http.Request) (string, error)
	// drVerify reads the configured backup's cached verification (J2). Nil means no
	// backup directory is configured, which the surface reports as such rather
	// than as a failure — plenty of deployments back up through infrastructure
	// this product does not see.
	drVerify drVerifier
	// lastDrill returns the most recent restore drill, or nil if none has run
	// (J2). Nil-returning rather than a zero value: "no drill has run" and "a
	// drill ran and failed" must not render the same way.
	lastDrill              func() *backup.DrillAttestation
	restoreDrillKeys       *jose.JWKSet
	roles                  *authz.Registry
	apiTokenMaxLifetime    time.Duration // served API token lifetime limit; 0 = unlimited (F267)
	principal              func(*http.Request) (authz.Principal, error)
	audit                  *audit.Service
	auditAnchor            AuditAnchorFunc
	retirementChecklist    RetirementChecklistSource
	auth                   *AuthConfig
	providerPlaneAvailable bool
	platformCA             func() []byte
	setupStatus            func(context.Context) (string, error)
	localSignIn            *localSignIn
	signInChecks           *SignInCheckConfig

	defaultProfileName              string
	revocationNotices               []string
	recordingNotices                []string
	workloadIdentities              WorkloadIdentityService
	managedOfferingProviderTenantID string
	admitTenant                     func(ctx context.Context, allowUnassignedNames bool) error
	provisionTenant                 ManagedTenantProvisioner
	// deploymentTenantCount overrides the store's bounded tenant count in tests.
	deploymentTenantCount func(context.Context) (int, error)

	oidcPreLogin *oidcPreLoginStore

	pamRecordingSearch PAMRecordingSearchService
	estate             EstateService
	cmdbSync           CMDBSyncService
	pamCases           PAMCaseService
	accessCampaigns    AccessCampaignService
	policyFleet        PolicyFleetService
	adcsForests        ADCSForestsService
	applianceHSM       ApplianceHSMService
	supportCatalog     EnterpriseSupportCatalogSource
	scim               *SCIMConfig

	agentTokens              BootstrapTokenIssuer
	agentConnection          agentEnrollmentConnection
	agentRenewalReady        bool
	agentHeartbeatInterval   time.Duration
	agentClockSkewWarning    time.Duration
	agentClaimQuota          int
	agentUpgradePublisherKey []byte
	agentReleases            fleet.Releases
	agentEnroller            BootstrapEnroller
	agentEnrollmentObserver  func(result string)
	rateLimiter              RateLimiter
	specialAbuse             *specialRouteAbuseLimiter
	roleGrantPendingHook     func(ctx context.Context, tenantID, commonName string) (bool, error) // test seam for agentRoleChangePending
	historyReadSlots         *historyReadSlots
	migrationAssessMu        sync.Mutex
	migrationAssessActive    map[string]int
	costlyReadMu             sync.Mutex
	costlyReadActive         map[string]int
	denialAudit              *authzDenialAudit
	gate                     MutationGate
	abac                     ABACDenyEvaluator
	abacEnvironment          map[string]string
	abacNow                  func() time.Time
	// dependentRotationNow is the clock the dependent rotation worker reads
	// at its deadline checks and reset barrier (A267-O3); nil is the host's.
	dependentRotationNow    func() time.Time
	approvals               ApprovalRecorder
	breakglass              BreakglassReconciler
	breakglassIssuer        BreakglassIssuer
	breakglassCeremonies    BreakglassCeremonyService
	breakglassRotation      BreakglassRotationService
	caHierarchy             CAHierarchyService
	edgeDelegations         EdgeDelegationService
	eventProtection         EventProtectionService
	auditArchives           AuditArchiveService
	externalCAs             ExternalCAService
	certRevocationAuthority CertificateRevocationAuthorityResolver
	platformLinkWarning     string
	hierarchyLinksMissing   bool
	attestedIssuer          AttestedIssuerService
	attestationPrincipals   AttestationPrincipalResolver
	cmdbRunNow              CMDBRunNow
	sshWorkflow             SSHWorkflowService
	sshTrustFleet           SSHTrustFleetService
	adcsDecisions           ADCSDecisionService
	mdmCheckIns             MDMCheckInService
	factoryBatches          FactoryBatchService
	keyVaultDisable         KeyVaultDisableService
	sshUserRules            []sshUserRule
	pkiSecretLeafRecovery   PKISecretLeafRecoveryService
	oidcIssuer              OIDCIssuerSource
	tokenIntrospector       TokenIntrospector
	workloadJWTKeys         WorkloadJWTKeySource
	slackApp                SlackAppService
	managedCALeafRecovery   ManagedCALeafRecoveryService
	certificateTakeBack     CertificateTakeBackService
	broker                  BrokerService
	trustSourceTester       TrustSourceTester
	ephemeral               EphemeralIssuerService
	// commandMAC produces server-keyed, domain-separated review evidence for
	// core workflows that do not depend on the optional native secret store.
	// The key stays behind the crypto boundary; callers receive only its digest.
	commandMAC                 func(domain, material []byte) ([]byte, error)
	projector                  *projections.Projector
	cloudChanges               CloudMachineChangeService
	pam                        PAMService
	reviewResults              AccessReviewResultService
	managedKeys                ManagedKeyService // served BYOK/HSM key lifecycle (CRYPTO-005); nil = not enabled
	managedKeyCustody          ManagedKeyCustodyConfiguration
	transit                    TransitService // served transit/EaaS key operations (KMS-01); nil = not enabled
	transitPosture             TransitPostureProvider
	kmipClientRegistrations    func() bool // A197: the KMIP listener serves tenants' registered clients
	vaultCompat                *vaultCompatState
	protocolProfile            ProtocolProfileControl
	cmpQualificationPosture    CMPQualificationPosture
	scepIssuerPosture          SCEPIssuerPostureFunc
	tsaQualificationPosture    TSAQualificationPosture
	spiffeQualificationPosture SPIFFEQualificationPosture
	codeSigning                CodeSigningService
	ctSubmission               CTSubmissionService
	secrets                    *secretsService // served secrets/identity surface (GAP-006); nil = not enabled
	// applicationSecretReconcileRun serializes crash recovery across startup,
	// readiness-triggered retries, and the periodic worker. The health map contains
	// only bounded recovery-reason codes and counts: no secret names, values,
	// requesters, or idempotency material.
	applicationSecretReconcileRun sync.Mutex
	// applicationSecretConflictsSaid holds the events of claims that were reported as impossible to
	// complete, so that the log says each once. applicationSecretReconcileRun guards it.
	applicationSecretConflictsSaid     map[string]bool
	applicationSecretReconcileHealthMu sync.RWMutex
	applicationSecretReconcileBlocked  map[tenantseal.Status]int
	applicationSecretReconcileFailed   bool
	ai                                 *aiSurface  // served AI/RCA/NL-query/MCP surface (SURFACE-003); nil = not enabled
	cbom                               CBOMService // served CBOM scanner and crypto inventory
	pqcCampaignSigner                  PQCCampaignClosureSigner
	agentChains                        graph.AgentChainSource // AGID chains for the access graph (Q4-L4); nil = none
	licensedRoutes                     []LicensedRoute
	coreRoutes                         []LicensedRoute
	licensedSchemas                    map[string]*Schema
	complianceEvidence                 ComplianceEvidenceService
	complianceReportArchive            reportarchive.Archive
	license                            *license.Manager
	fipsRequired                       bool
	regulatedGovernance                bool
	approvalsRequired                  int
	remediation                        bool
	orderedRolloutAgents               OrderedRolloutAgents
	notificationChannels               []string
	notificationTestBindings           notify.ChannelTestBindings
	notificationEgress                 func(string, string) error
	applicationTickets                 ApplicationTickets
	cmdbExports                        CMDBCertificateExports
	notificationOutbox                 *orchestrator.Outbox
	expiryOwners                       func() *notify.ExpiryOwners
	contactResolver                    func() *notify.ExpiryOwners
	outboxCircuits                     func() []orchestrator.CircuitSnapshot
	bulkheadStats                      func() []bulkhead.Stats
	upgradePreflight                   func(context.Context) (any, error)
	systemReadout                      SystemReadoutProvider
	idemProtection                     IdempotencyResultProtectionProvider
	tenantKeyDomains                   TenantKeyDomainLifecycle
	// privacyErasures bounds concurrent subject erasures (C0140).
	privacyErasures         privacyErasureAdmission
	tenantKeyDomainPolicy   TenantKeyDomainPolicy
	deploymentKEK           DeploymentKEKService
	tenantCrypto            tenantseal.Access
	connectorRegistry       *connector.Registry
	connectorGrantCensus    func(name string) []string
	caLeafValidity          time.Duration
	sshFleet                SSHFleetProvider
	sshHostTrust            SSHHostTrustProvider
	codeSigningIdentities   CodeSigningIdentityProvider
	codeSigningCounts       CodeSigningCountsProvider
	codeSigningRekorBundles CodeSigningRekorBundleProvider
	serviceNowBindings      []ServiceNowBinding
	outboundCredentials     *outboundcred.Bindings
	acmeDNS01Providers      []ACMEDNS01ProviderCatalogItem
	acmeDNS01Qualification  ACMEDNS01QualificationService
	acmeCAAResolver         acmesrv.CAAResolver
	acmeTXTResolver         acmesrv.Resolver
	acmeCNAMEResolver       acmesrv.CNAMEResolver
	acmeARIPosture          ACMEARIPostureProvider
	acmeARIRefresh          ACMEARIRefresher
	acmeEAB                 ACMEEABProvider
	acmeOperatorPlan        ACMEOperatorPlanProvider
	lifecycleAutomationPlan LifecycleAutomationPlanProvider
	platformIssuingCAID     string
	// externalOCSPClient asks external CAs' own OCSP responders (A245-L3).
	externalOCSPClient      *http.Client
	operationsHealth        OperationsHealthProvider
	validityReadiness       ValidityReadinessProvider
	assurance               *assurance.Assembler
	firstIssuanceRetry      FirstIssuanceRetryService
	agentJobPosture         AgentJobPostureProvider
	agentJobClaimable       func(string) bool
	enqueueConnectorTest    ConnectorTestEnqueuer
	adcsPosture             ADCSPostureProvider
	adcsDrift               ADCSDriftProvider
	acmeEABDisable          ACMEEABDisabler
	acmeEABPolicy           ACMEEABPolicyUpdater
	acmeEABRotate           ACMEEABRotator
	acmeAccounts            ACMEAccountsProvider
	acmeOrders              ACMEOrdersProvider
	acmeDeactivateAccount   ACMEAccountDeactivator
	privacyRetentionPolicy  privacy.RetentionPolicy
	privacyRetentionSource  privacy.RetentionPolicySource
	kubernetesCSRPosture    KubernetesPostureReader
	kubernetesCMPosture     KubernetesPostureReader
	kubernetesNativePosture KubernetesPostureReader
	kubernetesTrustPosture  KubernetesPostureReader
	kubernetesTrustRollouts KubernetesTrustRolloutStore
	auditAnchoringRuntime   func() AuditAnchoringRuntime
	auditAnchorReader       AuditAnchorReader
	tsaCertificates         TSACertificateManager
	// featureObserver records a per-feature operation signal (COVER-009). It receives
	// only closed-set, non-sensitive labels (feature, action, outcome) and the
	// duration — never tenant or credential data. nil disables per-feature telemetry.
	featureObserver             func(feature, action, outcome string, seconds float64)
	ownershipAttestationCadence time.Duration
	ownershipLapseStopsRenewal  bool
	// consoleOrigin is server.public_origin; empty when the installation does not know its address.
	consoleOrigin string
	mux           *http.ServeMux
	spec          *Document
	// nhiReviewReconcileBudget bounds one tenant's access review reconcile
	// pass, and nhiReviewResume keeps where a pass that ran out stopped
	// (Q1-L4).
	nhiReviewReconcileBudget time.Duration
	nhiReviewResume          nhiReviewResumeCursors
}

// Option configures an API.
type Option func(*config)

type config struct {
	sshUserRules []sshUserRule
	driftRoots   []string
	// apiTokenMaxLifetime bounds served API tokens (F267); nil means the
	// product default, 0 means unlimited.
	apiTokenMaxLifetime *time.Duration
	subjectCSRInspector func([]byte) (crypto.CSRInfo, error)
	tenantServiceCheck  tenancy.ServiceCheck
	providerWorkGate    ProviderWorkGate
	// backupDir is the full-backup directory this API reports DR posture on
	// (J2). Empty means none is configured.
	backupDir      string
	backupVerifier func() (backup.VerifyReport, error)
	// lastDrill supplies the most recent restore drill (J2).
	lastDrill        func() *backup.DrillAttestation
	restoreDrillKeys *jose.JWKSet
	customRoles      []authz.Role
	eventLog         *events.Log
	principalFn      func(*http.Request) (authz.Principal, error)
	// credentialUsageClock stamps noted API-token uses (M1); nil is the wall clock.
	credentialUsageClock func() time.Time
	// secretScanHooks resolves provider-native scan webhooks (P6).
	secretScanHooks SecretScanHookLookup
	// secretScanHookClone names a hook's private clone credential (OD-1).
	secretScanHookClone       SecretScanHookCloneCredential
	secretRepoPrivateCeiling  []string
	dns01PrivateEgressCeiling []string

	tenantPrivateEgressCeiling    []string
	ctLogLoopbackHTTPForTests     bool
	allowTestLoopbackTenantEgress bool
	// principalFromReg is a resolver factory the test-only header resolver uses.
	// It is built against the API's role registry (so custom roles work) and the
	// real authenticated resolver (so test servers still accept bearer tokens and
	// sessions). It is referenced only from WithInsecureHeaderResolver, so it is
	// not linked into the production build. See WithInsecureHeaderResolver.
	principalFromReg       func(reg *authz.Registry, fallback func(*http.Request) (authz.Principal, error)) func(*http.Request) (authz.Principal, error)
	audit                  *audit.Service
	auditAnchor            AuditAnchorFunc
	retirementChecklist    RetirementChecklistSource
	auth                   *AuthConfig
	providerPlaneAvailable bool
	platformCA             func() []byte
	setupStatus            func(context.Context) (string, error)
	localSignIn            *LocalSignInConfig
	signInChecks           *SignInCheckConfig

	defaultProfileName              string
	revocationNotices               []string
	recordingNotices                []string
	workloadIdentities              WorkloadIdentityService
	managedOfferingProviderTenantID string
	admitTenant                     func(ctx context.Context, allowUnassignedNames bool) error
	provisionTenant                 ManagedTenantProvisioner

	scim                       *SCIMConfig
	agentTokens                BootstrapTokenIssuer
	agentConnection            agentEnrollmentConnection
	agentRenewalReady          bool
	agentHeartbeatInterval     time.Duration
	agentClockSkewWarning      time.Duration
	agentClaimQuota            int
	agentUpgradePublisherKey   []byte
	agentReleases              fleet.Releases
	agentEnroller              BootstrapEnroller
	agentEnrollmentObserver    func(result string)
	rateLimiter                RateLimiter
	specialAbuseLimits         SpecialRouteAbuseLimits
	gate                       MutationGate
	abac                       ABACDenyEvaluator
	abacEnvironment            map[string]string
	abacNow                    func() time.Time
	dependentRotationNow       func() time.Time
	approvals                  ApprovalRecorder
	breakglass                 BreakglassReconciler
	breakglassIssuer           BreakglassIssuer
	breakglassCeremonies       BreakglassCeremonyService
	breakglassRotation         BreakglassRotationService
	caHierarchy                CAHierarchyService
	edgeDelegations            EdgeDelegationService
	eventProtection            EventProtectionService
	auditArchives              AuditArchiveService
	externalCAs                ExternalCAService
	certRevocationAuthority    CertificateRevocationAuthorityResolver
	platformLinkWarning        string
	hierarchyLinksMissing      bool
	attestedIssuer             AttestedIssuerService
	attestationPrincipals      AttestationPrincipalResolver
	cmdbRunNow                 CMDBRunNow
	sshWorkflow                SSHWorkflowService
	sshTrustFleet              SSHTrustFleetService
	adcsDecisions              ADCSDecisionService
	mdmCheckIns                MDMCheckInService
	factoryBatches             FactoryBatchService
	nhiReviewReconcileBudget   time.Duration
	keyVaultDisable            KeyVaultDisableService
	pkiSecretLeafRecovery      PKISecretLeafRecoveryService
	oidcIssuer                 OIDCIssuerSource
	tokenIntrospector          TokenIntrospector
	workloadJWTKeys            WorkloadJWTKeySource
	slackApp                   SlackAppService
	managedCALeafRecovery      ManagedCALeafRecoveryService
	certificateTakeBack        CertificateTakeBackService
	broker                     BrokerService
	trustSourceTester          TrustSourceTester
	ephemeral                  EphemeralIssuerService
	commandMAC                 func(domain, material []byte) ([]byte, error)
	projector                  *projections.Projector
	cloudChanges               CloudMachineChangeService
	pam                        PAMService
	reviewResults              AccessReviewResultService
	managedKeys                ManagedKeyService
	managedKeyCustody          ManagedKeyCustodyConfiguration
	transit                    TransitService
	transitPosture             TransitPostureProvider
	kmipClientRegistrations    func() bool
	protocolProfile            ProtocolProfileControl
	cmpQualificationPosture    CMPQualificationPosture
	scepIssuerPosture          SCEPIssuerPostureFunc
	tsaQualificationPosture    TSAQualificationPosture
	spiffeQualificationPosture SPIFFEQualificationPosture
	codeSigning                CodeSigningService
	ctSubmission               CTSubmissionService
	secrets                    *secretsService
	ai                         *aiSurface
	cbom                       CBOMService
	pqcCampaignSigner          PQCCampaignClosureSigner
	agentChains                graph.AgentChainSource
	licensedRoutes             []LicensedRoute
	coreRoutes                 []LicensedRoute
	licensedSchemas            map[string]*Schema
	complianceEvidence         ComplianceEvidenceService
	complianceReportArchive    reportarchive.Archive
	license                    *license.Manager
	fipsRequired               bool
	regulatedGovernance        bool
	approvalsRequired          int
	remediation                bool
	orderedRolloutAgents       OrderedRolloutAgents
	notificationChannels       []string
	notificationTestBindings   notify.ChannelTestBindings
	notificationEgress         func(string, string) error
	applicationTickets         ApplicationTickets
	cmdbExports                CMDBCertificateExports
	notificationOutbox         *orchestrator.Outbox
	expiryOwners               func() *notify.ExpiryOwners
	contactResolver            func() *notify.ExpiryOwners
	outboxCircuits             func() []orchestrator.CircuitSnapshot
	bulkheadStats              func() []bulkhead.Stats
	upgradePreflight           func(context.Context) (any, error)
	systemReadout              SystemReadoutProvider
	idemProtection             IdempotencyResultProtectionProvider
	tenantKeyDomains           TenantKeyDomainLifecycle
	tenantKeyDomainPolicy      TenantKeyDomainPolicy
	deploymentKEK              DeploymentKEKService
	tenantCrypto               tenantseal.Access
	connectorRegistry          *connector.Registry
	connectorGrantCensus       func(name string) []string
	caLeafValidity             time.Duration
	sshFleet                   SSHFleetProvider
	sshHostTrust               SSHHostTrustProvider
	codeSigningIdentities      CodeSigningIdentityProvider
	codeSigningCounts          CodeSigningCountsProvider
	codeSigningRekorBundles    CodeSigningRekorBundleProvider
	serviceNowBindings         []ServiceNowBinding
	outboundCredentials        *outboundcred.Bindings
	acmeDNS01Providers         []ACMEDNS01ProviderCatalogItem
	acmeDNS01Qualification     ACMEDNS01QualificationService
	acmeCAAResolver            acmesrv.CAAResolver
	acmeTXTResolver            acmesrv.Resolver
	acmeCNAMEResolver          acmesrv.CNAMEResolver
	acmeARIPosture             ACMEARIPostureProvider
	acmeARIRefresh             ACMEARIRefresher
	acmeEAB                    ACMEEABProvider
	acmeOperatorPlan           ACMEOperatorPlanProvider
	lifecycleAutomationPlan    LifecycleAutomationPlanProvider
	platformIssuingCAID        string
	// externalOCSPClient asks external CAs' own OCSP responders (A245-L3).
	externalOCSPClient          *http.Client
	operationsHealth            OperationsHealthProvider
	validityReadiness           ValidityReadinessProvider
	assurance                   *assurance.Assembler
	firstIssuanceRetry          FirstIssuanceRetryService
	agentJobPosture             AgentJobPostureProvider
	agentJobClaimable           func(string) bool
	enqueueConnectorTest        ConnectorTestEnqueuer
	adcsPosture                 ADCSPostureProvider
	adcsDrift                   ADCSDriftProvider
	acmeEABDisable              ACMEEABDisabler
	acmeEABPolicy               ACMEEABPolicyUpdater
	acmeEABRotate               ACMEEABRotator
	acmeAccounts                ACMEAccountsProvider
	acmeOrders                  ACMEOrdersProvider
	acmeDeactivateAccount       ACMEAccountDeactivator
	privacyRetentionPolicy      privacy.RetentionPolicy
	privacyRetentionSource      privacy.RetentionPolicySource
	kubernetesCSRPosture        KubernetesPostureReader
	kubernetesCMPosture         KubernetesPostureReader
	kubernetesNativePosture     KubernetesPostureReader
	kubernetesTrustPosture      KubernetesPostureReader
	kubernetesTrustRollouts     KubernetesTrustRolloutStore
	auditAnchoringRuntime       func() AuditAnchoringRuntime
	auditAnchorReader           AuditAnchorReader
	pamRecordingSearch          PAMRecordingSearchService
	estate                      EstateService
	cmdbSync                    CMDBSyncService
	pamCases                    PAMCaseService
	accessCampaigns             AccessCampaignService
	policyFleet                 PolicyFleetService
	adcsForests                 ADCSForestsService
	applianceHSM                ApplianceHSMService
	supportCatalog              EnterpriseSupportCatalogSource
	tsaCertificates             TSACertificateManager
	featureObserver             func(feature, action, outcome string, seconds float64)
	ownershipAttestationCadence time.Duration
	ownershipLapseStopsRenewal  bool
	consoleOrigin               string
	// platformNames and recordedNames describe the names of the built-in issuing CA (see dns_names.go).
	platformNames tenantnames.Book
	recordedNames tenantnames.Source
	signInSource  tenantsignin.Source
	ruleRoles     map[string]map[string]bool
	signInBuild   OrganizationSignInBuilder
}

// WithAuth wires browser login methods and the session bridge used by the web
// UI. These are not core API operations, so they are not part of the route
// registry (or the OpenAPI spec).
func WithAuth(cfg AuthConfig) Option {
	return func(c *config) { c.auth = &cfg }
}

// WithProviderPlaneAvailable publishes one public boolean telling the shipped
// browser whether the separately authenticated Provider plane is attached in
// this exact process. It does not expose the license, operator IdP, customer
// tenants, or any Provider configuration. The Provider API namespace remains
// dark when unattached; this bit prevents the shipped console from probing that
// dark namespace and turning a known edition state into avoidable 404 traffic.
func WithProviderPlaneAvailable(available bool) Option {
	return func(c *config) { c.providerPlaneAvailable = available }
}

// WithPlatformCACertificate gives the certificate of the built-in issuing CA, one of the
// authorities a certificate is checked against before a host may replace it.
func WithPlatformCACertificate(certDER func() []byte) Option {
	return func(c *config) { c.platformCA = certDER }
}

// WithManagedOfferingProviderTenantID binds core managed-tenant registration
// to one operator-configured Provider tenant. Empty disables that mutation.
func WithManagedOfferingProviderTenantID(tenantID string) Option {
	return func(c *config) { c.managedOfferingProviderTenantID = tenantID }
}

func copySchemaMap(in map[string]*Schema) map[string]*Schema {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]*Schema, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// requireOutboundEnvCredentialRefShape rejects a raw value before a tenant
// request can persist it in an event under a reference-shaped field name.
func requireOutboundEnvCredentialRefShape(ref, label string) error {
	if !strings.HasPrefix(ref, "env:") {
		return errStatus(http.StatusBadRequest, label+" must be an operator-approved env:NAME credential reference")
	}
	if _, ok := outboundcred.NormalizeRef(ref); !ok {
		return errStatus(http.StatusBadRequest, label+" must be an env:NAME credential reference")
	}
	return nil
}

// requireOutboundEnvCredentialRefBound admits an env:NAME credential reference only
// when the operator bound it to this tenant, this integration kind and the origin
// of every destination the request will send it to (CR-008). Another tenant's
// reference, another integration's, or an unbound endpoint is refused before any
// event or outbox row exists; the worker checks again before it reads the value.
func (a *API) requireOutboundEnvCredentialRefBound(tenantID, integration, ref, label string, destinations ...string) error {
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, "env:") {
		return nil
	}
	if _, ok := outboundcred.NormalizeRef(ref); !ok {
		return errStatus(http.StatusBadRequest, label+" must be an env:NAME credential reference")
	}
	if _, err := a.outboundCredentials.Authorize(ref, tenantID, integration, destinations...); err != nil {
		return errStatus(http.StatusBadRequest, label+": "+err.Error()+" (outbound_env_credential_bindings)")
	}
	return nil
}

// observeFeature emits one per-feature telemetry signal (COVER-009) if an observer is
// wired. feature and action MUST be closed-set constants (never tenant/credential
// strings); err selects the success/error outcome. start times the operation. It is a
// no-op when no observer is configured. The outcome strings match observ.Outcome*; the
// API depends only on the func value (not the observ package) so the layering stays
// the same as the other API observer hooks.
func (a *API) observeFeature(feature, action string, start time.Time, err error) {
	if a.featureObserver == nil {
		return
	}
	outcome := "success"
	if err != nil {
		outcome = "error"
	}
	a.featureObserver(feature, action, outcome, time.Since(start).Seconds())
}

// transitionFeatureAction maps a lifecycle target state to the (feature, action)
// telemetry labels for that served transition (COVER-009). The labels are a closed
// set drawn from the feature catalog; an unknown target maps to the lifecycle feature
// with the raw state as the action only if it is one of the known states, else it
// reports no signal (ok=false) so a future state cannot silently widen the label set.
func transitionFeatureAction(to orchestrator.State) (feature, action string, ok bool) {
	switch to {
	case orchestrator.StateIssued:
		return "issuance", "issue", true
	case orchestrator.StateDeployed:
		return "deployment", "deploy", true
	case orchestrator.StateRenewing:
		return "deployment", "renew", true
	case orchestrator.StateRevoked:
		return "revocation", "revoke", true
	case orchestrator.StateRetired:
		return "revocation", "retire", true
	default:
		return "", "", false
	}
}

// WithPrincipalResolver overrides how the caller's principal (tenant, subject,
// role grants) is resolved from a request — the seam where OIDC/token auth
// (S3.6) plugs in. The production default accepts verified API tokens and OIDC
// sessions; it never trusts caller-supplied identity headers.
func WithPrincipalResolver(fn func(*http.Request) (authz.Principal, error)) Option {
	return func(c *config) { c.principalFn = fn }
}

// RateLimiter sheds load per authenticated tenant (R2.3). Allow takes one unit of
// quota for tenantID; allowed is false when the tenant is over budget, with
// retryAfter indicating when to retry. The API depends only on this interface so
// it does not import the PostgreSQL-backed implementation (no datastore coupling).
type RateLimiter interface {
	Allow(ctx context.Context, tenantID string) (allowed bool, retryAfter time.Duration, err error)
}

// WithPrivacyRetentionPolicy sets the policy used by the served manual privacy
// retention endpoint. The background worker receives its copy through server.Deps.
func WithPrivacyRetentionPolicy(policy privacy.RetentionPolicy) Option {
	return func(c *config) { c.privacyRetentionPolicy = policy.WithDefaults() }
}

// WithPrivacyRetentionPolicySource wires the optional licensed governance policy
// source consulted by the core retention mechanism. Nil keeps core defaults.
func WithPrivacyRetentionPolicySource(source privacy.RetentionPolicySource) Option {
	return func(c *config) { c.privacyRetentionSource = source }
}

// WithMutationGate wires the served policy / RA-separation / dual-control gate onto
// the mutating lifecycle path (EXC-WIRE-03). When set, a served issue/deploy/revoke
// transition is denied unless the default-deny policy explicitly allows it, a
// privileged issue/revoke requires the certs:issue authority (the requester scope
// cannot self-issue), and — when dual control is enabled — a distinct-approver
// approval must be on record. The zero gate is a permissive no-op, so an unconfigured
// deployment keeps the prior served behavior. This closes SEC-002/SEC-005/CORRECT-003
// (the gate was library-only) and is the served half of the RED-004 defense.
func WithMutationGate(g MutationGate) Option {
	return func(c *config) { c.gate = g }
}

// WithABACDenyOverlay wires the deny-only attribute overlay onto every guarded API
// route. RBAC must allow first; ABAC can only veto with request, actor, time, and
// deployment environment attributes. Rich identity resource tags are added by the
// lifecycle MutationGate for issue/deploy/revoke transitions.
// WithDependentRotationClock sets the clock the dependent rotation worker
// reads at its review-deadline checks and its reset barrier (A267-O3). The
// default is the host's clock.
func WithDependentRotationClock(now func() time.Time) Option {
	return func(c *config) { c.dependentRotationNow = now }
}

// dependentNow is the dependent rotation worker's clock.
func (a *API) dependentNow() time.Time {
	if a.dependentRotationNow != nil {
		return a.dependentRotationNow()
	}
	return time.Now()
}

func WithABACDenyOverlay(eval ABACDenyEvaluator, environment map[string]string, now func() time.Time) Option {
	return func(c *config) {
		c.abac = eval
		c.abacEnvironment = copyStringMap(environment)
		c.abacNow = now
	}
}

// New builds the API over its dependencies and wires the routes. The static
// OpenAPI document is built once from the route registry. The dependencies may
// be nil when only the spec is needed (e.g. for documentation tooling).
func New(st *store.Store, idem *orchestrator.Idempotency, orch *orchestrator.Orchestrator, opts ...Option) *API {
	cfg := &config{}
	for _, o := range opts {
		o(cfg)
	}
	reg := authz.NewRegistry(cfg.customRoles...)
	policy := cfg.privacyRetentionPolicy
	if policy == (privacy.RetentionPolicy{}) {
		policy = privacy.DefaultRetentionPolicy()
	}
	specialAbuseLimits := cfg.specialAbuseLimits.withDefaults()
	a := &API{
		stopping:                  make(chan struct{}),
		subjectCSRInspector:       cfg.subjectCSRInspector,
		tenantServiceCheck:        cfg.tenantServiceCheck,
		providerWorkGate:          cfg.providerWorkGate,
		platformNames:             cfg.platformNames,
		recordedNames:             cfg.recordedNames,
		signInSource:              cfg.signInSource,
		ruleRoles:                 cfg.ruleRoles,
		signInBuild:               cfg.signInBuild,
		store:                     st,
		driftRoots:                append([]string(nil), cfg.driftRoots...),
		log:                       cfg.eventLog,
		usage:                     newCredentialUsageRecorder(cfg.credentialUsageClock),
		secretScanHooks:           cfg.secretScanHooks,
		secretScanHookClone:       cfg.secretScanHookClone,
		secretRepoPrivateCeiling:  append([]string(nil), cfg.secretRepoPrivateCeiling...),
		dns01PrivateEgressCeiling: append([]string(nil), cfg.dns01PrivateEgressCeiling...),
		idem:                      idem,
		orch:                      orch,
		tenantFn:                  tenantFromHeader,
		drVerify:                  backupVerifierFor(cfg.backupDir, cfg.backupVerifier),
		lastDrill:                 cfg.lastDrill,
		restoreDrillKeys:          cfg.restoreDrillKeys,
		roles:                     reg,
		apiTokenMaxLifetime:       apiTokenMaxLifetimeFrom(cfg.apiTokenMaxLifetime),
		audit:                     cfg.audit,
		auditAnchor:               cfg.auditAnchor,
		retirementChecklist:       cfg.retirementChecklist,
		auth:                      cfg.auth,
		providerPlaneAvailable:    cfg.providerPlaneAvailable,
		setupStatus:               cfg.setupStatus,
		localSignIn:               newLocalSignIn(cfg.localSignIn),
		signInChecks:              cfg.signInChecks,
		scim:                      cfg.scim,

		agentTokens:                 cfg.agentTokens,
		agentConnection:             cfg.agentConnection,
		agentRenewalReady:           cfg.agentRenewalReady,
		agentHeartbeatInterval:      cfg.agentHeartbeatInterval,
		agentClockSkewWarning:       cfg.agentClockSkewWarning,
		agentClaimQuota:             cfg.agentClaimQuota,
		agentUpgradePublisherKey:    cfg.agentUpgradePublisherKey,
		agentReleases:               cfg.agentReleases,
		agentEnroller:               cfg.agentEnroller,
		agentEnrollmentObserver:     cfg.agentEnrollmentObserver,
		rateLimiter:                 cfg.rateLimiter,
		specialAbuse:                newSpecialRouteAbuseLimiter(specialAbuseLimits),
		historyReadSlots:            newHistoryReadSlots(2),
		denialAudit:                 newAuthzDenialAudit(specialAbuseLimits, orch),
		gate:                        cfg.gate,
		abac:                        cfg.abac,
		abacEnvironment:             copyStringMap(cfg.abacEnvironment),
		abacNow:                     cfg.abacNow,
		dependentRotationNow:        cfg.dependentRotationNow,
		approvals:                   cfg.approvals,
		breakglass:                  cfg.breakglass,
		breakglassIssuer:            cfg.breakglassIssuer,
		breakglassCeremonies:        cfg.breakglassCeremonies,
		breakglassRotation:          cfg.breakglassRotation,
		caHierarchy:                 cfg.caHierarchy,
		edgeDelegations:             cfg.edgeDelegations,
		eventProtection:             cfg.eventProtection,
		auditArchives:               cfg.auditArchives,
		externalCAs:                 cfg.externalCAs,
		certRevocationAuthority:     cfg.certRevocationAuthority,
		platformLinkWarning:         cfg.platformLinkWarning,
		hierarchyLinksMissing:       cfg.hierarchyLinksMissing,
		attestedIssuer:              cfg.attestedIssuer,
		attestationPrincipals:       cfg.attestationPrincipals,
		cmdbRunNow:                  cfg.cmdbRunNow,
		sshWorkflow:                 cfg.sshWorkflow,
		sshTrustFleet:               cfg.sshTrustFleet,
		slackApp:                    cfg.slackApp,
		adcsDecisions:               cfg.adcsDecisions,
		nhiReviewReconcileBudget:    cfg.nhiReviewReconcileBudget,
		mdmCheckIns:                 cfg.mdmCheckIns,
		factoryBatches:              cfg.factoryBatches,
		keyVaultDisable:             cfg.keyVaultDisable,
		oidcIssuer:                  cfg.oidcIssuer,
		tokenIntrospector:           cfg.tokenIntrospector,
		workloadJWTKeys:             cfg.workloadJWTKeys,
		sshUserRules:                cfg.sshUserRules,
		pkiSecretLeafRecovery:       cfg.pkiSecretLeafRecovery,
		managedCALeafRecovery:       cfg.managedCALeafRecovery,
		certificateTakeBack:         cfg.certificateTakeBack,
		broker:                      cfg.broker,
		trustSourceTester:           cfg.trustSourceTester,
		ephemeral:                   cfg.ephemeral,
		commandMAC:                  cfg.commandMAC,
		projector:                   cfg.projector,
		cloudChanges:                cfg.cloudChanges,
		pam:                         cfg.pam,
		reviewResults:               cfg.reviewResults,
		managedKeys:                 cfg.managedKeys,
		managedKeyCustody:           cfg.managedKeyCustody,
		transit:                     cfg.transit,
		transitPosture:              cfg.transitPosture,
		kmipClientRegistrations:     cfg.kmipClientRegistrations,
		vaultCompat:                 newVaultCompatState(cfg.eventLog, st),
		protocolProfile:             cfg.protocolProfile,
		cmpQualificationPosture:     cfg.cmpQualificationPosture,
		scepIssuerPosture:           cfg.scepIssuerPosture,
		tsaQualificationPosture:     cfg.tsaQualificationPosture,
		spiffeQualificationPosture:  cfg.spiffeQualificationPosture,
		codeSigning:                 cfg.codeSigning,
		ctSubmission:                cfg.ctSubmission,
		secrets:                     cfg.secrets,
		ai:                          cfg.ai,
		cbom:                        cfg.cbom,
		pqcCampaignSigner:           cfg.pqcCampaignSigner,
		agentChains:                 cfg.agentChains,
		licensedRoutes:              append([]LicensedRoute(nil), cfg.licensedRoutes...),
		coreRoutes:                  append([]LicensedRoute(nil), cfg.coreRoutes...),
		licensedSchemas:             copySchemaMap(cfg.licensedSchemas),
		complianceEvidence:          cfg.complianceEvidence,
		complianceReportArchive:     cfg.complianceReportArchive,
		license:                     cfg.license,
		fipsRequired:                cfg.fipsRequired,
		regulatedGovernance:         cfg.regulatedGovernance,
		approvalsRequired:           cfg.approvalsRequired,
		remediation:                 cfg.remediation,
		orderedRolloutAgents:        cfg.orderedRolloutAgents,
		notificationChannels:        append([]string(nil), cfg.notificationChannels...),
		notificationTestBindings:    cfg.notificationTestBindings,
		notificationEgress:          cfg.notificationEgress,
		applicationTickets:          cfg.applicationTickets,
		cmdbExports:                 cfg.cmdbExports,
		notificationOutbox:          cfg.notificationOutbox,
		expiryOwners:                cfg.expiryOwners,
		contactResolver:             cfg.contactResolver,
		outboxCircuits:              cfg.outboxCircuits,
		bulkheadStats:               cfg.bulkheadStats,
		upgradePreflight:            cfg.upgradePreflight,
		systemReadout:               cfg.systemReadout,
		idemProtection:              cfg.idemProtection,
		tenantKeyDomains:            cfg.tenantKeyDomains,
		tenantKeyDomainPolicy:       cfg.tenantKeyDomainPolicy,
		deploymentKEK:               cfg.deploymentKEK,
		tenantCrypto:                cfg.tenantCrypto,
		connectorRegistry:           cfg.connectorRegistry,
		connectorGrantCensus:        cfg.connectorGrantCensus,
		caLeafValidity:              cfg.caLeafValidity,
		sshFleet:                    cfg.sshFleet,
		sshHostTrust:                cfg.sshHostTrust,
		codeSigningIdentities:       cfg.codeSigningIdentities,
		codeSigningCounts:           cfg.codeSigningCounts,
		codeSigningRekorBundles:     cfg.codeSigningRekorBundles,
		serviceNowBindings:          append([]ServiceNowBinding(nil), cfg.serviceNowBindings...),
		outboundCredentials:         cfg.outboundCredentials,
		acmeDNS01Providers:          append([]ACMEDNS01ProviderCatalogItem(nil), cfg.acmeDNS01Providers...),
		acmeDNS01Qualification:      cfg.acmeDNS01Qualification,
		acmeCAAResolver:             cfg.acmeCAAResolver,
		acmeTXTResolver:             cfg.acmeTXTResolver,
		acmeCNAMEResolver:           cfg.acmeCNAMEResolver,
		acmeARIPosture:              cfg.acmeARIPosture,
		acmeARIRefresh:              cfg.acmeARIRefresh,
		acmeEAB:                     cfg.acmeEAB,
		acmeOperatorPlan:            cfg.acmeOperatorPlan,
		lifecycleAutomationPlan:     cfg.lifecycleAutomationPlan,
		platformIssuingCAID:         cfg.platformIssuingCAID,
		externalOCSPClient:          cfg.externalOCSPClient,
		operationsHealth:            cfg.operationsHealth,
		validityReadiness:           cfg.validityReadiness,
		assurance:                   cfg.assurance,
		firstIssuanceRetry:          cfg.firstIssuanceRetry,
		agentJobPosture:             cfg.agentJobPosture,
		agentJobClaimable:           cfg.agentJobClaimable,
		enqueueConnectorTest:        cfg.enqueueConnectorTest,
		adcsPosture:                 cfg.adcsPosture,
		adcsDrift:                   cfg.adcsDrift,
		acmeEABDisable:              cfg.acmeEABDisable,
		acmeEABPolicy:               cfg.acmeEABPolicy,
		acmeEABRotate:               cfg.acmeEABRotate,
		acmeAccounts:                cfg.acmeAccounts,
		acmeOrders:                  cfg.acmeOrders,
		acmeDeactivateAccount:       cfg.acmeDeactivateAccount,
		featureObserver:             cfg.featureObserver,
		ownershipAttestationCadence: cfg.ownershipAttestationCadence,
		consoleOrigin:               cfg.consoleOrigin,
		ownershipLapseStopsRenewal:  cfg.ownershipLapseStopsRenewal,
		privacyRetentionPolicy:      policy.WithDefaults(),
		privacyRetentionSource:      cfg.privacyRetentionSource,
		kubernetesCSRPosture:        cfg.kubernetesCSRPosture,
		kubernetesCMPosture:         cfg.kubernetesCMPosture,
		kubernetesNativePosture:     cfg.kubernetesNativePosture,
		kubernetesTrustPosture:      cfg.kubernetesTrustPosture,
		kubernetesTrustRollouts:     cfg.kubernetesTrustRollouts,
		auditAnchoringRuntime:       cfg.auditAnchoringRuntime,
		auditAnchorReader:           cfg.auditAnchorReader,
		pamRecordingSearch:          cfg.pamRecordingSearch,
		estate:                      cfg.estate,
		cmdbSync:                    cfg.cmdbSync,
		pamCases:                    cfg.pamCases,
		accessCampaigns:             cfg.accessCampaigns,
		policyFleet:                 cfg.policyFleet,
		adcsForests:                 cfg.adcsForests,
		applianceHSM:                cfg.applianceHSM,
		supportCatalog:              cfg.supportCatalog,
		tsaCertificates:             cfg.tsaCertificates,
	}
	a.tenantPrivateEgressCeiling = append([]string(nil), cfg.tenantPrivateEgressCeiling...)
	a.ctLogLoopbackHTTPForTests = cfg.ctLogLoopbackHTTPForTests
	a.allowTestLoopbackTenantEgress = cfg.allowTestLoopbackTenantEgress
	a.managedOfferingProviderTenantID = cfg.managedOfferingProviderTenantID
	a.platformCA = cfg.platformCA
	a.defaultProfileName = cfg.defaultProfileName
	a.revocationNotices = cfg.revocationNotices
	a.recordingNotices = cfg.recordingNotices
	a.workloadIdentities = cfg.workloadIdentities
	a.admitTenant = cfg.admitTenant
	a.provisionTenant = cfg.provisionTenant
	a.bindLifecyclePolicy()
	if a.auth != nil {
		a.oidcPreLogin = newOIDCPreLoginStore(a.store, a.auth.PreLoginTTL, specialAbuseLimits.preLoginLimits())
	}
	// The default is the authenticated, fail-closed resolver (bearer token or OIDC
	// session, else unauthenticated). A custom resolver is honored when given; the
	// header-trusting resolver is reachable ONLY through its factory option
	// (test/dev), never by default — so production never trusts identity headers.
	switch {
	case cfg.principalFn != nil:
		a.principal = cfg.principalFn
	case cfg.principalFromReg != nil:
		a.principal = cfg.principalFromReg(reg, a.resolvePrincipal)
	default:
		a.principal = a.resolvePrincipal
	}
	// N8: a request the server builds for a member it vouches for (a Slack
	// user the member linked) carries that member's principal; nothing an HTTP
	// client sends can set it.
	resolve := a.principal
	a.principal = func(r *http.Request) (authz.Principal, error) {
		if p, ok := delegatedPrincipal(r); ok {
			return p, nil
		}
		return resolve(r)
	}
	mux := http.NewServeMux()
	a.guardedPatterns = make(map[string]bool)
	a.spec = buildSpec(a.routes(), a.licensedSchemas)
	reads := map[string]route{}
	for _, r := range a.routes() {
		reads[r.opID] = r
	}
	for _, r := range a.routes() {
		if !a.routeEnabled(r) {
			// Deliberately hidden until its service is attached: a caller
			// who is signed in and allowed to use the route is told which
			// service is missing; everyone else still gets "no such resource".
			mux.HandleFunc(r.method+" "+r.path, a.routeNotAttached(r))
			continue
		}
		if r.perm != "" {
			a.guardedPatterns[r.method+" "+r.path] = true
		}
		handler := r.handler
		if r.method == http.MethodPut && r.resSchema != "" {
			handler = a.acceptAnswerFields([]string{r.resSchema}, handler)
		}
		if answers := stepAfterAnswer[r.opID]; len(answers) > 0 {
			handler = a.acceptAnswerFields(answers, handler)
		}
		if request := a.spec.Components.Schemas[r.reqSchema]; request != nil && request.Properties[editRevisionField] != nil {
			handler = dropFields(func(name string) bool { return name == editRevisionField }, handler)
		}
		if len(r.ignoredFields) > 0 {
			handler = dropFields(func(name string) bool { return slices.Contains(r.ignoredFields, name) }, handler)
		}
		if _, ok := editables[r.opID]; ok {
			handler = a.compareRevision(r, reads, handler)
		}
		if r.mutation || r.method == http.MethodDelete {
			handler = a.guardMCPReview(r, handler)
		}
		// Issuance can also be a mandatory secondary grant. Its tenant scope
		// and policy must pass before an MCP approval or an idempotent replay.
		// Conditional grants remain with the handler that knows the target.
		if slices.ContainsFunc(r.alsoRequires, func(p conditionalPermission) bool {
			return p.tenantRequired && p.Permission == authz.CertsIssue
		}) {
			handler = a.guardTenantIssuance(handler)
		}
		if answersCarryRevisions(r.resSchema, a.spec.Components.Schemas) {
			handler = a.addRevisions(r.resSchema, handler)
		}
		if answersNamePeople(r.resSchema, a.spec.Components.Schemas) {
			handler = a.namePeople(r.resSchema, handler)
		}
		holdsKeyDomain := a.tenantCrypto != nil && r.perm != "" && !tenantCryptoExemptOperation(r.opID)
		if holdsKeyDomain {
			handler = a.guardTenantCrypto(handler)
		}
		if !r.handlerOwnsPathIDs {
			handler = a.requireUUIDPathParams(r.pathParams, handler)
		}
		if r.approval {
			handler = a.refuseDelegatedApproval(r.perm, handler)
		}
		if r.approval || r.sensitiveResponse {
			handler = a.refuseAssistant(r.perm, handler)
		}
		if r.mutation {
			handler = a.refuseDelegatedMutation(r.perm, handler)
		}
		if r.mutation {
			handler = a.requirePersonRoute(r, handler)
			handler = a.refuseHostTokenRoute(r.opID, r.approval, handler)
			handler = a.providerWorkRoute(r, handler)
		}
		guarded := a.guard(r.perm, r.scope, handler)
		if holdsKeyDomain {
			guarded = keyDomainAhead(guarded)
		}
		if r.sensitiveResponse {
			guarded = noStoreResponse(guarded)
		}
		mux.HandleFunc(r.method+" "+r.path, guarded)
	}
	// Compatibility alias for the probectl editions surface. The canonical,
	// generated trstctl REST path is /api/v1/editions; this exact public read
	// route serves the same handler so operators can probe the shorter posture URL
	// without creating a second OpenAPI/client operation.
	mux.HandleFunc("GET /v1/editions", a.getEditions)
	a.mountVaultCompat(mux)
	// The embedded login page must know which browser sign-in button is real.
	// This public response contains booleans only: no issuer, tenant mapping,
	// endpoint, or other configuration detail crosses the pre-auth boundary.
	mux.HandleFunc("GET /auth/methods", a.authMethods)
	// The install's first-run state: one public route that returns the state
	// word and nothing else. Registered like /auth/* outside the route registry.
	if a.setupStatus != nil {
		mux.HandleFunc("GET /setup/status", a.getSetupStatus)
	}
	// First-administrator claim and local sign-in: public pre-session routes,
	// outside the route registry like /auth/*. They need the shared session
	// issuer, so they exist only when the composition attached sessions.
	if a.localSignIn != nil && a.auth != nil && a.auth.Sessions != nil && a.store != nil && a.orch != nil {
		mux.HandleFunc("POST /auth/local/login", a.authLocalLogin)
		mux.HandleFunc("POST /auth/local/reset", a.authLocalReset)
		mux.HandleFunc("POST /auth/local/invitations", a.issueAdministratorInvitation)
		mux.HandleFunc("POST /auth/local/invitations/preview", a.previewLocalInvitation)
		mux.HandleFunc("POST /auth/local/invitations/accept", a.acceptAdministratorInvitation)
		mux.HandleFunc("POST /auth/local/passkey/register/begin", a.beginLocalPasskey("register"))
		mux.HandleFunc("POST /auth/local/passkey/register/finish", a.finishLocalPasskey("register"))
		mux.HandleFunc("POST /auth/local/passkey/login/begin", a.beginLocalPasskey("login"))
		mux.HandleFunc("POST /auth/local/passkey/login/finish", a.finishLocalPasskey("login"))
		if a.setupStatus != nil {
			mux.HandleFunc("POST /setup/claim", a.setupClaim)
		}
	}
	// The browser SSO login + session bridge for the web UI. These routes are
	// registered outside the route registry so they stay out of the CLI/OpenAPI
	// surface.
	if a.auth != nil {
		if a.auth.OIDCEnabled || a.auth.Exchange != nil || a.auth.VerifyIDToken != nil || a.signInSource != nil {
			mux.HandleFunc("GET /auth/login", a.authLogin)
			mux.HandleFunc("GET /auth/callback", a.authCallback)
		}
		if a.auth.VerifyOIDCLogoutToken != nil {
			mux.HandleFunc("POST /auth/oidc/back-channel-logout", a.authOIDCBackChannelLogout)
		}
		a.mountSignInWays(mux)
		mux.HandleFunc("GET /auth/me", a.authMe)
		mux.HandleFunc("POST /auth/logout", a.authLogout)
	}
	// Agent enrollment (S5.1/F15/F54). Bootstrap uses a one-time token and lives on
	// the control-plane HTTPS surface. Renewal requires a verified agent mTLS client
	// certificate and is mounted only by AgentRenewalHandler on the dedicated
	// agent-CA mTLS listener. These credential exchanges carry no RBAC permission and
	// stay out of the /api, CLI, and OpenAPI surfaces — the same treatment as the
	// OIDC bridge.
	if a.agentEnroller != nil {
		mux.HandleFunc("POST /enroll/bootstrap", a.enrollBootstrap)
	}
	if handler := a.buildSCIMHandler(); handler != nil {
		mux.Handle("/scim/v2/", handler)
	}

	mux.HandleFunc("/", a.notFound)
	a.mux = mux
	if a.orch != nil {
		a.orch.GovernAuthority(orchestrator.AuthorityRules{TwoPeople: a.governsChanges(), Roles: a.roles, ByRule: a.roleGivenByRule})
	}
	// A licensed worker acts through this API's rules (see access_campaigns.go).
	if svc, ok := a.accessCampaigns.(interface{ Attach(*API) }); ok {
		svc.Attach(a)
	}
	if a.policyFleet != nil {
		a.policyFleet.Attach(a)
	}
	return a
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := inputtext.ValidateString(r.URL.Path); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "URL path contains unsafe text: "+err.Error()))
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") && pathHasDotSegment(r.URL.Path) {
		// N0013/N0077/N0080: the mux would answer a dot-segment path with a
		// redirect to its cleaned form, which a client that follows redirects
		// replays with its credential against a different route or secret.
		a.writeError(w, errStatus(http.StatusBadRequest, "URL path must not contain '.' or '..' segments"))
		return
	}
	if r = a.admitAssistantKey(w, r); r == nil {
		return
	}
	if a.refusePublicHoneyTokenBearer(w, r) {
		return
	}
	serveTenantServiceRequest(localizedProblemWriter(w, r), r, a.mux)
}

// pathHasDotSegment reports whether any segment of path is "." or "..".
func pathHasDotSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func (a *API) routeEnabled(r route) bool {
	switch r.opID {
	case "executeIncident", "listIncidentExecutions", "getIncidentExecution",
		"startFleetReissuance", "listFleetReissuanceRuns", "getFleetReissuanceRun",
		"pauseFleetReissuance", "resumeFleetReissuance", "rollbackFleetReissuance", "exportFleetReissuanceEvidence",
		"listRemediationPlaybooks", "runRemediationPlaybook", "listRemediationPlaybookRuns", "getRemediationPlaybookRun",
		"listOwnerRemediationActions", "acceptOwnerRemediationAction",
		"dispatchResponseIntegrations":
		return a.remediation
	case "generateManagedKey", "approveManagedKeyAction", "rotateManagedKey", "revokeManagedKey", "zeroizeManagedKey":
		return a.managedKeys != nil
	case "getComplianceEvidencePack":
		return a.complianceEvidence != nil
	default:
		return true
	}
}

func (a *API) guardTenantIssuance(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := r.Context().Value(principalCtxKey).(authz.Principal)
		scope := authz.Scope{TenantID: principal.TenantID}
		if !ok || !principal.Can(authz.CertsIssue, scope) {
			w.Header().Set("X-Trstctl-Audit-Status", a.denialAudit.record(r, principal, authz.CertsIssue))
			a.writeProblem(w, deniedRoutePermission(authz.CertsIssue))
			return
		}
		if err := a.checkABAC(r.Context(), r, principal, authz.CertsIssue, scope); err != nil {
			a.writeError(w, err)
			return
		}
		next(w, r)
	}
}

// Route is a served (method, path) pair, exposed so documentation tooling and
// tests can confirm the spec covers every route and that each route has an
// authorization contract.
type Route struct {
	Method            string
	Path              string
	OperationID       string
	Permission        authz.Permission
	PublicRationale   string
	UnavailableReason string
	Mutation          bool
	SensitiveResponse bool
	MCPExclusion      string // why the route is never an MCP tool, or ""
	// ConsoleOnly says why the route is for the browser console alone and has no
	// CLI command: it needs the signed-in browser session cookie, which a bearer
	// token never carries. Empty means the route is an ordinary API operation.
	ConsoleOnly string
	// Decision says the operation records a decision, which only a person's own
	// credential may do.
	Decision bool
}

// Routes returns the served routes. Paths are reported in their OpenAPI-template
// form: a Go ServeMux trailing-wildcard segment ("{name...}", which lets a path
// parameter span multiple segments) is normalized to the standard "{name}" the
// generated document uses, so doc-coverage tooling matches the published contract
// (the live mux still routes on the wildcard form).
func (a *API) Routes() []Route {
	rs := a.routes()
	out := make([]Route, 0, len(rs))
	for _, r := range rs {
		out = append(out, Route{
			Method:            r.method,
			Path:              openapiPath(r.path),
			OperationID:       r.opID,
			Permission:        r.perm,
			PublicRationale:   publicRationaleForRoute(r),
			UnavailableReason: r.unavailableReason,
			Mutation:          r.mutation,
			SensitiveResponse: r.sensitiveResponse,
			MCPExclusion:      mcpExclusion(r),
			ConsoleOnly:       r.consoleOnly,
			Decision:          decides(r),
		})
	}
	return out
}

// openapiPath normalizes a route path to its OpenAPI-template form by reducing a
// trailing-wildcard segment ("{name...}") to "{name}". It is the single place that
// mapping lives, shared by Routes and buildSpec.
func openapiPath(p string) string { return strings.ReplaceAll(p, "...}", "}") }

// param is an OpenAPI query parameter descriptor.
// conditionalPermission is a permission a handler checks beyond its route's,
// and the request shape that makes it check it (N7-L1).
type conditionalPermission struct {
	Permission authz.Permission
	When       string
	// tenantRequired lets catalogs check mandatory tenant-wide grants
	// without interpreting the human-readable conditions in When.
	tenantRequired bool
}

func requiredTenantPermissions(permissions ...authz.Permission) []conditionalPermission {
	result := make([]conditionalPermission, 0, len(permissions))
	for _, perm := range permissions {
		result = append(result, conditionalPermission{Permission: perm, When: "always", tenantRequired: true})
	}
	return result
}

// additionalTenantPermissions derives the catalog contract from the same
// tenant-wide checks the handler uses. The primary grant is already listed.
func additionalTenantPermissions(primary authz.Permission, required []authz.Permission) []conditionalPermission {
	return slices.DeleteFunc(requiredTenantPermissions(required...), func(p conditionalPermission) bool { return p.Permission == primary })
}

type param struct {
	required bool
	name     string
	typ      string
	format   string
	desc     string
}

func pathUUID(name string) param {
	return param{name: name, typ: "string", format: "uuid"}
}

func pathString(name, desc string) param {
	return param{name: name, typ: "string", desc: desc}
}

func pathInteger(name, desc string) param {
	return param{name: name, typ: "integer", desc: desc}
}

func routeParams(in []RouteParam) []param {
	if len(in) == 0 {
		return nil
	}
	out := make([]param, 0, len(in))
	for _, p := range in {
		out = append(out, param{name: p.Name, typ: p.Type, format: p.Format, desc: p.Description, required: p.Required})
	}
	return out
}

// route binds an HTTP method+path to a handler and carries the metadata used to
// generate the OpenAPI document and to enforce RBAC.
type route struct {
	method             string
	path               string
	opID               string
	summary            string
	handler            http.HandlerFunc
	pathParams         []param
	handlerOwnsPathIDs bool // the handler decides malformed path ids itself (AUD-77 tenant-safe 404); the registration guard is skipped
	query              []param
	reqSchema          string
	reqContentType     string // empty defaults to application/json
	reqOptional        bool
	ignoredFields      []string // fields that released clients send and the operation does not use
	resSchema          string
	successCode        string
	responseOverrides  map[string]Response
	unavailableReason  string
	consoleOnly        string // why the route needs the browser session cookie and so has no CLI command or MCP tool
	mutation           bool
	readOnly           bool // explicit contract for a reviewed read using a write-shaped HTTP method
	sensitiveResponse  bool
	approval           bool             // records an approval or denial that counts toward dual control; delegated tokens are refused (F262)
	perm               authz.Permission // required permission; "" means public
	// alsoRequires names a permission the handler checks as well, and when
	// (N7-L1); the contract lists each beside perm.
	alsoRequires []conditionalPermission
	scope        routeScope
}

type routeScope func(*http.Request) (authz.Scope, error)

func scopeIssuerPath(name string) routeScope {
	return func(r *http.Request) (authz.Scope, error) {
		return authz.Scope{Issuer: strings.TrimSpace(r.PathValue(name))}, nil
	}
}

func scopeIssuanceRequestIssuer(r *http.Request) (authz.Scope, error) {
	// A requester scoped to one CA must not open a request for a different CA.
	// Keep the body intact for the handler after route admission reads it.
	if r.Body == nil {
		return authz.Scope{Issuer: endpointPlatformCAID}, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, defaultRESTJSONBodyLimit+1))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || len(body) > defaultRESTJSONBodyLimit {
		return authz.Scope{}, errStatus(http.StatusBadRequest, "invalid or oversized request body")
	}
	var payload struct {
		Issuer endpointIssuerRequest `json:"issuer"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &payload); err != nil {
			return authz.Scope{}, errStatus(http.StatusBadRequest, "invalid JSON body")
		}
	}
	id := strings.TrimSpace(payload.Issuer.ID)
	if id == "" && payload.Issuer.Source == "" {
		id = endpointPlatformCAID
	}
	return authz.Scope{Issuer: id}, nil
}

func scopeProfilePath(name string) routeScope {
	return func(r *http.Request) (authz.Scope, error) {
		return authz.Scope{Profile: strings.TrimSpace(r.PathValue(name))}, nil
	}
}

func scopeProfileJSON(field string) routeScope {
	return func(r *http.Request) (authz.Scope, error) {
		value, err := jsonBodyStringField(r, field)
		if err != nil {
			return authz.Scope{}, err
		}
		return authz.Scope{Profile: value}, nil
	}
}

func combineRouteScopes(scopes ...routeScope) routeScope {
	return func(r *http.Request) (authz.Scope, error) {
		var out authz.Scope
		for _, scope := range scopes {
			if scope == nil {
				continue
			}
			next, err := scope(r)
			if err != nil {
				return authz.Scope{}, err
			}
			if err := mergeRouteScope(&out, next); err != nil {
				return authz.Scope{}, err
			}
		}
		return out, nil
	}
}

func mergeRouteScope(dst *authz.Scope, next authz.Scope) error {
	if err := mergeScopeDimension(&dst.TenantID, next.TenantID, "tenant"); err != nil {
		return err
	}
	if err := mergeScopeDimension(&dst.Project, next.Project, "project"); err != nil {
		return err
	}
	if err := mergeScopeDimension(&dst.Profile, next.Profile, "profile"); err != nil {
		return err
	}
	if err := mergeScopeDimension(&dst.Issuer, next.Issuer, "issuer"); err != nil {
		return err
	}
	return nil
}

func mergeScopeDimension(dst *string, next, label string) error {
	next = strings.TrimSpace(next)
	if next == "" {
		return nil
	}
	if *dst != "" && *dst != next {
		return errStatus(http.StatusBadRequest, "conflicting "+label+" scope")
	}
	*dst = next
	return nil
}

func (a *API) routes() []route {
	idPath := []param{pathUUID("id")}
	ownerActionPath := []param{pathString("id", "Owner action id (not a UUID)")}
	ownershipExceptionPath := []param{pathUUID("id"), pathUUID("exception_id")}
	graphNodePath := []param{pathString("id", "credential graph node id")}
	profileVersionPath := []param{
		pathString("name", "certificate profile name"),
		pathInteger("version", "positive certificate profile version"),
	}
	memberSubjectPath := []param{pathString("subject", "tenant member subject")}
	roleNamePath := []param{pathString("name", "tenant custom role name")}
	tsaSerialPath := []param{pathString("serial", "TSA certificate serial, lowercase hex")}
	nhiReviewItemPath := []param{pathUUID("id"), pathUUID("item_id")}
	pqcCampaignFindingPath := []param{pathUUID("id"), pathUUID("finding_id")}
	mcpToolPath := []param{pathString("tool", "MCP tool name")}
	notificationIDPath := []param{pathInteger("id", "notification outbox id")}
	secretNamePath := []param{pathString("name", "hierarchical secret name")}
	dynamicLeaseIDPath := []param{pathString("lease_id", "dynamic secret lease id")}
	playbookIDPath := []param{pathString("id", "remediation playbook id")}
	enrollmentDiagnosticPath := []param{pathString("id", "stable enrollment diagnostic id")}
	complianceFrameworkPath := []param{pathString("framework", "compliance framework path value, for example soc2, nist-800-53, fedramp, cmmc-2.0, eidas, or nis2")}
	dns01ProviderConfigPath := []param{pathUUID("id")}
	acmeEABKeyPath := []param{pathString("kid", "ACME external account binding key id")}
	acmeAccountPath := []param{pathString("id", "ACME account id (the account key's RFC 7638 thumbprint)")}
	externalCAPath := []param{pathString("id", "configured external CA registry id")}
	notificationChannelPath := []param{pathString("id", "notification channel id")}
	notificationRoutingPolicyPath := []param{pathUUID("id")}
	policyVersionPath := []param{pathUUID("id")}
	ephemeralRequestPath := []param{pathUUID("id")}
	page := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
	}
	nameSearch := param{name: "q", typ: "string", desc: "Case-insensitive literal part of the name, at most 256 characters. Applied before pagination; keep it with a cursor."}
	// Lists that the console, a picker or a script reads to the end.
	wholePage := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-1000, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
	}
	// Reports that are not paged. Their counts always cover every row.
	topRowsQuery := param{name: "limit", typ: "integer", desc: "return at most this many rows, 0 for the counts alone; every count still covers all rows. All rows when omitted"}
	identityQuery := append([]param{
		{name: "q", typ: "string", desc: "Case-insensitive literal substring of identity name, kind, status, owner name or environment; also matches an exact identity UUID. At most 256 characters, valid UTF-8 without NUL. Applied within the authenticated tenant before pagination; retain the same search and kind on subsequent pages."},
		{name: "kind", typ: "string", desc: "Optional exact identity kind: x509_certificate, ssh_certificate, ssh_key, secret, api_key or workload_identity."},
		{name: "attention", typ: "string", desc: "Optional line of Home: ended, failed, held, unconfirmed, revoked or lapsed. Only the sites that line counts. It cannot be combined with q, kind or agent."},
		{name: "agent", typ: "string", desc: "Optional name or ID of a host agent: only the identities whose destination that agent serves. It needs agents:read as well, and it cannot be combined with q or kind."},
		{name: "include_summary", typ: "boolean", desc: "When true, include complete authenticated-tenant lifecycle status counts and total, independent of q, kind, cursor and page limit. Omitted by default."},
	}, wholePage...)
	notificationQuery := []param{
		{name: "order", typ: "string", desc: "asc (default) or desc by notification ID; retain the same order with each cursor"},
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque notification id cursor from a prior page"},
		{name: "status", typ: "string", desc: "filter by pending, sent, dead, read, or canceled"},
		{name: "expiry_case", typ: "string", desc: "a certificate id: only that certificate's expiry case, every team, personal, backup, transfer and recovery notice in it"},
		{name: "include_next_reply", typ: "boolean", desc: "Include the signed-in responder's earliest delivered, unanswered expiry request with time remaining. Independent of page, order and status. Requires notification write access. Omitted by default."},
	}
	certQuery := []param{
		{name: "needs_action", typ: "boolean", desc: "When true, only certificates that a person has to look at: expired, with a failed renewal, or ending within 30 days with nothing that renews them. Ordered by expiry unless order says otherwise."},
		{name: "held_by", typ: "string", desc: "The UUID of a deployment destination: only certificates that the destination holds now. Needs connectors:read. Keep it unchanged with a cursor."},
		{name: "status", typ: "string", desc: "Optional active, superseded, revoked, not_found (no scan finds it any more) or trust_anchor (a root that a host trusts): only certificates in that state. Keep it unchanged with a cursor."},
		{name: "order", typ: "string", desc: "Optional subject_asc, subject_desc, expires_asc or expires_desc. Order the matching inventory before paging. Unknown deadlines sort last. Keep order, search and expiry bounds unchanged with a cursor."},
		{name: "q", typ: "string", desc: "Case-insensitive literal substring of subject, SAN, issuer, serial, fingerprint, status or deployment location, or of the name of a deployment target or connector that the certificate was delivered to, or the name, address or agent of a listener where a check saw it; also matches an exact certificate UUID. At most 256 characters, valid UTF-8 without NUL. Applied within the authenticated tenant before pagination; keep the same search and expiry filter on subsequent pages."},
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
		{name: "expiring_before", typ: "string", desc: "RFC3339; return only certificates expiring before this time"},
		{name: "expiring_from", typ: "string", desc: "Inclusive RFC3339 start of the expiry queue. Supply an expiring_before later than this time. Keep both bounds on every page."},
	}
	coverageQuery := []param{
		{name: "class", typ: "string", desc: "return only this asset class"},
		{name: "source_kind", typ: "string", desc: "return only classes observed by envelopes of this source kind"},
	}
	discoveryFindingQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
		{name: "order", typ: "string", desc: "id (default), ref_asc, ref_desc, risk_asc or risk_desc. Sort all matching findings by credential or numeric risk before paging. Restart without a cursor when changing order."},
		{name: "id", typ: "string", format: "uuid", desc: "return only this finding"},
		{name: "run_id", typ: "string", format: "uuid", desc: "return only findings from this discovery run"},
		{name: "source_kind", typ: "string", desc: "return only findings recorded under sources of this kind (for example ct_log or drift)"},
		{name: "exclude_kind", typ: "string", desc: "leave out findings of this kind, for example trust-store for the roots that hosts trust"},
		{name: "state", typ: "string", desc: "open keeps the findings that still need a decision, closed the triaged ones and those that a later complete scan no longer lists"},
		{name: "kind", typ: "string", desc: "return only findings of this kind"},
		{name: "triage_status", typ: "string", desc: "return only findings in this triage status: unmanaged (including never triaged), investigating, managed or dismissed"},
		{name: "distrust_entry", typ: "string", desc: "return only findings whose reader matched this distrust-list entry"},
		{name: "key_strength", typ: "string", desc: "weak: return only findings whose reader rated the key weak"},
		{name: "fingerprint", typ: "string", desc: "return only findings that name this certificate or key fingerprint, whatever their kind, and leaked secrets that hold the stored credential with this fingerprint (metadata.credential_fingerprint); colon-separated hex is accepted"},
		{name: "q", typ: "string", desc: "Case-insensitive literal part of the finding's reference or of the comment on an SSH key, at most 256 characters; keep it with a cursor."},
		{name: "totals", typ: "string", desc: "true: a first page (no cursor) also returns totals, the counts of every finding the other filters match. Later pages omit them."},
	}
	discoveryDashboardQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum findings per page (1-100, default 50); the summary counts every finding"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
		{name: "triage_status", typ: "string", desc: "list only findings in this triage status: unmanaged (including never triaged), investigating, managed or dismissed"},
	}
	identityScopedPage := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
		{name: "identity_id", typ: "string", format: "uuid", desc: "return only records for this identity"},
	}
	attentionParam := param{
		name: "attention", typ: "string",
		desc: "true: list only what is current and needs somebody or is under way: the newest record of each identity (rotation runs) or of each identity, connector, target and destination (deliveries), when it failed or is still queued or running. A failure that a later record repaired is not listed. The first page (no cursor) also returns total and failed. Takes no identity_id or idempotency_key.",
	}
	connectorReceiptPage := append(append([]param{}, identityScopedPage...), param{
		name: "idempotency_key", typ: "string", desc: "return only receipts with this exact key (maximum 2048 bytes); combine with identity_id to require both filters",
	}, attentionParam)
	rotationRunPage := append(append([]param{}, identityScopedPage...), attentionParam)
	incidentScopedPage := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
		{name: "identity_id", typ: "string", format: "uuid", desc: "return only executions for this compromised identity"},
	}
	issuerScopedPage := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
		{name: "issuer_id", typ: "string", format: "uuid", desc: "return only runs for this compromised issuer"},
	}
	playbookScopedPage := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque pagination cursor from a prior page"},
		{name: "playbook_id", typ: "string", desc: "return only runs for this remediation playbook"},
	}
	auditQuery := auditQueryParams()
	memberQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque subject cursor from a prior page"},
		{name: "include_offboarded", typ: "boolean", desc: "include offboarded member tombstones"},
	}
	ssoPeopleQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque cursor from a prior page"},
	}
	apiTokenQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque token cursor from a prior page"},
		{name: "subject", typ: "string", desc: "return tokens for one subject"},
		{name: "include_revoked", typ: "boolean", desc: "include revoked API tokens"},
	}
	privacyErasureQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque subject-erasure cursor from a prior page"},
	}
	privacyRetentionQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque retention-run cursor from a prior page"},
	}
	privacyArchiveErasureQuery := []param{
		{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
		{name: "cursor", typ: "string", desc: "opaque archive-erasure attestation cursor from a prior page"},
		{name: "subject_ref", typ: "string", desc: "tenant-bound subject reference to filter evidence"},
	}
	routes := []route{
		{method: "GET", path: "/api/v1/capabilities", opID: "listCapabilities", summary: "List the current caller's sanitized product capability, runtime, and RBAC posture", handler: a.listCapabilities, resSchema: "CapabilityView", successCode: "200", perm: authz.CapabilitiesRead},

		{method: "POST", path: "/api/v1/owners", opID: "createOwner", summary: "Create an owner", handler: a.createOwner, reqSchema: "OwnerRequest", resSchema: "Owner", successCode: "201", mutation: true, perm: authz.OwnersWrite},
		{method: "GET", path: "/api/v1/owners", opID: "listOwners", summary: "List owners; acceptance=not_accepted keeps those whose responsible person has not accepted", handler: a.listOwners, query: append([]param{{name: "acceptance", typ: "string", desc: "not_accepted: only the owner records whose responsible person has not accepted (not asked yet, not answered, declined or left)"}}, wholePage...), resSchema: "OwnerList", successCode: "200", perm: authz.OwnersRead},
		{method: "GET", path: "/api/v1/owners/{id}", opID: "getOwner", summary: "Get an owner", handler: a.getOwner, pathParams: idPath, resSchema: "Owner", successCode: "200", perm: authz.OwnersRead},
		{method: "PUT", path: "/api/v1/owners/{id}", opID: "updateOwner", summary: "Replace an owner", handler: a.updateOwner, pathParams: idPath, reqSchema: "OwnerRequest", resSchema: "Owner", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "DELETE", path: "/api/v1/owners/{id}", opID: "deleteOwner", summary: "Delete an owner", handler: a.deleteOwner, pathParams: idPath, successCode: "204", mutation: true, perm: authz.OwnersWrite},
		{method: "POST", path: "/api/v1/owners/{id}/attest", opID: "attestOwner", summary: "Attest the current owner application and environment", handler: a.attestOwner, pathParams: idPath, resSchema: "Owner", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "POST", path: "/api/v1/ownership/assignments", opID: "assignOwnership", summary: "Assign one accountable owner to 1-100 canonical NHI inventory records with an attributed reason", handler: a.assignOwnership, reqSchema: "OwnershipAssignmentRequest", resSchema: "OwnershipAssignmentResult", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "GET", path: "/api/v1/identities/{id}/ownership-exceptions", opID: "listOwnershipExceptions", summary: "List attributed ownership-readiness exceptions", handler: a.listOwnershipExceptions, query: ownershipPageParams("Rows per page, 1-500. Without either parameter the entire history is returned. With only a cursor the default is 100."), pathParams: idPath, resSchema: "OwnershipExceptionList", successCode: "200", perm: authz.OwnersRead},
		{method: "POST", path: "/api/v1/identities/{id}/ownership-exceptions", opID: "grantOwnershipException", summary: "Grant a temporary ownership-readiness exception", handler: a.grantOwnershipException, pathParams: idPath, reqSchema: "OwnershipExceptionRequest", resSchema: "OwnershipException", successCode: "201", mutation: true, perm: authz.OwnersWrite},
		{method: "POST", path: "/api/v1/identities/{id}/ownership-exceptions/{exception_id}/revoke", opID: "revokeOwnershipException", summary: "Revoke an ownership-readiness exception", handler: a.revokeOwnershipException, pathParams: ownershipExceptionPath, reqSchema: "OwnershipExceptionRevokeRequest", resSchema: "OwnershipException", successCode: "200", mutation: true, perm: authz.OwnersWrite},

		{method: "POST", path: "/api/v1/issuers", opID: "createIssuer", summary: "Create an issuer", handler: a.createIssuer, reqSchema: "IssuerRequest", resSchema: "Issuer", successCode: "201", mutation: true, perm: authz.IssuersWrite},
		{method: "GET", path: "/api/v1/issuers", opID: "listIssuers", summary: "List issuers", handler: a.listIssuers, query: wholePage, resSchema: "IssuerList", successCode: "200", perm: authz.IssuersRead},
		{method: "GET", path: "/api/v1/issuers/capabilities", opID: "listIssuerCapabilities", summary: "List per-issuer capabilities: discover, issue, renew, revoke, key handling, validation model", handler: a.listIssuerCapabilities, resSchema: "IssuerCapabilityMatrix", successCode: "200", perm: authz.IssuersRead},
		{method: "GET", path: "/api/v1/endpoints/verifications", opID: "listEndpointVerifications", summary: "List observed endpoint identity: what each listener is actually serving, per vantage", handler: a.listEndpointVerifications, resSchema: "EndpointVerificationList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/endpoints/verifications/{id}", opID: "getEndpointVerification", summary: "Get one signed relay endpoint verification", handler: a.getEndpointVerification, pathParams: idPath, resSchema: "EndpointVerification", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/revocation/caches", opID: "listRevocationCaches", summary: "List signed per-segment and per-issuer relay CRL/OCSP cache freshness", handler: a.listRevocationCaches, resSchema: "RevocationCachePosture", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/endpoints/key-custody", opID: "listEndpointKeyCustody", summary: "List where each deployment target's private key is generated: host agent, appliance or control plane", handler: a.listEndpointKeyCustody, resSchema: "EndpointKeyCustodyList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/setup/protocols", opID: "getProtocolProfile", summary: "Get the tenant-bound eval protocol profile status", handler: a.getProtocolProfile, resSchema: "ProtocolProfileStatus", successCode: "200", perm: authz.IssuersRead},
		{method: "POST", path: "/api/v1/setup/protocols/activate", opID: "activateProtocolProfile", summary: "Activate the tenant-bound eval protocol profile", handler: a.activateProtocolProfile, resSchema: "ProtocolProfileStatus", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/protocols/cmp/qualification", opID: "qualifyCMP", summary: "Check the tenant-bound CMP endpoint without sending a PKIMessage, calling the signer, or writing state", handler: a.qualifyCMP, resSchema: "CMPQualification", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/protocols/scep/issuer", opID: "getSCEPIssuer", summary: "Say which CA answers SCEP clients: the built-in issuing CA, or the managed CA that signs the devices", handler: a.getSCEPIssuer, resSchema: "SCEPIssuer", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/protocols/tsa/certificates", opID: "listTSACertificates", summary: "List the timestamp authority's certificates and where relying parties check their status", handler: a.listTSACertificates, resSchema: "TSACertificateList", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/protocols/tsa/certificates/rotate", opID: "rotateTSACertificate", summary: "Move the timestamp authority onto a fresh signer-held key and certificate, optionally revoking the outgoing one", handler: a.rotateTSACertificate, reqSchema: "TSARotateRequest", resSchema: "TSARotation", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/protocols/tsa/certificates/{serial}/revoke", opID: "revokeTSACertificate", summary: "Revoke a timestamp authority certificate the authority no longer signs under", handler: a.revokeTSACertificate, pathParams: tsaSerialPath, reqSchema: "TSARevokeRequest", resSchema: "TSACertificate", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/protocols/tsa/qualification", opID: "qualifyTSA", summary: "Check tenant-bound TSA readiness without sending a TimeStampReq, calling the signer, or writing state", handler: a.qualifyTSA, resSchema: "TSAQualification", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/protocols/spiffe/hosts", opID: "listSPIFFEHosts", summary: "List the host agents that serve SPIFFE workloads and what each registration entry last received", handler: a.listSPIFFEHosts, resSchema: "SPIFFEHosts", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/protocols/spiffe/qualification", opID: "qualifySPIFFE", summary: "Check the tenant-bound SPIFFE Workload API without dialing the socket, requesting an SVID, calling the signer, or writing state", handler: a.qualifySPIFFE, resSchema: "SPIFFEQualification", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/issuers/{id}", opID: "getIssuer", summary: "Get an issuer", handler: a.getIssuer, pathParams: idPath, resSchema: "Issuer", successCode: "200", perm: authz.IssuersRead, scope: scopeIssuerPath("id")},
		// B6: the constrained edge sub-CA — per-segment opt-in, attestation-gated
		// mint, revocation from the brain, reconciliation of local issuances.
		{method: "GET", path: "/api/v1/edge/segments", opID: "listEdgeSegmentPolicies", summary: "List per-segment edge delegation policies", handler: a.listEdgeSegmentPolicies, resSchema: "EdgeSegmentPolicyList", successCode: "200", perm: authz.IssuersRead},
		{method: "PUT", path: "/api/v1/edge/segments/{segmentID}", opID: "putEdgeSegmentPolicy", summary: "Opt a declared segment in or out of delegated edge CAs", handler: a.putEdgeSegmentPolicy, pathParams: []param{pathUUID("segmentID")}, reqSchema: "EdgeSegmentPolicyInput", resSchema: "EdgeSegmentPolicy", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/edge/delegations", opID: "mintEdgeDelegation", summary: "Mint an attested, name-constrained delegated edge CA in the isolated signer", handler: a.mintEdgeDelegation, reqSchema: "EdgeDelegationMintInput", resSchema: "EdgeDelegation", successCode: "201", mutation: true, perm: authz.IssuersWrite},
		{method: "GET", path: "/api/v1/edge/delegations", opID: "listEdgeDelegations", summary: "List delegated edge CAs", handler: a.listEdgeDelegations, resSchema: "EdgeDelegationList", successCode: "200", perm: authz.IssuersRead},
		{method: "GET", path: "/api/v1/edge/delegations/{id}", opID: "getEdgeDelegation", summary: "Get a delegated edge CA with its reconciled issuances", handler: a.getEdgeDelegation, pathParams: idPath, resSchema: "EdgeDelegationDetail", successCode: "200", perm: authz.IssuersRead},
		{method: "POST", path: "/api/v1/edge/delegations/{id}/revoke", opID: "revokeEdgeDelegation", summary: "Revoke a delegated edge CA from the brain", handler: a.revokeEdgeDelegation, pathParams: idPath, reqSchema: "EdgeDelegationRevokeInput", resSchema: "EdgeDelegation", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/edge/delegations/{id}/reconcile", opID: "reconcileEdgeDelegation", summary: "Reconcile leaves an edge host issued while unreachable", handler: a.reconcileEdgeDelegation, pathParams: idPath, reqSchema: "EdgeReconcileInput", resSchema: "EdgeReconcileResult", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "GET", path: "/api/v1/mdm/scep/status", opID: "getMDMSCEPStatus", summary: "Get served MDM SCEP policy and challenge telemetry status", handler: a.getMDMSCEPStatus, resSchema: "MDMSCEPStatus", successCode: "200", perm: authz.IssuersRead},
		{method: "POST", path: "/api/v1/mdm/scep/policies/preview", opID: "previewMDMSCEPPolicy", summary: "Review an exact MDM SCEP policy without writing state, contacting the MDM, or calling the signer", handler: a.previewMDMSCEPPolicy, reqSchema: "MDMSCEPPolicyRequest", resSchema: "MDMSCEPPolicyPreview", successCode: "200", perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/mdm/scep/policies", opID: "createMDMSCEPPolicy", summary: "Create an MDM SCEP enrollment policy using reference-only trust anchors", handler: a.createMDMSCEPPolicy, reqSchema: "MDMSCEPPolicyRequest", resSchema: "MDMSCEPPolicy", successCode: "201", mutation: true, perm: authz.IssuersWrite},
		{method: "GET", path: "/api/v1/mdm/scep/policies", opID: "listMDMSCEPPolicies", summary: "List MDM SCEP enrollment policies", handler: a.listMDMSCEPPolicies, resSchema: "MDMSCEPPolicyList", successCode: "200", perm: authz.IssuersRead},
		{method: "GET", path: "/api/v1/mdm/scep/policies/{id}", opID: "getMDMSCEPPolicy", summary: "Get an MDM SCEP enrollment policy", handler: a.getMDMSCEPPolicy, pathParams: idPath, resSchema: "MDMSCEPPolicy", successCode: "200", perm: authz.IssuersRead},
		{method: "POST", path: "/api/v1/mdm/scep/policies/{id}/preview", opID: "previewMDMSCEPPolicyUpdate", summary: "Review replacing an exact MDM SCEP policy without writing state, contacting the MDM, or calling the signer", handler: a.previewMDMSCEPPolicy, pathParams: idPath, reqSchema: "MDMSCEPPolicyRequest", resSchema: "MDMSCEPPolicyPreview", successCode: "200", perm: authz.IssuersWrite},
		{method: "PUT", path: "/api/v1/mdm/scep/policies/{id}", opID: "updateMDMSCEPPolicy", summary: "Replace an MDM SCEP enrollment policy", handler: a.updateMDMSCEPPolicy, pathParams: idPath, reqSchema: "MDMSCEPPolicyRequest", resSchema: "MDMSCEPPolicy", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "DELETE", path: "/api/v1/mdm/scep/policies/{id}", opID: "deleteMDMSCEPPolicy", summary: "Delete an MDM SCEP enrollment policy", handler: a.deleteMDMSCEPPolicy, pathParams: idPath, successCode: "204", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/mdm/scep/policies/{id}/rotate-challenge", opID: "rotateMDMSCEPChallenge", summary: "Record MDM SCEP challenge rotation evidence", handler: a.rotateMDMSCEPChallenge, pathParams: idPath, resSchema: "MDMSCEPChallengeRotated", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/mdm/scep/policies/{id}/rotate-challenge/preview", opID: "previewMDMSCEPChallengeRotation", summary: "Review an exact MDM SCEP challenge rotation without writing state or generating challenge material", handler: a.previewMDMSCEPChallengeRotation, pathParams: idPath, resSchema: "MDMSCEPChallengeRotationPreview", successCode: "200", perm: authz.IssuersWrite},
		{method: "GET", path: "/api/v1/external-cas", opID: "listExternalCAs", summary: "List configured upstream CA integrations", handler: a.listExternalCAs, resSchema: "ExternalCAList", successCode: "200", perm: authz.IssuersRead},
		{method: "GET", path: "/api/v1/external-cas/{id}/held-issues", opID: "listExternalCAHeldIssues", summary: "List issuances an upstream CA holds for a manager's approval", handler: a.listExternalCAHeldIssues, pathParams: externalCAPath, resSchema: "ExternalCAHeldIssueList", successCode: "200", perm: authz.CertsRead, scope: scopeIssuerPath("id")},
		{method: "POST", path: "/api/v1/external-cas/{id}/held-issues/{request_id}/resume", opID: "resumeExternalCAHeldIssue", summary: "Read a held request back from the upstream CA and finish its issuance once approved", handler: a.resumeExternalCAHeldIssue, pathParams: append(append([]param{}, externalCAPath...), pathInteger("request_id", "the CA's request id")), resSchema: "ExternalCAHeldIssueResume", successCode: "200", mutation: true, perm: authz.CertsIssue, scope: scopeIssuerPath("id")},
		{method: "POST", path: "/api/v1/external-cas/{id}/check", opID: "checkExternalCA", summary: "Check a configured upstream CA's address, TLS trust and credentials without issuing, and record the outcome", handler: a.checkExternalCA, pathParams: externalCAPath, resSchema: "ExternalCACheck", successCode: "200", mutation: true, perm: authz.IssuersWrite, scope: scopeIssuerPath("id")},
		{method: "POST", path: "/api/v1/external-cas/{id}/issue", opID: "issueExternalCA", summary: "Issue a certificate through a configured upstream CA", handler: a.issueExternalCA, pathParams: externalCAPath, reqSchema: "ExternalCAIssueRequest", resSchema: "ExternalCAIssuedCertificate", successCode: "201", mutation: true, perm: authz.CertsIssue, scope: withoutLimitedTokens(combineRouteScopes(scopeIssuerPath("id"), scopeProfileJSON("profile_name")))},
		{method: "GET", path: "/api/v1/kubernetes/certificate-signing-requests", opID: "getKubernetesCSRSupport", summary: "Get native Kubernetes CertificateSigningRequest support", handler: a.getKubernetesCSRSupport, resSchema: "KubernetesCSRSupport", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/kubernetes/cert-manager-certificate-requests", opID: "getKubernetesCertManagerRequests", summary: "Get authenticated cert-manager CertificateRequest observations", handler: a.getKubernetesCertManagerRequests, resSchema: "KubernetesCertManagerRequests", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/kubernetes/certificates", opID: "getKubernetesCertificates", summary: "Get trstctl's own Certificate objects as the controllers in the clusters report them", handler: a.getKubernetesCertificates, resSchema: "KubernetesCertificates", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/kubernetes/trust-bundles", opID: "getKubernetesTrustBundleDistribution", summary: "Get Kubernetes trust-bundle distribution support", handler: a.getKubernetesTrustBundleDistribution, resSchema: "KubernetesTrustBundleDistribution", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/kubernetes/trust-rollouts", opID: "startKubernetesTrustRollout", summary: "Roll a TrustBundle out to reported clusters, canary first", handler: a.startKubernetesTrustRollout, reqSchema: "KubernetesTrustRolloutRequest", resSchema: "KubernetesTrustRollout", successCode: "201", mutation: true, perm: authz.CertsWrite},
		{method: "GET", path: "/api/v1/kubernetes/trust-rollouts", opID: "listKubernetesTrustRollouts", summary: "List multi-cluster TrustBundle rollouts", handler: a.listKubernetesTrustRollouts, resSchema: "KubernetesTrustRolloutList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/kubernetes/trust-rollouts/{id}", opID: "getKubernetesTrustRollout", summary: "Get one TrustBundle rollout and each cluster's verified state", handler: a.getKubernetesTrustRollout, pathParams: idPath, resSchema: "KubernetesTrustRollout", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/kubernetes/trust-rollouts/{id}/pause", opID: "pauseKubernetesTrustRollout", summary: "Pause a TrustBundle rollout before its canary gate", handler: a.pauseKubernetesTrustRollout, pathParams: idPath, resSchema: "KubernetesTrustRollout", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "POST", path: "/api/v1/kubernetes/trust-rollouts/{id}/resume", opID: "resumeKubernetesTrustRollout", summary: "Resume a paused TrustBundle rollout", handler: a.resumeKubernetesTrustRollout, pathParams: idPath, resSchema: "KubernetesTrustRollout", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "POST", path: "/api/v1/workloads/attester-trust-sources", opID: "createWorkloadAttesterTrustSource", summary: "Create a tenant workload attester trust source", handler: a.createWorkloadAttesterTrustSource, reqSchema: "WorkloadAttesterTrustSourceRequest", resSchema: "WorkloadAttesterTrustSource", successCode: "201", mutation: true, perm: authz.IssuersWrite},
		{method: "GET", path: "/api/v1/workloads/attester-trust-sources", opID: "listWorkloadAttesterTrustSources", summary: "List tenant workload attester trust sources", handler: a.listWorkloadAttesterTrustSources, resSchema: "WorkloadAttesterTrustSourceList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/workloads/attester-trust-sources/{id}", opID: "getWorkloadAttesterTrustSource", summary: "Get a tenant workload attester trust source", handler: a.getWorkloadAttesterTrustSource, pathParams: idPath, resSchema: "WorkloadAttesterTrustSource", successCode: "200", perm: authz.CertsRead},
		{method: "PUT", path: "/api/v1/workloads/attester-trust-sources/{id}", opID: "updateWorkloadAttesterTrustSource", summary: "Replace a tenant workload attester trust source", handler: a.updateWorkloadAttesterTrustSource, pathParams: idPath, reqSchema: "WorkloadAttesterTrustSourceRequest", resSchema: "WorkloadAttesterTrustSource", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/workloads/attester-trust-sources/{id}/test", opID: "testWorkloadAttesterTrustSource", summary: "Read one proof against a trust source without issuing or recording anything", handler: a.testWorkloadAttesterTrustSource, pathParams: []param{pathUUID("id")}, reqSchema: "WorkloadAttesterTrustSourceTestRequest", resSchema: "WorkloadAttesterTrustSourceTestResult", successCode: "200", perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/workloads/attester-trust-sources/{id}/rotate", opID: "rotateWorkloadAttesterTrustSource", summary: "Rotate public trust material for a workload attester trust source", handler: a.rotateWorkloadAttesterTrustSource, pathParams: idPath, reqSchema: "WorkloadAttesterTrustSourceRotateRequest", resSchema: "WorkloadAttesterTrustSourceRotated", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/workloads/attester-trust-sources/{id}/revoke", opID: "revokeWorkloadAttesterTrustSource", summary: "Revoke a workload attester trust source", handler: a.revokeWorkloadAttesterTrustSource, pathParams: idPath, reqSchema: "WorkloadAttesterTrustSourceRevokeRequest", resSchema: "WorkloadAttesterTrustSourceRevoked", successCode: "200", mutation: true, perm: authz.IssuersWrite},
		{method: "DELETE", path: "/api/v1/workloads/attester-trust-sources/{id}", opID: "deleteWorkloadAttesterTrustSource", summary: "Delete a workload attester trust source", handler: a.deleteWorkloadAttesterTrustSource, pathParams: idPath, successCode: "204", mutation: true, perm: authz.IssuersWrite},
		{method: "POST", path: "/api/v1/workloads/attested-issuance/preview", opID: "previewAttestedSVID", summary: "Preview an exact attested workload certificate request without side effects", handler: a.previewAttestedSVID, reqSchema: "AttestedSVIDRequest", resSchema: "AttestedSVIDPreview", successCode: "200", perm: authz.CertsAttest},
		// C0385: the same challenge, reachable with the permission each attested
		// route already needs, so a caller needs nothing extra to quote for it.
		{method: "POST", path: "/api/v1/workloads/attestation-challenges", opID: "issueAttestationChallenge", summary: "Get a short-lived challenge for a TPM quote, for attested SVID, brokered agent identity and SSH user certificate requests, without writing state", handler: a.issueAttestationChallenge, reqSchema: "AttestationChallengeRequest", resSchema: "AttestationChallenge", successCode: "200", perm: authz.CertsAttest},
		{method: "POST", path: "/api/v1/ephemeral/attestation-challenges", opID: "issueEphemeralAttestationChallenge", summary: "Get a short-lived challenge for a TPM quote, for ephemeral credential requests, without writing state", handler: a.issueAttestationChallenge, reqSchema: "AttestationChallengeRequest", resSchema: "AttestationChallenge", successCode: "200", perm: authz.CertsRequest},
		{method: "POST", path: "/api/v1/access/attestation-challenges", opID: "issueAccessAttestationChallenge", summary: "Get a short-lived challenge for a TPM quote, for privileged session requests, without writing state", handler: a.issueAttestationChallenge, reqSchema: "AttestationChallengeRequest", resSchema: "AttestationChallenge", successCode: "200", perm: authz.AccessSessionsOpen},
		{method: "POST", path: "/api/v1/workloads/attested-issuance", opID: "issueAttestedSVID", summary: "Issue an X.509-SVID after workload attestation", handler: a.issueAttestedSVID, reqSchema: "AttestedSVIDRequest", resSchema: "AttestedSVID", successCode: "201", mutation: true, perm: authz.CertsAttest},
		// B-2: discovered key locations and standing access grants that
		// certificate rotation alone cannot remove.
		{method: "GET", path: "/api/v1/ssh/fleet", opID: "getSSHFleet", summary: "List discovered SSH key locations and standing access grants", handler: a.getSSHFleet, resSchema: "SSHFleetInventory", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/ssh/status", opID: "getSSHStatus", summary: "Get SSH CA, KRL, and attestation workflow status", handler: a.getSSHStatus, resSchema: "SSHStatus", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/ssh/trust-fleet/preview", opID: "previewSSHTrustFleet", summary: "Review an additive SSH CA change and each host's local opt-in", handler: a.previewSSHTrustFleet, readOnly: true, reqSchema: "SSHTrustFleetPreviewInput", resSchema: "SSHTrustFleetPreview", successCode: "200", perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/ssh/trust-fleet/approvals", opID: "requestSSHTrustFleetApproval", summary: "Request exact approval for a reviewed SSH trust fleet change", handler: a.requestSSHTrustFleetApproval, reqSchema: "SSHTrustFleetPlanInput", resSchema: "SSHTrustFleetApproval", successCode: "201", mutation: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/ssh/trust-fleet/rollouts", opID: "startSSHTrustFleet", summary: "Dispatch an approved SSH trust addition to opted-in hosts", handler: a.startSSHTrustFleet, reqSchema: "SSHTrustFleetStartInput", resSchema: "SSHTrustFleetRollout", successCode: "202", mutation: true, perm: authz.AgentsWrite},
		{method: "GET", path: "/api/v1/ssh/trust-fleet/rollouts", opID: "listSSHTrustFleetRollouts", summary: "List SSH fleet rollouts with signed host results", handler: a.listSSHTrustFleetRollouts, query: page, resSchema: "SSHTrustFleetList", successCode: "200", perm: authz.AgentsRead},
		{method: "GET", path: "/api/v1/ssh/trust-fleet/rollouts/{id}", opID: "getSSHTrustFleetRollout", summary: "Read one SSH fleet rollout and its verified or failed host effects", handler: a.getSSHTrustFleetRollout, pathParams: idPath, resSchema: "SSHTrustFleetRollout", successCode: "200", perm: authz.AgentsRead},
		{method: "POST", path: "/api/v1/ssh/trust-rollouts", opID: "recordSSHTrustRollout", summary: "Record SSH trust rollout status from the agent-safe workflow", handler: a.recordSSHTrustRollout, reqSchema: "SSHTrustRolloutRequest", resSchema: "SSHTrustRollout", successCode: "201", mutation: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/ssh/certificates/preview", opID: "previewSSHCertificate", summary: "Review an exact SSH host or user certificate request without writes, network calls, or signer calls", handler: a.previewSSHCertificate, reqSchema: "SSHCertificateRequest", resSchema: "SSHCertificatePreview", successCode: "200", perm: authz.CertsIssue},
		{method: "POST", path: "/api/v1/ssh/certificates", opID: "issueSSHCertificate", summary: "Issue a reviewed SSH host or user certificate through the isolated signer", handler: a.issueSSHCertificate, reqSchema: "SSHCertificateRequest", resSchema: "SSHCertificate", successCode: "201", mutation: true, perm: authz.CertsIssue},
		{method: "POST", path: "/api/v1/ssh/attested-user-certs/preview", opID: "previewAttestedSSHUserCert", summary: "Review an exact attestation-gated SSH user certificate request without side effects", handler: a.previewAttestedSSHUserCert, reqSchema: "SSHAttestedUserCertRequest", resSchema: "SSHAttestedUserCertPreview", successCode: "200", perm: authz.CertsAttest},
		{method: "POST", path: "/api/v1/ssh/attested-user-certs", opID: "issueAttestedSSHUserCert", summary: "Issue an attestation-gated SSH user certificate", handler: a.issueAttestedSSHUserCert, reqSchema: "SSHAttestedUserCertRequest", resSchema: "SSHAttestedUserCert", successCode: "201", mutation: true, perm: authz.CertsAttest},
		{method: "POST", path: "/api/v1/ssh/certificates/revoke", opID: "revokeSSHCertificate", summary: "Revoke an SSH certificate and publish KRL status", handler: a.revokeSSHCertificate, reqSchema: "SSHRevokeCertificateRequest", resSchema: "SSHStatus", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "GET", path: "/api/v1/ssh/krl/receipts", opID: "getSSHKRLFleet", summary: "Compare the served KRL with the signed KRL receipt each enrolled host agent reports", handler: a.getSSHKRLFleet, resSchema: "SSHKRLFleet", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/ssh/krl/adoptions", opID: "adoptSSHKRL", summary: "Carry a predecessor control plane's binary KRL into this one so hosts can move to its list", handler: a.adoptSSHKRL, query: []param{
			{name: "approval_request_id", typ: "string", format: "uuid", desc: "the approval request a second admin approved for this exact list; omit on the first call, which opens the request"},
			{name: "confirm_sha256", typ: "string", desc: "in a tenant with one admin, the predecessor KRL's SHA-256 repeated to confirm adopting alone"},
		}, reqSchema: "SSHKRLBinary", reqContentType: "application/octet-stream", resSchema: "SSHKRLAdoption", successCode: "200", mutation: true, perm: authz.SSHKRLAdopt},
		{method: "GET", path: "/api/v1/ssh/krl/adoptions", opID: "listSSHKRLAdoptions", summary: "List the predecessor KRLs this tenant adopted and whether each was reset", handler: a.listSSHKRLAdoptions, resSchema: "SSHKRLAdoptionList", successCode: "200", perm: authz.SSHKRLAdopt},
		{method: "GET", path: "/api/v1/ssh/krl/adoptions/{id}", opID: "getSSHKRLAdoption", summary: "Read one adopted KRL with its release list, the exact revocations a signed reset would let hosts drop", handler: a.getSSHKRLAdoption, pathParams: []param{{name: "id", typ: "string", desc: "the adopted list's SHA-256, 64 lower-case hex digits"}}, resSchema: "SSHKRLAdoptionRecord", successCode: "200", perm: authz.SSHKRLAdopt},
		{method: "POST", path: "/api/v1/ssh/krl/adoptions/{id}/reset", opID: "resetSSHKRLAdoption", summary: "Take one adopted KRL out of the served list under a reset signed offline by a key hosts pin", handler: a.resetSSHKRLAdoption, pathParams: []param{{name: "id", typ: "string", desc: "the adopted list's SHA-256, 64 lower-case hex digits"}}, reqSchema: "SSHKRLResetRequest", resSchema: "SSHKRLReset", successCode: "200", mutation: true, perm: authz.SSHKRLReset},
		{method: "POST", path: "/api/v1/ssh/hosts/retire", opID: "retireSSHHost", summary: "Record SSH host retirement evidence", handler: a.retireSSHHost, reqSchema: "SSHHostRetireRequest", resSchema: "SSHHostRetirement", successCode: "200", mutation: true, perm: authz.IdentitiesWrite},
		{method: "POST", path: "/api/v1/broker/agent-identities/preview", opID: "previewBrokerAgentIdentity", summary: "Review exact agent identity inputs and bounded lifetime without verifying proof or issuing", handler: a.previewBrokerAgentIdentity, reqSchema: "BrokerAgentIdentityRequest", resSchema: "BrokerAgentIdentityPreview", successCode: "200", perm: authz.CertsIssue},
		{method: "GET", path: "/api/v1/broker/agent-identities", opID: "listBrokerAgentIdentities", summary: "Read durable broker-issued certificate history, newest first, without proof or recovery-key disclosure", handler: a.listBrokerAgentIdentities, query: []param{
			{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
			{name: "cursor", typ: "string", desc: "opaque newest-first recorded-time/id cursor from the preceding page; reset when filters change"},
			{name: "q", typ: "string", desc: "literal case-insensitive agent, subject, certificate ID, fingerprint or serial search; at most 200 characters"},
			{name: "method", typ: "string", desc: "exact original attestation method; unknown legacy metadata is not guessed"},
			{name: "state", typ: "string", desc: "valid, not_yet_valid, expired, revoked, superseded or unknown; computed by the server"},
		}, resSchema: "BrokerAgentIdentityHistoryList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/broker/agent-identities/{id}", opID: "getBrokerAgentIdentity", summary: "Read one broker certificate's original issuance facts and shared lifecycle state", handler: a.getBrokerAgentIdentity, pathParams: idPath, resSchema: "BrokerAgentIdentityHistory", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/broker/agent-identities", opID: "issueBrokerAgentIdentity", summary: "Issue a policy-gated short-lived identity for an AI/MCP agent", handler: a.issueBrokerAgentIdentity, reqSchema: "BrokerAgentIdentityRequest", resSchema: "BrokerAgentIdentity", successCode: "201", mutation: true, perm: authz.CertsIssue},
		{method: "POST", path: "/api/v1/ephemeral/preview", opID: "previewEphemeralCredential", summary: "Preview an exact attestation-gated JIT credential request without side effects", handler: a.previewEphemeralCredential, reqSchema: "EphemeralCredentialRequest", resSchema: "EphemeralCredentialPreview", successCode: "200", perm: authz.CertsRequest},
		{method: "POST", path: "/api/v1/ephemeral", opID: "issueEphemeralCredential", summary: "Open or complete an attestation-gated JIT credential request", handler: a.issueEphemeralCredential, reqSchema: "EphemeralCredentialRequest", resSchema: "EphemeralCredential", successCode: "202", responseOverrides: map[string]Response{
			"201": {Description: "credential issued", Content: map[string]MediaType{"application/json": {Schema: ref("EphemeralCredential")}}},
			"202": {Description: "credential request awaiting approval", Content: map[string]MediaType{"application/json": {Schema: ref("EphemeralCredential")}}},
		}, mutation: true, perm: authz.CertsRequest},
		{method: "POST", path: "/api/v1/ephemeral/api-keys/preview", opID: "previewEphemeralAPIKey", summary: "Review one exact short-TTL API key without minting or storing a bearer", handler: a.previewEphemeralAPIKey, reqSchema: "EphemeralAPIKeyRequest", resSchema: "EphemeralAPIKeyPreview", successCode: "200", perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/ephemeral/api-keys", opID: "issueEphemeralAPIKey", summary: "Mint a short-TTL API key for machine workflows", handler: a.issueEphemeralAPIKey, reqSchema: "EphemeralAPIKeyRequest", resSchema: "EphemeralAPIKey", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/ephemeral/{id}/approvals", opID: "approveEphemeralCredential", summary: "Approve a pending ephemeral JIT credential request", handler: a.approveEphemeralCredential, pathParams: ephemeralRequestPath, handlerOwnsPathIDs: true, reqSchema: "EphemeralApprovalRequest", resSchema: "EphemeralApproval", successCode: "200", mutation: true, approval: true, perm: authz.CertsIssue},

		{method: "GET", path: "/api/v1/approval-requests", opID: "listApprovalRequests", summary: "List immutable operation approval requests in authorized review domains", handler: a.listApprovalRequests, query: []param{
			{name: "status", typ: "string", desc: "request status filter: pending, approved, denied, expired, superseded (replaced, changed or withdrawn), or consumed"},
			{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
			{name: "cursor", typ: "string", desc: "opaque newest-first pagination cursor from a prior page"},
		}, resSchema: "ApprovalRequestList", successCode: "200", perm: authz.ApprovalsReview},
		{method: "POST", path: "/api/v1/approval-requests/{id}/approvals", opID: "approveApprovalRequest", summary: "Approve one exact immutable operation request", handler: a.approveApprovalRequest, pathParams: idPath, handlerOwnsPathIDs: true, reqSchema: "ApprovalDecisionInput", resSchema: "ApprovalDecision", successCode: "200", mutation: true, approval: true, perm: authz.ApprovalsReview},
		{method: "POST", path: "/api/v1/approval-requests/{id}/denials", opID: "denyApprovalRequest", summary: "Deny one exact immutable operation request without mutating its target", handler: a.denyApprovalRequest, pathParams: idPath, handlerOwnsPathIDs: true, reqSchema: "ApprovalDenialInput", resSchema: "ApprovalDecision", successCode: "200", mutation: true, approval: true, perm: authz.ApprovalsReview},
		// Any member may call it; the handler lets only the requester (or a token of the requester) end the request.
		{method: "POST", path: "/api/v1/approval-requests/{id}/withdrawals", opID: "withdrawApprovalRequest", summary: "Withdraw your own approval request that is pending or approved and not used", handler: a.withdrawApprovalRequest, pathParams: idPath, handlerOwnsPathIDs: true, resSchema: "PendingApprovalRequest", successCode: "200", mutation: true, perm: authz.SecretsSessionSelf},
		{method: "POST", path: "/api/v1/identities", opID: "createIdentity", summary: "Create an identity", handler: a.createIdentity, reqSchema: "IdentityRequest", resSchema: "Identity", successCode: "201", mutation: true, perm: authz.IdentitiesWrite},
		{method: "GET", path: "/api/v1/identities", opID: "listIdentities", summary: "List identities", handler: a.listIdentities, query: identityQuery, resSchema: "IdentityList", successCode: "200", perm: authz.IdentitiesRead},
		{method: "POST", path: "/api/v1/identities/close", opID: "closeIdentities", summary: "Take sites out of service: stop renewal, revoke with cessationOfOperation, retire and remove the destination; with preview true, only say what would happen", handler: a.closeIdentities, reqSchema: "IdentityCloseRequest", resSchema: "IdentityCloseResult", successCode: "200", mutation: true, perm: authz.IdentitiesWrite,
			alsoRequires: []conditionalPermission{{Permission: authz.CertsRevoke, When: "a named site is still to be revoked; without it nothing happens (certs:issue includes it)"},
				{Permission: authz.ConnectorsWrite, When: "a destination that nothing else uses is to be removed; without it the destination stays, and the answer says so"}}},
		{method: "POST", path: "/api/v1/identities/hand-over", opID: "handOverIdentities", summary: "Hand sites over to somebody else: stop renewing and watching them, keep the certificate valid and in place; with preview true, only say what would happen", handler: a.handOverIdentities, reqSchema: "IdentityHandOverRequest", resSchema: "IdentityHandOverResult", successCode: "200", mutation: true, perm: authz.IdentitiesWrite,
			alsoRequires: []conditionalPermission{{Permission: authz.CertsRevoke, When: "a named site is still to be handed over; without it nothing happens (certs:issue includes it)"}}},
		{method: "POST", path: "/api/v1/identities/take-back", opID: "takeBackIdentities", summary: "Take handed-over sites back while their certificates are valid: renewal and watching go on; with preview true, only say what would happen", handler: a.takeBackIdentities, reqSchema: "IdentityTakeBackRequest", resSchema: "IdentityTakeBackResult", successCode: "200", mutation: true, perm: authz.IdentitiesWrite,
			alsoRequires: []conditionalPermission{{Permission: authz.CertsIssue, When: "a named site is taken back; without it nothing happens"}}},
		{method: "GET", path: "/api/v1/identities/handed-over", opID: "listHandedOverIdentities", summary: "List handed-over sites with their files, CA, owner, certificate end, and when and to whom each went", handler: a.listHandedOver, resSchema: "HandedOverList", successCode: "200", perm: authz.IdentitiesRead},
		{method: "POST", path: "/api/v1/identities/bulk-revoke", opID: "bulkRevokeIdentities", summary: "Bulk revoke identities by id or criteria", handler: a.bulkRevoke, reqSchema: "BulkRevokeRequest", resSchema: "BulkRevokeResult", successCode: "200", mutation: true, perm: authz.IdentitiesWrite},
		{method: "GET", path: "/api/v1/identities/{id}", opID: "getIdentity", summary: "Get an identity", handler: a.getIdentity, pathParams: idPath, resSchema: "Identity", successCode: "200", perm: authz.IdentitiesRead},
		{method: "POST", path: "/api/v1/identities/{id}/transitions/preview", opID: "previewIdentityTransition", summary: "Explain and validate an exact lifecycle transition without writing state or contacting an external system", handler: a.previewIdentityTransition, pathParams: idPath, reqSchema: "TransitionRequest", resSchema: "IdentityTransitionPreview", successCode: "200", perm: authz.IdentitiesWrite},
		{method: "POST", path: "/api/v1/identities/{id}/transitions", opID: "transitionIdentity", summary: "Apply a lifecycle transition", handler: a.transitionIdentity, pathParams: idPath, reqSchema: "TransitionRequest", resSchema: "Identity", successCode: "200", mutation: true, perm: authz.IdentitiesWrite},
		{method: "POST", path: "/api/v1/identities/{id}/profile", opID: "changeIdentityProfile", summary: "Change the certificate profile an identity's issuance and renewals follow; with preview true, only say what would change", handler: a.changeIdentityProfile, pathParams: idPath, reqSchema: "IdentityProfileRequest", resSchema: "IdentityProfileResult", successCode: "200", mutation: true, perm: authz.IdentitiesWrite},
		{method: "POST", path: "/api/v1/identities/{id}/renewal/resume", opID: "resumeIdentityRenewal", summary: "Lift an operator rollback's renewal pause on one target; the resume is recorded in the audit log", handler: a.resumeIdentityRenewal, pathParams: idPath, reqSchema: "IdentityRenewalResumeRequest", resSchema: "Identity", successCode: "200", mutation: true, perm: authz.IdentitiesWrite},
		{method: "POST", path: "/api/v1/identities/{id}/compromise/preview", opID: "previewKeyCompromise", summary: "Review exact CA revocation and host containment for one compromised X.509 identity", handler: a.previewKeyCompromise, pathParams: idPath, reqSchema: "KeyCompromisePlanRequest", resSchema: "KeyCompromisePlan", successCode: "200", perm: authz.IdentitiesWrite, alsoRequires: requiredTenantPermissions(authz.ConnectorsWrite)},
		{method: "POST", path: "/api/v1/identities/{id}/compromise", opID: "executeKeyCompromise", summary: "Queue CA revocation and exact host containment in one reviewed command", handler: a.executeKeyCompromise, pathParams: idPath, reqSchema: "KeyCompromiseExecutionRequest", resSchema: "KeyCompromiseResult", successCode: "202", mutation: true, perm: authz.IdentitiesWrite, alsoRequires: requiredTenantPermissions(authz.ConnectorsWrite)},
		{method: "GET", path: "/api/v1/identities/{id}/compromise", opID: "readKeyCompromise", summary: "Read separate CA and host effects for one retained key-compromise command", handler: a.readKeyCompromise, pathParams: idPath, query: []param{{name: "request_key", typ: "string", desc: "Exact original key-compromise command Idempotency-Key", required: true}}, resSchema: "KeyCompromiseResult", successCode: "200", perm: authz.IdentitiesRead, alsoRequires: requiredTenantPermissions(authz.ConnectorsRead)},
		{method: "POST", path: "/api/v1/identities/{id}/compromise/retry", opID: "retryKeyCompromiseEffect", summary: "Re-queue the failed host containment or dead-lettered CA publication of one retained key-compromise command", handler: a.retryKeyCompromise, pathParams: idPath, reqSchema: "KeyCompromiseRetryRequest", resSchema: "KeyCompromiseResult", successCode: "202", mutation: true, perm: authz.IdentitiesWrite, alsoRequires: requiredTenantPermissions(authz.ConnectorsWrite)},
		{method: "POST", path: "/api/v1/identities/{id}/approvals", opID: "approveIdentityAction", summary: "Approve a pending privileged action (dual control)", handler: a.approveIdentityAction, pathParams: idPath, reqSchema: "ApprovalRequest", resSchema: "Approval", successCode: "200", mutation: true, approval: true, perm: authz.CertsIssue},
		{method: "GET", path: "/api/v1/nhi/inventory", opID: "listNHIInventory", summary: "List the unified non-human identity inventory across first-party and discovered credentials", handler: a.listNHIInventory, query: []param{topRowsQuery}, resSchema: "NHIInventory", successCode: "200", perm: authz.NHIRead},
		{method: "GET", path: "/api/v1/nhi/posture/shadow", opID: "listNHIShadowPosture", summary: "List shadow, unmanaged, and unregistered NHI posture findings", handler: a.listNHIShadowPosture, resSchema: "NHIShadowPosture", successCode: "200", perm: authz.NHIRead},
		{method: "GET", path: "/api/v1/nhi/policy/compliance", opID: "listNHIPolicyCompliance", summary: "List NHI policy compliance violations for rotation, scope, geography, expiry, and business purpose", handler: a.listNHIPolicyCompliance, resSchema: "NHIPolicyCompliance", successCode: "200", perm: authz.NHIRead},
		{method: "GET", path: "/api/v1/nhi/posture/overprivilege", opID: "listNHIOverPrivilegePosture", summary: "List over-privileged NHIs with usage-driven least-privilege recommendations", handler: a.listNHIOverPrivilegePosture, resSchema: "NHIOverPrivilegePosture", successCode: "200", perm: authz.NHIRead},
		{method: "GET", path: "/api/v1/nhi/posture/stale", opID: "listNHIStalePosture", summary: "List stale, unused, orphaned, and dormant NHI posture findings", handler: a.listNHIStalePosture, query: []param{{name: "unused_days", typ: "integer", desc: "days without a recorded use before an API token or machine login method reads unused (1-3650, default 90)"}}, resSchema: "NHIStalePosture", successCode: "200", perm: authz.NHIRead},
		{method: "POST", path: "/api/v1/nhi/posture/exposure/probe", opID: "probeNHIExposure", summary: "Probe exposed NHI endpoints for live reachability from a network relay", handler: a.probeNHIExposure, reqSchema: "NHIExposureProbeRequest", resSchema: "NHIExposureProbeResult", successCode: "202", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/nhi/posture/exposure/attack-paths", opID: "validateNHIAttackPaths", summary: "Validate exposed NHI endpoints against the cloud's own routes, network ACLs and security groups", handler: a.validateNHIAttackPaths, reqSchema: "NHIAttackPathRequest", resSchema: "NHIAttackPathResult", successCode: "202", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/nhi/posture/stale/handoff", opID: "handOffStaleNHIs", summary: "Hand stale NHIs to a new accountable owner and notify them", handler: a.handOffStaleNHIs, reqSchema: "NHIStaleHandoffRequest", resSchema: "NHIStaleHandoffResult", successCode: "200", mutation: true, perm: authz.OwnersWrite},
		{method: "GET", path: "/api/v1/nhi/posture/static-credentials", opID: "listNHIStaticPosture", summary: "List long-lived and static NHI credential posture findings", handler: a.listNHIStaticPosture, resSchema: "NHIStaticPosture", successCode: "200", perm: authz.NHIRead},
		{method: "GET", path: "/api/v1/nhi/posture/exposure", opID: "listNHIExposurePosture", summary: "List internet-exposed and insecure-deployment NHI posture findings", handler: a.listNHIExposurePosture, resSchema: "NHIExposurePosture", successCode: "200", perm: authz.NHIRead},
		{method: "GET", path: "/api/v1/nhi/posture/automation", opID: "listNHIPostureAutomation", summary: "Show the automatic actions the tenant's nhi_posture rules ask for and the last automatic run of each", handler: a.listNHIPostureAutomation, resSchema: "NHIPostureAutomation", successCode: "200", perm: authz.NHIRead},
		{method: "POST", path: "/api/v1/nhi/decommission", opID: "decommissionNHI", summary: "Decommission NHIs from departure, vendor-term, or inactivity signals", handler: a.decommissionNHI, reqSchema: "NHIDecommissionRequest", resSchema: "NHIDecommissionResponse", successCode: "200", mutation: true, perm: authz.IdentitiesWrite},
		{method: "GET", path: "/api/v1/ownership/attribution", opID: "listOwnershipAttribution", summary: "List NHI ownership attribution across human, team, vendor, and orphaned records", handler: a.listOwnershipAttribution, query: []param{topRowsQuery, {name: "match", typ: "string", desc: "return only the records whose id, reference or name is this, in upper or lower case; repeat the parameter for up to 100 of them"}}, resSchema: "OwnershipAttribution", successCode: "200", perm: authz.NHIRead},
		{method: "POST", path: "/api/v1/policy/versions", opID: "createPolicyVersion", summary: "Author a lifecycle policy module version", handler: a.createPolicyVersion, reqSchema: "PolicyVersionRequest", resSchema: "PolicyVersion", successCode: "201", mutation: true, perm: authz.PolicyWrite},
		{method: "GET", path: "/api/v1/policy/versions", opID: "listPolicyVersions", summary: "List authored and active lifecycle policy versions", handler: a.listPolicyVersions, resSchema: "PolicyVersionList", successCode: "200", perm: authz.PolicyRead},
		{method: "GET", path: "/api/v1/policy/versions/{id}", opID: "getPolicyVersion", summary: "Read one lifecycle policy version with the text of its rule, who wrote it and its state", handler: a.getPolicyVersion, pathParams: policyVersionPath, resSchema: "PolicyVersion", successCode: "200", perm: authz.PolicyRead},
		{method: "POST", path: "/api/v1/policy/versions/{id}/activate", opID: "activatePolicyVersion", summary: "Activate a lifecycle policy version for the served mutation gate", handler: a.activatePolicyVersion, pathParams: policyVersionPath, reqSchema: "PolicyVersionActionRequest", resSchema: "PolicyVersion", successCode: "200", mutation: true, perm: authz.PolicyWrite},
		{method: "POST", path: "/api/v1/policy/versions/{id}/rollback", opID: "rollbackPolicyVersion", summary: "Rollback the active lifecycle policy version to its prior module", handler: a.rollbackPolicyVersion, pathParams: policyVersionPath, reqSchema: "PolicyVersionActionRequest", resSchema: "PolicyVersion", successCode: "200", mutation: true, perm: authz.PolicyWrite},
		{method: "POST", path: "/api/v1/policy/try-past", opID: "tryPolicyOnPastRequests", summary: "Say which past certificate requests a candidate rule would have decided otherwise, without storing anything. Names, people and reasons are shown only to a caller with audit:read", handler: a.tryPolicyOnPastRequests, reqSchema: "PolicyTryRequest", resSchema: "PolicyTry", successCode: "200", perm: authz.PolicyWrite},
		{method: "POST", path: "/api/v1/policy/dry-run", opID: "dryRunPolicy", summary: "Validate and dry-run a candidate policy module with a bounded decision trace", handler: a.dryRunPolicy, reqSchema: "PolicyDryRunRequest", resSchema: "PolicyDryRun", successCode: "200", mutation: true, perm: authz.PolicyWrite},

		{method: "POST", path: "/api/v1/certificates", opID: "ingestCertificate", summary: "Ingest a certificate into the inventory", handler: a.ingestCertificate, reqSchema: "CertificateIngest", resSchema: "Certificate", successCode: "201", mutation: true, perm: authz.CertsWrite},
		{method: "POST", path: "/api/v1/certificates/pki-secret-recoveries", opID: "recoverPKISecretLeaf", summary: "Give a historical PKI-secret leaf its inventory row from its public certificate", handler: a.recoverPKISecretLeaf, reqSchema: "PKISecretLeafPEM", reqContentType: "application/x-pem-file", resSchema: "PKISecretLeafRecovery", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "POST", path: "/api/v1/certificates/managed-ca-recoveries", opID: "recoverManagedCALeaf", summary: "Give a serial-only managed CA leaf its inventory row from its public certificate", handler: a.recoverManagedCALeaf, reqSchema: "PKISecretLeafPEM", reqContentType: "application/x-pem-file", resSchema: "PKISecretLeafRecovery", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "POST", path: "/api/v1/certificates/take-back", opID: "takeBackCertificates", summary: "Record again certificates that this installation signed and no longer knows, so that they can be checked and revoked", handler: a.takeBackCertificates, reqSchema: "CertificateTakeBackRequest", resSchema: "CertificateTakeBackResult", successCode: "200", mutation: true, perm: authz.CertsWrite},
		{method: "POST", path: "/api/v1/certificates/bulk-revoke", opID: "bulkRevokeCertificates", summary: "Revoke exact certificates or explicitly selected lifecycle identities", handler: a.bulkRevoke, reqSchema: "BulkRevokeRequest", resSchema: "BulkRevokeResult", successCode: "200", mutation: true, perm: authz.IdentitiesWrite,
			alsoRequires: []conditionalPermission{{Permission: authz.CertsRevoke, When: "the request selects exact certificates (certificate_ids); without it the revocation is refused with 403 (certs:issue includes it)"}}},
		{method: "GET", path: "/api/v1/certificates", opID: "listCertificates", summary: "Query the certificate inventory", handler: a.listCertificates, query: certQuery, resSchema: "CertificateList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/revocation-notices", opID: "listRevocationNotices", summary: "Say which certificates this deployment issues without a revocation address, and which setting gives them one", handler: a.listRevocationNotices, resSchema: "RevocationNotices", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/report", opID: "getCertificateReport", summary: "List the certificates in use for an auditor, one row each, with owner, end, last renewal and places; format=csv writes a file", handler: a.getCertificateReport, query: []param{{name: "format", typ: "string", desc: "json (default) or csv"}}, resSchema: "CertificateReport", successCode: "200", perm: authz.CertsRead,
			alsoRequires: []conditionalPermission{{Permission: authz.OwnersRead, When: "always: the list names the owner of each certificate"}}},
		{method: "GET", path: "/api/v1/certificates/health", opID: "getCertificateHealth", summary: "Get estate-wide certificate expiry and source health", handler: a.getCertificateHealth, resSchema: "CertificateHealthDashboard", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/validity-readiness", opID: "getValidityReadiness", summary: "Report whether each certificate keeps renewing, and which public TLS profiles request too long a validity, under the CA/Browser Forum's dated maximum validity", handler: a.getValidityReadiness, resSchema: "ValidityReadinessReport", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/validity-readiness/export", opID: "exportValidityReadiness", summary: "Export the validity-readiness report as CSV naming its Baseline Requirements version", handler: a.exportValidityReadiness, resSchema: "ValidityReadinessExport", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/revocation/crls", opID: "listCRLDistributions", summary: "List published full, sharded, and delta CRL distribution artifacts", handler: a.listCRLDistributions, resSchema: "CRLDistributionList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/revocation/rogue-certificates", opID: "listRogueCertificates", summary: "List rogue and non-compliant certificate detection findings", handler: a.listRogueCertificates, resSchema: "RogueCertificatePosture", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/revocation/rogue-certificates/revoke", opID: "revokeRogueCertificateAtIssuer", summary: "Revoke a rogue certificate found in Certificate Transparency at the external CA that issued it, by serial", handler: a.revokeRogueCertificateAtIssuer, reqSchema: "RogueCertificateRevokeRequest", resSchema: "RogueIssuerRevocation", successCode: "202", mutation: true, perm: authz.IdentitiesWrite},
		{method: "POST", path: "/api/v1/revocation/rogue-certificates/takedown", opID: "takedownRogueCertificate", summary: "Queue removal of a rogue certificate from a connector target where trstctl installed it", handler: a.takedownRogueCertificate, reqSchema: "RogueCertificateTakedownRequest", resSchema: "ConnectorDelivery", successCode: "202", mutation: true, perm: authz.ConnectorsWrite},
		{method: "POST", path: "/api/v1/revocation/ct-submissions", opID: "submitCertificateTransparency", summary: "Queue precertificate and certificate submission to Certificate Transparency logs", handler: a.submitCertificateTransparency, reqSchema: "CTLogSubmissionRequest", resSchema: "CTLogSubmission", successCode: "202", mutation: true, perm: authz.CertsWrite},
		{method: "GET", path: "/api/v1/identities/{id}/issuance-result", opID: "getIdentityIssuanceResult", summary: "Read the exact asynchronous public certificate result of one accepted identity issuance", handler: a.getIdentityIssuanceResult, pathParams: idPath, query: []param{{name: "request_key", typ: "string", desc: "Exact original transition Idempotency-Key", required: true}}, resSchema: "IdentityIssuanceResult", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/identities/{id}/issuance-retry", opID: "retryFirstIssuance", summary: "Grant one audited retry of the exact failed issuance when retained recovery evidence is available", handler: a.retryFirstIssuance, pathParams: idPath, reqSchema: "FirstIssuanceRetryRequest", resSchema: "FirstIssuanceRetry", successCode: "202", mutation: true, perm: authz.CertsIssue},
		{method: "GET", path: "/api/v1/identities/{id}/deployment-evidence", opID: "getIdentityDeploymentEvidence", summary: "Read the exact certificate and historical receipt of an identity's last completed deployment or rollback", handler: a.getIdentityDeploymentEvidence, pathParams: idPath, resSchema: "IdentityDeploymentEvidence", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/{id}", opID: "getCertificate", summary: "Get an inventoried certificate", handler: a.getCertificate, pathParams: idPath, query: []param{{name: "include_public_chain", typ: "boolean", desc: "Include the exact public certificate and any retained issuers in leaf-first PEM order. Defaults to false. Returns 409 when this issuance has no verifiable public result."}}, resSchema: "Certificate", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/by-fingerprint", opID: "getCertificateByFingerprint", summary: "Get the inventoried certificate that exactly matches the signed leaf's SHA-256 fingerprint in this tenant", handler: a.getCertificateByFingerprint, query: []param{{name: "sha256", typ: "string", required: true, desc: "64 hexadecimal digits from the certificate's SHA-256 fingerprint"}}, resSchema: "Certificate", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/{id}/assurance-record", opID: "getCertificateAssuranceRecord", summary: "Get a certificate's signed lifecycle assurance record: every stage with its evidence, and which stages were independently observed", handler: a.getCertificateAssuranceRecord, pathParams: idPath, resSchema: "CertificateAssuranceRecord", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/certificates/{id}/key-attestation", opID: "getCertificateKeyAttestation", summary: "Get a certificate's device-bound custody evidence for offline re-verification", handler: a.getCertificateKeyAttestation, pathParams: idPath, resSchema: "CertificateKeyAttestation", successCode: "200", perm: authz.CertsRead},

		{method: "POST", path: "/api/v1/discovery/sources", opID: "createDiscoverySource", summary: "Create a discovery source", handler: a.createDiscoverySource, reqSchema: "DiscoverySourceRequest", resSchema: "DiscoverySource", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "PUT", path: "/api/v1/discovery/sources/{id}", opID: "updateDiscoverySource", summary: "Change a saved discovery source's name or configuration", handler: a.updateDiscoverySource, pathParams: idPath, reqSchema: "DiscoverySourceRequest", resSchema: "DiscoverySource", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/capabilities", opID: "listDiscoveryCapabilities", summary: "List typed discovery source capabilities and configuration fields", handler: a.listDiscoveryCapabilities, resSchema: "DiscoveryCapabilityCatalog", successCode: "200", perm: authz.DiscoveryRead},
		{method: "POST", path: "/api/v1/discovery/plans/preview", opID: "previewDiscoveryPlan", summary: "Validate and normalize a state-free discovery plan", handler: a.previewDiscoveryPlan, reqSchema: "DiscoverySourceRequest", resSchema: "DiscoveryPlanPreview", successCode: "200", perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/segments", opID: "listDiscoverySegments", summary: "List the declared discovery segments, the least recently swept first", handler: a.listDiscoverySegments, resSchema: "DiscoverySegmentList", successCode: "200", perm: authz.DiscoveryRead},
		{method: "POST", path: "/api/v1/discovery/segments", opID: "createDiscoverySegment", summary: "Declare or update a discovery segment", handler: a.createDiscoverySegment, reqSchema: "DiscoverySegmentRequest", resSchema: "DiscoverySegment", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/sources", opID: "listDiscoverySources", summary: "List discovery sources", handler: a.listDiscoverySources, query: page, resSchema: "DiscoverySourceList", successCode: "200", perm: authz.DiscoveryRead},
		{method: "DELETE", path: "/api/v1/discovery/sources/{id}", opID: "deleteDiscoverySource", summary: "Delete a discovery source and its schedules; what it found stays with a note or is deleted with it", handler: a.deleteDiscoverySource, pathParams: idPath, query: []param{{name: "findings", typ: "string", desc: "keep or delete: what happens to what the source found"}}, successCode: "204", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/sources/{id}/preflight", opID: "preflightDiscoverySource", summary: "Check whether a saved discovery source can run now", handler: a.preflightDiscoverySource, pathParams: idPath, resSchema: "DiscoveryPlanPreview", successCode: "200", perm: authz.DiscoveryRead},
		{method: "POST", path: "/api/v1/discovery/schedules", opID: "createDiscoverySchedule", summary: "Create a discovery schedule", handler: a.createDiscoverySchedule, reqSchema: "DiscoveryScheduleRequest", resSchema: "DiscoverySchedule", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/schedules", opID: "listDiscoverySchedules", summary: "List discovery schedules", handler: a.listDiscoverySchedules, query: page, resSchema: "DiscoveryScheduleList", successCode: "200", perm: authz.DiscoveryRead},
		{method: "GET", path: "/api/v1/discovery/schedules/{id}", opID: "getDiscoverySchedule", summary: "Get a discovery schedule", handler: a.getDiscoverySchedule, pathParams: idPath, resSchema: "DiscoverySchedule", successCode: "200", perm: authz.DiscoveryRead},
		{method: "POST", path: "/api/v1/discovery/schedules/{id}/pause", opID: "pauseDiscoverySchedule", summary: "Pause future runs of a discovery schedule", handler: a.pauseDiscoverySchedule, pathParams: idPath, resSchema: "DiscoverySchedule", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/discovery/schedules/{id}/resume", opID: "resumeDiscoverySchedule", summary: "Resume a paused discovery schedule", handler: a.resumeDiscoverySchedule, pathParams: idPath, resSchema: "DiscoverySchedule", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/discovery/schedules/{id}/retire", opID: "retireDiscoverySchedule", summary: "Permanently retire future runs while retaining history", handler: a.retireDiscoverySchedule, pathParams: idPath, resSchema: "DiscoverySchedule", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/discovery/runs", opID: "startDiscoveryRun", summary: "Start a discovery run", handler: a.startDiscoveryRun, reqSchema: "DiscoveryRunRequest", resSchema: "DiscoveryRun", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/runs", opID: "listDiscoveryRuns", summary: "List discovery runs", handler: a.listDiscoveryRuns, query: []param{{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"}, {name: "cursor", typ: "string", desc: "opaque cursor from a prior page using the same order"}, {name: "order", typ: "string", desc: "id (default, legacy order) or recent (newest created run first)"}}, resSchema: "DiscoveryRunList", successCode: "200", perm: authz.DiscoveryRead},
		{method: "GET", path: "/api/v1/discovery/runs/{id}", opID: "getDiscoveryRun", summary: "Get a discovery run", handler: a.getDiscoveryRun, pathParams: idPath, query: []param{{name: "account_changes_after", typ: "string", desc: "include up to 100 CertCentral order comparisons; start at 0, then use the returned next_after"}}, resSchema: "DiscoveryRun", successCode: "200", perm: authz.DiscoveryRead},
		{method: "POST", path: "/api/v1/discovery/runs/{id}/retry", opID: "retryDiscoveryRun", summary: "Retry a terminal unsuccessful discovery run as a separate replacement", handler: a.retryDiscoveryRun, pathParams: idPath, resSchema: "DiscoveryRun", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/discovery/weak-key-audit/runs", opID: "runWeakKeyAudit", summary: "Run the weak-key audit now: queue a batch-GCD audit of the tenant's RSA keys, or answer with the audit already queued or running", handler: a.runWeakKeyAudit, resSchema: "DiscoveryRun", successCode: "202", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/ct-monitoring", opID: "getCTMonitoring", summary: "Get Certificate Transparency watchlist, checkpoint, alert, and finding status", handler: a.getCTMonitoring, query: discoveryDashboardQuery, resSchema: "CTMonitoring", successCode: "200", perm: authz.DiscoveryRead},
		{method: "PUT", path: "/api/v1/discovery/ct-monitoring", opID: "updateCTMonitoring", summary: "Create or replace the Certificate Transparency watchlist and optionally queue a poll", handler: a.updateCTMonitoring, reqSchema: "CTMonitoringRequest", resSchema: "CTMonitoring", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/drift-remediation", opID: "getDriftRemediation", summary: "Get drift findings, remediation actions, and operator decision evidence", handler: a.getDriftRemediation, query: discoveryDashboardQuery, resSchema: "DriftRemediation", successCode: "200", perm: authz.DiscoveryRead},
		{method: "POST", path: "/api/v1/discovery/drift-remediation/{id}/decision", opID: "decideDriftRemediation", summary: "Record an operator decision for a drift finding", handler: a.decideDriftRemediation, pathParams: idPath, reqSchema: "DriftRemediationDecisionRequest", resSchema: "DriftRemediationDecision", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/discovery/monitoring", opID: "getDiscoveryMonitoring", summary: "Get a page of continuous monitoring and centralized inventory posture", handler: a.listDiscoveryMonitoring, query: []param{{name: "limit", typ: "integer", desc: "Page size (1-100; default 20)"}, {name: "cursor", typ: "string", desc: "Opaque next_cursor from the preceding page"}}, resSchema: "DiscoveryMonitoring", successCode: "200", perm: authz.DiscoveryRead},
		{method: "GET", path: "/api/v1/discovery/coverage", opID: "getDiscoveryCoverage", summary: "Get discovery coverage: observed, observable-unobserved, and structurally unobservable asset classes", handler: a.getDiscoveryCoverage, query: coverageQuery, resSchema: "DiscoveryCoverage", successCode: "200", perm: authz.DiscoveryRead},
		{method: "GET", path: "/api/v1/discovery/coverage/candidates", opID: "listCoverageCandidates", summary: "List addresses trstctl's own sources saw outside every declared segment, as candidates to declare; never a complete list", handler: a.listCoverageCandidates, resSchema: "CoverageCandidates", successCode: "200", perm: authz.DiscoveryRead},
		{method: "GET", path: "/api/v1/discovery/findings", opID: "listDiscoveryFindings", summary: "List discovery findings", handler: a.listDiscoveryFindings, query: discoveryFindingQuery, resSchema: "DiscoveryFindingList", successCode: "200", perm: authz.DiscoveryRead},
		{method: "POST", path: "/api/v1/discovery/findings/{id}/claim", opID: "claimDiscoveryFinding", summary: "Claim a discovery finding as managed", handler: a.claimDiscoveryFinding, pathParams: idPath, reqSchema: "DiscoveryFindingTriageRequest", resSchema: "DiscoveryFinding", successCode: "200", mutation: true, perm: authz.DiscoveryWrite, alsoRequires: []conditionalPermission{{Permission: authz.IdentitiesRead, When: "claiming against a reviewed observation run (expected_run_id)"}}},
		{method: "POST", path: "/api/v1/discovery/findings/{id}/dismiss", opID: "dismissDiscoveryFinding", summary: "Dismiss a discovery finding", handler: a.dismissDiscoveryFinding, pathParams: idPath, reqSchema: "DiscoveryFindingTriageRequest", resSchema: "DiscoveryFinding", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/discovery/findings/{id}/secret-move", opID: "moveDiscoveryFindingSecret", summary: "Link a leaked-secret finding to the native secret version its value moved into", handler: a.moveDiscoveryFindingSecret, pathParams: idPath, reqSchema: "DiscoveryFindingSecretMoveRequest", resSchema: "DiscoveryFinding", successCode: "200", mutation: true, perm: authz.DiscoveryWrite,
			alsoRequires: []conditionalPermission{{Permission: authz.SecretsRead, When: "always; without it the move is refused with 403 before the secret is looked up", tenantRequired: true}}},
		{method: "POST", path: "/api/v1/discovery/findings/{id}/resolution", opID: "resolveDiscoveryFinding", summary: "Investigate, record remediated, accept the risk until a time, or reopen a discovery finding", handler: a.resolveDiscoveryFinding, pathParams: idPath, reqSchema: "DiscoveryFindingResolutionRequest", resSchema: "DiscoveryFinding", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},

		{method: "GET", path: "/api/v1/connectors/catalog", opID: "listConnectorCatalog", summary: "List served connector kinds, rollback posture, and signed relay plugin runtimes", handler: a.listConnectorCatalog, query: page, resSchema: "ConnectorCatalog", successCode: "200", perm: authz.ConnectorsRead},
		{method: "POST", path: "/api/v1/connectors/targets", opID: "createConnectorTarget", summary: "Create a tenant-scoped deployment connector target", handler: a.createConnectorTarget, reqSchema: "DeploymentTargetRequest", resSchema: "DeploymentTarget", successCode: "201", mutation: true, perm: authz.ConnectorsWrite},
		{method: "GET", path: "/api/v1/connectors/targets", opID: "listConnectorTargets", summary: "List tenant-scoped deployment connector targets", handler: a.listConnectorTargets, resSchema: "DeploymentTargetList", successCode: "200", perm: authz.ConnectorsRead},
		{method: "GET", path: "/api/v1/connectors/targets/{id}", opID: "getConnectorTarget", summary: "Get a deployment connector target", handler: a.getConnectorTarget, pathParams: idPath, resSchema: "DeploymentTarget", successCode: "200", perm: authz.ConnectorsRead},
		{method: "PUT", path: "/api/v1/connectors/targets/{id}", opID: "updateConnectorTarget", summary: "Update a deployment connector target", handler: a.updateConnectorTarget, pathParams: idPath, reqSchema: "DeploymentTargetRequest", resSchema: "DeploymentTarget", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "DELETE", path: "/api/v1/connectors/targets/{id}", opID: "deleteConnectorTarget", summary: "Delete a deployment connector target", handler: a.deleteConnectorTarget, pathParams: idPath, successCode: "204", mutation: true, perm: authz.ConnectorsWrite},
		{method: "POST", path: "/api/v1/connectors/targets/{id}/test", opID: "testConnectorTarget", summary: "Preview deployment changes from the target vantage without writing", handler: a.testConnectorTarget, pathParams: idPath, resSchema: "ConnectorDelivery", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "POST", path: "/api/v1/connectors/targets/{id}/deploy", opID: "deployConnectorTarget", summary: "Start a credential-bearing deployment through a connector target", handler: a.deployConnectorTarget, pathParams: idPath, reqSchema: "ConnectorTargetActionRequest", resSchema: "Identity", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "POST", path: "/api/v1/connectors/targets/{id}/rollback", opID: "rollbackConnectorTarget", summary: "Queue restoration of a deployment target's proven predecessor", handler: a.rollbackConnectorTarget, pathParams: idPath, reqSchema: "ConnectorTargetActionRequest", resSchema: "ConnectorDelivery", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "POST", path: "/api/v1/connectors/targets/{id}/cancel", opID: "cancelConnectorTargetWork", summary: "Withdraw queued and recall leased connector work on a deployment target", handler: a.cancelConnectorTargetWork, pathParams: idPath, reqSchema: "ConnectorTargetActionRequest", resSchema: "ConnectorWorkCancellation", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "GET", path: "/api/v1/identities/{id}/installation-check/preview", opID: "previewInstallationCheck", summary: "Review a read-only check that the destination's host serves this certificate with its own key, and the renewal key choice", handler: a.previewInstallationCheck, pathParams: idPath, query: []param{{name: "target_id", typ: "string", format: "uuid", desc: "the destination where the certificate is installed", required: true}, {name: "renewal_key", typ: "string", desc: "unchanged (default) or host_generated"}}, resSchema: "InstallationCheckPreview", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: requiredTenantPermissions(authz.IdentitiesRead)},
		{method: "POST", path: "/api/v1/identities/{id}/installation-check", opID: "requestInstallationCheck", summary: "Ask the destination's enrolled host to verify the installed certificate, key and served chain; a host-generated renewal key choice starts managed renewal when verified", handler: a.requestInstallationCheck, pathParams: idPath, reqSchema: "InstallationCheckRequest", resSchema: "InstallationCheck", successCode: "202", mutation: true, perm: authz.ConnectorsWrite,
			alsoRequires: append(requiredTenantPermissions(authz.IdentitiesWrite), conditionalPermission{Permission: authz.CertsIssue, When: "renewal_key is host_generated; without it the request is refused with 403"})},
		{method: "GET", path: "/api/v1/identities/{id}/installation-check", opID: "getInstallationCheck", summary: "Read the latest installation check of this certificate and the host's signed answer", handler: a.getInstallationCheck, pathParams: idPath, resSchema: "InstallationCheck", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: requiredTenantPermissions(authz.IdentitiesRead)},
		{method: "POST", path: "/api/v1/identities/{id}/connector-target", opID: "bindIdentityConnectorTarget", summary: "Bind an identity to a deployment connector target", handler: a.bindIdentityConnectorTarget, pathParams: idPath, reqSchema: "IdentityConnectorTargetRequest", resSchema: "Identity", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
		{method: "GET", path: "/api/v1/connectors/outbox-circuits", opID: "listOutboxCircuits", summary: "List outbox destination circuit breaker state", handler: a.listOutboxCircuits, resSchema: "OutboxCircuitList", successCode: "200", perm: authz.ConnectorsRead},
		// B-1: AN-7 backpressure readable from the served API, not only from
		// the metrics endpoint. Pool counters are process-wide operational
		// telemetry (subsystem names + counts), never tenant rows.
		{method: "GET", path: "/api/v1/operations/jobs", opID: "getAgentJobPosture", summary: "Get agent job-ledger queue depth and claim health", handler: a.getAgentJobPosture, resSchema: "AgentJobPosture", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/operations/renewal-slo", opID: "getRenewalSLO", summary: "Renewal success SLO and error-budget burn over the measurement window", handler: a.getRenewalSLO, resSchema: "RenewalSLO", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/enrollment/diagnostics", opID: "listEnrollmentDiagnostics", summary: "List recent enrollment refusals with the failing step, cause and remediation", handler: a.listEnrollmentDiagnostics, resSchema: "EnrollmentDiagnosticList", successCode: "200", perm: authz.CertsRead},
		{method: "GET", path: "/api/v1/enrollment/diagnostics/support-addendum", opID: "getEnrollmentDiagnosticsSupportAddendum", summary: "Get aggregate redacted enrollment diagnostics for an authorized support bundle", handler: a.enrollmentDiagnosticsSupportAddendum, resSchema: "EnrollmentDiagnosticsSupportAddendum", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/enrollment/diagnostics/{id}/prove-fixed", opID: "proveEnrollmentDiagnosticFixed", summary: "Queue a signed network verification for the exact endpoint named by an enrollment diagnostic", handler: a.proveEnrollmentDiagnosticFixed, pathParams: enrollmentDiagnosticPath, resSchema: "EnrollmentDiagnosticVerification", successCode: "202", mutation: true, perm: authz.CertsIssue},
		{method: "GET", path: "/api/v1/operations/bulkheads", opID: "listBulkheadStats", summary: "List bounded worker-pool saturation and rejection counters", handler: a.listBulkheadStats, resSchema: "BulkheadStats", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/connectors/deliveries", opID: "listConnectorDeliveries", summary: "List connector delivery receipts", handler: a.listConnectorDeliveries, query: connectorReceiptPage, resSchema: "ConnectorDeliveryList", successCode: "200", perm: authz.ConnectorsRead},
		{method: "POST", path: "/api/v1/connectors/deliveries/{id}/retry", opID: "retryHostDelivery", summary: "Retry an unverified deployment with the original host key and certificate", handler: a.retryHostDelivery, pathParams: idPath, reqSchema: "HostDeliveryRetry", resSchema: "HostDeliveryRetryAccepted", successCode: "202", mutation: true, perm: authz.ConnectorsWrite},
		{method: "GET", path: "/api/v1/connectors/deliveries/{id}", opID: "getConnectorDelivery", summary: "Get a connector delivery receipt", handler: a.getConnectorDelivery, pathParams: idPath, resSchema: "ConnectorDelivery", successCode: "200", perm: authz.ConnectorsRead},
		{method: "POST", path: "/api/v1/lifecycle/endpoint-bindings/preview", opID: "previewEndpointBinding", summary: "Review the exact issuer, custody, destination, and effects without changing state", handler: a.previewEndpointBinding, reqSchema: "EndpointBindingPlanRequest", resSchema: "EndpointBindingPreview", successCode: "200", perm: authz.ConnectorsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/lifecycle/endpoint-bindings/batch-preview", opID: "previewEndpointBindingBatch", summary: "Review up to 100 endpoint bindings at once: for each site its agent, paths, current and new key, or why it cannot be moved", handler: a.previewEndpointBindingBatch, reqSchema: "EndpointBindingBatchRequest", resSchema: "EndpointBindingBatchPreview", successCode: "200", perm: authz.ConnectorsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/lifecycle/endpoint-bindings", opID: "createEndpointBinding", summary: "Create a preview-bound automated enrollment-to-endpoint binding", handler: a.createEndpointBinding, reqSchema: "EndpointBindingRequest", resSchema: "EndpointBinding", successCode: "201", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "GET", path: "/api/v1/lifecycle/automation-plan", opID: "getLifecycleAutomationPlan", summary: "Preview scheduler timing, due work, safe controls, and recovery evidence without effects", handler: a.getLifecycleAutomationPlan, resSchema: "LifecycleAutomationPlan", successCode: "200", perm: authz.LifecycleRead},
		{method: "GET", path: "/api/v1/lifecycle/rotation-runs", opID: "listRotationRuns", summary: "List lifecycle rotation runs", handler: a.listRotationRuns, query: rotationRunPage, resSchema: "RotationRunList", successCode: "200", perm: authz.LifecycleRead},
		{method: "GET", path: "/api/v1/lifecycle/rotation-runs/{id}", opID: "getRotationRun", summary: "Get a lifecycle rotation run", handler: a.getRotationRun, pathParams: idPath, resSchema: "RotationRun", successCode: "200", perm: authz.LifecycleRead},

		{method: "POST", path: "/api/v1/incidents/executions", opID: "executeIncident", summary: "Refuse retired single-identity incident execution with H2 guidance", handler: a.executeIncident, reqSchema: "IncidentExecutionRequest", resSchema: "IncidentExecution", successCode: "201", mutation: true, perm: authz.IncidentsWrite},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs/preview", opID: "previewFleetReissuance", summary: "Review exact-H1 trust and signed-gate H2 cohort prerequisites without effects", handler: a.previewFleetReissuance, reqSchema: "FleetReissuanceRequest", resSchema: "FleetReissuancePreview", successCode: "200", readOnly: true, perm: authz.IncidentsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs", opID: "startFleetReissuance", summary: "Run exact-H1, signed-gate compromised-issuer H2 cohorts", handler: a.startFleetReissuance, reqSchema: "FleetReissuanceRequest", resSchema: "FleetReissuanceRun", successCode: "201", mutation: true, perm: authz.IncidentsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/itsm/servicenow/tickets/{id}/close", opID: "closeServiceNowTicket", summary: "Resolve a ServiceNow ticket that trstctl opened, through the outbox", handler: a.closeServiceNowTicket, pathParams: []param{pathString("id", "ticket id")}, reqSchema: "ServiceNowTicketCloseRequest", resSchema: "ITSMTicket", successCode: "202", mutation: true, perm: authz.IncidentsWrite},
		{method: "POST", path: "/api/v1/itsm/servicenow/tickets", opID: "createServiceNowTicket", summary: "Queue a ServiceNow ITSM ticket through the outbox", handler: a.createServiceNowTicket, reqSchema: "ServiceNowTicketRequest", resSchema: "ITSMTicket", successCode: "202", mutation: true, perm: authz.IncidentsWrite},
		{method: "POST", path: "/api/v1/incidents/response-integrations/dispatch", opID: "dispatchResponseIntegrations", summary: "Dispatch an incident response packet to SIEM, SOAR, chat, and ITSM integrations", handler: a.dispatchResponseIntegrations, reqSchema: "ResponseIntegrationDispatchRequest", resSchema: "ResponseIntegrationDispatch", successCode: "202", mutation: true, perm: authz.IncidentsWrite},
		{method: "GET", path: "/api/v1/incidents/executions", opID: "listIncidentExecutions", summary: "List incident execution evidence packs", handler: a.listIncidentExecutions, query: incidentScopedPage, resSchema: "IncidentExecutionList", successCode: "200", perm: authz.IncidentsRead},
		{method: "GET", path: "/api/v1/incidents/executions/{id}", opID: "getIncidentExecution", summary: "Get an incident execution evidence pack", handler: a.getIncidentExecution, pathParams: idPath, resSchema: "IncidentExecution", successCode: "200", perm: authz.IncidentsRead},
		{method: "GET", path: "/api/v1/incidents/fleet-reissuance-runs", opID: "listFleetReissuanceRuns", summary: "List compromised-issuer fleet reissuance runs", handler: a.listFleetReissuanceRuns, query: issuerScopedPage, resSchema: "FleetReissuanceRunList", successCode: "200", perm: authz.IncidentsRead},
		{method: "GET", path: "/api/v1/incidents/fleet-reissuance-runs/{id}", opID: "getFleetReissuanceRun", summary: "Get a fleet reissuance run evidence pack", handler: a.getFleetReissuanceRun, pathParams: idPath, query: []param{{name: "estate", typ: "boolean", desc: "false leaves out what the compromised CA signed and trusts, which costs more to read"}}, resSchema: "FleetReissuanceRun", successCode: "200", perm: authz.IncidentsRead},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs/{id}/pause", opID: "pauseFleetReissuance", summary: "Pause H2 incident advancement without recalling leased work", handler: a.pauseFleetReissuance, pathParams: idPath, reqSchema: "FleetReissuanceActionRequest", resSchema: "FleetReissuanceRun", successCode: "200", mutation: true, perm: authz.IncidentsWrite},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs/{id}/resume", opID: "resumeFleetReissuance", summary: "Resume the retained signed H2 incident gate", handler: a.resumeFleetReissuance, pathParams: idPath, reqSchema: "FleetReissuanceActionRequest", resSchema: "FleetReissuanceRun", successCode: "200", mutation: true, perm: authz.IncidentsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs/{id}/rollback", opID: "rollbackFleetReissuance", summary: "Roll back the current unrevoked incident cohort", handler: a.rollbackFleetReissuance, pathParams: idPath, reqSchema: "FleetReissuanceActionRequest", resSchema: "FleetReissuanceRun", successCode: "200", mutation: true, perm: authz.IncidentsWrite},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs/{id}/take-back", opID: "takeBackFleetReissuance", summary: "Put chosen services of a run back on their previous certificate", handler: a.takeBackFleetReissuance, pathParams: idPath, reqSchema: "FleetReissuanceTakeBackRequest", resSchema: "FleetReissuanceRun", successCode: "200", mutation: true, perm: authz.IncidentsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs/{id}/revoke-replaced", opID: "revokeReplacedFleetReissuance", summary: "Revoke the certificates that a run replaced, after which nothing goes back", handler: a.revokeReplacedFleetReissuance, pathParams: idPath, reqSchema: "FleetReissuanceActionRequest", resSchema: "FleetReissuanceRun", successCode: "200", mutation: true, perm: authz.IncidentsWrite, alsoRequires: requiredTenantPermissions(authz.CertsRevoke)},
		{method: "POST", path: "/api/v1/incidents/fleet-reissuance-runs/{id}/remove-anchors", opID: "removeFleetReissuanceAnchors", summary: "Remove the trust files of the compromised CA that trstctl wrote and that no host needs", handler: a.removeFleetReissuanceAnchors, pathParams: idPath, reqSchema: "FleetReissuanceActionRequest", resSchema: "FleetReissuanceRun", successCode: "200", mutation: true, perm: authz.IncidentsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "GET", path: "/api/v1/incidents/fleet-reissuance-runs/{id}/evidence", opID: "exportFleetReissuanceEvidence", summary: "Export fleet reissuance evidence", handler: a.exportFleetReissuanceEvidence, pathParams: idPath, resSchema: "FleetReissuanceEvidence", successCode: "200", perm: authz.IncidentsRead},
		{method: "GET", path: "/api/v1/remediation/playbooks", opID: "listRemediationPlaybooks", summary: "List automated remediation playbooks", handler: a.listRemediationPlaybooks, resSchema: "RemediationPlaybookCatalog", successCode: "200", perm: authz.IncidentsRead},
		{method: "POST", path: "/api/v1/remediation/playbooks/{id}/runs", opID: "runRemediationPlaybook", summary: "Run an automated remediation playbook", handler: a.runRemediationPlaybook, pathParams: playbookIDPath, reqSchema: "RemediationPlaybookRunRequest", resSchema: "RemediationPlaybookRun", successCode: "201", mutation: true, perm: authz.IncidentsWrite},
		{method: "GET", path: "/api/v1/remediation/playbook-runs", opID: "listRemediationPlaybookRuns", summary: "List remediation playbook run evidence", handler: a.listRemediationPlaybookRuns, query: playbookScopedPage, resSchema: "RemediationPlaybookRunList", successCode: "200", perm: authz.IncidentsRead},
		{method: "GET", path: "/api/v1/remediation/playbook-runs/{id}", opID: "getRemediationPlaybookRun", summary: "Get a remediation playbook run evidence pack", handler: a.getRemediationPlaybookRun, pathParams: idPath, resSchema: "RemediationPlaybookRun", successCode: "200", perm: authz.IncidentsRead},
		{method: "GET", path: "/api/v1/remediation/owner-actions", opID: "listOwnerRemediationActions", summary: "List owner remediation actions for incident operators", handler: a.listOwnerRemediationActions, query: []param{{name: "owner_id", typ: "string", desc: "return only actions for one owner id"}}, resSchema: "OwnerRemediationQueue", successCode: "200", perm: authz.IncidentsRead},
		{method: "POST", path: "/api/v1/remediation/owner-actions/{id}/accept", opID: "acceptOwnerRemediationAction", summary: "Accept an owner remediation action as an incident operator", handler: a.acceptOwnerRemediationAction, pathParams: ownerActionPath, reqSchema: "OwnerRemediationAcceptRequest", resSchema: "OwnerRemediationRun", successCode: "201", mutation: true, perm: authz.IncidentsWrite},

		{method: "GET", path: "/api/v1/access/roles", opID: "listAccessRoles", summary: "List built-in, configured and tenant custom access roles", handler: a.listAccessRoles, resSchema: "RoleList", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/access/roles/{name}", opID: "defineTenantCustomRole", summary: "Define or redefine a tenant custom role from permissions you hold", handler: a.defineTenantCustomRole, pathParams: roleNamePath, reqSchema: "TenantCustomRoleRequest", resSchema: "Role", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "DELETE", path: "/api/v1/access/roles/{name}", opID: "deleteTenantCustomRole", summary: "Delete a tenant custom role no member holds", handler: a.deleteTenantCustomRole, pathParams: roleNamePath, successCode: "204", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/access/oidc-mapping", opID: "getOIDCMappingStatus", summary: "Show served OIDC tenant and group mapping status", handler: a.getOIDCMappingStatus, resSchema: "OIDCMappingStatus", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/access/members", opID: "listMembers", summary: "List tenant members and offboarding state", handler: a.listMembers, query: memberQuery, resSchema: "MemberList", successCode: "200", perm: authz.AccessRead},
		// A95: the customer's side of Provider emergency access.
		{method: "GET", path: "/api/v1/provider-access/policy", opID: "getProviderAccessPolicy", summary: "Read whether this tenant's own consent is required before a Provider emergency grant may be used", handler: a.getProviderAccessPolicy, resSchema: "ProviderAccessPolicy", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/provider-access/policy", opID: "putProviderAccessPolicy", summary: "Require (or stop requiring) this tenant's own consent before a Provider emergency grant may be used", handler: a.putProviderAccessPolicy, reqSchema: "ProviderAccessPolicyInput", resSchema: "ProviderAccessPolicy", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/provider-access/requests", opID: "listProviderAccessRequests", summary: "List the Provider emergency requests recorded under this tenant that have not expired, with this tenant's decisions", handler: a.listProviderAccessRequests, resSchema: "ProviderAccessRequestList", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/provider-access/consents/{id}", opID: "listProviderAccessConsents", summary: "List this tenant's decisions on one Provider emergency grant", handler: a.listProviderAccessConsents, pathParams: []param{pathString("id", "Provider grant id")}, resSchema: "ProviderAccessConsentList", successCode: "200", perm: authz.AccessRead},
		{method: "POST", path: "/api/v1/provider-access/consents/{id}", opID: "consentProviderAccess", summary: "Record this subject's approval or denial of one Provider emergency grant", handler: a.consentProviderAccess, pathParams: []param{pathString("id", "Provider grant id")}, reqSchema: "ProviderAccessConsentInput", resSchema: "ProviderAccessConsent", successCode: "201", mutation: true, approval: true, perm: authz.AccessWrite},
		{method: "PUT", path: "/api/v1/access/members/{subject}", opID: "upsertMember", summary: "Onboard or update a tenant member", handler: a.upsertMember, pathParams: memberSubjectPath, reqSchema: "MemberRequest", resSchema: "Member", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "PUT", path: "/api/v1/access/profile", opID: "updateOwnProfile", summary: "Set your own display name and mail address without changing your roles", handler: a.updateOwnProfile, reqSchema: "MemberProfileRequest", resSchema: "Member", successCode: "200", mutation: true, perm: authz.CapabilitiesRead},
		{method: "GET", path: "/api/v1/access/sso-people", opID: "listSSOPeople", summary: "List people who signed in through an identity provider, most recent first", handler: a.listSSOPeople, query: ssoPeopleQuery, resSchema: "SSOPersonList", successCode: "200", perm: authz.AccessRead},
		{method: "POST", path: "/api/v1/access/sso-people/{subject}/end-sessions", opID: "endSSOPersonSessions", summary: "End every open browser session of a person who signed in through an identity provider", handler: a.endSSOPersonSessions, pathParams: memberSubjectPath, resSchema: "SSOPersonSessionsEnded", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/access/members/{subject}/offboard", opID: "offboardMember", summary: "Offboard a tenant member and revoke their API tokens", handler: a.offboardMember, pathParams: memberSubjectPath, reqSchema: "OffboardMemberRequest", reqOptional: true, resSchema: "OffboardMemberResponse", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/access/api-tokens", opID: "listAPITokens", summary: "List API token metadata", handler: a.listAPITokens, query: apiTokenQuery, resSchema: "APITokenList", successCode: "200", perm: authz.AccessRead},
		{method: "POST", path: "/api/v1/access/api-tokens", opID: "createAPIToken", summary: "Mint an attenuated tenant-scoped API token for your authenticated subject", handler: a.createAPIToken, reqSchema: "APITokenCreateRequest", resSchema: "APITokenCreateResponse", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/access/own-api-keys", opID: "listOwnAPIKeys", summary: "List the access keys that you made for yourself or that act as you", handler: a.listOwnAPIKeys, query: apiTokenQuery, resSchema: "APITokenList", successCode: "200", perm: authz.OwnKeys},
		{method: "POST", path: "/api/v1/access/own-api-keys", opID: "createOwnAPIKey", summary: "Make an access key for yourself, with no more than your own rights", handler: a.createOwnAPIKey, reqSchema: "OwnAPIKeyRequest", resSchema: "APITokenCreateResponse", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.OwnKeys},
		{method: "DELETE", path: "/api/v1/access/own-api-keys/{id}", opID: "revokeOwnAPIKey", summary: "Revoke one of your own access keys", handler: a.revokeOwnAPIKey, pathParams: idPath, successCode: "204", mutation: true, perm: authz.OwnKeys},
		{method: "GET", path: "/api/v1/access/sign-in-checks", opID: "getSignInChecks", summary: "Read how the source of a sign-in is asked again, what happens when somebody leaves and after how long", handler: a.getSignInChecks, resSchema: "SignInChecks", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/access/sign-in-checks", opID: "setSignInChecks", summary: "Set how often the source of a sign-in is asked again, and how long a session goes on without an answer", handler: a.setSignInChecks, reqSchema: "SignInCheckSetting", resSchema: "SignInChecks", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/access/sign-in-checks/test", opID: "testSignInCheck", summary: "Ask the source of your own session once now and show what it said", handler: a.testSignInCheck, resSchema: "SignInCheckTest", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/access/personal-keys", opID: "getPersonalAccessKeys", summary: "Read whether people make their own access keys, and for how long", handler: a.getPersonalKeySetting, resSchema: "PersonalKeySetting", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/access/personal-keys", opID: "setPersonalAccessKeys", summary: "Switch personal access keys on or off and limit how long they last", handler: a.setPersonalKeySetting, reqSchema: "PersonalKeySetting", resSchema: "PersonalKeySetting", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "DELETE", path: "/api/v1/access/api-tokens/{id}", opID: "revokeAPIToken", summary: "Revoke an API token", handler: a.revokeAPIToken, pathParams: idPath, successCode: "204", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/access/sessions", opID: "listPAMSessions", summary: "List just-in-time privileged access sessions", handler: a.listPAMSessions, query: page, resSchema: "PAMSessionList", successCode: "200", sensitiveResponse: true, perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/access/targets", opID: "listPAMTargets", summary: "List tenant and operator privileged access targets", handler: a.listPAMTargets, resSchema: "PAMTargetList", successCode: "200", perm: authz.AccessRead},
		{method: "POST", path: "/api/v1/access/targets", opID: "registerPAMTarget", summary: "Register a tenant privileged access target", handler: a.registerPAMTarget, reqSchema: "PAMTargetRequest", resSchema: "PAMTarget", successCode: "201", mutation: true, perm: authz.AccessTargetsWrite},
		{method: "GET", path: "/api/v1/access/targets/{target_type}/{id}", opID: "getPAMTarget", summary: "Get one privileged access target", handler: a.getPAMTarget, pathParams: []param{pathString("target_type", "postgres or ssh"), pathString("id", "target id")}, resSchema: "PAMTarget", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/access/targets/{target_type}/{id}", opID: "updatePAMTarget", summary: "Change a registered target at the revision you read; its ID and type stay, and requests reviewed before the change must be made again", handler: a.updatePAMTarget, pathParams: []param{pathString("target_type", "the target type"), pathString("id", "target id")}, reqSchema: "PAMTargetUpdateRequest", resSchema: "PAMTarget", successCode: "200", mutation: true, perm: authz.AccessTargetsWrite},
		{method: "POST", path: "/api/v1/access/targets/{target_type}/{id}/health-check", opID: "checkPAMTargetHealth", summary: "Sign in once now with the credential a provider-backed target's provider holds, changing nothing, and record the result (A258)", handler: a.checkPAMTargetHealth, pathParams: []param{pathString("target_type", "a provider-backed target type"), pathString("id", "target id")}, resSchema: "PAMTarget", successCode: "200", mutation: true, perm: authz.AccessTargetsWrite},
		{method: "POST", path: "/api/v1/access/targets/{target_type}/{id}/disable", opID: "disablePAMTarget", summary: "Disable a tenant privileged access target for new sessions", handler: a.disablePAMTarget, pathParams: []param{pathString("target_type", "postgres or ssh"), pathString("id", "target id")}, reqSchema: "PAMTargetDisableRequest", resSchema: "PAMTarget", successCode: "200", mutation: true, perm: authz.AccessTargetsWrite},
		{method: "POST", path: "/api/v1/access/session-requests", opID: "requestPAMSession", summary: "Request a reviewed privileged access session", handler: a.requestPAMSession, reqSchema: "PAMSessionRequest", resSchema: "PAMApprovalRequest", successCode: "202", mutation: true, perm: authz.AccessSessionsOpen},
		{method: "GET", path: "/api/v1/access/session-requests/{id}", opID: "getPAMRequestProgress", summary: "Read the current approval progress of one's own privileged access request", handler: a.getPAMRequestProgress, pathParams: idPath, resSchema: "PAMRequestProgress", successCode: "200", perm: authz.AccessSessionsOpen},
		{method: "GET", path: "/api/v1/access/session-requests", opID: "listPAMOwnRequests", summary: "List the privileged access requests you made, newest first, with their target, role, reason and deadline", handler: a.listPAMOwnRequests, query: page, resSchema: "PAMOwnRequestList", successCode: "200", perm: authz.AccessSessionsOpen},
		{method: "POST", path: "/api/v1/access/session-requests/{id}/withdrawals", opID: "withdrawPAMRequest", summary: "Withdraw your own privileged access request that nobody has used yet", handler: a.withdrawPAMRequest, pathParams: idPath, resSchema: "PAMRequestProgress", successCode: "200", mutation: true, perm: authz.AccessSessionsOpen},
		{method: "POST", path: "/api/v1/access/sessions", opID: "openPAMSession", summary: "Activate an approved just-in-time privileged access session", handler: a.openPAMSession, reqSchema: "PAMSessionActivationRequest", resSchema: "PAMSession", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.AccessSessionsOpen},
		{method: "GET", path: "/api/v1/access/sessions/{id}", opID: "getPAMSession", summary: "Get a privileged access session", handler: a.getPAMSession, pathParams: idPath, resSchema: "PAMSession", successCode: "200", sensitiveResponse: true, perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/access/sessions/{id}/recording", opID: "getPAMSessionRecording", summary: "Get a gateway session's recording index", handler: a.getPAMRecording, pathParams: idPath, resSchema: "PAMRecording", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/access/sessions/{id}/recording/frames", opID: "readPAMSessionRecordingFrames", summary: "Play back a gateway session recording by pages; wait long-polls for frames still being recorded", handler: a.readPAMRecordingFrames, pathParams: idPath, query: []param{{name: "from", typ: "integer", desc: "first chunk to read (the previous page's next)"}, {name: "limit", typ: "integer", desc: "chunks to read, at most 1000"}, {name: "wait", typ: "integer", desc: "seconds to wait for frames still being recorded, at most 25"}}, resSchema: "PAMRecordingFrames", successCode: "200", sensitiveResponse: true, perm: authz.RecordingsRead},
		{method: "GET", path: "/api/v1/access/sessions/{id}/recording/index", opID: "readPAMSessionRecordingIndex", summary: "Search a gateway session recording's index: who signed in where, refused redirections, window titles and the end", handler: a.readPAMRecordingIndex, pathParams: idPath, query: []param{{name: "q", typ: "string", desc: "entries whose kind or text contains this, case-insensitively"}, {name: "limit", typ: "integer", desc: "entries to return, at most 1000"}}, resSchema: "PAMRecordingIndex", successCode: "200", sensitiveResponse: true, perm: authz.RecordingsRead},
		{method: "GET", path: "/api/v1/access/sessions/{id}/recording/export", opID: "exportPAMSessionRecording", summary: "Export a sealed gateway session recording with its signed manifest", handler: a.exportPAMRecording, pathParams: idPath, resSchema: "PAMRecordingExport", successCode: "200", sensitiveResponse: true, perm: authz.RecordingsExport},
		{method: "POST", path: "/api/v1/access/sessions/{id}/recording/legal-hold", opID: "placePAMSessionRecordingLegalHold", summary: "Keep a gateway session recording past retention", handler: a.placePAMRecordingLegalHold, pathParams: idPath, reqSchema: "PAMRecordingLegalHoldRequest", resSchema: "PAMRecording", successCode: "200", mutation: true, perm: authz.RecordingsExport},
		{method: "DELETE", path: "/api/v1/access/sessions/{id}/recording/legal-hold", opID: "releasePAMSessionRecordingLegalHold", summary: "Release a gateway session recording's legal hold", handler: a.releasePAMRecordingLegalHold, pathParams: idPath, query: []param{{name: "reason", typ: "string", desc: "why the hold ends; needed where a second person decides"}}, resSchema: "PAMRecording", successCode: "200", mutation: true, perm: authz.RecordingsExport},
		{method: "POST", path: "/api/v1/access/sessions/{id}/terminate", opID: "terminatePAMSession", summary: "End another principal's live gateway session", handler: a.terminatePAMSession, pathParams: idPath, reqSchema: "PAMSessionRevocationRequest", resSchema: "PAMSession", successCode: "202", mutation: true, sensitiveResponse: true, perm: authz.AccessTerminate},
		{method: "GET", path: "/api/v1/access/sessions/{id}/recording/verify", opID: "verifyPAMSessionRecording", summary: "Verify a sealed gateway session recording against its signed manifest", handler: a.verifyPAMRecording, pathParams: idPath, resSchema: "PAMRecordingVerification", successCode: "200", perm: authz.AccessRead},
		{method: "POST", path: "/api/v1/access/sessions/{id}/revoke", opID: "revokePAMSession", summary: "Request early revocation of a privileged access session (your own with access:sessions.open; anyone's with access:write)", handler: a.revokePAMSession, pathParams: idPath, reqSchema: "PAMSessionRevocationRequest", resSchema: "PAMSession", successCode: "202", mutation: true, sensitiveResponse: true, perm: authz.AccessSessionsOpen},
		{method: "POST", path: "/api/v1/access/requests", opID: "createAccessChangeRequest", summary: "Create an NHI access-change request with PR/change evidence", handler: a.createAccessChangeRequest, reqSchema: "AccessChangeRequestCreateRequest", resSchema: "AccessChangeRequest", successCode: "201", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/access/requests", opID: "listAccessChangeRequests", summary: "List NHI access-change requests", handler: a.listAccessChangeRequests, query: page, resSchema: "AccessChangeRequestList", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/access/requests/{id}", opID: "getAccessChangeRequest", summary: "Get an NHI access-change request", handler: a.getAccessChangeRequest, pathParams: idPath, resSchema: "AccessChangeRequest", successCode: "200", perm: authz.AccessRead},
		{method: "POST", path: "/api/v1/access/requests/{id}/decisions", opID: "decideAccessChangeRequest", summary: "Approve or deny an NHI access-change request", handler: a.decideAccessChangeRequest, pathParams: idPath, reqSchema: "AccessChangeDecisionRequest", resSchema: "AccessChangeRequest", successCode: "200", mutation: true, approval: true, perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/access/reviews", opID: "startNHIReviewCampaign", summary: "Start an NHI access certification campaign", handler: a.startNHIReviewCampaign, reqSchema: "NHIReviewCampaignStartRequest", resSchema: "NHIReviewCampaign", successCode: "201", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/access/reviews", opID: "listNHIReviewCampaigns", summary: "List NHI access certification campaigns", handler: a.listNHIReviewCampaigns, query: page, resSchema: "NHIReviewCampaignList", successCode: "200", perm: authz.AccessRead},
		{method: "GET", path: "/api/v1/access/reviews/{id}", opID: "getNHIReviewCampaign", summary: "Get an NHI access certification campaign", handler: a.getNHIReviewCampaign, pathParams: idPath, resSchema: "NHIReviewCampaign", successCode: "200", perm: authz.AccessRead},
		{method: "POST", path: "/api/v1/access/reviews/{id}/items/{item_id}/decision", opID: "decideNHIReviewItem", summary: "Record an NHI access-review item decision", handler: a.decideNHIReviewItem, pathParams: nhiReviewItemPath, reqSchema: "NHIReviewDecisionRequest", resSchema: "NHIReviewCampaign", successCode: "200", mutation: true, approval: true, perm: authz.AccessWrite},
		// Q1-L2: retry a revoke decision's failed revocation, with a reason.
		{method: "POST", path: "/api/v1/access/reviews/{id}/items/{item_id}/revocation-retry", opID: "retryNHIReviewRevocation", summary: "Retry a revoke decision's failed revocation under a fresh idempotency key, with a reason", handler: a.retryNHIReviewRevocation, pathParams: nhiReviewItemPath, reqSchema: "NHIReviewRevocationRetryRequest", resSchema: "NHIReviewCampaign", successCode: "200", mutation: true, perm: authz.AccessWrite},

		{method: "POST", path: "/api/v1/profiles", opID: "createProfile", summary: "Create a certificate profile version", handler: a.createProfile, reqSchema: "ProfileRequest", resSchema: "Profile", successCode: "201", responseOverrides: map[string]Response{"202": {Description: "profile change queued for dual-control approval", Content: map[string]MediaType{"application/json": {Schema: ref("ProfileApprovalResponse")}}}}, mutation: true, perm: authz.ProfilesWrite, scope: scopeProfileJSON("name")},
		{method: "GET", path: "/api/v1/profiles", opID: "listProfiles", summary: "List active certificate profiles", handler: a.listProfiles, resSchema: "ProfileList", successCode: "200", perm: authz.ProfilesRead},
		{method: "GET", path: "/api/v1/profiles/{name}/versions/{version}", opID: "getProfileVersion", summary: "Get a certificate-profile version", handler: a.getProfileVersion, pathParams: profileVersionPath, resSchema: "Profile", successCode: "200", perm: authz.ProfilesRead, scope: scopeProfilePath("name")},
		{method: "POST", path: "/api/v1/profiles/{name}/versions/{version}/restore/preview", opID: "previewProfileRestore", summary: "Preview restoring a historical certificate-profile version", handler: a.previewProfileRestore, pathParams: profileVersionPath, reqSchema: "ProfileRestoreRequest", resSchema: "ProfileRestorePreview", successCode: "200", perm: authz.ProfilesWrite, scope: scopeProfilePath("name")},
		{method: "POST", path: "/api/v1/profiles/{name}/versions/{version}/restore", opID: "restoreProfileVersion", summary: "Restore a historical certificate profile as a new active version", handler: a.restoreProfileVersion, pathParams: profileVersionPath, reqSchema: "ProfileRestoreRequest", resSchema: "Profile", successCode: "201", responseOverrides: map[string]Response{"202": {Description: "profile recovery queued for dual-control approval", Content: map[string]MediaType{"application/json": {Schema: ref("ProfileApprovalResponse")}}}}, mutation: true, perm: authz.ProfilesWrite, scope: scopeProfilePath("name")},

		{method: "GET", path: "/api/v1/audit/events", opID: "searchAudit", summary: "Query the audit log", handler: a.searchAudit, query: auditQuery, resSchema: "AuditEventList", successCode: "200", perm: authz.AuditRead},
		{method: "GET", path: "/api/v1/audit/export", opID: "exportAudit", summary: "Export a signed audit evidence bundle", handler: a.exportAudit, query: auditQuery, resSchema: "AuditBundle", successCode: "200", perm: authz.AuditRead},
		{method: "GET", path: "/api/v1/audit/archives", opID: "listAuditArchives", summary: "List the tenant's archived signed audit segments", handler: a.listAuditArchives, resSchema: "AuditArchiveSegmentList", successCode: "200", perm: authz.AuditArchiveRead},
		{method: "GET", path: "/api/v1/audit/archives/{id}", opID: "downloadAuditArchive", summary: "Download one of the tenant's signed audit segments for offline verification; every download is audited", handler: a.downloadAuditArchive, pathParams: []param{pathString("id", "archived segment id (audit-archive- and 64 lowercase hex)")}, query: []param{{name: "format", typ: "string", desc: "jws returns the raw signed segment instead of the JSON envelope"}}, resSchema: "AuditArchiveDownload", successCode: "200", perm: authz.AuditArchiveRead},
		{method: "GET", path: "/api/v1/audit/anchors", opID: "getAuditAnchoring", summary: "Show continuous audit anchoring and the tenant's recent anchors", handler: a.getAuditAnchoring, query: auditAnchorParams(), resSchema: "AuditAnchoringStatus", successCode: "200", perm: authz.AuditRead},
		{method: "GET", path: "/api/v1/audit/verification-keys", opID: "getAuditVerificationKeys", summary: "Download public keys for offline audit evidence verification", handler: a.auditVerificationKeys, resSchema: "AuditVerificationKeySet", successCode: "200", perm: authz.AuditRead},
		{method: "POST", path: "/api/v1/audit/feeds/{id}/preview", opID: "previewAuditFeed", summary: "Validate and explain an exact audit collector feed without writing state or contacting the collector", handler: a.previewAuditFeed, pathParams: idPath, reqSchema: "AuditFeedRequest", resSchema: "AuditFeedPreview", successCode: "200", perm: authz.AuditWrite},
		{method: "PUT", path: "/api/v1/audit/feeds/{id}", opID: "putAuditFeed", summary: "Configure a durable native Splunk HEC or Sentinel audit feed", handler: a.putAuditFeed, pathParams: idPath, reqSchema: "AuditFeedRequest", resSchema: "AuditFeed", successCode: "200", mutation: true, perm: authz.AuditWrite},
		{method: "GET", path: "/api/v1/audit/feeds", opID: "listAuditFeeds", summary: "List audit-feed schedules, lag, retries, failures, and collector receipts", handler: a.listAuditFeeds, resSchema: "AuditFeedList", successCode: "200", perm: authz.AuditRead},
		{method: "GET", path: "/api/v1/compliance/inventory-report", opID: "getComplianceInventoryReport", summary: "Get compliance and inventory reporting coverage", handler: a.getComplianceInventoryReport, resSchema: "ComplianceInventoryReport", successCode: "200", perm: authz.AuditRead},
		{method: "GET", path: "/api/v1/compliance/nhi-report", opID: "getNHIComplianceReport", summary: "Get audit-ready NHI compliance mappings", handler: a.getNHIComplianceReport, resSchema: "NHIComplianceReport", successCode: "200", perm: authz.AuditRead},
		{method: "GET", path: "/api/v1/compliance/evidence-packs/{framework}", opID: "getComplianceEvidencePack", summary: "Export a signed framework compliance evidence pack", handler: a.getComplianceEvidencePack, pathParams: complianceFrameworkPath, resSchema: "ComplianceEvidencePack", successCode: "200", perm: authz.AuditRead},

		{method: "POST", path: "/api/v1/privacy/subject-erasures/preview", opID: "previewPrivacySubjectErasure", summary: "Review exact tenant-scoped direct-data erasure effects, archive evidence, and recovery without writing state", handler: a.previewPrivacySubjectErasure, reqSchema: "PrivacySubjectErasureRequest", resSchema: "PrivacySubjectErasurePreview", successCode: "200", perm: authz.PrivacyWrite},
		{method: "POST", path: "/api/v1/privacy/subject-erasures", opID: "erasePrivacySubject", summary: "Erase direct subject personal data from tenant read surfaces", handler: a.erasePrivacySubject, reqSchema: "PrivacySubjectErasureRequest", resSchema: "PrivacySubjectErasure", successCode: "201", mutation: true, perm: authz.PrivacyWrite},
		{method: "GET", path: "/api/v1/privacy/subject-erasures", opID: "listPrivacySubjectErasures", summary: "List subject-erasure evidence", handler: a.listPrivacySubjectErasures, query: privacyErasureQuery, resSchema: "PrivacySubjectErasureList", successCode: "200", perm: authz.PrivacyRead},
		{method: "POST", path: "/api/v1/privacy/retention-runs/preview", opID: "previewPrivacyRetention", summary: "Review exact retention cutoffs and affected row counts without writing state", handler: a.previewPrivacyRetention, resSchema: "PrivacyRetentionPreview", successCode: "200", perm: authz.PrivacyWrite},
		{method: "POST", path: "/api/v1/privacy/retention-runs", opID: "enforcePrivacyRetention", summary: "Run non-audit personal-data retention", handler: a.enforcePrivacyRetention, resSchema: "PrivacyRetentionRun", successCode: "201", mutation: true, perm: authz.PrivacyWrite},
		{method: "GET", path: "/api/v1/privacy/retention-runs", opID: "listPrivacyRetentionRuns", summary: "List non-audit retention evidence", handler: a.listPrivacyRetentionRuns, query: privacyRetentionQuery, resSchema: "PrivacyRetentionRunList", successCode: "200", perm: authz.PrivacyRead},
		{method: "POST", path: "/api/v1/privacy/archive-erasure-attestations", opID: "attestPrivacyArchiveErasure", summary: "Record pre-erasure backup/archive erasure evidence", handler: a.attestPrivacyArchiveErasure, reqSchema: "PrivacyArchiveErasureAttestationRequest", resSchema: "PrivacyArchiveErasureAttestation", successCode: "201", mutation: true, perm: authz.PrivacyWrite},
		{method: "GET", path: "/api/v1/privacy/archive-erasure-attestations", opID: "listPrivacyArchiveErasureAttestations", summary: "List backup/archive erasure evidence", handler: a.listPrivacyArchiveErasureAttestations, query: privacyArchiveErasureQuery, resSchema: "PrivacyArchiveErasureAttestationList", successCode: "200", perm: authz.PrivacyRead},
		{method: "POST", path: "/api/v1/privacy/subject-exports", opID: "exportPrivacySubject", summary: "Export all records tied to a data subject (access/portability, read-only)", handler: a.exportPrivacySubject, reqSchema: "PrivacySubjectExportRequest", resSchema: "PrivacySubjectExport", successCode: "200", perm: authz.PrivacyRead},
		{method: "GET", path: "/api/v1/privacy/event-protection", opID: "getEventProtection", summary: "Read the tenant's event-field protection state from its retained source and current key custody", handler: a.getEventProtection, resSchema: "EventProtectionStatus", successCode: "200", perm: authz.PrivacyRead},
		{method: "POST", path: "/api/v1/privacy/event-protection/preview", opID: "previewEventProtection", summary: "Review opting in to event-field protection without writing state", handler: a.previewEventProtection, reqSchema: "EventProtectionRequest", resSchema: "EventProtectionPlan", successCode: "200", perm: authz.PrivacyWrite},
		{method: "POST", path: "/api/v1/privacy/event-protection", opID: "requestEventProtection", summary: "Opt the tenant in to event-field protection; a bounded worker prepares its key", handler: a.requestEventProtection, reqSchema: "EventProtectionRequest", resSchema: "EventProtectionAccepted", successCode: "202", mutation: true, perm: authz.PrivacyWrite},
		{method: "GET", path: "/api/v1/privacy/catalog", opID: "getPrivacyCatalog", summary: "Get the maintained personal-data catalog", handler: a.getPrivacyCatalog, resSchema: "PrivacyCatalog", successCode: "200", perm: authz.PrivacyRead},

		{method: "GET", path: "/api/v1/graph", opID: "getGraph", summary: "Get the credential graph", handler: a.getGraph, resSchema: "GraphResponse", successCode: "200", perm: authz.GraphRead},
		{method: "GET", path: "/api/v1/graph/reachable/{id}", opID: "graphReachable", summary: "Nodes reachable from a node (reachability query)", handler: a.graphReachable, pathParams: graphNodePath, resSchema: "GraphReachable", successCode: "200", perm: authz.GraphRead},
		{method: "GET", path: "/api/v1/graph/crypto-readiness", opID: "graphCryptoReadiness", summary: "Sequence crypto assets for migration by observed dependency and exposure", handler: a.graphCryptoReadiness, resSchema: "CryptoReadiness", successCode: "200", perm: authz.GraphRead},
		{method: "POST", path: "/api/v1/graph/crypto-readiness/actions", opID: "startCryptoReadinessAction", summary: "Create a tenant action bound to current crypto readiness topology and owner", handler: a.startCryptoReadinessAction, reqSchema: "PQCMigrationCampaignStartRequest", resSchema: "PQCMigrationCampaign", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/graph/crypto-readiness/export", opID: "exportCryptoReadiness", summary: "Export signed canonical crypto readiness as JSON, CSV, and NDJSON", handler: a.exportCryptoReadiness, resSchema: "CryptoReadinessExport", successCode: "200", perm: authz.AuditRead},
		{method: "GET", path: "/api/v1/graph/blast-radius/{id}", opID: "graphBlastRadius", summary: "Blast radius of compromising a node", handler: a.graphBlastRadius, pathParams: graphNodePath, resSchema: "GraphImpact", successCode: "200", perm: authz.GraphRead},
		{method: "POST", path: "/api/v1/graph/query", opID: "graphQuery", summary: "Run a Cypher-style graph query", handler: a.graphQuery, reqSchema: "GraphQueryRequest", resSchema: "GraphQueryResult", successCode: "200", readOnly: true, perm: authz.GraphRead},
		{method: "GET", path: "/api/v1/ca/keys/{id}/retirement", opID: "getCARetirementChecklist", summary: "List the dependents blocking a CA key's destruction, and the destruction record once complete", handler: a.getCARetirementChecklist, pathParams: graphNodePath, resSchema: "RetirementChecklist", successCode: "200", perm: authz.KeysRead},
		{method: "GET", path: "/api/v1/migrations/cohort-plan", opID: "planMigrationCohorts", summary: "Plan canary-first migration cohorts read-only from a selector: issuer, profile, owner or connector", handler: a.planMigrationCohorts, query: []param{
			{name: "profile", typ: "string", desc: "Place deployed X.509 identities issued under this profile name."},
			{name: "issuer_ca_id", typ: "string", format: "uuid", desc: "Place identities whose current certificate this trstctl CA issued (the CA a planned switch revokes it through)."},
			{name: "owner_id", typ: "string", format: "uuid", desc: "Place identities of this owner."},
			{name: "connector", typ: "string", desc: "Place identities whose deployment target is this connector type (for example nginx)."},
			{name: "canary_size", typ: "integer", desc: "Members in the first cohort, the canary (1-10, default 1)."},
			{name: "cohort_size", typ: "integer", desc: "Members in each later cohort (1-500, default 25)."},
		}, resSchema: "MigrationCohortPlan", successCode: "200", perm: authz.GraphRead},
		{method: "POST", path: "/api/v1/migrations/assess", opID: "assessMigration", summary: "Assess a migration plan read-only: what it would touch and what is unknown", handler: a.assessMigration, reqSchema: "MigrationAssessRequest", resSchema: "MigrationAssessment", successCode: "200", perm: authz.GraphRead},
		{method: "POST", path: "/api/v1/migrations/runs", opID: "startMigrationRun", summary: "Start an exact-agent trust-before-leaf migration run", handler: a.startMigrationRun, reqSchema: "MigrationRunStartRequest", resSchema: "MigrationRun", successCode: "201", mutation: true, perm: authz.KeysWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "GET", path: "/api/v1/migrations/runs", opID: "listMigrationRuns", summary: "List executable CA migration runs", handler: a.listMigrationRuns, resSchema: "MigrationRunList", successCode: "200", perm: authz.KeysRead},
		{method: "GET", path: "/api/v1/migrations/runs/{id}", opID: "getMigrationRun", summary: "Get one executable CA migration run", handler: a.getMigrationRun, pathParams: idPath, resSchema: "MigrationRun", successCode: "200", perm: authz.KeysRead},
		{method: "POST", path: "/api/v1/migrations/runs/{id}/pause", opID: "pauseMigrationRun", summary: "Pause migration advancement after any already-leased effect", handler: a.pauseMigrationRun, pathParams: idPath, reqSchema: "MigrationRunActionRequest", reqOptional: true, resSchema: "MigrationRun", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/migrations/runs/{id}/resume", opID: "resumeMigrationRun", summary: "Resume the current migration gate without skipping it", handler: a.resumeMigrationRun, pathParams: idPath, reqSchema: "MigrationRunActionRequest", reqOptional: true, resSchema: "MigrationRun", successCode: "200", mutation: true, perm: authz.KeysWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/migrations/runs/{id}/end", opID: "endMigrationRun", summary: "End a halted migration run with a reason; what it changed on the hosts stays", handler: a.endMigrationRun, pathParams: idPath, reqSchema: "MigrationRunActionRequest", resSchema: "MigrationRun", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/migrations/runs/{id}/rollback", opID: "rollbackMigrationRun", summary: "Roll back changed waves newest-first and remove successor trust last", handler: a.rollbackMigrationRun, pathParams: idPath, reqSchema: "MigrationRunActionRequest", reqOptional: true, resSchema: "MigrationRun", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "GET", path: "/api/v1/graph/trust-stores/{id}", opID: "graphTrustStores", summary: "List the discovered trust stores that carry a CA's anchor, and the hosts they sit on", handler: a.graphTrustStores, pathParams: graphNodePath, resSchema: "GraphTrustStores", successCode: "200", perm: authz.GraphRead},

		{method: "GET", path: "/api/v1/risk/credentials", opID: "listRiskScores", summary: "Rank the certificates in use by composite risk score", handler: a.listRiskScores, query: []param{
			{name: "sort", typ: "string", desc: "score (default) or expiry"},
			{name: "min_score", typ: "number", desc: "only credentials with at least this score"},
			{name: "privilege", typ: "string", desc: "only credentials of at least this privilege: low, standard, high or critical"},
			{name: "owner", typ: "string", desc: "active, or inactive for credentials without an active owner"},
			topRowsQuery,
		}, resSchema: "CredentialRiskList", successCode: "200", perm: authz.RiskRead, alsoRequires: requiredTenantPermissions(authz.CertsRead, authz.IdentitiesRead, authz.DiscoveryRead)},
		{method: "GET", path: "/api/v1/risk/contextual-priorities", opID: "listContextualRiskPriorities", summary: "Prioritize credential risk with blast-radius context", handler: a.listContextualRiskPriorities, query: []param{topRowsQuery}, resSchema: "ContextualRiskPriorities", successCode: "200", perm: authz.RiskRead, alsoRequires: requiredTenantPermissions(authz.CertsRead, authz.IdentitiesRead, authz.DiscoveryRead, authz.AccessRead)},
		{method: "POST", path: "/api/v1/cbom/scans/preview", opID: "previewCBOMScan", summary: "Normalize and explain an exact CBOM scan without connecting, reading files, or writing state", handler: a.previewCBOMScan, reqSchema: "CBOMScanRequest", resSchema: "CBOMScanPreview", successCode: "200", perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/cbom/scans", opID: "startCBOMScan", summary: "Run the same bounded CBOM plan over TLS endpoints and host crypto config", handler: a.startCBOMScan, reqSchema: "CBOMScanRequest", resSchema: "CBOMScan", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/cbom/assets", opID: "listCBOMAssets", query: []param{{name: "limit", typ: "integer", desc: "Maximum inventory certificate keys per page (1–100). Scan observations are independent of this page."}, {name: "cursor", typ: "string", desc: "The next_cursor from a previous certificate_keys page."}}, summary: "List CBOM scan observations and public keys retained in the certificate inventory", handler: a.listCBOMAssets, resSchema: "CBOMInventory", successCode: "200", perm: authz.RiskRead, alsoRequires: requiredTenantPermissions(authz.DiscoveryRead)},
		{method: "POST", path: "/api/v1/pqc/campaigns", opID: "startPQCMigrationCampaign", summary: "Start a core PQC migration tracking campaign", handler: a.startPQCMigrationCampaign, reqSchema: "PQCMigrationCampaignStartRequest", resSchema: "PQCMigrationCampaign", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/pqc/campaigns", opID: "listPQCMigrationCampaigns", summary: "List core PQC migration tracking campaigns", handler: a.listPQCMigrationCampaigns, query: page, resSchema: "PQCMigrationCampaignList", successCode: "200", perm: authz.RiskRead},
		{method: "GET", path: "/api/v1/pqc/campaigns/{id}", opID: "getPQCMigrationCampaign", summary: "Get a core PQC migration tracking campaign", handler: a.getPQCMigrationCampaign, pathParams: idPath, resSchema: "PQCMigrationCampaign", successCode: "200", perm: authz.RiskRead},
		{method: "PUT", path: "/api/v1/pqc/campaigns/{id}", opID: "updatePQCMigrationCampaign", summary: "Update PQC campaign ownership, deadline, wave, or gate", handler: a.updatePQCMigrationCampaign, pathParams: idPath, reqSchema: "PQCMigrationCampaignUpdateRequest", resSchema: "PQCMigrationCampaign", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/pqc/campaigns/{id}/readiness", opID: "setPQCMigrationCampaignReadiness", summary: "Record a PQC campaign readiness gate", handler: a.setPQCMigrationCampaignReadiness, pathParams: idPath, reqSchema: "PQCMigrationCampaignReadinessRequest", resSchema: "PQCMigrationCampaign", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/pqc/campaigns/{id}/findings/{finding_id}/disposition", opID: "dispositionPQCMigrationFinding", summary: "Record manual or external remediation evidence for a PQC finding", handler: a.dispositionPQCMigrationFinding, pathParams: pqcCampaignFindingPath, reqSchema: "PQCMigrationFindingDispositionRequest", resSchema: "PQCMigrationCampaign", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/pqc/campaigns/{id}/close", opID: "closePQCMigrationCampaign", summary: "Close a ready PQC campaign with signed evidence", handler: a.closePQCMigrationCampaign, pathParams: idPath, reqSchema: "PQCMigrationCampaignCloseRequest", reqOptional: true, resSchema: "PQCMigrationCampaign", successCode: "200", mutation: true, perm: authz.DiscoveryWrite},
		{method: "POST", path: "/api/v1/pqc/pilots", opID: "startPQCPilot", summary: "Start a staged post-quantum handshake pilot that halts on its canary's evidence", handler: a.startPQCPilot, reqSchema: "PQCPilotStartRequest", resSchema: "PQCPilot", successCode: "201", mutation: true, perm: authz.DiscoveryWrite},
		{method: "GET", path: "/api/v1/pqc/pilots", opID: "listPQCPilots", summary: "List post-quantum handshake pilots", handler: a.listPQCPilots, query: page, resSchema: "PQCPilotList", successCode: "200", perm: authz.RiskRead},
		{method: "GET", path: "/api/v1/pqc/pilots/{id}", opID: "getPQCPilot", summary: "Get a post-quantum handshake pilot with its waves, verdicts and signed readiness report", handler: a.getPQCPilot, pathParams: idPath, resSchema: "PQCPilot", successCode: "200", perm: authz.RiskRead},
		{method: "GET", path: "/api/v1/pqc/campaigns/{id}/evidence", opID: "getPQCMigrationCampaignEvidence", summary: "Export independently verifiable PQC campaign closure evidence", handler: a.getPQCMigrationCampaignEvidence, pathParams: idPath, resSchema: "PQCMigrationCampaignClosure", successCode: "200", perm: authz.RiskRead},

		// Served AI / RCA / NL-query / MCP surface (SURFACE-003; F75/F76/F77/F78). All
		// READ-ONLY and tenant-scoped: the tenant + RBAC scope come from the
		// authenticated principal (never a request field), reads run under RLS (AN-1),
		// and any model egress is redacted + residual-entropy-refused before it leaves
		// (AN-8). POST is used for ai/query, ai/rca, and an MCP tool call because the
		// typed request/subject travels in the body, but none is a mutation (no
		// Idempotency-Key, like the graph query). The surface fails closed (503) unless
		// the server wires WithAISurface. Graph queries require graph:read.
		// MCP dispatch checks the permission for the selected operation.
		{method: "GET", path: "/api/v1/ai/status", opID: "aiStatus", summary: "Report the served AI runtime/model posture without leaking model endpoint secrets", handler: a.aiStatus, resSchema: "AIStatus", successCode: "200", perm: authz.GraphRead},
		{method: "POST", path: "/api/v1/ai/query", opID: "aiQuery", summary: "Answer a typed semantic/NL query over the tenant's data (read-only, grounded)", handler: a.aiQuery, reqSchema: "AIQueryRequest", resSchema: "AIAnswer", successCode: "200", perm: authz.GraphRead},
		{method: "POST", path: "/api/v1/ai/rca", opID: "aiRCA", summary: "Answer a grounded root-cause / NL question from cited tenant records (read-only)", handler: a.aiRCA, reqSchema: "RCARequest", resSchema: "AIAnswer", successCode: "200", perm: authz.GraphRead},
		{method: "GET", path: "/api/v1/mcp/tools", opID: "listMCPTools", summary: "List the tenant-scoped MCP tools available to this caller", handler: a.mcpTools, query: []param{
			{name: "q", typ: "string", desc: "words that must all occur in a tool's name, description or path, in any case; at most 200 characters"},
			{name: "names", typ: "string", desc: "comma-separated exact tool names"},
			{name: "set", typ: "string", desc: "all (the default) or everyday, the reviewed set of tools for daily certificate questions"},
			{name: "limit", typ: "integer", desc: "most tools to list (1-100); total and truncated say what was left out"},
			{name: "schemas", typ: "boolean", desc: "true adds input_schemas: one JSON Schema per listed tool, for the arguments of POST /api/v1/mcp/tools/{tool}"},
		}, resSchema: "MCPToolList", successCode: "200", perm: authz.MCPTools},
		{method: "POST", path: "/api/v1/mcp/tools/{tool}", opID: "callMCPTool", summary: "Invoke one MCP tool (read by default; guarded writes when enabled)", handler: a.mcpCall, pathParams: mcpToolPath, reqSchema: "MCPToolCall", resSchema: "MCPToolResult", successCode: "200", perm: authz.MCPTools},

		{method: "GET", path: "/api/v1/agents", opID: "listAgents", summary: "List in-network agents", handler: a.listAgents, query: append([]param{{name: "name", typ: "string", desc: "Exact certificate-bound agent identity. Returns at most one agent and cannot be combined with a search or a cursor."}, nameSearch}, wholePage...), resSchema: "AgentList", successCode: "200", perm: authz.AgentsRead},
		{method: "POST", path: "/api/v1/agents/enrollment-tokens/preview", opID: "previewEnrollmentToken", summary: "Preview the exact agent identity, certificate roles, connection, permissions, and no-token boundary", handler: a.previewEnrollmentToken, reqSchema: "EnrollmentTokenRequest", reqOptional: true, resSchema: "EnrollmentPlanPreview", successCode: "200", perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/agents/enrollment-tokens", opID: "createEnrollmentToken", summary: "Mint a one-time agent bootstrap token", handler: a.createEnrollmentToken, reqSchema: "EnrollmentTokenRequest", reqOptional: true, resSchema: "EnrollmentToken", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/agents/{id}/cert-revocations", opID: "revokeAgentCertificate", summary: "Revoke an agent mTLS certificate", handler: a.revokeAgentCertificate, pathParams: idPath, reqSchema: "AgentCertRevocationRequest", resSchema: "AgentCertRevocation", successCode: "201", mutation: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/agents/{id}/offboard", opID: "offboardAgent", summary: "Offboard an agent, leave a tombstone, and reject future mTLS RPCs", handler: a.offboardAgent, pathParams: idPath, reqSchema: "AgentOffboardRequest", resSchema: "AgentOffboardResponse", successCode: "200", mutation: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/agents/{id}/jobs/{job_id}/end", opID: "endAgentJob", summary: "End a job that an agent holds and will not report, for example after the agent left", handler: a.endAgentJob, pathParams: []param{pathUUID("id"), {name: "job_id", typ: "integer", desc: "the job number shown in the history and in the error that names the job"}}, reqSchema: "AgentJobEndRequest", resSchema: "AgentJobEndResponse", successCode: "200", mutation: true, perm: authz.AgentsWrite},
		{method: "POST", path: "/api/v1/agents/{id}/roles", opID: "grantAgentRoles", summary: "Set the roles an agent's next certificate carries; its next renewal signs them", handler: a.grantAgentRoles, pathParams: idPath, reqSchema: "AgentRoleGrantRequest", resSchema: "Agent", successCode: "200", mutation: true, perm: authz.AgentsGrantRelay},

		// Served secrets/identity surface (GAP-006): the secret store (CRUD + rotation,
		// secretsdk/F64), one-time secret sharing (secretshare/F60), and the dynamic PKI
		// secret (pkisecret/F67). Each is auth-gated, tenant-scoped under RLS (AN-1),
		// idempotent (AN-5), and event-sourced (AN-2); values are never logged or
		// returned beyond their design (AN-8). The machine-login route (authmethod/F58)
		// is public because the presented credential authenticates the workload; it is
		// still in the registry so OpenAPI/generated clients see the served contract.
		{method: "POST", path: "/api/v1/secrets/store/preview", opID: "previewSecretCreate", summary: "Preview an exact effect-free native secret create plan", handler: a.previewSecretCreate, reqSchema: "SecretCreateRequest", resSchema: "SecretStoreCreatePreview", successCode: "200", perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/access/preview", opID: "previewSecretAccess", summary: "Preview an exact effect-free developer secret access plan", handler: a.previewSecretAccess, reqSchema: "SecretAccessPreviewRequest", resSchema: "SecretAccessPreview", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/store", opID: "createSecret", summary: "Create an application secret (sealed at rest)", handler: a.createSecret, reqSchema: "SecretCreateRequest", resSchema: "SecretMeta", successCode: "201", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/projects", opID: "createSecretProject", summary: "Create a secrets project (an application) with its environments; restricted environments open to granted members only", handler: a.createSecretProject, reqSchema: "SecretProjectCreateRequest", resSchema: "SecretProject", successCode: "201", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/secrets/projects", opID: "listSecretProjects", summary: "List secrets projects with their owners (unknown when none)", handler: a.listSecretProjects, resSchema: "SecretProjectList", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/projects/{project}", opID: "getSecretProject", summary: "Show a secrets project: environments, the secrets you may see with their owners, and members", handler: a.getSecretProject, pathParams: []param{pathString("project", "secrets project slug")}, resSchema: "SecretProject", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/projects/{project}/rename", opID: "renameSecretProject", summary: "Rename a secrets project: its display name changes, its slug (which every secret name in it begins with) stays", handler: a.renameSecretProject, pathParams: []param{pathString("project", "secrets project slug")}, reqSchema: "SecretProjectRenameRequest", resSchema: "SecretProject", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/secrets/projects/{project}/environments/{environment}/rename", opID: "renameSecretProjectEnvironment", summary: "Rename an environment of a secrets project: its display name changes, its slug stays", handler: a.renameSecretProjectEnvironment, pathParams: []param{pathString("project", "secrets project slug"), pathString("environment", "environment slug")}, reqSchema: "SecretProjectRenameRequest", resSchema: "SecretProject", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/secrets/projects/{project}/environments", opID: "addSecretProjectEnvironment", summary: "Add an environment to a secrets project", handler: a.addSecretProjectEnvironment, pathParams: []param{pathString("project", "secrets project slug")}, reqSchema: "SecretProjectEnvironmentRequest", resSchema: "SecretProject", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "PUT", path: "/api/v1/secrets/projects/{project}/members/{subject}", opID: "putSecretProjectMember", summary: "Grant a subject a role in a secrets project, optionally for listed environments only. The project's administrators decide, within their own grant (secrets:write as the project's admin); a tenant administrator acts only for a project that has no administrator, with a reason", handler: a.putSecretProjectMember, pathParams: []param{pathString("project", "secrets project slug"), pathString("subject", "member subject")}, reqSchema: "SecretProjectMemberRequest", resSchema: "SecretProject", successCode: "200", mutation: true, perm: authz.SecretsMembersManage},
		{method: "GET", path: "/api/v1/secrets/projects/{project}/members/{subject}/access", opID: "explainSecretProjectMemberAccess", summary: "Explain a subject's effective access to one project secret on each surface (native, Vault-compatible KV, secret:// reference), naming the layer that denies: its permission, its restricted-environment membership or the Vault ACL policies for its roles (A235-L4)", handler: a.explainSecretProjectMemberAccess, pathParams: []param{pathString("project", "secrets project slug"), pathString("subject", "subject whose access is explained")}, query: []param{{name: "secret", typ: "string", desc: "the secret's full name, <project>/<environment>/<key>", required: true}, {name: "action", typ: "string", desc: "read (default) or write"}}, resSchema: "SecretAccessExplain", successCode: "200", perm: authz.AccessRead},
		{method: "DELETE", path: "/api/v1/secrets/projects/{project}/members/{subject}", opID: "deleteSecretProjectMember", summary: "Revoke a subject's access to a secrets project. The project's administrators decide, within their own grant; a tenant administrator acts only for a project that has no administrator, with a reason", handler: a.deleteSecretProjectMember, pathParams: []param{pathString("project", "secrets project slug"), pathString("subject", "member subject")}, query: []param{{name: "reason", typ: "string", desc: "why a tenant administrator acts for a project that has no administrator (1-500 characters)"}}, resSchema: "SecretProject", successCode: "200", mutation: true, perm: authz.SecretsMembersManage},
		{method: "GET", path: "/api/v1/secrets/store", opID: "listSecrets", summary: "List application secret names (no values)", handler: a.listSecrets, query: append([]param{nameSearch}, page...), resSchema: "SecretMetaList", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/store/import", opID: "importSecrets", summary: "Atomically import up to 100 application secrets from one event", handler: a.importSecrets, reqSchema: "SecretImportRequest", resSchema: "SecretImportResponse", successCode: "201", mutation: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/store/history/{name...}", opID: "getSecretVersion", summary: "List a secret's versions with when each was written, by whom and by what; with a version, read that historical version", handler: a.getSecretVersion, pathParams: secretNamePath, query: []param{{name: "version", typ: "integer", desc: "historical version number to read; leave it out to list the versions without values"}}, resSchema: "SecretHistory", successCode: "200", sensitiveResponse: true, perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/store/recover/{name...}", opID: "recoverSecretAt", summary: "Recover an application secret to a point in time", handler: a.recoverSecretAt, pathParams: secretNamePath, reqSchema: "SecretRecoverRequest", resSchema: "SecretMeta", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/rotations/preview", opID: "previewStaticSecretRotation", summary: "Preview the exact effect-free F37 connector secret-rotation plan", handler: a.previewStaticSecretRotation, reqSchema: "SecretRotationRequest", resSchema: "SecretRotationPreview", successCode: "200", perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/rotations", opID: "listStaticSecretRotations", summary: "List durable static-provider and dynamic-lease rotation commands", handler: a.listStaticSecretRotations, query: page, resSchema: "SecretStaticRotationList", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/rotations/{id}", opID: "getStaticSecretRotation", summary: "Read one durable static-provider or dynamic-lease rotation command", handler: a.getStaticSecretRotation, pathParams: []param{{name: "id", typ: "string", format: "uuid"}}, resSchema: "SecretStaticRotation", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/rotations/{id}/retire", opID: "retryStaticSecretRotationRetirement", summary: "Try the predecessor retirement of a rotation again", handler: a.retryStaticSecretRotationRetirement, pathParams: []param{{name: "id", typ: "string", format: "uuid"}}, resSchema: "SecretStaticRotation", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/rotations", opID: "rotateStaticSecret", summary: "Queue a connector, static-provider or dynamic-lease secret rotation", handler: a.rotateStaticSecret, reqSchema: "SecretRotationRequest", resSchema: "SecretRotation", successCode: "200", responseOverrides: map[string]Response{"503": secretRotationUnavailableResponse()}, mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/rotation-schedules", opID: "createSecretRotationSchedule", summary: "Create a scheduled connector, static-provider or dynamic-lease secret rotation", handler: a.createSecretRotationSchedule, reqSchema: "SecretRotationScheduleRequest", resSchema: "SecretRotationSchedule", successCode: "201", mutation: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/rotation-schedules", opID: "listSecretRotationSchedules", summary: "List scheduled secret rotations", handler: a.listSecretRotationSchedules, query: page, resSchema: "SecretRotationScheduleList", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/rotation-schedules/{id}", opID: "getSecretRotationSchedule", summary: "Read one scheduled secret rotation", handler: a.getSecretRotationSchedule, pathParams: []param{{name: "id", typ: "string", format: "uuid"}}, resSchema: "SecretRotationSchedule", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/rotation-schedules/{id}/pause", opID: "pauseSecretRotationSchedule", summary: "Pause future scheduled secret rotations without changing an in-flight receipt", handler: a.pauseSecretRotationSchedule, pathParams: []param{{name: "id", typ: "string", format: "uuid"}}, resSchema: "SecretRotationSchedule", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/rotation-schedules/{id}/resume", opID: "resumeSecretRotationSchedule", summary: "Resume a paused scheduled secret rotation from its retained due time", handler: a.resumeSecretRotationSchedule, pathParams: []param{{name: "id", typ: "string", format: "uuid"}}, resSchema: "SecretRotationSchedule", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/rotation-schedules/{id}/retire", opID: "retireSecretRotationSchedule", summary: "Permanently retire future scheduled secret rotations while retaining history", handler: a.retireSecretRotationSchedule, pathParams: []param{{name: "id", typ: "string", format: "uuid"}}, resSchema: "SecretRotationSchedule", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/rotation-schedules/run-due", opID: "runDueSecretRotationSchedules", summary: "Run due scheduled secret rotations", handler: a.runDueSecretRotationSchedules, resSchema: "SecretRotationDueRun", successCode: "200", responseOverrides: map[string]Response{"503": secretRotationDueRunUnavailableResponse()}, mutation: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/cloud-secret-managers", opID: "getCloudSecretManagerIntegration", summary: "Report cloud secret-manager discovery and sync integration coverage", handler: a.cloudSecretManagers, resSchema: "CloudSecretManagerIntegration", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/kubernetes-operator", opID: "getKubernetesSecretOperator", summary: "Report Kubernetes SecretSync operator coverage", handler: a.kubernetesSecretOperator, resSchema: "KubernetesSecretOperator", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/workload-injection", opID: "getSecretWorkloadInjection", summary: "Report no-code workload secret-injection coverage", handler: a.secretWorkloadInjection, resSchema: "SecretWorkloadInjection", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/unvaulted", opID: "getUnvaultedSecretPosture", summary: "Report unvaulted-secret detection and multi-vault visibility", handler: a.unvaultedSecrets, resSchema: "UnvaultedSecretPosture", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/syncs/targets", opID: "listSecretSyncTargets", summary: "List built-in and configured secret-sync targets", handler: a.secretSyncTargets, resSchema: "SecretSyncTargetCatalog", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/syncs/preview", opID: "previewSecretSync", summary: "Review an exact secret-sync plan without writing or enqueueing. It reads the key at a readable target and compares the value only with what trstctl delivered there from a secret that the caller may read", handler: a.previewSecretSync, reqSchema: "SecretSyncRequest", resSchema: "SecretSyncPreview", successCode: "200", perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/syncs/workload-identity-sources", opID: "createSecretSyncWorkloadIdentitySource", summary: "Create a cloud workload-identity source for bounded secret-sync delivery", handler: a.createSecretSyncWorkloadIdentitySource, reqSchema: "SecretSyncWorkloadIdentitySourceRequest", resSchema: "SecretSyncWorkloadIdentitySource", successCode: "201", mutation: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/syncs/workload-identity-sources", opID: "listSecretSyncWorkloadIdentitySources", summary: "List tenant secret-sync workload-identity sources and honest runtime status", handler: a.listSecretSyncWorkloadIdentitySources, resSchema: "SecretSyncWorkloadIdentitySourceList", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/syncs/workload-identity-sources/{id}", opID: "getSecretSyncWorkloadIdentitySource", summary: "Get a tenant secret-sync workload-identity source", handler: a.getSecretSyncWorkloadIdentitySource, pathParams: idPath, resSchema: "SecretSyncWorkloadIdentitySource", successCode: "200", perm: authz.SecretsRead},
		{method: "PUT", path: "/api/v1/secrets/syncs/workload-identity-sources/{id}", opID: "updateSecretSyncWorkloadIdentitySource", summary: "Replace a tenant secret-sync workload-identity source", handler: a.updateSecretSyncWorkloadIdentitySource, pathParams: idPath, reqSchema: "SecretSyncWorkloadIdentitySourceRequest", resSchema: "SecretSyncWorkloadIdentitySource", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "DELETE", path: "/api/v1/secrets/syncs/workload-identity-sources/{id}", opID: "deleteSecretSyncWorkloadIdentitySource", summary: "Delete a tenant secret-sync workload-identity source", handler: a.deleteSecretSyncWorkloadIdentitySource, pathParams: idPath, successCode: "204", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/syncs", opID: "syncSecret", summary: "Push a stored secret to a configured external sync target", handler: a.syncSecret, reqSchema: "SecretSyncRequest", resSchema: "SecretSync", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/syncs/{id}/reconcile", opID: "reconcileSecretSync", summary: "Resolve a secret-sync command whose receiver outcome is unproven by reading the destination back, or by recording what the operator saw there", handler: a.reconcileSecretSync, pathParams: []param{pathString("id", "durable secret-sync job id")}, reqSchema: "SecretSyncReconcileRequest", resSchema: "SecretSyncReconcileResult", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/syncs/{id}", opID: "getSecretSyncJob", summary: "Read tenant-scoped projected delivery status for a secret-sync job", handler: a.getSecretSyncJob, pathParams: []param{pathString("id", "durable secret-sync job id")}, resSchema: "SecretSyncJob", successCode: "200", perm: authz.SecretsRead},
		{method: "GET", path: "/api/v1/secrets/scans/repositories", opID: "getSecretRepositoryScanning", summary: "Report real-time repository secret-scanning posture", handler: a.secretRepoScanPosture, resSchema: "SecretRepositoryScanPosture", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/scans/repositories/{provider}/webhook", opID: "receiveSecretRepositoryWebhook", summary: "Queue a normalized provider repository secret scan", handler: a.receiveSecretRepoWebhook, pathParams: []param{{name: "provider", typ: "string", desc: "github, gitlab, or bitbucket"}}, reqSchema: "SecretRepositoryWebhookRequest", resSchema: "SecretRepositoryWebhookReceipt", successCode: "202", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/scans/hooks/{hook_id}", opID: "receiveSecretScanHook", summary: "Receive a provider-signed push webhook (GitHub X-Hub-Signature-256, GitLab signing or secret token, Bitbucket X-Hub-Signature) and queue repository secret scans", handler: a.receiveSecretScanHook, pathParams: []param{{name: "hook_id", typ: "string", desc: "the configured secrets.scan_webhooks id"}}, resSchema: "SecretRepositoryWebhookReceipt", successCode: "202", mutation: true},
		{method: "GET", path: "/api/v1/secrets/scans/third-party", opID: "getThirdPartySecretScanning", summary: "Report CI/CD, registry, Slack, and Jira secret-scanning posture", handler: a.thirdPartySecretScanPosture, resSchema: "ThirdPartySecretScanPosture", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/scans/third-party/{provider}/ingest", opID: "ingestThirdPartySecretScan", summary: "Queue a third-party artifact secret scan", handler: a.ingestThirdPartySecretScan, pathParams: []param{{name: "provider", typ: "string", desc: "cicd_log, container_registry, slack, jira, teams or confluence"}}, reqSchema: "ThirdPartySecretScanIngestRequest", resSchema: "ThirdPartySecretScanReceipt", successCode: "202", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/scans/preview", opID: "previewSecretScan", summary: "Review an exact effect-free Gitleaks scan plan", handler: a.previewSecretScan, reqSchema: "SecretScanRequest", resSchema: "SecretScanPreview", successCode: "200", perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/scans", opID: "scanSecrets", summary: "Run a Gitleaks secret scan and record redacted findings", handler: a.scanSecrets, reqSchema: "SecretScanRequest", resSchema: "SecretScan", successCode: "201", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/store/approvals/{name...}", opID: "approveSecretChange", summary: "Approve a pending sensitive secret-store change", handler: a.approveSecretChange, pathParams: secretNamePath, reqSchema: "SecretApprovalRequest", resSchema: "SecretApproval", successCode: "200", mutation: true, approval: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/store/{name...}", opID: "getSecret", summary: "Read an application secret value", handler: a.getSecret, pathParams: secretNamePath, query: []param{{name: "resolve", typ: "boolean", desc: "expand ${secret.path} references in the returned value"}}, resSchema: "SecretValue", successCode: "200", sensitiveResponse: true, perm: authz.SecretsRead},
		{method: "PUT", path: "/api/v1/secrets/store/{name...}", opID: "rotateSecret", summary: "Rotate an application secret (new value, bumped version)", handler: a.rotateSecret, pathParams: secretNamePath, reqSchema: "SecretRotateRequest", resSchema: "SecretMeta", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "DELETE", path: "/api/v1/secrets/store/{name...}", opID: "deleteSecret", summary: "Delete an application secret", handler: a.deleteSecret, pathParams: secretNamePath, successCode: "204", mutation: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/leases/providers", opID: "listDynamicSecretProviders", summary: "List tenant-configured dynamic-secret providers and secret-free setup requirements", handler: a.listDynamicSecretProviders, resSchema: "DynamicSecretProviderCatalog", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/leases/providers/{provider}/totp-seed", opID: "replaceTOTPProviderSeed", summary: "Replace a TOTP provider's seed with a newly enrolled one, proven by a current code from it, as the next version of its secret:// seed reference", handler: a.replaceTOTPProviderSeed, pathParams: []param{pathString("provider", "TOTP provider id")}, reqSchema: "TOTPSeedReplaceRequest", resSchema: "SecretMeta", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/leases/preview", opID: "previewDynamicSecretLease", summary: "Preview exact dynamic-secret issuance without provider contact or state changes", handler: a.previewDynamicSecretLease, reqSchema: "DynamicLeaseRequest", resSchema: "DynamicLeasePreview", successCode: "200", perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/leases", opID: "listMyDynamicSecretLeases", summary: "List my dynamic lease requests for currently visible providers, newest first, without credentials", handler: a.listMyDynamicSecretLeases, query: page, resSchema: "DynamicLeaseHistory", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/leases", opID: "issueDynamicSecretLease", summary: "Issue a dynamic secret lease", handler: a.issueDynamicLease, reqSchema: "DynamicLeaseRequest", resSchema: "DynamicLease", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.SecretsWrite},
		{method: "GET", path: "/api/v1/secrets/leases/{lease_id}", opID: "getDynamicSecretLease", summary: "Read dynamic secret lease metadata", handler: a.getDynamicLease, pathParams: dynamicLeaseIDPath, resSchema: "DynamicLease", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/leases/{lease_id}/renew", opID: "renewDynamicSecretLease", summary: "Renew a dynamic secret lease", handler: a.renewDynamicLease, pathParams: dynamicLeaseIDPath, reqSchema: "DynamicLeaseRenewRequest", resSchema: "DynamicLease", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/leases/{lease_id}/revoke", opID: "revokeDynamicSecretLease", summary: "Revoke a dynamic secret lease or retry failed provider removal", handler: a.revokeDynamicLease, pathParams: dynamicLeaseIDPath, resSchema: "DynamicLease", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/honeytokens", opID: "createHoneyToken", summary: "Plant an inert decoy API bearer and reveal its value once", handler: a.createHoneyToken, reqSchema: "HoneyTokenCreateRequest", resSchema: "HoneyTokenCreateResponse", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.DecoysWrite},
		{method: "GET", path: "/api/v1/secrets/honeytokens", opID: "listHoneyTokens", summary: "List planted decoy credentials without bearer values", handler: a.listHoneyTokens, query: []param{{name: "limit", typ: "integer", desc: "page size (1-100)"}, {name: "cursor", typ: "string", desc: "opaque pagination cursor"}}, resSchema: "HoneyTokenList", successCode: "200", perm: authz.DecoysRead},
		{method: "GET", path: "/api/v1/secrets/honeytokens/{id}", opID: "getHoneyToken", summary: "Investigate a decoy credential and its first trigger", handler: a.getHoneyToken, pathParams: idPath, resSchema: "HoneyToken", successCode: "200", perm: authz.DecoysRead},
		{method: "POST", path: "/api/v1/secrets/honeytokens/{id}/revoke", opID: "revokeHoneyToken", summary: "Retire a planted decoy bearer", handler: a.revokeHoneyToken, pathParams: idPath, resSchema: "HoneyToken", successCode: "200", mutation: true, perm: authz.DecoysWrite},
		{method: "GET", path: "/api/v1/secrets/honeytokens/aws/accounts", opID: "listAWSHoneyAccounts", summary: "List operator-configured AWS decoy accounts and CloudTrail coverage", handler: a.listAWSHoneyAccounts, resSchema: "AWSHoneyAccountCatalog", successCode: "200", perm: authz.DecoysRead},
		{method: "POST", path: "/api/v1/secrets/honeytokens/aws/preview", opID: "previewAWSHoneyToken", summary: "Review exact AWS decoy IAM effects and CloudTrail coverage without remote calls", handler: a.previewAWSHoneyToken, reqSchema: "AWSHoneyTokenCreateRequest", resSchema: "AWSHoneyTokenPreview", successCode: "200", perm: authz.DecoysWrite},
		{method: "POST", path: "/api/v1/secrets/honeytokens/aws", opID: "createAWSHoneyToken", summary: "Create an explicitly denied AWS IAM bait key and reveal its secret once", handler: a.createAWSHoneyToken, reqSchema: "AWSHoneyTokenCreateRequest", resSchema: "AWSHoneyTokenCreateResponse", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.DecoysWrite},
		{method: "GET", path: "/api/v1/secrets/honeytokens/aws", opID: "listAWSHoneyTokens", summary: "List AWS IAM decoys without their secret access keys", handler: a.listAWSHoneyTokens, query: []param{{name: "limit", typ: "integer", desc: "page size (1-100)"}, {name: "cursor", typ: "string", desc: "opaque pagination cursor"}}, resSchema: "AWSHoneyTokenList", successCode: "200", perm: authz.DecoysRead},
		{method: "GET", path: "/api/v1/secrets/honeytokens/aws/{id}", opID: "getAWSHoneyToken", summary: "Inspect IAM bait status, regional CloudTrail coverage, and observed use", handler: a.getAWSHoneyToken, pathParams: idPath, resSchema: "AWSHoneyTokenDetail", successCode: "200", perm: authz.DecoysRead},
		{method: "POST", path: "/api/v1/secrets/honeytokens/aws/{id}/retire", opID: "retireAWSHoneyToken", summary: "Queue IAM key deletion and verify completion from the lease receipt", handler: a.retireAWSHoneyToken, pathParams: idPath, resSchema: "AWSHoneyTokenDetail", successCode: "200", mutation: true, perm: authz.DecoysWrite},
		{method: "POST", path: "/api/v1/secrets/honeytokens/aws/{id}/rearm", opID: "rearmAWSHoneyToken", summary: "Rearm a triggered AWS decoy while preserving incident history", handler: a.rearmAWSHoneyToken, pathParams: idPath, resSchema: "AWSHoneyTokenDetail", successCode: "200", mutation: true, perm: authz.DecoysWrite},

		{method: "POST", path: "/api/v1/secrets/shares/preview", opID: "previewShare", summary: "Preview a one-time share lifetime, effects, recovery, and verification without receiving the value", handler: a.previewShare, reqSchema: "SharePreviewRequest", resSchema: "SharePreview", successCode: "200", perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/shares", opID: "createShare", summary: "Create a reviewed one-time secret share (returns a bearer token once)", handler: a.createShare, reqSchema: "ShareRequest", resSchema: "ShareToken", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/shares/redeem", opID: "redeemShare", summary: "Redeem a one-time secret share exactly once", handler: a.redeemShare, reqSchema: "ShareRedeemRequest", resSchema: "ShareValue", successCode: "200", mutation: true, sensitiveResponse: true, perm: authz.SecretsRead},

		{method: "POST", path: "/api/v1/secrets/pki/preview", opID: "previewPKISecret", summary: "Preview exact PKI issuance prerequisites, custody, effects, recovery, and verification without signing", handler: a.previewPKISecret, reqSchema: "PKISecretRequest", resSchema: "PKISecretPreview", successCode: "200", perm: authz.SecretsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/secrets/pki", opID: "issuePKISecret", summary: "Sign a requester CSR or issue a deprecated server-generated PKI keypair", handler: a.issuePKISecret, reqSchema: "PKISecretRequest", resSchema: "PKISecret", successCode: "201", mutation: true, sensitiveResponse: true, perm: authz.SecretsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/secrets/login/preview", opID: "previewMachineLogin", summary: "Preview one exact machine-login method, lifetime, effects, recovery, and verification without receiving a credential", handler: a.previewMachineLogin, reqSchema: "MachineLoginPreviewRequest", resSchema: "MachineLoginPreview", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/login", opID: "machineLogin", summary: "Exchange a machine credential for a scoped workload session", handler: a.machineLogin, reqSchema: "MachineLoginRequest", resSchema: "MachineLoginResponse", successCode: "200", mutation: true, sensitiveResponse: true},
		// C-S2 (DA-02): read-only projection of the configured machine-auth
		// methods — exactly the set machineLogin accepts. Methods stay declared
		// in server config; the console projects, it does not edit.
		{method: "GET", path: "/api/v1/secrets/auth-methods", opID: "listMachineAuthMethods", summary: "List configured machine-auth login methods (secret-free projection)", handler: a.listMachineAuthMethods, resSchema: "MachineAuthMethodList", successCode: "200", perm: authz.SecretsRead},
		// C-S3 (DA-02): the issued-session ledger + per-tenant method overlay,
		// both event-sourced (secrets.session.* / secrets.auth_method.*).
		// Current session revocation fences the linked bearer before append;
		// the method overlay separately blocks future logins.
		{method: "GET", path: "/api/v1/secrets/sessions", opID: "listMachineSessions", summary: "List issued machine-login sessions (event-sourced ledger)", handler: a.listMachineSessions, query: []param{{name: "limit", typ: "integer", desc: "maximum ledger rows to return (newest first)"}}, resSchema: "MachineSessionList", successCode: "200", perm: authz.SecretsRead},
		{method: "POST", path: "/api/v1/secrets/sessions/{id}/revoke", opID: "revokeMachineSession", summary: "Revoke a machine session and deny its linked bearer before event append", handler: a.revokeMachineSession, pathParams: []param{pathString("id", "machine session id")}, resSchema: "MachineSession", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/sessions/self/revoke", opID: "revokeOwnMachineSession", summary: "End the machine session that presents this request; any machine session may end itself, whatever its scopes", handler: a.revokeOwnMachineSession, resSchema: "MachineSession", successCode: "200", mutation: true, perm: authz.SecretsSessionSelf},
		{method: "POST", path: "/api/v1/secrets/auth-methods/{name}/disable", opID: "disableMachineAuthMethod", summary: "Disable a configured machine-auth method for this tenant (refused at login until re-enabled)", handler: a.disableMachineAuthMethod, pathParams: []param{pathString("name", "configured method name")}, resSchema: "MachineAuthMethodOverride", successCode: "200", mutation: true, perm: authz.SecretsWrite},
		{method: "POST", path: "/api/v1/secrets/auth-methods/{name}/enable", opID: "enableMachineAuthMethod", summary: "Re-enable a configured machine-auth method for this tenant", handler: a.enableMachineAuthMethod, pathParams: []param{pathString("name", "configured method name")}, resSchema: "MachineAuthMethodOverride", successCode: "200", mutation: true, perm: authz.SecretsWrite},

		// Transit/EaaS (KMS-01/F66): a served envelope-free cryptographic operation
		// surface backed by compile-time Go interfaces behind internal/crypto. This
		// deliberately keeps the prior-art shape of crypto.Signer / JCA / OpenSSL
		// ENGINE adapter boundaries, and does not introduce runtime crypto suite
		// registration, DLL/plugin engines, or a policy controller that feeds provider
		// behavior at runtime.
		{method: "GET", path: "/api/v1/transit/keys", opID: "listTransitKeys", summary: "List tenant-scoped Transit key metadata", handler: a.listTransitKeys, resSchema: "TransitKeyList", successCode: "200", perm: authz.KeysRead},
		{method: "GET", path: "/api/v1/transit/keys/{name}/versions", opID: "listTransitKeyVersions", summary: "List the complete metadata-only version history for one tenant Transit key", handler: a.listTransitKeyVersions, pathParams: []param{pathString("name", "Transit key name")}, resSchema: "TransitKeyVersionList", successCode: "200", perm: authz.KeysRead},
		{method: "GET", path: "/api/v1/transit/status", opID: "getTransitPosture", summary: "Read effect-free Transit recovery and KMIP runtime posture", handler: a.getTransitPosture, resSchema: "TransitPosture", successCode: "200", perm: authz.KeysRead},
		{method: "POST", path: "/api/v1/transit/keys", opID: "createTransitKey", summary: "Create a tenant-scoped transit key", handler: a.createTransitKey, reqSchema: "TransitKeyRequest", resSchema: "TransitKey", successCode: "201", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/transit/keys/rotate", opID: "rotateTransitKey", summary: "Rotate a tenant-scoped transit key", handler: a.rotateTransitKey, reqSchema: "TransitRotateRequest", resSchema: "TransitKey", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/transit/keys/trim", opID: "trimTransitKey", summary: "Destroy a tenant transit key's versions below a chosen version (keys:approve)", handler: a.trimTransitKey, reqSchema: "TransitTrimRequest", resSchema: "TransitKey", successCode: "200", mutation: true, perm: authz.KeysApprove},
		{method: "POST", path: "/api/v1/transit/keys/delete", opID: "deleteTransitKey", summary: "Destroy a tenant transit key and every version of it (keys:approve)", handler: a.deleteTransitKey, reqSchema: "TransitDeleteRequest", resSchema: "TransitKeyDeleted", successCode: "200", mutation: true, perm: authz.KeysApprove},
		{method: "POST", path: "/api/v1/transit/encrypt", opID: "encryptTransit", summary: "Encrypt plaintext with a transit key", handler: a.encryptTransit, reqSchema: "TransitEncryptRequest", resSchema: "TransitCiphertext", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/transit/decrypt", opID: "decryptTransit", summary: "Decrypt transit ciphertext", handler: a.decryptTransit, reqSchema: "TransitDecryptRequest", resSchema: "TransitPlaintext", successCode: "200", sensitiveResponse: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/transit/rewrap", opID: "rewrapTransit", summary: "Re-encrypt transit ciphertext under the current key version", handler: a.rewrapTransit, reqSchema: "TransitRewrapRequest", resSchema: "TransitCiphertext", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/transit/hmac", opID: "hmacTransit", summary: "Compute an HMAC with a transit key", handler: a.hmacTransit, reqSchema: "TransitHMACRequest", resSchema: "TransitHMAC", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/transit/sign", opID: "signTransit", summary: "Sign a message with a transit signing key", handler: a.signTransit, reqSchema: "TransitSignRequest", resSchema: "TransitSignature", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/transit/verify", opID: "verifyTransit", summary: "Verify a transit signature", handler: a.verifyTransit, reqSchema: "TransitVerifyRequest", resSchema: "TransitVerify", successCode: "200", perm: authz.KeysRead},

		// Managed-key (BYOK/HSM) lifecycle (CRYPTO-005 / EXC-CRYPTO-01). The private
		// material lives in the KMS/HSM and never enters this process. Generate mints
		// new material (no prior approval); rotate/revoke/zeroize are destructive and
		// require a distinct-approver approval (dual control) enforced by the service.
		// All four are idempotent (AN-5) and event-sourced (AN-2).
		{method: "GET", path: "/api/v1/managed-keys", opID: "listManagedKeys", summary: "List tenant-scoped event-projected managed keys for recovery and lifecycle operations", handler: a.listManagedKeys, query: []param{{name: "limit", typ: "integer", desc: "Page size (1-100; default 20)"}, {name: "cursor", typ: "string", desc: "Opaque next_cursor from the preceding page"}}, resSchema: "ManagedKeyRecordList", successCode: "200", perm: authz.KeysRead},
		{method: "GET", path: "/api/v1/managed-keys/operations/{operation_id}", opID: "getManagedKeyOperation", summary: "Read the tenant-scoped durable result of a queued managed-key action", handler: a.getManagedKeyOperation, pathParams: []param{pathString("operation_id", "Opaque operation_id from an accepted managed-key action")}, resSchema: "ManagedKeyOperation", successCode: "200", perm: authz.KeysRead},
		{method: "GET", path: "/api/v1/managed-keys/{provider}/{key_id}", opID: "getManagedKey", summary: "Get one tenant-scoped event-projected managed key by provider and handle", handler: a.getManagedKey, pathParams: []param{pathString("provider", "Provider identity from the inventory"), pathString("key_id", "Provider key handle from the inventory")}, resSchema: "ManagedKeyRecord", successCode: "200", perm: authz.KeysRead},
		{method: "GET", path: "/api/v1/managed-keys/custody", opID: "getManagedKeyCustody", summary: "Get the secret-free HSM/KMS custody readiness and provider configuration plan", handler: a.getManagedKeyCustody, resSchema: "ManagedKeyCustodyPlan", successCode: "200", perm: authz.KeysRead},
		{method: "POST", path: "/api/v1/managed-keys/preview", opID: "previewManagedKeyGeneration", summary: "Preview HSM/KMS key generation without contacting the provider or changing state", handler: a.previewManagedKeyGeneration, reqSchema: "ManagedKeyGenerationPreviewRequest", resSchema: "ManagedKeyGenerationPreview", successCode: "200", perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/managed-keys", opID: "generateManagedKey", summary: "Generate a BYOK/HSM-resident managed key (private material stays in the provider)", handler: a.generateManagedKey, reqSchema: "ManagedKeyGenerateRequest", resSchema: "ManagedKey", successCode: "201", responseOverrides: map[string]Response{"202": managedKeyAcceptedResponse()}, mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/managed-keys/approvals", opID: "approveManagedKeyAction", summary: "Approve an exact managed-key rotate, revoke, or zeroize action", handler: a.approveManagedKeyAction, reqSchema: "ManagedKeyApprovalRequest", resSchema: "ManagedKeyApproval", successCode: "200", mutation: true, approval: true, perm: authz.KeysApprove},
		{method: "POST", path: "/api/v1/managed-keys/rotate", opID: "rotateManagedKey", summary: "Rotate a managed key (mint a successor; requires dual-control approval)", handler: a.rotateManagedKey, reqSchema: "ManagedKeyActionRequest", resSchema: "ManagedKey", successCode: "200", responseOverrides: map[string]Response{"202": managedKeyAcceptedResponse(), "403": managedKeyApprovalRefusalResponse()}, mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/managed-keys/revoke", opID: "revokeManagedKey", summary: "Revoke a managed key at the provider (requires dual-control approval)", handler: a.revokeManagedKey, reqSchema: "ManagedKeyActionRequest", resSchema: "ManagedKey", successCode: "200", responseOverrides: map[string]Response{"202": managedKeyAcceptedResponse(), "403": managedKeyApprovalRefusalResponse()}, mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/managed-keys/zeroize", opID: "zeroizeManagedKey", summary: "Zeroize a managed key's material at the provider (requires dual-control approval)", handler: a.zeroizeManagedKey, reqSchema: "ManagedKeyActionRequest", resSchema: "ManagedKey", successCode: "200", responseOverrides: map[string]Response{"202": managedKeyAcceptedResponse(), "403": managedKeyApprovalRefusalResponse()}, mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/managed-keys/verify-custody", opID: "verifyManagedKeyCustody", summary: "Prove an existing provider key still signs under its owned public key; record the time of that proof", handler: a.verifyManagedKeyCustody, reqSchema: "ManagedKeyActionRequest", resSchema: "ManagedKey", successCode: "200", responseOverrides: map[string]Response{"202": managedKeyAcceptedResponse()}, mutation: true, perm: authz.KeysWrite},

		{method: "GET", path: specPath, opID: "getOpenAPISpec", summary: "OpenAPI 3.1 specification", handler: a.openapiHandler, successCode: "200"},
	}
	routes = append(routes, a.acmeDNS01Routes(dns01ProviderConfigPath)...)
	routes = append(routes, a.acmeRoutes(acmeEABKeyPath, acmeAccountPath, page)...)
	routes = append(routes, a.notificationRoutes(notificationChannelPath, notificationIDPath, notificationQuery, notificationRoutingPolicyPath)...)
	routes = append(routes, a.observerRoutes(idPath)...)
	routes = append(routes, a.spiffeUpstreamJWTKeyRoutes()...)
	routes = append(routes, a.complianceReportRoutes(idPath, page)...)
	routes = append(routes, a.endpointContainmentRoutes(idPath)...)
	routes = append(routes, a.breakglassRoutes(idPath)...) // see routes_breakglass.go
	routes = append(routes, a.profileEditApprovalRoutes()...)
	// Extracted so this file stays inside the served-surface size budget: the
	// route table is the bulk of api.go, and moving a coherent workflow out is
	// the split the budget asks for rather than a waiver.
	routes = append(routes, a.extractedRouteGroups()...)    // see routes_ownership.go
	routes = append(routes, a.caHierarchyRoutes(idPath)...) // see routes_ca_hierarchy.go
	routes = append(routes, a.caSignedIntermediateRoutes()...)
	routes = append(routes, a.kmipClientRoutes(idPath)...) // see kmip_clients.go
	routes = append(routes, a.oidcIssuerRoutes()...)       // see oidc_issuer.go
	routes = append(routes, a.workloadJWTKeyRoutes()...)   // see workload_jwt_keys.go
	routes = append(routes, a.slackAppRoutes()...)         // see slack_app.go
	routes = append(routes, a.codeSigningRoutes()...)
	routes = append(routes, a.accessBundleRoutes()...)        // see access_bundles.go
	routes = append(routes, a.orderedRolloutRoutes()...)      // see ordered_rollouts.go
	routes = append(routes, a.pamTemplateRoutes()...)         // see pam_templates.go
	routes = append(routes, a.pamSignInRoutes()...)           // see pam_signins.go
	routes = append(routes, a.pamRecordingSearchRoutes()...)  // see pam_recording_search.go
	routes = append(routes, a.estateRoutes()...)              // see estate.go
	routes = append(routes, a.cmdbSyncRoutes()...)            // see cmdbsync.go
	routes = append(routes, a.pamCaseRoutes()...)             // see pamcases.go
	routes = append(routes, a.accessCampaignRoutes()...)      // see access_campaigns.go
	routes = append(routes, a.policyFleetRoutes()...)         // see policyfleet.go
	routes = append(routes, a.adcsForestsRoutes()...)         // see adcsforests.go
	routes = append(routes, a.applianceHSMRoutes()...)        // see appliancehsm.go
	routes = append(routes, a.pamAccountFlagRoutes()...)      // see pam_account_flags.go
	routes = append(routes, a.nhiReviewResultRoutes()...)     // see nhi_access_review_generate.go
	routes = append(routes, a.pamDiscoveryRoutes()...)        // see pam_discovery.go
	routes = append(routes, a.pamCheckoutRoutes()...)         // see pam_checkouts.go
	routes = append(routes, a.pamAutoApprovalRuleRoutes()...) // see pam_auto_approval_rules.go
	routes = append(routes, a.pamCommandRuleRoutes()...)
	routes = append(routes, a.cloudMachineChangeRoutes()...)
	routes = append(routes, a.pamFolderRoutes()...)        // see pam_folders.go
	routes = append(routes, a.pamGatewayPoolRoutes()...)   // see pam_gateway_pools.go
	routes = append(routes, a.pamBrowserRoutes()...)       // see pam_browser.go
	routes = append(routes, a.switchingImportRoutes()...)  // see switching_imports.go
	routes = append(routes, a.keyStorageRoutes(idPath)...) // see key_storage.go
	routes = append(routes, a.switchingWaveRoutes()...)    // see switching_waves.go
	routes = append(routes, a.issuerMoveRoutes()...)       // see issuer_moves.go
	routes = append(routes, a.hostFileRoutes()...)         // see host_files.go
	routes = append(routes, a.adcsDecisionRoutes()...)     // see adcs_decisions.go
	routes = append(routes, a.mdmCheckInRoutes()...)       // see mdm_check_ins.go
	routes = append(routes, a.mdmCheckInWaveRoutes()...)   // see mdm_check_in_waves.go
	routes = append(routes, a.factoryBatchRoutes()...)     // see factory_batches.go
	routes = append(routes, a.incidentCloseRoutes()...)    // see incident_close.go
	routes = append(routes, a.compromiseIncidentRoutes()...)
	routes = append(routes, a.ticketRoutes()...)          // see itsm.go
	routes = append(routes, a.keyVaultDisableRoutes()...) // see key_vault_disable.go
	routes = append(routes, a.platformRoutes()...)
	routes = append(routes, a.extensionRouteRegistry(a.coreRoutes, false)...)
	return append(routes, a.licensedRouteRegistry()...)
}

func (a *API) licensedRouteRegistry() []route {
	return a.extensionRouteRegistry(a.licensedRoutes, true)
}

func (a *API) extensionRouteRegistry(extensions []LicensedRoute, commercial bool) []route {
	if len(extensions) == 0 {
		return nil
	}
	out := make([]route, 0, len(extensions))
	for _, lr := range extensions {
		if lr.Handler == nil {
			continue
		}
		handler := lr.Handler(a)
		if commercial && lr.Mutation {
			handler = a.requireWritableCommercialLicense(handler)
		}
		out = append(out, route{
			method:            lr.Method,
			path:              lr.Path,
			opID:              lr.OperationID,
			summary:           lr.Summary,
			handler:           handler,
			pathParams:        routeParams(lr.PathParams),
			query:             routeParams(lr.Query),
			reqSchema:         lr.RequestSchema,
			reqOptional:       lr.RequestOptional,
			resSchema:         lr.ResponseSchema,
			successCode:       lr.SuccessCode,
			mutation:          lr.Mutation,
			readOnly:          lr.ReadOnly,
			sensitiveResponse: lr.SensitiveResponse,
			perm:              lr.Permission,
		})
	}
	return out
}

// requireWritableCommercialLicense preserves licensed read paths after the
// renewal grace period while refusing proprietary state changes. Core routes
// are deliberately outside this wrapper: an expired commercial license must
// never stop the BSL control plane from issuing, rotating, or revoking through
// its Community surfaces.
func (a *API) requireWritableCommercialLicense(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.licenseManager().State() == license.StateReadOnly {
			a.writeError(w, errStatus(http.StatusForbidden, "commercial license is read-only after its renewal grace period; renew the license to mutate commercial state"))
			return
		}
		next(w, r)
	}
}

// tenantFromHeader resolves the tenant from the X-Tenant-ID header. It is a
// placeholder for the auth-derived tenant (OIDC/mTLS/API token), which a later
// sprint substitutes via a custom resolver.
func tenantFromHeader(r *http.Request) (string, error) {
	t := r.Header.Get("X-Tenant-ID")
	if t == "" {
		return "", errors.New("missing X-Tenant-ID")
	}
	return t, nil
}

// ctxKey is the type for request-context keys owned by this package.
type ctxKey int

const (
	principalCtxKey ctxKey = iota
	// requestSourceKey holds "console" or "api", the way the request came in.
	requestSourceKey
	tenantCipherCtxKey
)

// tenant returns the tenant the request operates in. For a guarded route the
// authenticated principal (placed in the context by guard) is authoritative —
// this is what lets a bearer API token carry its own tenant. The guard rejects a
// non-empty, conflicting X-Tenant-ID instead of silently ignoring it. Without an
// authenticated principal, tenant falls back to the header only for the small
// set of routes that deliberately resolve tenant before authentication.
//
// TENANT-003 (fail closed): once a principal is present in the context, ITS tenant
// is authoritative and we never fall back to the client-supplied X-Tenant-ID
// header. A principal whose tenant is empty therefore yields (",", false) — a hard
// "no tenant", not a silent header fallback that an authenticated caller could use
// to operate in another tenant. The header path is reachable only when there is
// genuinely no principal (a truly public route).
func (a *API) tenant(r *http.Request) (string, bool) {
	if p, ok := r.Context().Value(principalCtxKey).(authz.Principal); ok {
		// An authenticated principal is bound to its own tenant. Do not consult the
		// header — an empty principal tenant fails closed instead of falling back.
		return p.TenantID, p.TenantID != ""
	}
	t, err := a.tenantFn(r)
	return t, err == nil && t != ""
}

// tenantHeaderMatchesPrincipal treats X-Tenant-ID as an optional assertion, never
// as authentication. A caller may omit it and use the credential-bound tenant, but
// every supplied value must agree with that tenant. Checking every header line also
// prevents a proxy/client from hiding a conflicting value behind a duplicate field.
func tenantHeaderMatchesPrincipal(r *http.Request, principal authz.Principal) bool {
	for _, supplied := range r.Header.Values("X-Tenant-ID") {
		supplied = strings.TrimSpace(supplied)
		if supplied != "" && canonicalTenantSpelling(supplied) != canonicalTenantSpelling(principal.TenantID) {
			return false
		}
	}
	return true
}

// RequestPrincipal resolves who a request is from by the API's own rules (an
// API token or a verified browser session), for a served page outside the API
// routes that must act for a signed-in member, such as the Slack install
// confirmation (C0458).
func (a *API) RequestPrincipal(r *http.Request) (authz.Principal, error) {
	if a == nil || a.principal == nil {
		return authz.Principal{}, errors.New("api: unauthenticated")
	}
	return a.principal(r)
}

// resolvePrincipal is the default, authenticated resolver: an Authorization:
// Bearer trstctl API token authenticates by its hash (carrying its own tenant
// and scopes), or a verified OIDC session cookie authenticates a browser user
// (carrying their tenant and roles). A request with neither is unauthenticated.
// It NEVER trusts client-supplied identity headers — that path is test-only
// (WithInsecureHeaderResolver) and is not linked into the production binary.
func (a *API) resolvePrincipal(r *http.Request) (authz.Principal, error) {
	if tok := bearerTokenBytes(r); len(tok) > 0 {
		defer secret.Wipe(tok)
		if auth.IsAssistantKey(tok) {
			return a.assistantPrincipal(r, tok)
		}
		if bytes.HasPrefix(tok, []byte(auth.TokenPrefix)) {
			if a.store == nil {
				return authz.Principal{}, errors.New("api: no token store configured")
			}
			hash, err := auth.HashAPIToken(tok)
			if err != nil {
				return authz.Principal{}, err
			}
			rec, err := a.store.LookupAPITokenByHash(r.Context(), hash)
			if err != nil {
				// A datastore that cannot answer is not an unknown token.
				if store.IsUnavailable(err) || store.IsBusy(err) {
					return authz.Principal{}, err
				}
				if store.IsNotFound(err) {
					// Unknown ordinary tokens get a second lookup only after the
					// authority-bearing table missed. A decoy never gets a principal.
					if _, detectErr := a.observeHoneyTokenHash(r, hash, r.Pattern); detectErr != nil {
						return authz.Principal{}, errors.Join(errHoneyTokenDetectorUnavailable, detectErr)
					}
				}
				return authz.Principal{}, errors.New("api: unknown api token")
			}
			if rec.ExpiresAt != nil && !rec.ExpiresAt.After(time.Now()) {
				return authz.Principal{}, errors.New("api: expired api token")
			}
			// A251: a run token holds only what its live grants still give.
			if _, isRun := orchestrator.BundleRunPrincipal(rec.Subject); isRun {
				principal, err := a.bundleRunPrincipal(r.Context(), rec)
				if err != nil {
					return authz.Principal{}, err
				}
				principal.TokenID = rec.ID
				principal.HostOrigin = rec.EffectiveOrigin() == store.APITokenOriginHostCLI
				return principal, nil
			}
			principal, err := a.currentMemberTokenPrincipal(r.Context(), rec)
			if err != nil {
				return authz.Principal{}, err
			}
			if rec.ExpiresAt != nil {
				principal.TokenExpiresAt = *rec.ExpiresAt
				principal.TokenEndsSoon = rec.EndsSoon(time.Now())
			}
			principal.TokenID = rec.ID
			principal.HostOrigin = rec.EffectiveOrigin() == store.APITokenOriginHostCLI
			return principal, nil
		}
		// A84: a bearer that is not an API token may be a workload's own
		// attestation proof, accepted on the attested-issuance routes alone
		// when the named tenant has a self-authenticating trust source for it.
		if a.attestationPrincipals != nil && attestedIssuanceRoute(r) {
			return a.resolveAttestationBearer(r, tok)
		}
	}
	if a.auth != nil {
		sess, ok, err := a.sessionLookup(r)
		if err != nil {
			return authz.Principal{}, err
		}
		if ok {
			return a.sessionPrincipal(r.Context(), sess)
		}
	}
	return authz.Principal{}, errors.New("api: unauthenticated")
}

// sessionPrincipal builds the RBAC principal for a verified OIDC session: the
// session's role names resolve (against the role registry) to grants held
// tenant-wide within the session's tenant. This is what makes a browser login
// authorize API calls, not just /auth/me.
func (a *API) sessionPrincipal(ctx context.Context, sess auth.Session) (authz.Principal, error) {
	roleNames, err := a.sessionRoleNames(ctx, sess)
	if err != nil {
		return authz.Principal{}, err
	}
	resolved, err := a.resolveRoles(ctx, sess.TenantID, roleNames)
	if err != nil {
		return authz.Principal{}, err
	}
	grants := make([]authz.Grant, 0, len(roleNames))
	for _, name := range roleNames {
		if role, ok := resolved[name]; ok {
			grants = append(grants, authz.Grant{Role: role, Scope: authz.Scope{TenantID: sess.TenantID}})
		}
	}
	principal := authz.Principal{TenantID: sess.TenantID, Subject: sess.Subject, Grants: grants,
		ProviderWork: sess.Source == providerWorkSource}
	if principal.ProviderWork {
		principal.ProviderWorkID, principal.ProviderWorkEnds = sess.ProviderWorkID, time.Unix(sess.ExpiresAt, 0).UTC()
	}
	if sess.AuthTime > 0 {
		principal.AuthTime = time.Unix(sess.AuthTime, 0).UTC()
	}
	return principal, nil
}

func (a *API) sessionRoleNames(ctx context.Context, sess auth.Session) ([]string, error) {
	// A provider's person is no member: the work session alone says which role they have.
	if a.store == nil || sess.TenantID == "" || sess.Subject == "" || sess.Source == providerWorkSource {
		return append([]string(nil), sess.Roles...), nil
	}
	roles, status, bound, found, pending, err := a.store.MemberSessionAuthorityWithSource(ctx, sess.TenantID, sess.Subject)
	if err != nil {
		return nil, err
	}
	return effectiveBrowserRoles(sess, roles, status, bound, found, pending), nil
}

func effectiveBrowserRoles(sess auth.Session, roles []string, status, bound string, found, pending bool) []string {
	if pending || status == "offboarded" || (found && bound != "" && sess.Source != "" && bound != sess.Source) {
		return nil
	}
	if !found {
		return append([]string(nil), sess.Roles...)
	}
	// A local session gets its roles only from membership. For IdP sessions,
	// configured sign-in roles apply while the member record names none.
	roleNames := sess.Roles
	if namesRole(roles) || sess.Source == "local" {
		roleNames = nil
	}
	return mergeRoleNames(roleNames, roles)
}

func namesRole(roles []string) bool {
	for _, role := range roles {
		if strings.TrimSpace(role) != "" {
			return true
		}
	}
	return false
}

func mergeRoleNames(base, extra []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(base)+len(extra))
	for _, role := range append(append([]string(nil), base...), extra...) {
		role = strings.TrimSpace(role)
		if role == "" || seen[role] {
			continue
		}
		seen[role] = true
		out = append(out, role)
	}
	return out
}

func bearerTokenBytes(r *http.Request) []byte {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) >= len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return []byte(strings.TrimSpace(h[len(prefix):]))
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Vault-Token")); tok != "" {
		return []byte(tok)
	}
	return nil
}

// guard enforces the route's required permission (AN: RBAC/F8) before invoking
// the handler. A route with no permission ("") is public. Denials are
// problem+json: 401 when the principal can't be resolved, 403 when the principal
// lacks the permission in the route target scope.
func (a *API) guard(perm authz.Permission, scope routeScope, h http.HandlerFunc) http.HandlerFunc {
	if perm == "" {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) {
		principal, err := a.principal(r)
		if err != nil {
			if errors.Is(err, errHoneyTokenDetectorUnavailable) {
				a.logInternalError(w, err)
				a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "credential detector unavailable"))
				return
			}
			// The credential could not be checked because the datastore is
			// down or saturated: retryable, not a refused credential.
			if errors.Is(err, errProviderSilent) {
				a.signInEnded(w, r, err)
				return
			}
			if store.IsUnavailable(err) {
				writeDatastoreUnavailable(a, w)
				return
			}
			if store.IsBusy(err) {
				writeDatastoreBusy(a, w)
				return
			}
			if errors.Is(err, errAssistantKeyElsewhere) {
				a.writeProblem(w, problem.New(http.StatusForbidden, assistantKeyElsewhere))
				return
			}
			a.writeProblem(w, problemUnauthorized())
			return
		}
		if principal.TokenEndsSoon {
			// Whatever uses the token stops when it ends, and nobody may be looking
			// at it. trstctl-cli and the Kubernetes controller repeat this.
			w.Header().Set("Trstctl-Token-Expires", principal.TokenExpiresAt.UTC().Format(time.RFC3339))
		}
		a.noteRevocationGap(w, r)
		if !tenantHeaderMatchesPrincipal(r, principal) {
			a.writeProblem(w, problem.New(http.StatusForbidden, "authenticated tenant does not match X-Tenant-ID"))
			return
		}
		if !a.allowTenantService(w, r, principal.TenantID) {
			return
		}
		// CSRF defense for the cookie-session path (SEC-007): a session-authenticated
		// mutating request must carry a matching double-submit token. enforceCSRF is a
		// no-op for bearer-token callers (CSRF-immune), safe methods, and non-session
		// requests, so it only constrains the browser-cookie path; it writes 403 and
		// returns false when the token is missing/mismatched.
		if !a.enforceCSRF(w, r) {
			return
		}
		// A route scope may need to know whose token is asking (a limited token).
		r = r.WithContext(a.barProviderWrites(context.WithValue(r.Context(), principalCtxKey, principal), principal))
		if principal.TokenLimit.IsSet() && perm != authz.CertsIssue {
			// A limited token holds nothing else, so the request is not read for it.
			w.Header().Set("X-Trstctl-Audit-Status", a.denialAudit.record(r, principal, perm))
			a.writeProblem(w, limitedDenial(principal))
			return
		}
		target, err := a.requestTargetScope(principal, r, scope)
		if err != nil {
			a.writeError(w, err)
			return
		}
		if !principal.Can(perm, target) {
			w.Header().Set("X-Trstctl-Audit-Status", a.denialAudit.record(r, principal, perm))
			if principal.TokenLimit.IsSet() {
				a.writeProblem(w, limitedDenial(principal))
				return
			}
			if principal.ProviderWork && slices.Contains(providerWorkRefusedPermissions, perm) {
				a.writeError(w, errStatus(http.StatusForbidden, providerWorkRefusal))
				return
			}
			a.writeProblem(w, deniedRoutePermission(perm))
			return
		}
		// approvals:review and secrets:members.manage are computed
		// route-admission tokens, not grantable domain permissions. Their
		// handlers evaluate ABAC against the real permission the caller acts
		// under (certs:issue, secrets:write or keys:approve for a review;
		// access:write or secrets:write for project membership, A235-L1) and bind
		// decisions to the exact request. Sending a synthetic token through ABAC
		// would let an unknown-permission rule block an otherwise valid caller
		// and would evaluate policy against the wrong domain vocabulary.
		if !authz.IsComputed(perm) {
			if err := a.checkABAC(r.Context(), r, principal, perm, target); err != nil {
				a.writeError(w, err)
				return
			}
		}
		// Shed load per tenant (R2.3): an authenticated-but-over-budget caller is
		// rejected with 429 + Retry-After so one noisy tenant cannot exhaust the
		// control plane. Checked after authz so denials don't consume quota.
		if a.rateLimiter != nil {
			allowed, retryAfter, err := a.rateLimiter.Allow(r.Context(), principal.TenantID)
			if err != nil {
				a.writeError(w, err)
				return
			}
			if !allowed {
				if retryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
				}
				a.writeProblem(w, problem.New(http.StatusTooManyRequests, "rate limit exceeded for this tenant"))
				return
			}
		}
		// C0113: a use is noted only once the request passed authorization and
		// the tenant limit, so refused requests cannot fill the recorder.
		a.noteAuthorizedUse(r, principal)
		// Attribute every event this request appends to the authenticated caller
		// and the roles it acted under (R2.1) — the audit trail's who/under-what.
		historyCtx, release, admitted := a.admitHistoryRead(w, r, principal.TenantID)
		if !admitted {
			return
		}
		defer release()
		ctx := a.barProviderWrites(context.WithValue(historyCtx, principalCtxKey, principal), principal)
		ctx = barAssistantWrites(ctx, principal)
		// A signed-in browser sends a session cookie; everything else presents a token.
		source := "console"
		if r.Header.Get("Authorization") != "" {
			source = "api"
		}
		ctx = context.WithValue(ctx, requestSourceKey, source)
		ctx = events.ContextWithActor(ctx, events.Actor{Subject: principal.Subject, Roles: principalRoles(principal)})
		h(w, r.WithContext(ctx))
	}
}

// noStoreResponse marks a response that can carry a secret value or key
// material as uncacheable, so a browser or shared cache never keeps it (C0301).
// A handler that sets its own Cache-Control afterwards still wins.
func noStoreResponse(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

// eventProjector is the projector for an event that a handler has just
// appended. It is the deployment's, which carries the protected receipt key;
// a bare projector is only the fallback of an API assembled without one.
func (a *API) eventProjector() *projections.Projector {
	if a.projector != nil {
		return a.projector
	}
	if a.secrets != nil && a.secrets.be.Projector != nil {
		return a.secrets.be.Projector
	}
	return projections.New(a.store)
}
