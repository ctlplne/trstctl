// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/cloudentitlements/change"
	"trstctl.com/trstctl/internal/cmdbexport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboundcred"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secretscan"
	"trstctl.com/trstctl/internal/secretscan/validity"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/tenantview"
	"trstctl.com/trstctl/internal/usage"
)

// leafTTL is the validity of a certificate issued by the assembled CA. It is
// comfortably within the issuing CA's own validity so the leaf never outlives it.
const leafTTL = orchestrator.DefaultIdentityIssuanceTTL

// caNamespace is the fixed UUIDv5 namespace under which the served binary's
// stable CA handles are turned into the ca_id used by the revocation tables. It
// never changes, so a CA's ca_id is the same across restarts and the
// issued/revoked records for it line up over time.
var caNamespace = uuid.MustParse("8f6a0c1e-4d2b-5a3c-9e7f-1b2c3d4e5f60")
var evidenceNamespace = uuid.MustParse("d3f1677d-2e53-5d77-9c7f-8895a74f5c31")

const (
	connectorDeploySealedFormat  = "trstctl.connector.deploy.sealed"
	connectorDeploySealedVersion = 1
)

// IssuingCAID is the deterministic ca_id of the served binary's single issuing
// CA (keyed off the stable issuing-CA signer handle). It is the CA identifier
// recorded in ca_issued_certs / ca_crls for every leaf the served path mints,
// so the OCSP responder and CRL generator (and the served revocation handler)
// resolve the same CA. It is stable across restarts and shared by all tenants
// (the issuing CA is shared infrastructure; rows stay tenant-isolated by
// tenant_id under RLS).
func IssuingCAID() string {
	return uuid.NewSHA1(caNamespace, []byte(issuingCAHandle)).String()
}

// issueFunc mints a leaf certificate from a CSR under the caller-supplied served
// leaf profile (Server.IssueLeafWithProfile satisfies it).
type issueFunc func(ctx context.Context, csrDER []byte, ttl time.Duration, leafProfile crypto.LeafProfile) ([]byte, error)

type endpointIssueFunc func(context.Context, []byte, time.Duration, crypto.LeafProfile) (crypto.IssuedLeaf, error)

type authorityIssueFunc func(
	ctx context.Context,
	tenantID, authorityID string,
	csrDER []byte,
	ttl time.Duration,
	leafProfile crypto.LeafProfile,
	keyOrigin custody.KeyOrigin,
) (issued crypto.IssuedLeaf, chainPEM []byte, effectiveAuthorityID string, err error)

// connectorPluginDeployer is the narrow signed-plugin surface needed by the
// outbox dispatcher. Keeping the seam small also lets replay-safety tests prove
// that an untrusted plugin is never assumed idempotent merely because it loaded.
type connectorPluginDeployer interface {
	Has(name string) bool
	Deploy(ctx context.Context, tenantID string, payload connector.DeployPayload) (handled bool, err error)
}

// connectorPluginDeployerFromManager avoids Go's typed-nil interface trap. ELI5:
// putting a nil *PluginManager into an interface gives the interface a type label,
// so `plugins != nil` even though calling a method dereferences nil. Production
// assembly uses this conversion so an unconfigured plugin surface stays a truly
// nil interface and connector delivery fails closed instead of panicking.
func connectorPluginDeployerFromManager(pm *PluginManager) connectorPluginDeployer {
	if pm == nil {
		return nil
	}
	return pm
}

// issuanceDispatcher is the real outbox handler (AN-6). For a requested→issued
// lifecycle transition it mints a leaf certificate from the assembled CA (whose
// key lives in the out-of-process signer, AN-4) and records it in the inventory
// as an event (AN-2); for an *→revoked transition it revokes that leaf so the
// certificate stops validating. The same projected events also rebuild the
// ca_issued_certs responder table, so inventory and OCSP/CRL state share one
// source of truth. It is idempotent on
// the outbox message's key (AN-5), so a redelivery never mints a second
// certificate nor double-revokes.
// Requester and host-generated CSRs share runtime proof verification and
// profile enforcement. Key custody does not change authority or name admission;
// legacy control-plane generation remains the existing classical path.
type issuanceDispatcher struct {
	driftRoots []string
	// pamSignIns reads a provider's managed accounts' sign-ins and explains
	// each (A274); nil when privileged access is not served.
	pamSignIns              func(ctx context.Context, tenantID, providerID, sourceID, runID string, since, now time.Time, record bool) (pamSignInCollection, error)
	cloudReplacementPrepare func(context.Context, string, string) (api.CloudReplacementPreparation, error)
	// attackPathEndpoints names the exposure posture's endpoints a full or
	// scheduled cloud_network_path run re-validates (A167-L4); nil when the
	// API is not assembled.
	attackPathEndpoints func(context.Context, string) ([]orchestrator.AttackPathEndpoint, int, error)
	applicationTickets  *applicationTickets
	cmdbExports         *certificateCIExporter
	// observerEvents posts rotation and rollback events to external observers
	// (A180).
	observerEvents *observerEventDelivery
	reportExpiry   *reportExpiryDelivery // removes reports under the report retention (A206)
	// cloudStorePropagationWindow bounds a cloud-store member's wait for its
	// load balancer to serve the store's certificate (A166-L3).
	cloudStorePropagationWindow time.Duration
	// decoyValues are a tenant's live decoy secrets, for a secret scan to
	// recognize a planted decoy (Q6-L4).
	decoyValues func(ctx context.Context, tenantID string) ([]secretscan.KnownValue, error)
	// movedSecretValues are moved leaks' values, for a repository scan to
	// re-check their history residue (P6-L5).
	movedSecretValues       func(ctx context.Context, tenantID string, moves []store.DiscoveryFindingSecretMove) ([]secretscan.KnownValue, error)
	archiveHolds            *archiveLegalHoldDelivery
	parseSubjectCSR         LicensedCSRParser
	inspectHybridSubjectCSR LicensedCSRInspector
	// relayPresence overrides the store for the E1 control-plane refusal; nil in
	// production, where the store answers.
	relayPresence  relayPresence
	issue          endpointIssueFunc
	authorityIssue authorityIssueFunc
	orch           *orchestrator.Orchestrator
	idem           *orchestrator.Idempotency
	outbox         *orchestrator.Outbox
	store          *store.Store
	// caKeyRetirementState mirrors Server.caKeyRetirementState for the CA
	// publisher: a superseded predecessor under a destroyed CA is skipped.
	caKeyRetirementState func(ctx context.Context, tenantID, keyID string) (string, bool, error)
	// revocationProbeNow queues an operator's on-demand revocation probe
	// (Server.queueRevocationProbeNow); nil when revocation health is not served.
	revocationProbeNow func(ctx context.Context, tenantID, bucket string) (int, error)
	audit              *audit.Service
	admission          editionseam.AdmissionHook

	// log is the event log used to emit the profile-gated issuance decision
	// (issuance.profile_evaluated) on the served mint (PKIGOV-002); nil disables the
	// audit emit but the deny still rejects.
	log *events.Log
	// chainPEM is the issuing CA chain returned alongside a certificate issued
	// against an agent-generated CSR (epic B2). Empty is legitimate — the agent
	// then serves the leaf alone, exactly as the sealed-deploy path did.
	chainPEM []byte
	// defaultProfile is the certificate-profile name enforced on the served mint
	// when it resolves for the tenant (PKIGOV-002). Empty means no served-side
	// profile binding, preserving the prior behavior.
	defaultProfile string
	// leafProfile is the operator-configured served issuer profile (revocation
	// pointers, policy OIDs, and any static constraints). Tenant certificate-profile
	// constraints are merged into a per-issuance copy before signing.
	leafProfile crypto.LeafProfile
	// ensureCRL makes sure the tenant has a public CRL after trusted issue/renew
	// paths record issued serial state; publishCRL forces a fresh CRL after trusted
	// revocation state changes. Neither is used by public GET /crl/{tenant}; reads
	// must never create tenant state.
	ensureCRL           func(context.Context, string) error
	publishCRL          func(context.Context, string) error
	publishAuthorityCRL func(context.Context, string, string) error
	// logger may be nil in an embedder or a test.
	logger *slog.Logger
	// plugins is the served WASM-plugin surface (ARCH-007). When non-nil, a
	// connector.deploy whose connector names a loaded, provenance-verified plugin
	// (SUPPLY-004) is pushed through the capability sandbox. Missing or declining
	// plugins fail the row closed so configured work cannot be acknowledged without
	// touching its receiver. Tenant-scoped (AN-1) and event-sourced (AN-2); the
	// plugin holds no store/signer handle.
	plugins connectorPluginDeployer
	// connectorRegistry is the trusted native deployment connector registry
	// (CLM-05/F7/F27). When a connector.deploy payload names a registered native
	// connector and carries the credential bytes, the served outbox worker performs
	// the real deploy through the connector SDK sandbox and records a durable receipt.
	connectorRegistry *connector.Registry
	// connectorRightSize applies connector.right_size entitlement mutations and
	// verifies the effective scopes before the outbox row is acknowledged.
	connectorRightSize RightSizeMutator
	// rightSizeBindings, keyed by rightSizeBindingKey, say which executor each
	// binding names (A64).
	rightSizeBindings map[string]config.ConnectorRightSizeBinding
	// The right-size seams are test-only crash boundaries. Production leaves them
	// nil; adversarial tests fail after receiver I/O or after the terminal append
	// to prove retry/reconciliation converges without inventing a second identity.
	afterRightSizeSideEffects    func(context.Context) error
	afterRightSizeTerminalAppend func(context.Context) error
	// connectorPayloadKey seals connector.deploy payloads before they are persisted
	// in outbox.payload and opens them only inside this dispatcher.
	connectorPayloadKey sealKeyWrapper
	// tenantCrypto holds one shared tenant-domain fence across a complete worker
	// delivery. The tenantseal.seal command itself bypasses this shared gate because
	// it must acquire the matching exclusive fence.
	tenantCrypto tenantseal.Access
	// externalCAs owns external-ca.issue rows. Provider-backed issuance is routed
	// through this registry so upstream CA side effects happen from the outbox
	// worker, not the request handler.
	externalCAs *externalCARegistry
	// notifications fans notification.* outbox rows to operator-configured channels
	// (NOTIF-01/F29). Nil preserves the prior no-channel behavior.
	notifications *notify.Dispatcher
	// slackApprovals posts an approval request to the tenant's Slack approval
	// channel (N8); nil when the Slack app is not configured.
	slackApprovals func(context.Context, string, notify.Alert) (bool, error)
	// transparency handles transparency.* outbox rows such as Rekor publication for
	// served code signing (CLM-06/F50). Nil fails those rows closed.
	transparency orchestrator.Handler
	// codeSign owns codesign.command and codesign.cleanup. Both are internal,
	// first-party worker commands and must never fall through as acknowledged
	// unknown destinations.
	codeSign *servedCodeSigningService
	// secretRepoScanner runs repository secret scans from the discovery.run outbox
	// worker. It is the same pinned/redacting scanner used by POST /secrets/scans.
	secretRepoScanner secretScanner
	// repoCredentials opens a private repository's clone credential_ref
	// (file: or a tenant secret://) for one clone (OD-1), as locked bytes the
	// caller destroys. Nil refuses a source that names one.
	repoCredentials func(ctx context.Context, tenantID, ref string) (*secret.Buffer, error)
	// repoHookClones contains operator-owned native hook credentials and their
	// allowed HTTPS origins. Tenant discovery sources contain only the hook ID.
	repoHookClones             map[string]config.SecretScanWebhook
	repoPrivateEgressCeiling   []string
	tenantPrivateEgressCeiling []string
	allowTestCTLogLoopbackHTTP bool
	// validity checks a found secret where the scan found it (P14).
	validity *validity.Checker
	// dns01 publishes and cleans ACME DNS-01 challenge records through tenant
	// provider configs. Nil makes acme.dns01.* destinations fail closed.
	dns01 *servedACMEDNS01Automation
	// acmeEmail sends RFC 8823 challenge mail (P15).
	acmeEmail *servedACMEEmailMailer
	// licensed handles first-party destinations owned by EE packages. It returns
	// handled=false for destinations it does not own, so core still fails closed for
	// unknown first-party work.
	licensed LicensedOutboxHandler
	// secretIntegrations owns dynsecret.* and secret.sync.* first-party rows. It
	// returns errors for unconfigured targets so those rows are never silently
	// acknowledged by the generic fallback.
	secretIntegrations *secretIntegrationOutboxDispatcher
	// tenantKeyDomains owns the internal tenantseal.seal command. It proves the
	// accepted HTTP result is durable before the lifecycle makes tenant crypto
	// unavailable, and runs only on the bounded outbox worker.
	tenantKeyDomains *tenantKeyDomainSealOutboxDispatcher
	// scimWriteback delivers scim.writeback rows (A73) through the licensed
	// worker; nil refuses them as not configured.
	scimWriteback api.SCIMWritebackHandler
	ldapWriteback api.LDAPWritebackHandler
	// egress is the product-wide air-gap guard; with it enforcing, cloud
	// access-key discovery (M3) reaches only the hosts the operator allowed.
	egress *egress.Guard
	// outboundCredentials are the operator's env credential bindings (CR-008).
	// A worker resolves a tenant-authored env reference only through them, for
	// the tenant and integration it runs for, pinned to the bound origins.
	outboundCredentials *outboundcred.Bindings
	// serviceNowBindings are the operator's ServiceNow bindings; the ticket and
	// incident-close workers re-match each queued row against them before they
	// resolve its token (CR-008).
	serviceNowBindings []api.ServiceNowBinding
	// ticketChannels resolves the tenant's ticket channels, to close their tickets.
	ticketChannels notify.ChannelResolver
	// alertObservers see each alert before its channels (MSP-3).
	alertObservers []AlertObserver

	// nil in production; tests use it to inject a crash-equivalent error after
	// signer/event side effects but before the idempotency result is completed.
	afterIssueSideEffects func(context.Context) error
	// nil in production; tests use it to inject the connector crash window after
	// the receiver and durable delivery receipt commit but before the idempotency
	// result is completed.
	afterDeploySideEffects func(context.Context) error
	// rotateNow is the credential-rotate deadline clock; nil reads time.Now.
	rotateNow func() time.Time
	// accessKeyNow is the clock a cloud access key's age and staleness are
	// measured at (M3); nil reads time.Now. Request signing keeps real time.
	accessKeyNow func() time.Time
	// cloudEntitlementNow controls metadata age fixtures only; authentication uses real time.
	cloudEntitlementNow func() time.Time
}

// Deliver implements orchestrator.Handler. It mints on a ca.issue trigger,
// renews on a ca.renew trigger, revokes on a revocation.publish trigger, and
// pushes a connector.deploy through a served WASM connector plugin when one owns
// the named connector (ARCH-007). Unknown CA/revocation first-party destinations
// fail closed so the outbox never marks a lifecycle side effect delivered without
// doing real work.
func (d *issuanceDispatcher) Deliver(ctx context.Context, m orchestrator.Message) error {
	if m.Destination == "connector.deploy" {
		switch m.RequiredAgentRole {
		case "host":
			// The role stamp is outside the sealed payload. Return modern host
			// rows before tenant-key access, JSON decode, connector lookup, or
			// target I/O so the dispatcher cannot race the host agent.
			return orchestrator.DeferDelivery(errors.New(
				"server: host connector deploy executes on the enrolled host agent, not the control plane"))
		case "", "network", "control_plane":
			// Empty is a legacy row classified from its payload below. Network
			// retains its E1 migration gate; a cloud store's network row runs
			// here only while the tenant has no relay enrolled (A59).
		default:
			// Unknown routing metadata is not authority to guess an executor.
			return orchestrator.DeferDelivery(errors.New(
				"server: connector deploy has an unknown executor role"))
		}
	}
	if d.tenantCrypto == nil || m.Destination == store.TenantKeyDomainSealDestination {
		return d.deliver(ctx, m)
	}
	if d.outbox != nil && d.outbox.Waits(m.Destination) && m.VaultRecoverySHA256 == "" {
		// An order may wait for hours for DNS, so the tenant's key domain is
		// not held around it: each use takes it, and a seal need not wait.
		if err := tenantCryptoAvailable(ctx, d.tenantCrypto, d.connectorPayloadKey, m.TenantID); err != nil {
			return err
		}
		return d.deliver(ctx, m)
	}
	err := withTenantCipher(ctx, d.tenantCrypto, d.connectorPayloadKey, m.TenantID, func(scoped context.Context, _ tenantseal.Cipher) error {
		return d.deliver(scoped, m)
	})
	if _, unavailable := tenantseal.StatusOf(err); unavailable {
		// Access failed before any receiver handler ran, so a seal or custody outage
		// pauses the row without spending its finite external-delivery retry budget.
		return orchestrator.DeferDelivery(err)
	}
	return err
}

// deliver sends each outbox row to the handler for its destination. Every
// destination with its own handler has its own case, so a destination nobody
// listed reaches the unsupported error below instead of another destination's
// external action.
func (d *issuanceDispatcher) deliver(ctx context.Context, m orchestrator.Message) error {
	switch m.Destination {
	case "ca.issue":
		return d.handleIssue(ctx, m)
	case "ca.renew":
		return d.handleRenew(ctx, m)
	case "revocation.publish":
		return d.publishRevocation(ctx, m) // an identity's revocation publish
	case store.CertificateCRLPublicationDestination:
		return d.handleCertificateCRLPublication(ctx, m) // a certificate's CRL publication
	case orchestrator.DestinationRevocationProbeRequest:
		return d.handleRevocationProbeRequest(ctx, m) // an operator's on-demand endpoint probe request
	case "connector.deploy":
		return d.handleDeploy(ctx, m)
	case orchestrator.DestinationFleetReissuanceBatch:
		return d.handleFleetReissuanceBatch(ctx, m)
	case orchestrator.DestinationRotateVerification:
		return d.handleRotateVerification(ctx, m)
	case orchestrator.DestinationIncidentMigrationRevoke:
		return d.handleIncidentMigrationRevoke(ctx, m)
	case orchestrator.DestinationMigrationApplianceIssue:
		return d.handleMigrationApplianceIssue(ctx, m) // an appliance or cloud-store successor's issuance (A33, A166)
	case orchestrator.DestinationAttackPathValidate:
		return d.handleAttackPathValidate(ctx, m) // A167
	case orchestrator.DestinationOAuthProviderAction:
		return d.handleOAuthProviderAction(ctx, m) // A170, A171
	case orchestrator.DestinationCloudKeyAction:
		return d.handleCloudKeyAction(ctx, m) // M3-L4
	case orchestrator.DestinationScanAnnotation:
		return d.handleScanAnnotation(ctx, m) // a finding's annotation at its provider (A174)
	case orchestrator.DestinationSCIMWriteback:
		if d.scimWriteback == nil {
			return orchestrator.DefiniteNoEffect(errors.New("server: SCIM directory writeback is not configured"))
		}
		return d.scimWriteback.Deliver(ctx, m) // A73
	case orchestrator.DestinationLDAPWriteback:
		if d.ldapWriteback == nil {
			return orchestrator.DefiniteNoEffect(errors.New("server: LDAP directory writeback is not configured"))
		}
		return d.ldapWriteback.Deliver(ctx, m) // A83
	case orchestrator.DestinationConnectorRollback:
		// Agent-executed rows are deferred so they stay claimable; a
		// control_plane row (a cloud store's re-bind, A58) runs here. See
		// routeConnectorRollback for why deferral, not failure, is the only
		// safe answer for the rows this process does not own.
		return d.routeConnectorRollback(ctx, m)
	case "connector.test":
		return d.routeConnectorTest(ctx, m)
	case orchestrator.DestinationConnectorRightSize:
		return d.handleConnectorRightSize(ctx, m)
	case orchestrator.DestinationAgentAuditRetry:
		return d.handleAgentAuditRetry(ctx, m)
	case change.Destination:
		return d.handleCloudMachineChange(ctx, m)
	case "discovery.run":
		relayOwned, err := d.discoveryRunRelayOwned(ctx, m)
		if err != nil {
			return err
		}
		if relayOwned {
			return orchestrator.DeferDelivery(errors.New(
				"server: network and SSH discovery execute on a network relay, not the control plane"))
		}
		return d.handleDiscoveryRun(ctx, m)
	case destinationACMEDNS01Present, destinationACMEDNS01Cleanup:
		if d.dns01 == nil {
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: acme dns-01 outbox destination is not configured"))
		}
		return d.dns01.Deliver(ctx, m)
	case destinationACMEEmailChallenge:
		return d.deliverACMEEmailChallenge(ctx, m) // P15: RFC 8823 challenge mail
	case ca.DestinationExternalCAIssue:
		if d.externalCAs == nil {
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: external CA outbox destination is not configured"))
		}
		return d.externalCAs.DeliverExternalCAIssue(ctx, m)
	case orchestrator.DestinationExternalCARevokeRefused:
		if d.externalCAs == nil {
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: external CA outbox destination is not configured"))
		}
		return d.externalCAs.DeliverExternalCARevokeRefused(ctx, m)
	case orchestrator.DestinationExternalCAResumeHeld:
		if d.externalCAs == nil {
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: external CA outbox destination is not configured"))
		}
		return d.externalCAs.DeliverExternalCAResumeHeld(ctx, m)
	case store.ACMEUpstreamARIFetchDestination:
		return d.deliverExternalCAARI(ctx, m)
	case cmdbexport.Destination:
		return d.handleCMDBCertificateExport(ctx, m)
	case orchestrator.DestinationApplicationTicket:
		return d.applicationTickets.Deliver(ctx, m)
	case orchestrator.DestinationITSMServiceNow:
		return d.handleServiceNowTicket(ctx, m)
	case orchestrator.DestinationITSMServiceNowClose, orchestrator.DestinationITSMJiraClose, orchestrator.DestinationITSMTicketRead:
		return d.handleServiceNowClose(ctx, m)
	case orchestrator.DestinationResponseSplunk:
		return d.handleSplunkResponseIntegration(ctx, m)
	case orchestrator.DestinationResponseJira:
		return d.handleJiraResponseIntegration(ctx, m)
	case orchestrator.DestinationAuditFeedSplunk, orchestrator.DestinationAuditFeedSentinel, orchestrator.DestinationAuditFeedSyslog, orchestrator.DestinationAuditFeedElastic:
		return d.handleAuditFeedBatch(ctx, m)
	case store.ObserverEventDestination:
		return d.deliverObserverEvent(ctx, m)
	case store.ComplianceReportArtifactExpiryDestination:
		return d.reportExpiry.Deliver(ctx, m) // a report removal under the report retention (A206)
	case store.ArchiveLegalHoldDestination:
		return d.archiveHolds.Deliver(ctx, m) // an archive object's legal hold (A208)
	case ctSubmissionDestination:
		return d.handleCTSubmission(ctx, m)
	case store.KeyVaultDisableDestination:
		// N2: disable one certificate version in Key Vault (not a revocation).
		return d.handleKeyVaultDisable(ctx, m)
	default:
		if d.tenantKeyDomains != nil {
			handled, err := d.tenantKeyDomains.Deliver(ctx, m)
			if handled || err != nil {
				return err
			}
		}
		if d.codeSign != nil {
			handled, err := d.codeSign.Deliver(ctx, m)
			if handled || err != nil {
				return err
			}
		}
		if d.secretIntegrations != nil {
			handled, err := d.secretIntegrations.Deliver(ctx, m)
			if handled || err != nil {
				return err
			}
		}
		if d.licensed != nil {
			handled, err := d.licensed.DeliverLicensed(ctx, m)
			if handled || err != nil {
				return err
			}
		}
		if orchestrator.IsProviderDelivery(m.Destination) {
			// No handler is attached: this program was built without the Provider
			// services or has no Provider license. The accepted work waits.
			noteProviderWait(m)
			return orchestrator.WaitForProviderLicense()
		}
		if strings.HasPrefix(m.Destination, "notification.") {
			if d.store != nil {
				closed, err := d.store.NotificationSiteClosed(ctx, m.TenantID, m.Destination, m.Payload)
				if err != nil {
					return orchestrator.DefiniteNoEffect(err)
				}
				if closed {
					return orchestrator.DefiniteNoEffect(siteClosedNotice{})
				}
			}
			if m.Destination == notify.DestinationExpiry && strings.HasPrefix(m.IdempotencyKey, notify.ExpiryTeamReopeningPrefix) {
				if err := notify.CheckTeamReopening(ctx, d.store, m.TenantID, m.IdempotencyKey, m.Payload); err != nil {
					return orchestrator.DefiniteNoEffect(err)
				}
			}
			if m.Destination == notify.DestinationApproval {
				if err := notify.CheckApprovalRequest(ctx, d.store, nil, m.TenantID, m.IdempotencyKey, m.Payload); err != nil {
					return orchestrator.DefiniteNoEffect(err)
				}
			}
			// Only the team route fans out to general observers.
			if m.Destination != notify.DestinationExpiryOwner {
				if err := d.observeAlert(ctx, m); err != nil {
					return err
				}
			}
			slackPosted := false
			if m.Destination == notify.DestinationApproval && d.slackApprovals != nil {
				var alert notify.Alert
				if json.Unmarshal(m.Payload, &alert) == nil {
					if d.notifications != nil {
						alert = d.notifications.Worded(ctx, "slack", alert)
					}
					posted, err := d.slackApprovals(ctx, m.TenantID, alert)
					if err != nil {
						return err
					}
					slackPosted = posted
				}
			}
			if d.notifications == nil {
				if slackPosted {
					return nil
				}
				return orchestrator.DefiniteNoEffect(fmt.Errorf("server: notification outbox destination is not configured"))
			}
			err := d.notifications.DispatchMessage(ctx, notify.DeliveryMessage{
				TenantID: m.TenantID, Destination: m.Destination,
				IdempotencyKey: m.IdempotencyKey, Payload: m.Payload,
				OutboxID: m.ID, Attempts: m.Attempts,
			})
			var classed interface{ SafeDeliveryClass() string }
			if slackPosted && notify.NoAdditionalReceivers(err) {
				// Standalone Slack approval, with no additional channel required.
				return nil
			}
			if !slackPosted && notify.AllDestinationsBlockedBeforeSend(err) {
				// Local policy says nothing about the receiver's health.
				return orchestrator.DefiniteNoEffect(err)
			}
			if !slackPosted && errors.As(err, &classed) && (classed.SafeDeliveryClass() == "notification_expiry_contact_changed" ||
				classed.SafeDeliveryClass() == store.ExpiryReopeningInactive ||
				classed.SafeDeliveryClass() == "notification_test_destination_changed") {
				// No receiver was contacted. Never rebind a queued notice or channel test.
				return orchestrator.DefiniteNoEffect(err)
			}
			if !slackPosted && errors.As(err, &classed) && classed.SafeDeliveryClass() == "notification_receiver_not_configured" {
				// Nothing was sent and no receiver was contacted, so this says nothing
				// about any receiver's health: it must not count toward opening the
				// tenant's notification circuit. The notice waits without using up
				// attempts, goes out when a channel is added, and ends after
				// orchestrator.NoReceiverLifetime.
				return orchestrator.WaitForReceiver(orchestrator.DefiniteNoEffect(err))
			}
			if notify.IsSettled(err) {
				// Every failing channel either never sent, or its receiver
				// replied (even with an error status): nothing is still
				// running there, so the attempt settles. The row still
				// retries and fails by its normal policy. A timeout or reset
				// after the request was written is not settled.
				return orchestrator.ReceiverReplied(err)
			}
			return err
		}
		if strings.HasPrefix(m.Destination, "transparency.") {
			if d.transparency == nil {
				return orchestrator.DefiniteNoEffect(fmt.Errorf("server: transparency outbox destination is not configured"))
			}
			receipter, ok := d.transparency.(codeSigningTransparencyReceipter)
			if !ok || d.codeSign == nil {
				return d.transparency.Deliver(ctx, m)
			}
			// P9-L2: the verified receipt is recorded, so the signature's
			// bundle can be served; recording it again on a redelivery is
			// the same event.
			receipt, err := receipter.DeliverWithReceipt(ctx, m)
			if err != nil {
				return err
			}
			return d.codeSign.recordTransparency(ctx, m.TenantID, m.IdempotencyKey, receipt)
		}
		if strings.HasPrefix(m.Destination, "managedkey.") {
			return orchestrator.DefiniteNoEffect(fmt.Errorf("server: managed-key outbox destination is not configured"))
		}
		// An AGENT-CLAIMABLE kind with no control-plane handler is not unknown —
		// it is work waiting for an agent, and it must wait rather than die.
		//
		// This is the general form of a bug that had already been fixed twice by
		// hand and was still live four times over. connector.rollback and
		// connector.test got explicit deferral cases above, with a comment
		// explaining that without them the default branch burns the row's
		// attempt budget and lands it in status='failed' — where ClaimAgentJobs,
		// which requires 'pending', can never see it. Nobody added the same case
		// for endpoint.verify, endpoint.renew, revocation.probe, adcs.inventory
		// or trust.distribute, so each of those enqueued a row that dead-lettered
		// before any agent could claim it, while the API had already told the
		// operator the work was queued.
		//
		// Deriving the answer from agentJobKindAllowlist instead of adding a
		// fifth case means a kind added to that allowlist can never again be
		// missing from here. The allowlist is the one place that decides what an
		// agent may execute; this reads it rather than restating it.
		if agentJobKindAllowlist[m.Destination] {
			return orchestrator.DeferDelivery(fmt.Errorf(
				"server: %s is agent-claimable work with no control-plane executor; it waits for "+
					"an agent to claim it", m.Destination))
		}
		// This dispatcher is the sole handler passed to every scoped and unscoped
		// outbox sweep. There is no second worker to own an unknown destination, so
		// accepting it here would be a global silent ACK.
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: unsupported first-party outbox destination %q", m.Destination))
	}
}

// DeliverTerminalFailure records domain terminal states before the generic
// outbox dead-letters a row. Subsystems that do not own a projected pending state
// need no callback; secret integrations and licensed managed keys do.
func (d *issuanceDispatcher) DeliverTerminalFailure(ctx context.Context, m orchestrator.Message, cause error) error {
	if m.Destination == orchestrator.DestinationAuditFeedSplunk ||
		m.Destination == orchestrator.DestinationAuditFeedSentinel ||
		m.Destination == orchestrator.DestinationAuditFeedSyslog ||
		m.Destination == orchestrator.DestinationAuditFeedElastic {
		return d.failAuditFeedBatchTerminal(ctx, m, cause)
	}
	if m.Destination == orchestrator.DestinationConnectorRightSize {
		return d.failConnectorRightSizeTerminal(ctx, m)
	}
	switch m.Destination {
	case orchestrator.DestinationExternalCARevokeRefused:
		if d.externalCAs == nil {
			return nil
		}
		return d.externalCAs.noteRevocationGivenUp(ctx, m, cause)
	case orchestrator.DestinationITSMServiceNow:
		var p orchestrator.ServiceNowTicketRequest
		if json.Unmarshal(m.Payload, &p) != nil {
			return nil
		}
		return d.failTicketTerminal(ctx, m, p.ID, itsm.ServiceNow, cause)
	case orchestrator.DestinationResponseJira:
		var p orchestrator.ResponseIntegrationPayload
		if json.Unmarshal(m.Payload, &p) != nil {
			return nil
		}
		return d.failTicketTerminal(ctx, m, p.TicketID, itsm.Jira, cause)
	case orchestrator.DestinationITSMServiceNowClose, orchestrator.DestinationITSMJiraClose:
		var p orchestrator.ServiceNowCloseRequest
		if json.Unmarshal(m.Payload, &p) != nil {
			return nil
		}
		system := itsm.ServiceNow
		if m.Destination == orchestrator.DestinationITSMJiraClose {
			system = itsm.Jira
		}
		return d.failTicketTerminal(ctx, m, p.TicketID, system, cause)
	}
	// A cloud-store member's spent row is its failed receipt (A166-L4).
	if handled, err := d.failCloudStoreMigrationTerminal(ctx, m); handled || err != nil {
		return err
	}
	if d.tenantKeyDomains != nil {
		handled, err := d.tenantKeyDomains.DeliverTerminalFailure(ctx, m, cause)
		if handled || err != nil {
			return err
		}
	}
	if d.codeSign != nil {
		handled, err := d.codeSign.DeliverTerminalFailure(ctx, m, cause)
		if handled || err != nil {
			return err
		}
	}
	if d.secretIntegrations != nil {
		handled, err := d.secretIntegrations.DeliverTerminalFailure(ctx, m, cause)
		if handled || err != nil {
			return err
		}
	}
	if terminal, ok := d.licensed.(LicensedOutboxTerminalFailureHandler); ok {
		handled, err := terminal.DeliverLicensedTerminalFailure(ctx, m, cause)
		if handled || err != nil {
			return err
		}
	}
	return nil
}

// transitionTrigger is the part of a lifecycle transition payload the issuance
// and revocation handlers need (the same JSON the orchestrator enqueues on the
// outbox entry).
type transitionTrigger struct {
	SelectedRenewal        *store.ReviewedCertificateRenewal `json:"-"`
	IdentityID             string                            `json:"identity_id"`
	To                     string                            `json:"to"`
	Reason                 string                            `json:"reason"`
	IdempotencyKey         string                            `json:"idempotency_key,omitempty"`
	Origin                 string                            `json:"origin,omitempty"`
	PredecessorFingerprint string                            `json:"predecessor_fingerprint,omitempty"`
	// SubjectCSRPEM is the caller's own PKCS#10 request (epic B1). When it is
	// present the dispatcher signs it and generates no subject key, so the
	// private key stays wherever the caller made it. The JSON tag matches
	// orchestrator's transitionPayload, which is where the field is written.
	SubjectCSRPEM string                                  `json:"subject_csr_pem,omitempty"`
	Approval      *store.OperationApprovalUse             `json:"approval,omitempty"`
	Issuance      *store.OperationApprovalIssuanceBinding `json:"issuance,omitempty"`
}

type sealedConnectorDeployPayload struct {
	Format      string `json:"format"`
	Version     int    `json:"version"`
	IdentityID  string `json:"identity_id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Sealed      []byte `json:"sealed"`
	// Routing fields carried OUTSIDE the seal (epic A3) so a relay can be told
	// what it is being asked to do without holding ciphertext it cannot open.
	// None of these is a secret: the connector kind and target name appear in
	// the tenant's own deployment-target configuration, and target_config holds
	// secret:// REFERENCES, never values — it is stored unsealed in
	// deployment_targets.config for exactly that reason.
	//
	// They are not bound into the AAD, because changing the AAD would make every
	// already-sealed in-flight row fail to open. Instead the resolver verifies
	// them against the sealed copy at redemption and refuses on mismatch, so
	// tampering with the public routing is caught before any credential moves.
	// Rows sealed before this field existed carry it empty and skip the check.
	Connector    string          `json:"connector,omitempty"`
	Target       string          `json:"target,omitempty"`
	TargetID     string          `json:"target_id,omitempty"`
	Revision     string          `json:"target_revision,omitempty"`
	TargetConfig json.RawMessage `json:"target_config,omitempty"`
	// MigrationRunID, MigrationWaveID and RequiredAgentID correlate an
	// appliance member's successor deploy with its CA migration (A33). Public
	// like the routing above: the run id is already in the tenant's run view.
	MigrationRunID  string `json:"migration_run_id,omitempty"`
	MigrationWaveID string `json:"migration_wave_id,omitempty"`
	RequiredAgentID string `json:"required_agent_id,omitempty"`
}

type issuedLeafMaterial struct {
	Certificate store.Certificate
	CertPEM     []byte
	ChainPEM    []byte
	KeyPEM      []byte
	keyBuffer   *secret.Buffer
}

// Keep the public chain selected at signing. A later CA rotation cannot
// reconstruct which intermediates were returned to this exact requester.
func (m *issuedLeafMaterial) publicRecord() store.Certificate {
	cert := m.Certificate
	cert.CertificatePEM = append(append([]byte(nil), m.CertPEM...), m.ChainPEM...)
	return cert
}

func (m *issuedLeafMaterial) destroyKey() {
	if m.keyBuffer != nil {
		m.keyBuffer.Destroy()
		m.keyBuffer = nil
	} else {
		secret.Wipe(m.KeyPEM)
	}
	m.KeyPEM = nil
}

// Only the recording call runs as the worker. The preceding lifecycle
// transition retains its own initiating actor, including on redelivery.
func issuanceRecordingContext(ctx context.Context) context.Context {
	return events.ContextWithActor(ctx, events.Actor{Subject: "trstctl:issuance-worker", Roles: []string{"worker"}})
}

func (d *issuanceDispatcher) handleIssue(ctx context.Context, m orchestrator.Message) error {
	ctx = d.withLeafCommand(ctx, m.TenantID, m.IdempotencyKey, "issue:"+m.IdempotencyKey)
	var p transitionTrigger
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		return fmt.Errorf("server: decode ca.issue payload: %w", err)
	}
	// Only a requested→issued transition triggers minting. Other ca.issue entries
	// (e.g. the IssuanceService's post-issuance observability record) are
	// acknowledged.
	if p.IdentityID == "" || p.To != string(orchestrator.StateIssued) {
		return nil
	}
	if !d.store.IdentityIssuanceFenceHeld(ctx, m.TenantID, p.IdentityID) {
		return d.store.WithIdentityIssuanceFence(ctx, m.TenantID, p.IdentityID, func(fenced context.Context) error {
			return d.handleIssue(fenced, m)
		})
	}
	// The fence keeps the identity's authority as it is while the checks below read it.
	ctx = d.store.WithUpcomingReads(ctx, m.TenantID,
		store.IdentityTerminalStateRead(m.TenantID, p.IdentityID).Times(2), store.IdentityRead(m.TenantID, p.IdentityID).Times(2),
		store.LiveSwitchingIssuanceSubjectRead(m.TenantID, p.IdentityID), store.ControlPlaneKeygenRead(m.TenantID),
		store.IdentityTransitionsRead(m.TenantID, p.IdentityID))
	if err := d.identityStillPermitsIssuance(ctx, m.TenantID, p.IdentityID); err != nil {
		// A terminal identity cannot authorize another signature or deployment.
		// It can still have a completed signature whose request receipt was lost
		// when this worker stopped. Reconcile only that exact retained result.
		if strings.HasPrefix(m.IdempotencyKey, "transition:issuance-request-issue:") {
			identity, readErr := d.store.GetIdentity(ctx, m.TenantID, p.IdentityID)
			if readErr == nil && (identity.Status == string(orchestrator.StateRevoked) || identity.Status == string(orchestrator.StateRetired) || identity.Status == string(orchestrator.StateHandedOver)) {
				requestKey := strings.TrimPrefix(m.IdempotencyKey, "transition:")
				result, resultErr := d.store.GetIdentityIssuanceResult(ctx, m.TenantID, p.IdentityID, requestKey)
				if resultErr == nil && result.Certificate != nil {
					return d.orch.CompleteIssuanceRequestForIdentity(ctx, m.TenantID, p.IdentityID, requestKey)
				}
			}
		}
		return err
	}
	idemKey := "issue:" + m.IdempotencyKey
	// Idempotent on the outbox key: a redelivery returns the recorded result
	// without minting again (AN-5 ↔ AN-6).
	claimCtx := orchestrator.WithExclusiveClaim(store.LeaveFlushToDelivery(ctx), idemKey) // the identity's fence is held
	result, err := d.idem.Do(claimCtx, m.TenantID, idemKey, func(ctx context.Context) ([]byte, error) {
		if shouldRecoverIssuedCertificate(m.Attempts) {
			recovered, err := recoverCertificatesByIssuanceKey(ctx, d.store, d.log, m.TenantID, idemKey)
			if err != nil {
				return nil, err
			}
			if len(recovered) > 0 {
				if len(recovered) != 1 {
					return nil, errors.New("server: first issuance has multiple recorded certificates; reconcile before deployment")
				}
				if err := d.completeRecordedFirstLeaf(ctx, m, p, recovered[0]); err != nil {
					return nil, err
				}
				return []byte(recovered[0].Fingerprint), nil
			}
		}
		ident, err := d.store.GetIdentity(ctx, m.TenantID, p.IdentityID)
		if err != nil {
			return nil, fmt.Errorf("server: load identity %s: %w", p.IdentityID, err)
		}
		if ident.Status != string(orchestrator.StateIssued) {
			return nil, errors.New("server: original issuance is no longer current for this identity; no certificate was signed")
		}
		if err := d.admitIssuance(ctx, m, p, ident, "issue"); err != nil {
			return nil, err
		}
		reviewedNames, err := d.reviewedSwitchingDNSNames(ctx, m.TenantID, ident)
		if err != nil {
			return nil, err
		}
		// B2: first issuance to an agent-executed target, with no CSR to honor.
		//
		// Narrow on purpose. An identity that carries a CSR — on the transition
		// or recorded at creation — already has the custody B2 wants: the
		// requester generated the key and the control plane never held it, so
		// mintServedLeafForTrigger produces no key bytes and the parity gate
		// passes. Only the server-keygen FALLBACK is a problem, and it is a
		// sharp one: it generates a control-plane key, records the certificate,
		// and only then reaches enforceExecutorParity, which refuses. The key
		// was made for a target that explicitly opted out of receiving one, and
		// no later refusal unmakes it.
		//
		// So the fallback is diverted to the host instead of being refused after
		// the fact.
		target, hostExecuted, targetErr := d.hostRenewalTargetFor(ctx, m.TenantID, ident)
		if targetErr != nil {
			return nil, targetErr
		}
		if hostExecuted &&
			strings.TrimSpace(p.SubjectCSRPEM) == "" && subjectCSRFromIdentity(ident) == "" {
			binding, err := issuanceBindingForTrigger(p)
			if err != nil {
				return nil, err
			}
			names := reviewedNames
			if len(names) == 0 {
				names = hostFirstIssuanceNames(ident, target)
			}
			if err := d.enqueueHostRenewal(ctx, m.TenantID, ident, target,
				ident.Name, names, nil, nil, nil, "", "", len(reviewedNames) > 0, binding, "host-issue:"+idemKey); err != nil {
				return nil, err
			}
			d.recordAgentRenewalDispatch(ctx, m.TenantID, ident, target, names, nil, nil, nil)
			return []byte(hostFirstIssuanceDispatched), nil
		}

		material, err := d.mintServedLeafForTrigger(ctx, m.TenantID, ident, p, endpointBindingIssueKey(p, m), reviewedNames)
		if signing.IsOperationConflict(err) {
			return nil, orchestrator.SignedBeforeRestore()
		}
		if err != nil {
			// The authority refused the request itself, before any signature;
			// trying again would refuse it again. The job ends with the class
			// that names the profile.
			if crypto.IsLeafProfileViolation(err) && !orchestrator.IsDefiniteNoEffect(err) {
				err = orchestrator.DefiniteNoEffect(orchestrator.IssuanceProfileRefused(err))
			}
			return nil, err
		}
		defer material.destroyKey()
		cert := material.publicRecord()
		cert.IssuanceIdempotencyKey = idemKey
		// A244-L4: an identity's issuance through the control plane is the
		// api enrollment path its profile check names.
		cert.EnrollmentProtocol = "api"
		recorded, err := d.orch.RecordCertificate(issuanceRecordingContext(ctx), m.TenantID, cert)
		if err != nil {
			return nil, err
		}
		if err := d.transitionDeployedWithCredential(ctx, m.TenantID, ident, p.Reason, cert.CertificatePEM, material.KeyPEM, recorded.Fingerprint); err != nil {
			return nil, err
		}
		usage.Record(m.TenantID, usage.MeterCertificatesIssued, 1)
		if d.afterIssueSideEffects != nil {
			if err := d.afterIssueSideEffects(ctx); err != nil {
				return nil, err
			}
		}
		return []byte(recorded.Fingerprint), nil
	})
	if err != nil {
		return err
	}
	// The CRL covers certificates this tenant has issued. A hand-off to a host
	// agent has issued none yet: the agent's CSR is signed later, and the CRL
	// freshness pass covers that certificate. Ensuring one now would fail in a
	// tenant with no platform certificate and retry the hand-off forever.
	if string(result) != hostFirstIssuanceDispatched {
		if err := d.ensureIdentityCRL(ctx, m.TenantID, p.IdentityID); err != nil {
			return err
		}
	}
	return d.orch.CompleteIssuanceRequestForIdentity(ctx, m.TenantID, p.IdentityID, strings.TrimPrefix(m.IdempotencyKey, "transition:"))
}

// hostFirstIssuanceDispatched is the recorded result of a first issuance the
// control plane handed to a host agent instead of minting.
const hostFirstIssuanceDispatched = "first issuance dispatched to host agent"

// shouldRecoverIssuedCertificate distinguishes a new durable outbox claim from
// a redelivery that could be closing the append-before-idempotency crash gap.
// Outbox attempts start at one, so the first attempt cannot have an earlier
// certificate to recover. Zero means a direct/focused caller did not provide
// claim evidence; that ambiguous shape keeps the fail-safe recovery check.
func shouldRecoverIssuedCertificate(attempts int) bool {
	return attempts != 1
}

func (d *issuanceDispatcher) admitIssuance(ctx context.Context, m orchestrator.Message, p transitionTrigger, ident store.Identity, operation string) error {
	if d.admission == nil {
		return nil
	}
	req := editionseam.AdmissionRequest{
		TenantID:        m.TenantID,
		Operation:       operation,
		IdentityID:      p.IdentityID,
		IdempotencyKey:  m.IdempotencyKey,
		Reason:          p.Reason,
		ObservedSummary: string(ident.Kind),
	}
	decision, err := d.admission.Admit(ctx, req)
	if err != nil {
		return fmt.Errorf("server: issuance admission: %w", err)
	}
	if decision.Allowed {
		return nil
	}
	reason := strings.TrimSpace(decision.Reason)
	if reason == "" {
		reason = "operation refused by admission policy"
	}
	return fmt.Errorf("server: issuance admission refused: %s", reason)
}

func (d *issuanceDispatcher) completeRecoveredRenewal(ctx context.Context, tenantID, identityID, reason string) error {
	state, err := d.orch.State(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	if state == orchestrator.StateDeployed {
		return nil
	}
	if state != orchestrator.StateRenewing {
		return fmt.Errorf("server: recovered renewal for identity %s while state is %q", identityID, state)
	}
	if reason == "" {
		reason = "renewal completed"
	}
	ident, err := d.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	connName, _ := deploymentRoutingAttrs(ident.Attributes)
	if connName == "" {
		return d.orch.Transition(ctx, tenantID, identityID, orchestrator.StateDeployed, reason)
	}
	// The successor's key is gone. A queued delivery still carries it and its
	// receipt ends the renewal; without one, only a new renewal can deliver.
	cert, found, err := d.store.LatestActiveIdentityCertificate(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	queued := false
	if found {
		if err := d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			var err error
			queued, err = d.store.OutboxKeyQueuedTx(ctx, tx, tenantID, "credential-deploy:"+identityID+":"+cert.Fingerprint)
			return err
		}); err != nil {
			return err
		}
	}
	if queued {
		return nil
	}
	return d.orch.Transition(ctx, tenantID, identityID, orchestrator.StateRenewalFailed,
		"the renewed certificate was signed but its delivery was not queued; renew again")
}

// mintServedLeaf builds a fresh subject key through the crypto boundary, signs the
// CSR with the served signer-backed issuing CA, and returns the inventory metadata
// for the public certificate. Working key material is destroyed before returning.
// Durable lifecycle callers retain only its tenant-bound encrypted preparation.
func (d *issuanceDispatcher) mintServedLeaf(ctx context.Context, tenantID, ownerID, commonName string, dnsNames []string) (store.Certificate, error) {
	material, err := d.mintServedLeafMaterial(ctx, tenantID, ownerID, commonName, dnsNames)
	if err != nil {
		return store.Certificate{}, err
	}
	material.destroyKey()
	return material.Certificate, nil
}

// mintServedLeafMaterial returns the same inventory certificate as mintServedLeaf
// plus a transient PEM credential bundle for a connector outbox payload. Callers
// must call destroyKey after encoding the deployment intent so locked memory is
// both wiped and released. Plaintext keys never enter the event log or read model.
func (d *issuanceDispatcher) mintServedLeafMaterial(ctx context.Context, tenantID, ownerID, commonName string, dnsNames []string, issuance ...*store.OperationApprovalIssuanceBinding) (issuedLeafMaterial, error) {
	return d.mintServedLeafMaterialForSelection(ctx, tenantID, ownerID, commonName, dnsNames,
		endpointAuthoritySelection{Source: "platform", ID: "trstctl-issuing-ca"}, "", issuance...)
}

// handleRenew processes a ca.renew outbox entry (the side effect of a deployed→
// renewing lifecycle transition): it mints a signer-backed successor certificate,
// records the successor through the event-sourced certificate.recorded path with
// a replaces_id link, whose projection atomically inserts the successor,
// supersedes the predecessor, records the successor serial for OCSP/CRL, and
// moves the identity back to deployed via identity.renewed. It is idempotent on
// the outbox key (AN-5), so a redelivery cannot mint a second successor.
func (d *issuanceDispatcher) handleRenew(ctx context.Context, m orchestrator.Message) error {
	ctx = d.withLeafCommand(ctx, m.TenantID, m.IdempotencyKey, "renew:"+m.IdempotencyKey)
	p, err := decodeRenewalTrigger(m.Payload)
	if err != nil {
		return fmt.Errorf("server: decode ca.renew payload: %w", err)
	}
	if p.IdentityID == "" || p.To != string(orchestrator.StateRenewing) {
		return nil
	}
	if !d.store.IdentityIssuanceFenceHeld(ctx, m.TenantID, p.IdentityID) {
		return d.store.WithIdentityIssuanceFence(ctx, m.TenantID, p.IdentityID, func(fenced context.Context) error {
			return d.handleRenew(fenced, m)
		})
	}
	if err := d.identityStillPermitsIssuance(ctx, m.TenantID, p.IdentityID); err != nil {
		return err
	}
	idemKey := "renew:" + m.IdempotencyKey
	claimCtx := orchestrator.WithExclusiveClaim(ctx, idemKey) // the identity's fence is held
	_, err = d.idem.Do(claimCtx, m.TenantID, idemKey, func(ctx context.Context) ([]byte, error) {
		return d.executeRenewal(ctx, m, p, idemKey)
	})
	if err != nil {
		return err
	}
	return d.ensureIdentityCRL(ctx, m.TenantID, p.IdentityID)
}

// endRenewalWithoutCertificate ends a renewal that has no certificate to start from. The
// identity says that its renewal failed and why, and the command does not run again; a
// later sweep starts another one if there is a certificate then.
func (d *issuanceDispatcher) endRenewalWithoutCertificate(ctx context.Context, tenantID string, run rotationRunEvidence, cause error) error {
	_ = d.recordRotationRun(ctx, tenantID, run, "failed", cause.Error())
	err := d.orch.Transition(ctx, tenantID, run.IdentityID, orchestrator.StateRenewalFailed, "there is no certificate to renew")
	if err != nil && !errors.Is(err, orchestrator.ErrInvalidTransition) {
		return errors.Join(cause, err)
	}
	return orchestrator.DefiniteNoEffect(fmt.Errorf("%w: %w", orchestrator.ErrNoRenewalCertificate, cause))
}

// executeRenewal is the credential-bearing effect inside the durable renewal
// idempotency boundary. Recovery, host handoff, key lifetime and final evidence
// keep their original order; handleRenew owns admission and replay protection.
func (d *issuanceDispatcher) executeRenewal(ctx context.Context, m orchestrator.Message, p transitionTrigger, idemKey string) ([]byte, error) {
	run := rotationRunEvidence{
		ID:                     evidenceID("rotation", m.TenantID, m.IdempotencyKey, m.ID),
		IdentityID:             p.IdentityID,
		OutboxID:               outboxPtr(m.ID),
		Trigger:                rotationTrigger(p.Origin, m.IdempotencyKey, p.Reason),
		Reason:                 p.Reason,
		IdempotencyKey:         m.IdempotencyKey,
		PredecessorFingerprint: p.PredecessorFingerprint,
	}
	ident, err := d.store.GetIdentity(ctx, m.TenantID, p.IdentityID)
	if err != nil {
		_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
		return nil, fmt.Errorf("server: load identity %s: %w", p.IdentityID, err)
	}
	if p.SelectedRenewal != nil {
		ctx = context.WithValue(ctx, selectedRenewalTargetKey{}, p.SelectedRenewal.CertificateRenewalSelection)
	}
	if shouldRecoverIssuedCertificate(m.Attempts) {
		recovered, err := recoverCertificatesByIssuanceKey(ctx, d.store, d.log, m.TenantID, idemKey)
		if err != nil {
			_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
			return nil, err
		}
		if len(recovered) > 0 {
			return d.completeRecoveredRenewalRun(ctx, m.TenantID, p, run, recovered)
		}
	}
	var certs []store.Certificate
	if p.SelectedRenewal != nil {
		current, predecessor, err := d.store.ReviewRenewalPredecessor(ctx, m.TenantID, ident, p.SelectedRenewal.CertificateID)
		if err == nil && current != p.SelectedRenewal.CertificateRenewalSelection {
			err = errors.New("the selected certificate, issuer, owner or destination changed after review")
		}
		if _, paused := orchestrator.RenewalPausedTarget(ident); err == nil && paused {
			err = errors.New("renewal paused after review")
		}
		if err != nil {
			_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
			return nil, err
		}
		certs = []store.Certificate{predecessor}
	} else {
		certs, err = d.activeRenewalCertificates(ctx, m.TenantID, ident)
		if err != nil {
			_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
			return nil, err
		}
	}
	certs, err = renewalCertificatesForTrigger(certs, p)
	if err != nil {
		return nil, d.endRenewalWithoutCertificate(ctx, m.TenantID, run, err)
	}
	if run.PredecessorFingerprint == "" && len(certs) > 0 {
		run.PredecessorFingerprint = certs[0].Fingerprint
	}
	if err := d.recordRotationRun(ctx, m.TenantID, run, "running", ""); err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, d.endRenewalWithoutCertificate(ctx, m.TenantID, run,
			fmt.Errorf("server: no active issued certificate to renew for identity %s", p.IdentityID))
	}
	if err := d.admitIssuance(ctx, m, p, ident, "renew"); err != nil {
		_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
		return nil, err
	}
	binding, err := d.renewalIssuanceBinding(ctx, m.TenantID, ident.ID, p)
	if err != nil {
		_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
		return nil, err
	}
	// A certificate with an ordered rollout is renewed through it and no other way.
	if taken, err := d.startOrderedRollout(ctx, m.TenantID, ident, certs[0], run, binding, idemKey); err != nil {
		return nil, err
	} else if taken {
		return []byte("renewal handed to the ordered rollout"), nil
	}
	// B2: hand the whole renewal to the host, before anything is minted.
	dispatched, hostErr := d.dispatchHostRenewal(ctx, m.TenantID, ident, certs[0], run, binding, idemKey)
	if hostErr != nil {
		return nil, hostErr
	}
	if dispatched {
		return []byte("renewal dispatched to host agent"), nil
	}

	var deployCertPEM, deployKeyPEM []byte
	var deployMaterial issuedLeafMaterial
	deployFingerprint := ""
	defer func() { deployMaterial.destroyKey() }()
	for _, old := range certs {
		// B2: a renewal honors the identity's CSR exactly as first
		// issuance does.
		//
		// This closed a custody hole that ran on a timer. B1 made first
		// issuance CSR-first, but renewal called mintServedLeafMaterial
		// unconditionally — so an operator who enrolled with a CSR, key
		// never leaving their host, silently received a
		// control-plane-generated key on their FIRST RENEWAL, 30 to 90 days
		// later. Nothing announced it: the renewal path did not even emit
		// the server-side-keygen deprecation event the issue path emits.
		// Custody that degrades automatically is worse than custody that
		// was never claimed, because the claim outlives the property.
		material, err := d.mintServedLeafForRenewal(withLeafSlot(ctx, old.ID), m.TenantID, ident, old, idemKey, binding)
		if err != nil {
			_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
			return nil, err
		}
		successor := material.publicRecord()
		if old.OwnerID != nil {
			// The identity owns issuance policy. Each successor inherits its
			// own predecessor's responder, including scheduled renewals.
			successor.OwnerID = old.OwnerID
		}
		successor.IssuanceIdempotencyKey = idemKey
		successor.EnrollmentProtocol = "api" // A244-L4: renewed through the control plane
		recorded, err := d.orch.RecordSuccessorCertificate(issuanceRecordingContext(ctx), m.TenantID, successor, old.ID)
		if err != nil {
			material.destroyKey()
			_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
			return nil, fmt.Errorf("server: record renewal successor: %w", err)
		}
		deployMaterial.destroyKey()
		deployMaterial = material
		deployCertPEM = material.CertPEM
		deployKeyPEM = material.KeyPEM
		deployFingerprint = recorded.Fingerprint
		run.SuccessorFingerprint = recorded.Fingerprint
	}
	reason := p.Reason
	if reason == "" {
		reason = "renewal completed"
	}
	if err := d.transitionDeployedWithCredential(ctx, m.TenantID, ident, reason, deployCertPEM, deployKeyPEM, deployFingerprint); err != nil {
		_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
		return nil, fmt.Errorf("server: complete renewal transition: %w", err)
	}
	if d.afterIssueSideEffects != nil {
		if err := d.afterIssueSideEffects(ctx); err != nil {
			_ = d.recordRotationRun(ctx, m.TenantID, run, "failed", err.Error())
			return nil, err
		}
	}
	if run.RollbackRef == "" && run.PredecessorFingerprint != "" {
		run.RollbackRef = "restore certificate fingerprint " + run.PredecessorFingerprint
	}
	if err := d.recordRotationRun(ctx, m.TenantID, run, "succeeded", ""); err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("renewed:%d", len(certs))), nil
}

// activeRenewalCertificates resolves the predecessor candidates for one
// lifecycle identity. Owner plus DNS name is a compatibility fallback, not an
// identity key: retained estates can contain several endpoints with both.
func (d *issuanceDispatcher) activeRenewalCertificates(ctx context.Context, tenantID string, ident store.Identity) ([]store.Certificate, error) {
	// What was installed and never confirmed is what the host has, expired or not.
	site, unconfirmed, err := unconfirmedInstallation(ctx, d.store, tenantID, ident.ID)
	if err != nil {
		return nil, fmt.Errorf("server: resolve installed certificate for identity %s: %w", ident.ID, err)
	}
	if unconfirmed {
		installed, err := d.store.GetCertificateByFingerprint(ctx, tenantID, site.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("server: load installed certificate for identity %s: %w", ident.ID, err)
		}
		return []store.Certificate{installed}, nil
	}
	certs, err := d.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, ident.OwnerID, ident.Name)
	if err != nil {
		return nil, fmt.Errorf("server: find issued certs for identity %s: %w", ident.ID, err)
	}
	// A certificate that waits to be delivered is the one that the next renewal replaces.
	waiting, isWaiting, err := d.store.IdentityWaitingDelivery(ctx, tenantID, ident.ID)
	if err != nil {
		return nil, fmt.Errorf("server: resolve waiting delivery for identity %s: %w", ident.ID, err)
	}
	if isWaiting {
		cert, err := d.store.GetCertificateByFingerprint(ctx, tenantID, waiting.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("server: load waiting certificate for identity %s: %w", ident.ID, err)
		}
		return []store.Certificate{cert}, nil
	}
	deployedFingerprint, deployed, err := d.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, ident.ID)
	if err != nil {
		return nil, fmt.Errorf("server: resolve deployed certificate for identity %s: %w", ident.ID, err)
	}
	if !deployed {
		// A revoked certificate that the endpoint still serves is the one to replace:
		// it says which host, issuer and names the next one is for.
		revoked, found, err := d.store.RevokedButServedCertificate(ctx, tenantID, ident.ID)
		if err != nil {
			return nil, fmt.Errorf("server: resolve revoked certificate in service for identity %s: %w", ident.ID, err)
		}
		if found {
			return []store.Certificate{revoked}, nil
		}
		return certs, nil
	}
	deployedCertificate, err := d.store.GetCertificateByFingerprint(ctx, tenantID, deployedFingerprint)
	if err != nil {
		return nil, fmt.Errorf("server: load deployed certificate for identity %s: %w", ident.ID, err)
	}
	return []store.Certificate{deployedCertificate}, nil
}

// enforceProfile applies the served-side certificate-profile model to a mint
// (PKIGOV-002). When no default profile is configured it is a no-op (the prior
// served behavior). When a default profile is configured AND resolves for the
// tenant, it inspects the CSR through the crypto boundary (AN-3), validates the
// request against the active profile version, emits the allow/deny decision as an
// issuance.profile_evaluated event (AN-2), and returns a non-nil error on a
// violation so the mint is rejected before any signature. A configured-but-
// unresolved profile fails closed: the platform must not silently mint outside a
// declared governance model.
func (d *issuanceDispatcher) enforceProfile(ctx context.Context, tenantID, authority string, csrDER []byte, dnsNames []string, ttl time.Duration, issuance ...*store.OperationApprovalIssuanceBinding) (crypto.LeafProfile, error) {
	return d.enforceProfileForPurpose(ctx, tenantID, authority, csrDER, dnsNames, ttl, "api", issuance...)
}

// CA re-protection continues one previously issued, deployed certificate with
// the same subject key and identifiers under an immutable host plan. There is
// no new ACME/EST/SCEP/API enrollment here, so allowed_protocols does not
// describe this administrative action. The key, EKU, names, and TTL still pass
// the active certificate profile and the decision is audited separately.
// Only the SignJobCSR path after reprotect.AuthorizeHostCSR may call this.
func (d *issuanceDispatcher) enforceProfileForCAReprotect(ctx context.Context, tenantID, authority string, csrDER []byte, dnsNames []string, ttl time.Duration, issuance ...*store.OperationApprovalIssuanceBinding) (crypto.LeafProfile, error) {
	return d.enforceProfileForPurpose(ctx, tenantID, authority, csrDER, dnsNames, ttl, "ca-reprotect", issuance...)
}

// enforceProfileForPurpose resolves and validates the profile for one
// issuance. authority is the identity's issuing-authority source ("platform",
// "private" or "external"); the platform issuing CA signs no timeStamping leaf.
func (d *issuanceDispatcher) enforceProfileForPurpose(ctx context.Context, tenantID, authority string, csrDER []byte, dnsNames []string, ttl time.Duration, purpose string, issuance ...*store.OperationApprovalIssuanceBinding) (crypto.LeafProfile, error) {
	if purpose != "api" && purpose != "ca-reprotect" {
		return crypto.LeafProfile{}, errors.New("server: unsupported served profile purpose")
	}
	if len(issuance) > 1 {
		return crypto.LeafProfile{}, errors.New("server: multiple issuance approval bindings")
	}
	bindPlatformRevocation := func(leaf crypto.LeafProfile) crypto.LeafProfile {
		if authority == "platform" {
			return tenantBoundPlatformRevocationProfile(leaf, tenantID)
		}
		return leaf
	}
	var binding *store.OperationApprovalIssuanceBinding
	if len(issuance) == 1 {
		binding = issuance[0]
	}
	rec, profileName, found, err := servedIssuanceProfile(ctx, d.store, d.defaultProfile, tenantID, binding)
	if errors.Is(err, errServedDefaultProfileMissing) {
		// Configured profile does not resolve: deny (fail closed) and record it.
		msg := fmt.Sprintf("served default profile %q not found", profileName)
		if aerr := d.auditProfileDecision(ctx, tenantID, profileName, 0, "deny", msg, purpose); aerr != nil {
			return crypto.LeafProfile{}, aerr
		}
		return crypto.LeafProfile{}, fmt.Errorf("server: %s (fail closed)", msg)
	}
	if err != nil {
		return crypto.LeafProfile{}, err
	}
	if !found {
		return bindPlatformRevocation(d.leafProfile), nil
	}
	if binding != nil {
		if purpose == "ca-reprotect" {
			active, activeErr := d.store.GetActiveProfile(ctx, tenantID, profileName)
			if activeErr != nil {
				return crypto.LeafProfile{}, fmt.Errorf("server: selected CA re-protection profile %q is unavailable: %w", profileName, activeErr)
			}
			if active.ID != rec.ID || active.Version != rec.Version || store.ProfileSpecDigest(active.Spec) != binding.ProfileSpecDigest {
				if auditErr := d.auditProfileDecision(ctx, tenantID, profileName, rec.Version, "deny", "selected active revision changed before signing", purpose); auditErr != nil {
					return crypto.LeafProfile{}, auditErr
				}
				return crypto.LeafProfile{}, fmt.Errorf("server: selected CA re-protection profile %q changed before signing", profileName)
			}
		}
	}
	var prof profile.CertificateProfile
	if err := json.Unmarshal(rec.Spec, &prof); err != nil {
		return crypto.LeafProfile{}, fmt.Errorf("server: decode profile %q: %w", profileName, err)
	}
	prof.Name, prof.Version = rec.Name, rec.Version
	info, err := d.inspectSubjectCSR(csrDER)
	if err != nil {
		if aerr := d.auditProfileDecision(ctx, tenantID, profileName, rec.Version, "deny", "unparseable CSR", purpose); aerr != nil {
			return crypto.LeafProfile{}, aerr
		}
		return crypto.LeafProfile{}, fmt.Errorf("server: profile %q: unparseable CSR: %w", profileName, err)
	}
	protocol := purpose
	if purpose == "ca-reprotect" {
		// Empty means no enrollment protocol. This bypasses only the protocol
		// allowlist; Validate still enforces every certificate property.
		protocol = ""
	}
	preq := prof.RequestFromCSR(info, dnsNames, profile.RequestContext{
		Protocol: protocol, TTL: ttl, DeploymentEKUs: d.leafProfile.AllowedExtKeyUsage, PlatformCA: authority == "platform",
	})
	requestedEKUs := preq.RequestedEKUs
	if verr := prof.Validate(preq); verr != nil {
		if aerr := d.auditProfileDecision(ctx, tenantID, profileName, rec.Version, "deny", profileDenialReason(verr), purpose); aerr != nil {
			return crypto.LeafProfile{}, aerr
		}
		// The refusal comes before any signature, so it is a definite
		// no-effect: the job ends at once as certificate_profile_refused
		// (B4-03) without opening the tenant's circuit for every other
		// issuance. The audit record above keeps the rule that refused it.
		return crypto.LeafProfile{}, orchestrator.DefiniteNoEffect(orchestrator.IssuanceProfileRefused(verr))
	}
	if err := d.auditProfileDecision(ctx, tenantID, profileName, rec.Version, "allow", "", purpose); err != nil {
		return crypto.LeafProfile{}, err
	}
	return bindPlatformRevocation(leafProfileForCertificateProfile(d.leafProfile, prof, requestedEKUs)), nil
}

func approvedIssuanceTTL(bindings []*store.OperationApprovalIssuanceBinding) (time.Duration, *store.OperationApprovalIssuanceBinding, error) {
	if len(bindings) == 0 || bindings[0] == nil {
		return leafTTL, nil, nil
	}
	if len(bindings) > 1 {
		return 0, nil, errors.New("server: multiple issuance approval bindings")
	}
	binding := bindings[0]
	if binding.RequestedTTLSeconds <= 0 || binding.EffectiveTTLSeconds <= 0 ||
		binding.EffectiveTTLSeconds > binding.RequestedTTLSeconds ||
		binding.EffectiveTTLSeconds > math.MaxInt64/int64(time.Second) {
		return 0, nil, errors.New("server: approved issuance TTL binding is invalid")
	}
	return time.Duration(binding.EffectiveTTLSeconds) * time.Second, binding, nil
}

// issuanceTTL is the validity a mint asks for: the approved binding's, or, when
// the work carries none, the lifetime the served profile gives a request that
// names none. A default profile that does not resolve leaves the platform's 30
// days; the profile gate then refuses the mint.
func (d *issuanceDispatcher) issuanceTTL(ctx context.Context, tenantID string, bindings []*store.OperationApprovalIssuanceBinding) (time.Duration, *store.OperationApprovalIssuanceBinding, error) {
	ttl, binding, err := approvedIssuanceTTL(bindings)
	if err != nil || binding != nil {
		return ttl, binding, err
	}
	rec, _, found, err := servedIssuanceProfile(ctx, d.store, d.defaultProfile, tenantID, nil)
	if err != nil || !found {
		return ttl, nil, nil
	}
	var prof profile.CertificateProfile
	if err := json.Unmarshal(rec.Spec, &prof); err != nil {
		return 0, nil, fmt.Errorf("server: decode profile %q: %w", rec.Name, err)
	}
	return prof.LifetimeFor(0).Effective, nil, nil
}

func issuanceBindingForTrigger(trigger transitionTrigger) (*store.OperationApprovalIssuanceBinding, error) {
	if trigger.Approval != nil && trigger.Issuance != nil {
		return nil, errors.New("server: lifecycle trigger has multiple issuance authority sources")
	}
	if trigger.Approval != nil {
		return trigger.Approval.Issuance, nil
	}
	return trigger.Issuance, nil
}

// auditProfileDecision emits the served profile-gated decision as an AN-2 event,
// mirroring the IssuanceService's issuance.profile_evaluated record so the served
// and library paths produce the same audit shape. A nil log is a no-op, but the
// deny (the returned error in enforceProfile) still rejects the mint.
func (d *issuanceDispatcher) auditProfileDecision(ctx context.Context, tenantID, profileName string, version int, decision, reason, purpose string) error {
	if d.log == nil {
		return nil
	}
	payload, err := json.Marshal(struct {
		Profile    string `json:"profile"`
		Version    int    `json:"version"`
		Decision   string `json:"decision"`
		Reason     string `json:"reason,omitempty"`
		Protocol   string `json:"protocol,omitempty"`
		IdentityID string `json:"identity_id,omitempty"`
	}{profileName, version, decision, reason, purpose, profileDecisionIdentity(ctx)})
	if err != nil {
		return err
	}
	_, err = d.log.Append(ctx, events.Event{Type: "issuance.profile_evaluated", TenantID: tenantID, Data: payload})
	return err
}

type profileDecisionIdentityKey struct{}

// withProfileDecisionIdentity names the identity a mint is for, so that the profile
// decision the mint records says whose certificate it refused or allowed.
func withProfileDecisionIdentity(ctx context.Context, identityID string) context.Context {
	return context.WithValue(ctx, profileDecisionIdentityKey{}, identityID)
}

func profileDecisionIdentity(ctx context.Context) string {
	id, _ := ctx.Value(profileDecisionIdentityKey{}).(string)
	return id
}

// profileDenialReason is what the audit record and the identity keep of a refusal:
// the sentence of trstctl's own profile check, bounded. Any other error is never
// stored in its own words, because a decision's reason is shown to people.
func profileDenialReason(err error) string {
	var refusal *profile.Refusal
	if errors.As(err, &refusal) {
		return store.BoundProfileRefusalReason(refusal.Error())
	}
	return "the certificate profile could not be evaluated for this request"
}

func (d *issuanceDispatcher) publishTenantCRL(ctx context.Context, tenantID string) error {
	if d.publishCRL == nil {
		return nil
	}
	return d.publishCRL(ctx, tenantID)
}

func (d *issuanceDispatcher) ensureTenantCRL(ctx context.Context, tenantID string) error {
	if d.ensureCRL == nil {
		return nil
	}
	return d.ensureCRL(ctx, tenantID)
}

// ensureAuthorityRevocation provisions the responder and the first list of the
// authority that signed a certificate, so the addresses the certificate names
// answer before anyone holds it. An external CA publishes its own status.
func (d *issuanceDispatcher) ensureAuthorityRevocation(ctx context.Context, tenantID string, selection endpointAuthoritySelection) error {
	switch selection.Source {
	case "platform":
		return d.ensureTenantCRL(ctx, tenantID)
	case "private":
		if d.publishAuthorityCRL == nil {
			return nil
		}
		return d.publishAuthorityCRL(ctx, tenantID, selection.ID)
	}
	return nil
}

// The default CRL belongs to the platform CA. A tenant using only another
// authority has no platform-issued certificates and therefore no platform CRL
// to publish. Preserve genuine publication failures and the platform issuer's
// obligation; never turn another CA's certificates into platform CRL entries.
func (d *issuanceDispatcher) ensureIdentityCRL(ctx context.Context, tenantID, identityID string) error {
	err := d.ensureTenantCRL(ctx, tenantID)
	if !errors.Is(err, errNoCRLSurface) {
		return err
	}
	identity, loadErr := d.store.GetIdentity(ctx, tenantID, identityID)
	if loadErr != nil {
		return loadErr
	}
	selection, selectionErr := endpointIssuingAuthority(identity.Attributes)
	if selectionErr != nil {
		return selectionErr
	}
	if selection.Source == "external" || selection.Source == "private" {
		return nil
	}
	return err
}

func (d *issuanceDispatcher) transitionDeployedWithCredential(ctx context.Context, tenantID string, ident store.Identity, reason string, certPEM, keyPEM []byte, fingerprint string) error {
	return d.deployCredential(ctx, tenantID, ident, reason, certPEM, keyPEM, fingerprint, true)
}

// First-issuance recovery may finish issued -> deployed only. A later state has
// already committed its transition and outbox together, or moved past this work;
// it must not get a new credential-deploy command from the old issuance retry.
func (d *issuanceDispatcher) deployCredential(ctx context.Context, tenantID string, ident store.Identity, reason string, certPEM, keyPEM []byte, fingerprint string, allowRedeploy bool) error {
	if _, _, terminal, err := d.store.IdentityTerminalState(ctx, tenantID, ident.ID); err != nil {
		return err
	} else if terminal {
		return errors.New("server: terminal identity authority refuses credential deployment")
	}
	connName, target := deploymentRoutingAttrs(ident.Attributes)
	targetID := deploymentTargetID(ident.Attributes)
	if target == "" {
		target = ident.Name
	}
	state, err := d.orch.State(ctx, tenantID, ident.ID)
	if err != nil {
		return err
	}
	if !allowRedeploy && state != orchestrator.StateIssued {
		return nil
	}
	if connName == "" || len(certPEM) == 0 || len(keyPEM) == 0 {
		if state == orchestrator.StateRenewing {
			return d.orch.Transition(ctx, tenantID, ident.ID, orchestrator.StateDeployed, reason)
		}
		return nil
	}
	deployment := connector.Deployment{Target: target, CertPEM: certPEM, KeyPEM: keyPEM, Fingerprint: fingerprint}
	var payload []byte
	if targetID != "" {
		configured, targetErr := d.store.GetDeploymentTarget(ctx, tenantID, targetID)
		if targetErr != nil {
			return fmt.Errorf("server: load deployment target %s for credential intent: %w", targetID, targetErr)
		}
		if err := checkSelectedRenewalTarget(ctx, configured); err != nil {
			return err
		}
		if !configured.Enabled {
			return fmt.Errorf("server: deployment target %s is disabled", targetID)
		}
		// B2: refuse rather than degrade. A target marked executor=agent must
		// never receive key bytes, and the check happens HERE because this is
		// the last moment before the payload is sealed into an outbox row and
		// an append-only event — after that the bytes are durable and the
		// event log is permanent.
		if err := enforceExecutorParity(configured.Type, configured.Config, keyPEM); err != nil {
			return err
		}
		connName = configured.Type
		payload, err = connector.EncodeTargetIdentityDeploy(connName, ident.ID, configured.ID, configured.RevisionID, configured.Config, deployment)
	} else {
		payload, err = connector.EncodeIdentityDeploy(connName, ident.ID, deployment)
	}
	if err != nil {
		return err
	}
	defer secret.Wipe(payload)
	switch state {
	case orchestrator.StateIssued:
		// The receipt marks it deployed (followDelivery). Refuse an unattested
		// owner before the delivery, not after the target has the certificate.
		if err := d.orch.RequireDeploymentReadiness(ctx, tenantID, ident.ID); err != nil {
			return err
		}
		return d.enqueueCredentialDeploy(ctx, tenantID, ident.ID, fingerprint, payload)
	case orchestrator.StateRenewing, orchestrator.StateDeployed:
		return d.enqueueCredentialDeploy(ctx, tenantID, ident.ID, fingerprint, payload)
	default:
		return nil
	}
}

func (d *issuanceDispatcher) enqueueCredentialDeploy(ctx context.Context, tenantID, identityID, fingerprint string, payload []byte) error {
	if d.outbox == nil || d.store == nil || identityID == "" || fingerprint == "" {
		return nil
	}
	return d.enqueueCredentialDeployKeyed(ctx, tenantID, identityID, "credential-deploy:"+identityID+":"+fingerprint, payload)
}

func (d *issuanceDispatcher) enqueueCredentialDeployKeyed(ctx context.Context, tenantID, identityID, idemKey string, payload []byte) error {
	// Classify the claim demand from the raw payload BEFORE sealing makes the
	// connector name unreadable.
	requiredAgentRole := connectorSideEffectRoleClassifier(d.connectorRegistry, relayPluginCarrierFor(d.store))(ctx, tenantID, "connector.deploy", payload)
	requiredAgentID := ""
	if requiredAgentRole == "host" {
		var route connector.DeployPayload
		if err := json.Unmarshal(payload, &route); err != nil {
			return err
		}
		var err error
		requiredAgentID, err = d.store.ValidateHostTargetAssignment(ctx, tenantID, route.Connector, route.TargetConfig)
		if err != nil {
			return err
		}
	}
	// A retried issuance finds its delivery queued. Sealing again would make a
	// different payload under the same key.
	queued := false
	if err := d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		queued, err = d.store.OutboxKeyQueuedTx(ctx, tx, tenantID, idemKey)
		return err
	}); err != nil || queued {
		return err
	}
	sealedPayload, err := d.sealConnectorDeployBytes(ctx, tenantID, "connector.deploy", idemKey, payload)
	if err != nil {
		return err
	}
	return d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		lane := orchestrator.ConnectorDeployEffectLane(identityID, sealedPayload)
		if id, bound := strings.CutPrefix(lane, store.ConnectorTargetLanePrefix); bound {
			if err := d.store.LockTargetBindingTx(ctx, tx, tenantID, id); err != nil {
				return fmt.Errorf("server: confirm credential deployment target: %w", err)
			}
		}
		_, err := d.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID:          tenantID,
			Destination:       "connector.deploy",
			IdempotencyKey:    idemKey,
			Payload:           sealedPayload,
			EffectLane:        lane,
			RequiredAgentRole: requiredAgentRole,
			RequiredAgentID:   requiredAgentID,
		})
		return err
	})
}

// handleDeploy processes a connector.deploy outbox entry (the side effect of an
// issued→deployed lifecycle transition, or a direct connector deployment payload).
// Every attempt records a tenant-scoped, event-sourced delivery receipt before the
// outbox row is acknowledged or retried. The receipt carries only routing evidence
// (connector, target, fingerprint, status, rollback reference), never PEM/key
// material (AN-8). When a served WASM connector plugin is configured and owns the
// named connector, the deployment is pushed through the capability sandbox. Missing
// routing, missing credentials, and declined plugins record a closed failure receipt
// and leave the row pending; configured work is never acknowledged as "unrouted".
func (d *issuanceDispatcher) handleDeploy(ctx context.Context, m orchestrator.Message) error {
	p, identityID, detail, err := d.resolveDeployPayload(ctx, m)
	if err != nil {
		return err
	}
	defer wipeConnectorDeployPayload(&p)
	if err := d.requireControlPlaneDeployAuthority(ctx, m.TenantID, identityID, p.Connector); err != nil {
		return err
	}
	p.TenantID = m.TenantID
	p.Redelivery = m.Attempts > 1
	receipt := connectorDeliveryEvidence{
		ID:                evidenceID("connector-delivery", m.TenantID, m.IdempotencyKey, m.ID),
		OutboxID:          outboxPtr(m.ID),
		ReceiverAttemptID: m.ReceiverAttemptID,
		IdentityID:        identityID,
		BoundTargetID:     p.TargetID,
		CommandQueuedAt:   m.QueuedAt,
		Destination:       m.Destination,
		Connector:         nonempty(p.Connector, "unconfigured"),
		Target:            nonempty(p.Target, "unconfigured"),
		Fingerprint:       p.Fingerprint,
		Attempts:          m.Attempts,
		IdempotencyKey:    m.IdempotencyKey,
		Detail:            detail,
	}
	if m.IdempotencyKey == "" {
		return d.failConnectorDelivery(ctx, m.TenantID, receipt,
			"missing_idempotency_key", "connector deployment requires a stable idempotency key",
			orchestrator.DefiniteNoEffect(errors.New("server: connector.deploy requires an idempotency key")))
	}
	if p.Connector == "" {
		return d.failConnectorDelivery(ctx, m.TenantID, receipt,
			"missing_connector", "identity has no connector target configured",
			orchestrator.DefiniteNoEffect(errors.New("server: connector.deploy has no configured connector")))
	}
	if err := d.deferDeployUnlessBound(ctx, m, &p); err != nil {
		return err
	}
	if d.connectorRegistry != nil && d.connectorRegistry.Has(p.Connector) {
		if len(p.CertPEM) == 0 || len(p.KeyPEM) == 0 {
			return d.failConnectorDelivery(ctx, m.TenantID, receipt,
				"native_payload_missing_credential", "native connector payload is missing credential material",
				orchestrator.DefiniteNoEffect(errors.New("server: native connector payload is missing credential material")))
		}
		if p.Fingerprint == "" {
			return d.failConnectorDelivery(ctx, m.TenantID, receipt,
				"native_payload_missing_fingerprint", "native connector payload is missing its public fingerprint",
				orchestrator.DefiniteNoEffect(errors.New("server: native connector payload is missing its fingerprint")))
		}
		safety := d.connectorRegistry.ReplaySafetyFor(p.Connector)
		tracked := trackedDelivery(p, identityID)
		if tracked && m.Attempts > 1 {
			if handled, err := d.redeliveryStep(ctx, m, &p, receipt, safety); handled || err != nil {
				return err
			}
		}
		if err := d.controlPlaneDeliveryKey(ctx, &p); err != nil {
			return err
		}
		var reason, why string
		effect := func(ctx context.Context) ([]byte, error) {
			derr := connector.CheckDelivery(p, time.Now())
			if derr == nil {
				derr = d.connectorRegistry.Deploy(ctx, p)
			}
			if derr != nil {
				var err error
				reason, why, err = d.failNativeDelivery(ctx, m.TenantID, receipt, derr, tracked)
				return nil, err
			}
			receipt.Detail = "delivered by served native connector registry"
			note, err := softwareKeyNote(ctx, d.store, m.TenantID, p.TargetID)
			if err != nil {
				return nil, err
			}
			receipt.Detail += note
			receipt.RollbackRef = "restore previous certificate for " + p.Target
			if err := d.recordConnectorDelivery(ctx, m.TenantID, receipt, "delivered", "native_delivered"); err != nil {
				return nil, err
			}
			if d.afterDeploySideEffects != nil {
				if err := d.afterDeploySideEffects(ctx); err != nil {
					return nil, err
				}
			}
			return []byte("deployed:" + p.Connector), nil
		}
		err := d.deliverEffect(ctx, m, receipt, safety, effect)
		if err != nil && tracked && reason != "" && reason != "native_delivery_failed" {
			return d.holdDelivery(ctx, m, p, receipt, why, err)
		}
		return d.closeCloudStoreGate(ctx, m, &p, err)
	}
	// A63: a plugin-backed row stamped for a relay belongs to the relay that
	// reported carrying the plugin. While one is enrolled the control plane
	// leaves the row for it; if none carries it any more the row falls back to
	// the control plane's own plugin surface below.
	if m.RequiredAgentRole == "network" && d.store != nil {
		carries, carryErr := d.store.TenantNetworkRelayCarriesPlugin(ctx, m.TenantID, p.Connector)
		if carryErr != nil {
			return orchestrator.DeferDelivery(fmt.Errorf("server: check relay plugin census before %s deploy: %w", p.Connector, carryErr))
		}
		if carries {
			return orchestrator.DeferDelivery(fmt.Errorf(
				"server: a network relay reports carrying the %s plugin, so its deploys execute there, not in the control plane", p.Connector))
		}
	}
	if d.plugins == nil {
		return d.failConnectorDelivery(ctx, m.TenantID, receipt,
			"plugin_surface_unconfigured", "no signed connector plugin surface is configured",
			orchestrator.DefiniteNoEffect(errors.New("server: signed connector plugin surface is not configured")))
	}
	if !d.plugins.Has(p.Connector) {
		return d.failConnectorDelivery(ctx, m.TenantID, receipt,
			"plugin_not_loaded", "connector is not owned by a loaded signed plugin",
			orchestrator.DefiniteNoEffect(errors.New("server: connector is not owned by a loaded signed plugin")))
	}
	// A signed plugin has no enforceable receiver-side idempotency contract. Claim
	// it before I/O and never guess that replaying its mutation is harmless.
	effect := func(ctx context.Context) ([]byte, error) {
		handled, derr := d.plugins.Deploy(ctx, m.TenantID, p)
		if derr != nil {
			return nil, d.failConnectorDelivery(ctx, m.TenantID, receipt,
				"plugin_delivery_failed", "signed connector plugin reported a deployment failure", derr)
		}
		if !handled {
			return nil, d.failConnectorDelivery(ctx, m.TenantID, receipt,
				"plugin_declined", "loaded signed plugin declined the connector payload",
				errors.New("server: loaded signed plugin declined connector deployment"))
		}
		receipt.Detail = "delivered by served signed connector plugin"
		receipt.RollbackRef = "restore previous certificate for " + p.Target
		if err := d.recordConnectorDelivery(ctx, m.TenantID, receipt, "delivered", "plugin_delivered"); err != nil {
			return nil, err
		}
		if d.afterDeploySideEffects != nil {
			if err := d.afterDeploySideEffects(ctx); err != nil {
				return nil, err
			}
		}
		return []byte("deployed:" + p.Connector), nil
	}
	return d.deliverEffect(ctx, m, receipt, connector.ReplaySafetyAtMostOnce, effect)
}

// deliverEffect runs one delivery and moves the identity once its receipt says the
// target took the certificate. A redelivery of a finished effect moves it too,
// so an interruption between the receipt and the lifecycle converges.
func (d *issuanceDispatcher) deliverEffect(ctx context.Context, m orchestrator.Message, receipt connectorDeliveryEvidence, safety connector.ReplaySafety, effect func(context.Context) ([]byte, error)) error {
	if err := d.runConnectorEffect(ctx, m, receipt, safety, effect); err != nil {
		return err
	}
	if receipt.IdentityID == nil || receipt.Destination != "connector.deploy" {
		return nil
	}
	return followDelivery(ctx, d.orch, d.store, d.outbox, m.TenantID,
		deliveryOutcome{identityID: *receipt.IdentityID, fingerprint: receipt.Fingerprint, delivered: true})
}

// deferDeployToEnrolledRelay is the E1 stage of handleDeploy: a family through
// its relay parity gate executes on a relay, and the control plane must not
// race the relay for its work.
//
// The dispatcher sees required_agent_role on its claimed Message, but network
// migration remains conditional on a relay being present. The role stamp gates
// agent claims; this presence check decides whether the control-plane fallback
// is still allowed for the migrated appliance family.
//
// Conditional on a relay actually being ENROLLED, and that condition is the
// difference between a guarantee and an outage. Refusing unconditionally would
// turn "this estate has not deployed a relay yet" into "this estate's appliance
// deploys stopped working", and would retire the one path with end-to-end proof
// through the served API. Refusing only when a relay exists keeps the promise
// where it can be kept: if you run a relay, the control plane will not do its
// work behind its back.
//
// DeferDelivery rather than a failure, matching connector.rollback and
// connector.test: attempt-budget-neutral, so the row re-pends and stays
// claimable by the relay that is supposed to run it. An aged row is already
// reported by the ops doctor probe rather than lost silently. A59: the cloud
// stores follow the same rule whether or not E1 calls them migrated — an
// enrolled relay executes them, the control plane's client remains the
// executor where none is enrolled.
func (d *issuanceDispatcher) deferDeployToEnrolledRelay(ctx context.Context, tenantID, connectorName string) error {
	if (!connector.RelayMigrated(connectorName) && !connector.ControlPlaneCarriesNatively(connectorName)) || d.relayPresenceSource() == nil {
		return nil
	}
	hasRelay, relayErr := d.relayPresenceSource().TenantHasNetworkRelay(ctx, tenantID)
	if relayErr != nil {
		// Failing the lookup must not silently hand the work back to the control
		// plane: that is the fallback direction that removes the guarantee. Defer
		// and let the next tick re-ask.
		return orchestrator.DeferDelivery(fmt.Errorf(
			"server: check network relay before %s deploy: %w", connectorName, relayErr))
	}
	if hasRelay {
		return orchestrator.DeferDelivery(fmt.Errorf(
			"server: %s completed its relay parity gate and this tenant has a network relay "+
				"enrolled, so its deploys execute there, not in the control plane", connectorName))
	}
	return nil
}

func (d *issuanceDispatcher) requireControlPlaneDeployAuthority(ctx context.Context, tenantID string, identityID *string, connectorName string) error {
	if identityID != nil {
		_, _, terminal, err := d.store.IdentityTerminalState(ctx, tenantID, *identityID)
		if err != nil {
			return err
		}
		if terminal {
			return orchestrator.DefiniteNoEffect(errors.New("server: terminal identity authority refuses connector deployment"))
		}
	}
	if d.connectorDeployVantage(connectorName) == connector.VantageHostAgent {
		// Legacy rows predate required_agent_role. The decoded family is their
		// last safe routing boundary, so refuse before registry lookup or I/O.
		return orchestrator.DeferDelivery(fmt.Errorf(
			"server: %s deploy executes on the enrolled host agent, not the control plane", connectorName))
	}
	return nil
}

// connectorDeployVantage uses the production registry declaration when it has
// one, then the compiled native census so disabled native connectors and legacy
// rows still receive the same routing decision as newly-enqueued work.
func (d *issuanceDispatcher) connectorDeployVantage(name string) connector.TargetVantage {
	native := nativeConnectorVantage(name)
	if d.connectorRegistry == nil {
		return native
	}
	declared := d.connectorRegistry.TargetVantageFor(name)
	if declared != connector.VantageControlPlane || native == connector.VantageControlPlane {
		return declared
	}
	return native
}

// runConnectorEffect applies the connector's audited receiver contract. A
// replay-safe receiver may be called again after a crash; an unsafe receiver is
// claimed before I/O. For the unsafe path, an already committed delivery receipt
// is the local reconciliation point for the smaller crash-after-receipt window.
func (d *issuanceDispatcher) runConnectorEffect(ctx context.Context, m orchestrator.Message, receipt connectorDeliveryEvidence, safety connector.ReplaySafety, effect func(context.Context) ([]byte, error)) error {
	key := "deploy:" + m.IdempotencyKey
	if safety == connector.ReplaySafetyReconciled {
		_, err := d.idem.DoDurableEffect(ctx, m.TenantID, key, effect)
		return err
	}
	delivered, err := d.hasCommittedConnectorDelivery(ctx, m.TenantID, receipt)
	if err != nil {
		return err
	}
	if delivered {
		return nil
	}
	_, err = d.idem.DoAtMostOnceEffect(ctx, m.TenantID, key, effect)
	return err
}

// failNativeDelivery records why a served native connector did not deliver, and returns the
// receipt's reason and the sentence that goes with it. An attempt that certainly left the
// target as it was releases its at-most-once claim: a store that was unreachable or that
// refused, or a setting fixed since, lets the next attempt run. Any other failure keeps the
// claim, because the target may have taken the certificate.
func (d *issuanceDispatcher) failNativeDelivery(ctx context.Context, tenantID string, receipt connectorDeliveryEvidence, cause error, tracked bool) (string, string, error) {
	answer := connector.Answer(cause)
	why := "the connector reported a failed delivery."
	if answer != "" {
		why = "the target answered " + strings.TrimSuffix(answer, ".") + "."
	}
	again := ""
	if tracked {
		again = " It is delivered again by itself."
	}
	reason, detail, unchanged := "native_delivery_failed", why, false
	uncontacted, notContacted := connector.NotContacted(cause)
	if err := d.recordControlPlaneRefusal(ctx, tenantID, receipt.BoundTargetID, receipt.IdempotencyKey, cause); err != nil {
		return reason, why, err
	}
	var keyRefusal *connector.KeyStorageError
	switch refusal, refused := connector.RefusedTargetConfig(cause); {
	case notContacted && refused:
		reason, unchanged = store.DeliveryReasonConfigRefused, true
		why = "the connector refused the target's saved settings: " + refusal
		detail = "the connector refused the target's saved configuration, so nothing was sent: " + refusal
	case notContacted:
		reason, unchanged = store.DeliveryReasonNotContacted, true
		why = "the target could not be reached: " + uncontacted
		detail = "the delivery stopped before contacting the target, so nothing changed there and it is retried: " + uncontacted
	case errors.As(cause, &keyRefusal):
		reason, unchanged = store.DeliveryReasonRefused, true
		why = keyRefusal.Reading.Words()
		detail = "nothing changed at the target: " + why
	case connector.Unchanged(cause):
		reason, unchanged = store.DeliveryReasonRefused, true
		detail = "nothing changed at the target: " + why + again
	case tracked:
		reason = store.DeliveryReasonUncertain
		detail = "it is not known what the target took: " + why + " It is read before anything is sent again."
	}
	err := d.failConnectorDelivery(ctx, tenantID, receipt, reason, clipDeliveryDetail(detail), cause)
	if unchanged {
		err = orchestrator.ConfirmedNoMutation(orchestrator.NoRequestSent(err))
	}
	return reason, clipDeliveryDetail(why), err
}

// clipDeliveryDetail keeps one receipt line readable and bounded.
func clipDeliveryDetail(detail string) string {
	const limit = 600
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) <= limit {
		return detail
	}
	return strings.ToValidUTF8(detail[:limit], "") + "…"
}

func (d *issuanceDispatcher) failConnectorDelivery(ctx context.Context, tenantID string, receipt connectorDeliveryEvidence, reason, detail string, cause error) error {
	receipt.Detail = detail
	receipt.RollbackRef = ""
	recordErr := d.recordConnectorDelivery(ctx, tenantID, receipt, "failed", reason)
	if recordErr != nil {
		return errors.Join(cause, fmt.Errorf("server: record connector delivery failure: %w", recordErr))
	}
	if receipt.IdentityID != nil && (receipt.Destination == "" || receipt.Destination == "connector.deploy") {
		// A delivery to a saved target that is tried again by itself has a notice of its own.
		if err := followDelivery(ctx, d.orch, d.store, d.outbox, tenantID,
			deliveryOutcome{identityID: *receipt.IdentityID, fingerprint: receipt.Fingerprint, detail: detail,
				told: receipt.BoundTargetID != "" && store.WaitingDeliveryReason(reason)}); err != nil {
			// The cause keeps its delivery class; the next attempt moves the lifecycle.
			return errors.Join(cause, err)
		}
	}
	return cause
}

// hasCommittedConnectorDelivery accepts only the deterministic receipt for this
// exact outbox effect. A collision or altered binding fails closed instead of
// treating some other delivery as proof that this credential reached its target.
func (d *issuanceDispatcher) hasCommittedConnectorDelivery(ctx context.Context, tenantID string, want connectorDeliveryEvidence) (bool, error) {
	if d.store == nil {
		return false, nil
	}
	got, err := d.store.GetConnectorDeliveryReceipt(ctx, tenantID, want.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("server: reconcile connector delivery receipt: %w", err)
	}
	if got.Status != "delivered" {
		return false, nil
	}
	if !sameOutboxID(got.OutboxID, want.OutboxID) ||
		got.Destination != want.Destination ||
		got.IdempotencyKey != want.IdempotencyKey ||
		got.Connector != want.Connector ||
		got.Target != want.Target ||
		got.Fingerprint != want.Fingerprint {
		return false, fmt.Errorf("server: connector delivery receipt %s does not match its outbox binding", want.ID)
	}
	return true, nil
}

func sameOutboxID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

type connectorDeliveryEvidence struct {
	BoundTargetID     string
	CommandQueuedAt   time.Time
	ReceiverAttemptID string
	ID                string
	OutboxID          *int64
	IdentityID        *string
	Destination       string
	Connector         string
	Target            string
	Fingerprint       string
	Attempts          int
	Reason            string
	Detail            string
	RollbackRef       string
	IdempotencyKey    string
}

type rotationRunEvidence struct {
	ID                     string
	IdentityID             string
	OutboxID               *int64
	Trigger                string
	Reason                 string
	PredecessorFingerprint string
	SuccessorFingerprint   string
	RollbackRef            string
	IdempotencyKey         string
}

func (d *issuanceDispatcher) resolveDeployPayload(ctx context.Context, m orchestrator.Message) (connector.DeployPayload, *string, string, error) {
	if p, identityID, detail, sealed, err := d.openSealedConnectorDeployPayload(ctx, m); sealed || err != nil {
		p.TenantID = m.TenantID
		return p, identityID, detail, err
	}
	var p connector.DeployPayload
	if err := json.Unmarshal(m.Payload, &p); err == nil && (p.Connector != "" || p.Target != "" || p.Fingerprint != "" || len(p.CertPEM) > 0 || len(p.KeyPEM) > 0) {
		p.TenantID = m.TenantID
		var identityID *string
		if id := strings.TrimSpace(p.IdentityID); id != "" {
			identityID = &id
		}
		return p, identityID, "direct connector deploy payload", nil
	}
	var trig transitionTrigger
	if err := json.Unmarshal(m.Payload, &trig); err != nil {
		return connector.DeployPayload{}, nil, "", fmt.Errorf("server: decode connector.deploy payload: %w", err)
	}
	if trig.IdentityID == "" {
		return connector.DeployPayload{}, nil, "connector.deploy payload did not name an identity", nil
	}
	ident, err := d.store.GetIdentity(ctx, m.TenantID, trig.IdentityID)
	if err != nil {
		return connector.DeployPayload{}, nil, "", fmt.Errorf("server: load identity %s for deploy receipt: %w", trig.IdentityID, err)
	}
	connName, target := deploymentRoutingAttrs(ident.Attributes)
	targetID := deploymentTargetID(ident.Attributes)
	p.Connector = connName
	p.Target = nonempty(target, ident.Name)
	p.TargetID = targetID
	p.TenantID = m.TenantID
	if targetID != "" {
		configured, targetErr := d.store.GetDeploymentTarget(ctx, m.TenantID, targetID)
		if targetErr != nil {
			return connector.DeployPayload{}, nil, "", fmt.Errorf("server: load deployment target %s for deploy receipt: %w", targetID, targetErr)
		}
		p.Connector = configured.Type
		p.TargetRevision = configured.RevisionID
		p.TargetConfig = append(json.RawMessage(nil), configured.Config...)
	}
	// A responder can differ from the application owner. Match issuance
	// or delivery evidence for this identity even when a sibling has the same DNS name.
	cert, found, err := d.store.LatestActiveIdentityCertificate(ctx, m.TenantID, trig.IdentityID)
	if err != nil {
		return connector.DeployPayload{}, nil, "", fmt.Errorf("server: load active certificate for deploy receipt %s: %w", trig.IdentityID, err)
	}
	if found {
		p.Fingerprint = cert.Fingerprint
	}
	identityID := trig.IdentityID
	return p, &identityID, "lifecycle transition deploy payload", nil
}

func (d *issuanceDispatcher) sealConnectorDeployBytes(ctx context.Context, tenantID, destination, idempotencyKey string, payload []byte) ([]byte, error) {
	var p connector.DeployPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, fmt.Errorf("server: decode connector deploy payload for sealing: %w", err)
	}
	defer secret.Wipe(p.KeyPEM)
	if len(p.KeyPEM) == 0 {
		return payload, nil
	}
	if d.connectorPayloadKey == nil {
		return nil, errors.New("server: connector.deploy outbox requires a credential KEK")
	}
	identityID := strings.TrimSpace(p.IdentityID)
	fingerprint := strings.TrimSpace(p.Fingerprint)
	sealed, err := sealTenantValue(ctx, d.tenantCrypto, d.connectorPayloadKey, tenantID, payload, connectorDeployAAD(tenantID, destination, idempotencyKey, identityID, fingerprint))
	if err != nil {
		return nil, fmt.Errorf("server: seal connector deploy payload: %w", err)
	}
	out, err := json.Marshal(sealedConnectorDeployPayload{
		Format:         connectorDeploySealedFormat,
		Version:        connectorDeploySealedVersion,
		IdentityID:     identityID,
		Fingerprint:    fingerprint,
		Sealed:         sealed,
		Connector:      p.Connector,
		Target:         p.Target,
		TargetID:       p.TargetID,
		Revision:       p.TargetRevision,
		MigrationRunID: p.MigrationRunID, MigrationWaveID: p.MigrationWaveID,
		RequiredAgentID: p.RequiredAgentID,
		TargetConfig:    append(json.RawMessage(nil), p.TargetConfig...),
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (d *issuanceDispatcher) openSealedConnectorDeployPayload(ctx context.Context, m orchestrator.Message) (connector.DeployPayload, *string, string, bool, error) {
	var wrapped sealedConnectorDeployPayload
	if err := json.Unmarshal(m.Payload, &wrapped); err != nil || wrapped.Format == "" {
		return connector.DeployPayload{}, nil, "", false, nil
	}
	if wrapped.Format != connectorDeploySealedFormat {
		return connector.DeployPayload{}, nil, "", false, nil
	}
	if wrapped.Version != connectorDeploySealedVersion || len(wrapped.Sealed) == 0 {
		return connector.DeployPayload{}, nil, "", true, fmt.Errorf("server: unsupported sealed connector deploy payload")
	}
	if d.connectorPayloadKey == nil {
		return connector.DeployPayload{}, nil, "", true, errors.New("server: sealed connector.deploy outbox requires a credential KEK")
	}
	identityIDValue := strings.TrimSpace(wrapped.IdentityID)
	fingerprintValue := strings.TrimSpace(wrapped.Fingerprint)
	plaintext, err := openTenantValue(ctx, d.tenantCrypto, d.connectorPayloadKey, m.TenantID, wrapped.Sealed, connectorDeployAAD(m.TenantID, m.Destination, m.IdempotencyKey, identityIDValue, fingerprintValue))
	if err != nil {
		return connector.DeployPayload{}, nil, "", true, fmt.Errorf("server: open sealed connector deploy payload: %w", err)
	}
	defer secret.Wipe(plaintext)
	var p connector.DeployPayload
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return connector.DeployPayload{}, nil, "", true, fmt.Errorf("server: decode sealed connector deploy payload: %w", err)
	}
	if strings.TrimSpace(p.IdentityID) != identityIDValue || strings.TrimSpace(p.Fingerprint) != fingerprintValue {
		wipeConnectorDeployPayload(&p)
		return connector.DeployPayload{}, nil, "", true, errors.New("server: sealed connector deploy payload metadata mismatch")
	}
	var identityID *string
	if identityIDValue != "" {
		identityID = &identityIDValue
	}
	return p, identityID, "sealed connector deploy payload", true, nil
}

func connectorDeployAAD(tenantID, destination, idempotencyKey, identityID, fingerprint string) []byte {
	return []byte(strings.Join([]string{
		"connector-deploy-v1",
		strings.TrimSpace(tenantID),
		strings.TrimSpace(destination),
		strings.TrimSpace(idempotencyKey),
		strings.TrimSpace(identityID),
		strings.TrimSpace(fingerprint),
	}, "\x00"))
}

func wipeConnectorDeployPayload(p *connector.DeployPayload) {
	if p == nil {
		return
	}
	secret.Wipe(p.KeyPEM)
}

func deploymentRoutingAttrs(raw json.RawMessage) (string, string) {
	if len(raw) == 0 {
		return "", ""
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return "", ""
	}
	connectorName := firstStringAttr(attrs, "connector", "deployment_connector", "connector_name")
	target := firstStringAttr(attrs, "deployment_route", "target", "deployment_target", "deployment_target_id", "deployment_location")
	return connectorName, target
}

func deploymentTargetID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return ""
	}
	return firstStringAttr(attrs, "deployment_target_id")
}

func firstStringAttr(attrs map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := attrs[key]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func (d *issuanceDispatcher) recordConnectorDelivery(ctx context.Context, tenantID string, r connectorDeliveryEvidence, status, reason string) error {
	if d.log == nil || d.store == nil {
		return nil
	}
	if r.Destination == "" {
		r.Destination = "connector.deploy"
	}
	if r.ID == "" {
		r.ID = evidenceID("connector-delivery", tenantID, r.IdempotencyKey, 0)
	}
	payload := projections.ConnectorDeliveryRecorded{
		ID: r.ID, OutboxRef: projections.EventOutboxRefOf(tenantID, r.OutboxID), IdentityID: r.IdentityID, Destination: r.Destination,
		Connector: r.Connector, Target: r.Target, Fingerprint: r.Fingerprint, Status: status,
		Attempts: r.Attempts, Reason: reason, Detail: r.Detail, RollbackRef: r.RollbackRef,
		IdempotencyKey: r.IdempotencyKey,
	}
	if status == "delivered" && r.ReceiverAttemptID != "" {
		payload.ReceiverAttemptID = r.ReceiverAttemptID
	}
	// Version 3 names the outbox row by reference and allows the receiver
	// attempt ID that version 2 required (C0543).
	version, record := payload.AtTarget(r.BoundTargetID, r.CommandQueuedAt)
	return d.appendProjectedVersion(ctx, tenantID, projections.EventConnectorDeliveryRecorded, version, record)
}

func (d *issuanceDispatcher) recordRotationRun(ctx context.Context, tenantID string, r rotationRunEvidence, status, msg string) error {
	if d.log == nil || d.store == nil {
		return nil
	}
	if r.ID == "" {
		r.ID = evidenceID("rotation", tenantID, r.IdempotencyKey, 0)
	}
	var completedAt *time.Time
	if status == "succeeded" || status == "failed" {
		now := time.Now().UTC()
		completedAt = &now
	}
	payload := projections.LifecycleRotationRecorded{
		ID: r.ID, IdentityID: r.IdentityID, OutboxRef: projections.EventOutboxRefOf(tenantID, r.OutboxID), Status: status,
		Trigger: r.Trigger, Reason: r.Reason, PredecessorFingerprint: r.PredecessorFingerprint,
		SuccessorFingerprint: r.SuccessorFingerprint, RollbackRef: r.RollbackRef, Error: msg,
		IdempotencyKey: r.IdempotencyKey, CompletedAt: completedAt,
	}
	return d.appendProjectedVersion(ctx, tenantID, projections.EventLifecycleRotationRecorded,
		projections.LifecycleRotationRefSchemaVersion, payload)
}

func (d *issuanceDispatcher) appendProjectedVersion(ctx context.Context, tenantID, eventType string, schemaVersion int, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ev, err := d.log.Append(ctx, events.Event{Type: eventType, TenantID: tenantID, SchemaVersion: schemaVersion, Data: data})
	if err != nil {
		return err
	}
	return projections.New(d.store).Apply(ctx, ev)
}

// evidenceID names one piece of evidence for one outbox row. The row ID counts
// every tenant's work, and a tenant that can read this ID can hash candidates
// until one matches, so the hash takes the tenant's keyed reference for the row
// (C0543, M0067). The reference is unique per row, as the row ID was, and needs
// the deployment key to compute. A zero ID has nothing to hide.
func evidenceID(kind, tenantID, idempotencyKey string, outboxID int64) string {
	if outboxID <= 0 {
		return legacyEvidenceID(kind, tenantID, idempotencyKey, outboxID)
	}
	key := fmt.Sprintf("%s/v2:%s:%s:%d", kind, tenantID, idempotencyKey,
		tenantview.EncodeRef(tenantID, tenantview.OutboxID, outboxID))
	return uuid.NewSHA1(evidenceNamespace, []byte(key)).String()
}

// legacyEvidenceID is the ID evidence written before C0543 carries, derived from
// the raw row ID. Readers that look an event up by ID accept it beside
// evidenceID; nothing new is written under it.
func legacyEvidenceID(kind, tenantID, idempotencyKey string, outboxID int64) string {
	key := fmt.Sprintf("%s:%s:%s:%d", kind, tenantID, idempotencyKey, outboxID)
	return uuid.NewSHA1(evidenceNamespace, []byte(key)).String()
}

func outboxPtr(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

func renewalCertificatesForTrigger(certs []store.Certificate, trigger transitionTrigger) ([]store.Certificate, error) {
	if trigger.SelectedRenewal != nil {
		for _, cert := range certs {
			if cert.ID == trigger.SelectedRenewal.CertificateID && cert.Fingerprint == trigger.SelectedRenewal.Fingerprint && cert.Status == "active" {
				return []store.Certificate{cert}, nil
			}
		}
		return nil, errors.New("server: the operator-selected predecessor is no longer active for this identity")
	}
	if trigger.Origin != lifecycleTransitionOriginScheduler {
		return certs, nil
	}
	if trigger.PredecessorFingerprint == "" {
		return nil, fmt.Errorf("server: structured scheduler renewal is missing its selected predecessor for identity %s", trigger.IdentityID)
	}
	for _, cert := range certs {
		if cert.Fingerprint == trigger.PredecessorFingerprint {
			return []store.Certificate{cert}, nil
		}
	}
	return nil, fmt.Errorf(
		"server: scheduler-selected predecessor %s is no longer active for identity %s",
		trigger.PredecessorFingerprint,
		trigger.IdentityID,
	)
}

func rotationTrigger(origin, idempotencyKey, reason string) string {
	if origin == lifecycleTransitionOriginScheduler {
		return "scheduler"
	}
	if origin != "" || strings.HasPrefix(idempotencyKey, "transition:") || !isEventNUID(idempotencyKey) {
		return "manual"
	}
	if strings.HasPrefix(reason, lifecycleARIRenewalReasonPrefix) ||
		strings.HasPrefix(reason, lifecycleUpstreamARIRenewalReasonPrefix) ||
		strings.HasPrefix(reason, lifecycleFixedRenewalReasonPrefix) {
		return "scheduler"
	}
	return "manual"
}

func isEventNUID(value string) bool {
	if len(value) != 22 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return true
}

func nonempty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// sansOf collects the subject alternative names from a parsed certificate.
func sansOf(info certinfo.Info) []string { return info.Names() }

// relayPresence answers whether a tenant runs a network relay (epic E1).
//
// An interface with a test seam rather than a direct store call, because the
// property worth testing is the DECISION — refuse when a relay exists, execute
// when none does, defer when the answer is unknown — and a test that had to
// stand up PostgreSQL to exercise three branches would end up exercising one.
type relayPresence interface {
	TenantHasNetworkRelay(ctx context.Context, tenantID string) (bool, error)
}

// relayPluginCarrierFor returns the store as the relay plugin census reader, or
// nil when no store is assembled, so the classifier never dereferences a nil
// store through an interface that hides it.
func relayPluginCarrierFor(st *store.Store) relayPluginCarrier {
	if st == nil {
		return nil
	}
	return st
}

// cloudRowFallsBackToControlPlane reports whether a relay-vantage row for a
// cloud certificate store (A59) should execute here: the family is one the
// control plane carries natively and the tenant has no network relay enrolled.
// An error reading relay presence answers false, so the work waits rather than
// running where a relay may own it.
func (d *issuanceDispatcher) cloudRowFallsBackToControlPlane(ctx context.Context, tenantID, family string) (bool, error) {
	if !connector.ControlPlaneCarriesNatively(family) || d.relayPresenceSource() == nil {
		return false, nil
	}
	hasRelay, err := d.relayPresenceSource().TenantHasNetworkRelay(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return !hasRelay, nil
}

// relayPresenceSource prefers an injected seam and falls back to the store.
func (d *issuanceDispatcher) relayPresenceSource() relayPresence {
	if d.relayPresence != nil {
		return d.relayPresence
	}
	if d.store != nil {
		return d.store
	}
	return nil
}

// handleRevocationProbeRequest turns an operator's recorded probe request into
// relay probe intents under the request's bucket. Re-delivery converges: the
// intents' IDs derive from the bucket, so a retry queues nothing new.
func (d *issuanceDispatcher) handleRevocationProbeRequest(ctx context.Context, m orchestrator.Message) error {
	var request orchestrator.RevocationProbeRequest
	if err := json.Unmarshal(m.Payload, &request); err != nil {
		return orchestrator.DefiniteNoEffect(fmt.Errorf("server: decode revocation probe request: %w", err))
	}
	if d.revocationProbeNow == nil {
		return orchestrator.DefiniteNoEffect(errors.New("server: revocation health probing is not configured"))
	}
	_, err := d.revocationProbeNow(ctx, m.TenantID, request.Bucket)
	return err
}

// retainedEvidenceID is evidenceID for an event an agent report appends. An
// event an older release retained for the same row carries the ID derived from
// the raw row ID (C0543); a report that arrives again after an upgrade is the
// same event, so it keeps that ID instead of appending a second one.
func (a *agentService) retainedEvidenceID(ctx context.Context, kind, tenantID, idempotencyKey string, outboxID int64) (string, error) {
	id := evidenceID(kind, tenantID, idempotencyKey, outboxID)
	if a == nil || a.log == nil || outboxID <= 0 {
		return id, nil
	}
	legacy := legacyEvidenceID(kind, tenantID, idempotencyKey, outboxID)
	// A failed lookup must fail the write: falling back to the new ID here
	// could append a second event for a report an older release retained.
	_, found, err := a.log.EventByID(ctx, legacy)
	if err != nil {
		return "", fmt.Errorf("server: look up retained evidence %s: %w", kind, err)
	}
	if found {
		return legacy, nil
	}
	return id, nil
}

// siteClosedNotice ends a warning that was still queued when its site was taken out of service.
type siteClosedNotice struct{}

func (siteClosedNotice) Error() string             { return "the site was taken out of service" }
func (siteClosedNotice) SafeDeliveryClass() string { return store.ClosedSiteNotification }
