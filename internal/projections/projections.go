// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/accessweb"
	"trstctl.com/trstctl/internal/cloudentitlements/change"
	"trstctl.com/trstctl/internal/sshcollection"
	"trstctl.com/trstctl/internal/sshtrustrollout"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/connector"
	cryptoboundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	adcsdiscovery "trstctl.com/trstctl/internal/discovery/adcs"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	ephemerallib "trstctl.com/trstctl/internal/ephemeral"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/hostaccounts"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/ownership"
	"trstctl.com/trstctl/internal/pamdiscovery"
	"trstctl.com/trstctl/internal/plugincensus"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/revcacheposture"
	"trstctl.com/trstctl/internal/revocationhealth"
	"trstctl.com/trstctl/internal/rotationcommand"
	"trstctl.com/trstctl/internal/sshkrlreceipt"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/ticketintake"
	"trstctl.com/trstctl/internal/transit"
)

// Event types for the served domain (AN-2). Every served mutation emits one of
// these; the read model is rebuilt by applying them. They are the contract
// between the command side (which appends them) and the projector (which builds
// the read model from them).
const (
	EventTenantRegistered            = "tenant.registered"
	EventTenantOffboarded            = "tenant.offboarded"
	EventOwnerCreated                = "owner.created"
	EventOwnerUpdated                = "owner.updated"
	EventOwnershipAttested           = "owner.ownership_attested"
	EventOwnerReattestationRequested = "owner.reattestation.requested"
	EventOwnershipAssigned           = "ownership.assigned"
	EventOwnershipExceptionGranted   = "ownership.exception.granted"
	EventOwnershipExceptionRevoked   = "ownership.exception.revoked"
	EventOwnershipRoleAsked          = "ownership.role_asked"
	EventOwnershipRoleAnswered       = "ownership.role_answered"
	// I2: an external source's reconciliation against recorded ownership. It
	// carries BOTH halves — what was applied and what was refused — because a
	// replay that reconstructed only the applied half would rebuild an estate
	// with no record of the disagreements somebody still has to resolve.
	EventOwnershipReconciled = "ownership.reconciled"
	// I2: a tenant's standing instruction to re-read its CMDB.
	EventCMDBScheduleConfigured = "cmdb.schedule.configured"
	// AUD-46: the bounded CMDB sweep protocol. Dispatch is the durable first
	// page intent, each page is both coverage evidence and continuation
	// authority, and failure preserves that exact cursor for a retry.
	EventCMDBSweepDispatched   = "cmdb.sweep.dispatched"
	EventCMDBSweepPageObserved = "cmdb.sweep.page_observed"
	EventCMDBSweepFailed       = "cmdb.sweep.failed"
	// I3: a first-class issuance request and every decision on it. The whole
	// point of the object is that a denial and an expiry are DIFFERENT and both
	// visible, so the decision is an event rather than a column somebody
	// overwrote.
	EventIssuanceRequestOpened   = "issuance.request.opened"
	EventIssuanceRequestDecided  = "issuance.request.decided"
	EventIssuanceRequestPrepared = "issuance.request.prepared"
	EventIssuanceRequestIssued   = "issuance.request.issued"
	// I3: a tenant's standing instruction to read its ITSM for
	// certificate-request tickets.
	EventTicketIntakeConfigured = "ticket.intake.configured"
	EventTicketIntakeDeleted    = "ticket.intake.deleted"
	// AUD-47: a ticket sweep is a named chain of signed provider pages. The
	// event log is both the durable checkpoint authority and the outbox repair
	// source after an append/SQL crash window.
	EventTicketIntakeSweepDispatched   = "ticket.intake.sweep.dispatched"
	EventTicketIntakeSweepPageObserved = "ticket.intake.sweep.page_observed"
	EventTicketIntakeSweepFailed       = "ticket.intake.sweep.failed"
	// I4: one typed enrollment refusal. The envelope carries tenant_id and time;
	// PostgreSQL collapses repeats into a tenant-local bounded projection.
	EventEnrollmentDiagnosticObserved = "enrollment.diagnostic.observed"
	// AUD-49: an operator explicitly asked the existing signed D2 workflow to
	// check the target named by one exact diagnosis.
	EventEnrollmentDiagnosticVerificationQueued = "enrollment.diagnostic.verification.queued"
	// I5: one MDM device record joined to one SCEP transaction.
	EventMDMDeviceCorrelated = "mdm.device.correlated"
	// I5: a tenant's standing instruction to re-read an MDM.
	EventMDMPollConfigured = "mdm.poll.configured"
	// B6: the constrained edge sub-CA ledger. The policy event is a segment's
	// opt-in (attestation roots + the identifiers its delegations are scoped
	// to); issued/revoked are the delegated CA's lifecycle; reconciled is one
	// locally-issued leaf reported back to the brain — the record that keeps a
	// no-path host's issuance from being shadow issuance.
	EventEdgeSegmentPolicySet   = "edge.segment.policy_set"
	EventEdgeDelegationIssued   = "edge.delegation.issued"
	EventEdgeDelegationRevoked  = "edge.delegation.revoked"
	EventEdgeIssuanceReconciled = "edge.issuance.reconciled"
	// F4: one sweep of an AD CS certificate database, summarized by disposition.
	EventADCSDatabaseIngested = "adcs.ca_database.ingested"
	// A162: an operator asked one exact relay to read one CA's database.
	EventADCSDatabaseCollectionRequested = "adcs.ca_database.collection_requested"
	// A163: a rogue certificate found in CT, revoked at the CA that issued it.
	EventRogueCertificateRevocationRequested = "rogue.certificate.revocation_requested"
	EventRogueCertificateRevokedAtIssuer     = "rogue.certificate.revoked_at_issuer"
)

// edgeIssuanceCertNamespace derives stable inventory row ids for reconciled
// edge leaves, so direct projection and tail replay converge on one row.
var edgeIssuanceCertNamespace = uuid.MustParse("7be1a6f4-52f0-5c2e-9d61-8a7ce3f14b02")

const (
	// DiscoveryTargetResultsEventSchemaVersion adds bounded per-target outcomes
	// to discovery.run.completed. Version 1 remains readable for every historical
	// aggregate-only completion.
	DiscoveryTargetResultsEventSchemaVersion = 2
	// DiscoveryDiagnosticsSchemaVersion records that completion
	// errors were rendered from closed classifications before reaching the log.
	DiscoveryDiagnosticsSchemaVersion = 3
	// DiscoveryAttackPathFindingSchemaVersion carries the observed pin refusal
	// separately from editable finding metadata.
	DiscoveryAttackPathFindingSchemaVersion = 2

	// I2: an operator closing an ownership disagreement. An event because the
	// resolution is a JUDGMENT — which side was right and why — and a
	// judgment that lives only in a mutable column cannot be audited later.
	EventOwnershipConflictResolved = "ownership.conflict.resolved"
	// A95: the customer's side of Provider emergency access.
	EventProviderAccessPolicySet = "tenant.provider_access.policy_set"
	EventProviderAccessConsented = "tenant.provider_access.consented"
	// Owner decision 2026-10-24 (A120/A130/A132): whether the control plane may
	// generate a subject private key for a requester in this tenant.
	EventControlPlaneKeygenSet = "tenant.control_plane_keygen.set"
	// EventACMECAAPolicySet records the tenant's CAA issuer setting (M0084).
	EventACMECAAPolicySet = "tenant.acme_caa_policy.set"
	// EventSingleOperatorSet records the tenant's single-operator setting: whether
	// the lone operator of the tenant may approve their own requests.
	EventSingleOperatorSet = "tenant.single_operator.set"
	// EventProviderPermissionsSet records what the tenant allows or refuses a
	// managed-service provider to do to it, class by class.
	EventProviderPermissionsSet = "tenant.provider_permissions.set"
	// EventProviderWorkOpened and EventProviderWorkEnded record the limited time in which a
	// provider's operator works in the tenant under their own name.
	EventProviderWorkOpened = "tenant.provider_work.opened"
	EventProviderWorkEnded  = "tenant.provider_work.ended"
	// EventProviderWorkAction records one change made in a work session.
	EventProviderWorkAction = "tenant.provider_work.action"
	// EventProviderHostAction records what a provider did in the tenant from its host. It is
	// history only: no read model is built from it.
	EventProviderHostAction = "tenant.provider_host_action"
	// A5: a staged agent-upgrade campaign and every state change on it. The
	// halt is the product, so it is an event: an automatic halt that lived only
	// in a mutable column could not be audited after the fact.
	EventAgentUpgradeCampaignOpened   = "agent.upgrade.campaign.opened"
	EventAgentUpgradeCampaignAdvanced = "agent.upgrade.campaign.advanced"
	EventAgentUpgradeRingAssigned     = "agent.upgrade.ring.assigned"
	// An agent says whether it can be upgraded, or what its upgrade guard
	// did. A type of its own, because readers of released versions hold the
	// heartbeat to a closed shape.
	EventAgentUpgradeReported       = "agent.upgrade.reported"
	EventAgentUpgradeRingDispatched = "agent.upgrade.ring.dispatched"
	EventOwnerDeleted               = "owner.deleted"
	EventIssuerCreated              = "issuer.created"
	EventIdentityCreated            = "identity.created"
	EventIdentityIssued             = "identity.issued"
	EventIdentityDeployed           = "identity.deployed"
	EventIdentityUndeployed         = "identity.undeployed"
	// EventIdentityRenewalPaused / Resumed record an operator's rollback pausing
	// automatic renewal of one identity on one target, and the operator's
	// resume (B4-8). The resume event is the audit record of that decision.
	EventIdentityRenewalPaused  = "identity.renewal_paused"
	EventIdentityRenewalResumed = "identity.renewal_resumed"
	// EventIdentityReplacementEnded records that a replacement no longer serves its
	// site, so the identity it replaced is renewed there again.
	EventIdentityReplacementEnded = "identity.replacement_ended"
	// EventIdentityProfileChanged records the reviewed choice of the certificate
	// profile an identity's issuance and renewals follow.
	EventIdentityProfileChanged     = "identity.profile_changed"
	EventIdentityRevoked            = "identity.revoked"
	EventIdentityRenewing           = "identity.renewing"
	EventIdentityRenewed            = "identity.renewed"
	EventIdentityRenewalFailed      = "identity.renewal_failed"
	EventIdentityRenewalRecovered   = "identity.renewal_recovered"
	EventIdentityRetired            = "identity.retired"
	EventIdentityHandedOver         = "identity.handed_over"
	EventIdentityTakenBack          = "identity.taken_back"
	EventCertificateRecorded        = "certificate.recorded"
	EventCertificateCustodyAttested = "certificate.custody.attested"
	// EventCertificateCustodyDeviceAttested records a device-bound custody
	// claim proven at issuance by the TPM that holds the key (A131).
	EventCertificateCustodyDeviceAttested = "certificate.custody.device_attested"
	// CertificateApprovalEventSchemaVersion adds both the exact one-shot
	// approval and the privacy-stable command binding recomputed from the issued
	// certificate. Version 1 remains replayable for ordinary inventory and
	// historical issuance events. The incomplete draft v2 shape is deliberately
	// not accepted because it could attach authority A to certificate B.
	CertificateApprovalEventSchemaVersion = 3
	// CertificateValidityEventSchemaVersion adds the actual mint-time validity anchor.
	// Old inventory and approval schemas remain closed and independently replayable.
	CertificateValidityEventSchemaVersion = 4
	// CertificateObservationEventSchemaVersion records imports without claiming a mint.
	CertificateObservationEventSchemaVersion = 5
	// CertificateAgentCSRRefSchemaVersion is the host agent's CSR certificate
	// whose issuance_idempotency_key names its job by the tenant's keyed
	// reference (agentcsr:v2:<ref>:<slot>:<digest>), never by the raw outbox
	// row ID (C0543, M0067). Its field set is version 4's, with the validity
	// anchor optional. The key is strict in both directions: version 6 carries
	// the reference shape, and no earlier version may. Earlier versions keep
	// their legacy key (agentcsr:<job>:...) for replay.
	CertificateAgentCSRRefSchemaVersion  = 6
	EventCertificateRevoked              = "certificate.revoked"
	EventKeyCompromiseCAEffectCompleted  = "identity.key_compromise_ca_effect_completed"
	EventKeyCompromiseEffectRetried      = "identity.key_compromise_effect_retried"
	EventCertificateExpiring             = "certificate.expiring"
	EventCertificateSuperseded           = "certificate.superseded"
	EventCertificateReprotectionCutover  = "certificate.reprotection_cutover"
	EventCAIssuedCertificate             = caevent.EventCAIssuedCertificate
	EventCACertificateInventoryRecovered = caevent.EventCACertificateInventoryRecovered
	EventCACertificateTakenBack          = caevent.EventCACertificateTakenBack
	EventCACertificateRevoked            = "ca.certificate.revoked"
	EventCACeremonyStarted               = "ca.ceremony.started"
	EventCACeremonyApproved              = "ca.ceremony.approved"
	EventCACeremonyCancelled             = "ca.ceremony.cancelled"
	EventCARootCreated                   = "ca.root.created"
	EventCAAuthorityImported             = caevent.EventCAAuthorityImported
	EventCAAuthorityRotated              = "ca.authority.rotated"
	EventCAAuthorityRekeyed              = caevent.EventCAAuthorityRekeyed
	// EventCAAuthorityRevoked records the administrative revocation of a
	// signer-backed CA authority's key (A128).
	EventCAAuthorityRevoked = "ca.authority.revoked"
	// EventCAAuthorityLastCRLPublished records that custodians had the last
	// revocation list of a replaced CA published.
	EventCAAuthorityLastCRLPublished    = "ca.authority.last_crl_published"
	EventCAAuthorityHorizonAlerted      = "ca.authority.horizon_alerted"
	EventCAIntermediateCreated          = caevent.EventCAIntermediateCreated
	EventCAIntermediateCSRSignRequested = "ca.intermediate_csr.sign_requested"
	EventCAIntermediateCSRIssued        = caevent.EventCAIntermediateCSRIssued
	EventCAEndEntityIssued              = caevent.EventCAEndEntityIssued
	EventCACrossSigned                  = caevent.EventCACrossSigned
	EventBreakglassIssued               = "breakglass.issued"
	EventBreakglassCARotated            = "breakglass.ca.rotated"
	EventBreakglassCACrossSigned        = "breakglass.ca.cross_signed"
	EventCRLPublished                   = "ca.crl.published"
	EventOCSPResponderRotated           = "ca.ocsp_responder.rotated"
	EventAgentHeartbeat                 = "agent.heartbeat"
	EventAgentCertEnrolled              = "agent.cert.enrolled"
	EventAgentCertLegacyBound           = "agent.cert.legacy_bound"
	EventAgentCertRenewed               = "agent.cert.renewed"
	EventAgentCertRevoked               = "agent.cert.revoked"
	EventAgentOffboarded                = "agent.offboarded"
	EventAgentRolesGranted              = "agent.roles.granted"           // A191; signed by agent.cert.renewed schema 2
	EventKMIPClientRegistered           = "kmip.client.registered"        // A197
	EventKMIPClientEnrollmentIssued     = "kmip.client.enrollment_issued" // A197
	EventKMIPClientEnrolled             = "kmip.client.enrolled"          // A197
	EventKMIPClientRemoved              = "kmip.client.removed"           // A197
	EventProfileCreated                 = "profile.created"
	EventProfileUpdated                 = "profile.updated"
	EventDiscoverySegmentUpserted       = "discovery.segment.upserted"
	EventDiscoverySourceUpserted        = "discovery.source.upserted"
	EventDiscoveryScheduleUpserted      = "discovery.schedule.upserted"
	EventDiscoverySchedulePaused        = "discovery.schedule.paused"
	EventDiscoveryScheduleResumed       = "discovery.schedule.resumed"
	EventDiscoveryScheduleRetired       = "discovery.schedule.retired"
	EventSSHTrustCollectionQueued       = "ssh.trust_collection.queued"
	EventInspectionDiscoveryQueued      = "discovery.inspection.queued"
	EventDiscoveryRunQueued             = "discovery.run.queued"
	EventDiscoveryRunStarted            = "discovery.run.started"
	EventDiscoveryFindingRecorded       = "discovery.finding.recorded"
	EventDiscoveryFindingTriageChanged  = "discovery.finding.triage_changed"
	// EventDiscoveryFindingProviderAction records one step of an action taken at
	// the provider on what a finding names: revoking an OAuth grant or blocking
	// its application (A170, A171).
	EventDiscoveryFindingProviderAction = "discovery.finding.provider_action"
	EventDiscoveryRunCompleted          = "discovery.run.completed"
	EventADCSInventoryObserved          = "adcs.template.inventory.observed"
	EventADCSTemplateDriftObserved      = "adcs.template.drift"
	EventADCSTemplateDriftWorsened      = "adcs.template.drift.worsened"
	EventRevocationProbeQueued          = "revocation.probe.queued"
	EventRevocationHealthObserved       = "revocation.health.observed"
	EventMigrationRunRecorded           = "migration.run.recorded"
	// The start and the steps of a run that a person leads (migration.Led). Names of their
	// own, which a release without these runs skips instead of driving them.
	EventMigrationLedRunStarted            = "migration.led_run.started"
	EventMigrationLedRunAdvanced           = "migration.led_run.advanced"
	EventACMEDNS01ProviderConfigUpserted   = "acme.dns01.provider_config.upserted"
	EventACMEDNS01ProviderConfigDeleted    = "acme.dns01.provider_config.deleted"
	EventACMEDNS01Preflighted              = "acme.dns01.preflighted"
	EventACMEDNS01RecordPresented          = "acme.dns01.record.presented"
	EventACMEDNS01RecordCleaned            = "acme.dns01.record.cleaned"
	EventACMEUpstreamAuthorizationObserved = "acme.dns01.upstream.authorization.observed"
	EventEndpointVerified                  = "endpoint.verification.observed"
	// EventEndpointTrafficObserved and EventEndpointTrafficUnobserved record a
	// replaced endpoint's wire evidence (X3-L1): an observer saw new
	// connections at it after the replacement went live, or its window
	// passed without any.
	EventEndpointTrafficObserved             = "endpoint.traffic.observed"
	EventEndpointTrafficUnobserved           = "endpoint.traffic.unobserved"
	EventMDMSCEPPolicyUpserted               = "mdm.scep_policy.upserted"
	EventMDMSCEPPolicyDeleted                = "mdm.scep_policy.deleted"
	EventMDMSCEPChallengeRotated             = "mdm.scep_challenge.rotated"
	EventWorkloadAttesterTrustSourceUpserted = "workload.attester_trust_source.upserted"
	EventWorkloadAttesterTrustSourceRotated  = "workload.attester_trust_source.rotated"
	EventWorkloadAttesterTrustSourceRevoked  = "workload.attester_trust_source.revoked"
	EventWorkloadAttesterTrustSourceDeleted  = "workload.attester_trust_source.deleted"
	EventComplianceReportScheduleUpserted    = "compliance.report_schedule.upserted"
	EventComplianceReportRunRecorded         = "compliance.report_run.recorded"
	EventSecretRotationScheduleUpserted      = "secret.rotation_schedule.upserted"
	EventSecretRotationSchedulePaused        = "secret.rotation_schedule.paused"
	EventSecretRotationScheduleResumed       = "secret.rotation_schedule.resumed"
	EventSecretRotationScheduleRetired       = "secret.rotation_schedule.retired"
	EventSecretRotationScheduleRan           = "secret.rotation_schedule.ran"
	// Static-provider rotation commands (A14/A15): one queued event opens the
	// durable command and its outbox intent; one advanced event per phase.
	EventSecretStaticRotationQueued               = "secret.static_rotation.queued"
	EventSecretStaticRotationAdvanced             = "secret.static_rotation.advanced"
	EventNotificationRead                         = "notification.read"
	EventNotificationChannelUpserted              = "notification.channel.upserted"
	EventNotificationChannelDeleted               = "notification.channel.deleted"
	EventNotificationRoutingPolicyUpserted        = "notification.routing_policy.upserted"
	EventNotificationRoutingPolicyDeleted         = "notification.routing_policy.deleted"
	EventNotificationThresholdDelivered           = "notification.threshold.delivered"
	EventNotificationTestQueued                   = "notification.test.queued"
	EventNotificationDeliveryRecorded             = "notification.delivery.recorded"
	EventCBOMAssetObserved                        = "cbom.asset.observed"
	EventCBOMAssetsObserved                       = "cbom.assets.observed"
	EventCBOMTLSAssessed                          = "cbom.tls.assessed"
	EventCBOMSourceReconciled                     = "cbom.source.reconciled"
	EventCBOMImportReconciled                     = "cbom.import.reconciled"
	EventLicensedCryptoMigrationStarted           = "licensed_crypto.migration.started"
	EventLicensedCryptoMigrationAssetCompleted    = "licensed_crypto.migration.asset_completed"
	EventLicensedCryptoMigrationRollbackCompleted = "licensed_crypto.migration.rollback_completed"
	EventDeploymentTargetUpserted                 = "deployment_target.upserted"
	EventDeploymentTargetDeleted                  = "deployment_target.deleted"
	EventIdentityConnectorTargetBound             = "identity.connector_target_bound"
	EventApplicationCatalogReviewed               = "application.catalog_reviewed"
	EventApplicationBackendsReviewed              = "application.backends_reviewed"
	EventApplicationRecheckRequested              = "application.recheck_requested"
	EventConnectorDeliveryRecorded                = "connector.delivery.recorded"
	EventLifecycleRotationRecorded                = "lifecycle.rotation.recorded"
	EventOutboxReconciliationConflictRecorded     = "outbox.reconciliation_conflict.recorded"
	EventIncidentExecutionRecorded                = "incident.execution.recorded"
	EventIncidentFleetReissuanceRecorded          = "incident.fleet_reissuance.recorded"
	EventRemediationPlaybookRunRecorded           = "remediation.playbook_run.recorded"
	EventResponseIntegrationDispatched            = "response.integration.dispatched"
	EventAuditFeedDestinationConfigured           = "audit.feed.destination.configured"
	EventAuditFeedScheduleChecked                 = "audit.feed.schedule.checked"
	EventAuditFeedBatchQueued                     = "audit.feed.batch.queued"
	EventAuditFeedBatchDelivered                  = "audit.feed.batch.delivered"
	EventAuditFeedBatchFailed                     = "audit.feed.batch.failed"
	EventPrivacySubjectErased                     = "privacy.subject.erased"
	EventHistoryTenantDataRewriteContinuity       = "history.tenant_data_rewrite.continuity"
	EventPrivacyRetentionEnforced                 = "privacy.retention.enforced"
	EventPrivacyArchiveErasureAttested            = "privacy.archive_erasure.attested"
	EventTenantMemberUpserted                     = "tenant.member.upserted"
	EventTenantMemberOffboarded                   = "tenant.member.offboarded"
	// EventTenantMemberLoginSourceBound binds a member record to the browser
	// login source of a sign-in (C0065).
	EventTenantMemberLoginSourceBound = "tenant.member.login_source_bound"
	// EventSCIMWritebackRecorded is the audit record of one directory
	// writeback (A73): what trstctl wrote to the directory's User for a
	// member an operator changed here, and whether the readback agreed.
	EventSCIMWritebackRecorded = "scim.writeback.recorded"
	// EventLDAPWritebackRecorded is the audit record of one LDAP directory
	// writeback (A83): a member change an operator made in trstctl applied to
	// the directory's role groups.
	EventLDAPWritebackRecorded = "ldap.writeback.recorded" // #nosec G101 -- an event type name, not a credential (CWE-798)
	EventAPITokenCreated       = "api_token.created"
	EventAPITokenRevoked       = "api_token.revoked"
	EventHoneyTokenCreated     = "honeytoken.created"
	EventHoneyTokenTriggered   = "honeytoken.triggered"
	EventHoneyTokenRevoked     = "honeytoken.revoked"
	// EventHoneyTokenWatchGapOpened and EventHoneyTokenWatchGapClosed bound a
	// decoy login's monitoring gap (Q6-L10).
	EventHoneyTokenWatchGapOpened      = "honeytoken.watch_gap.opened"
	EventHoneyTokenWatchGapClosed      = "honeytoken.watch_gap.closed"
	EventAWSHoneyTokenCreated          = "honeytoken.aws.created"
	EventAWSHoneyScanPage              = "honeytoken.aws.scan_page"
	EventAWSHoneyTrailObjectScanned    = "honeytoken.aws.trail_object_scanned"
	EventAWSHoneyTokenRearmed          = "honeytoken.aws.rearmed"
	EventPAMSessionStarted             = "pam.session.started"
	EventPAMTargetRegistered           = "pam.target.registered"
	EventPAMTargetDisabled             = "pam.target.disabled"
	EventPAMTargetUpdated              = "pam.target.updated"
	EventPAMSessionActivationRequested = "pam.session.activation_requested"
	// EventPAMSessionActivationRepeated is the same for another try with an approval that an
	// earlier try gave back. It has a name of its own: the last release knows no approval that
	// was given back, takes it as spent and refuses the name above for it; it skips this one.
	EventPAMSessionActivationRepeated   = "pam.session.activation_repeated"
	EventPAMSSHSigningRecoveryRequested = "pam.session.ssh_signing_recovery_requested"
	EventPAMSSHSigningRecovered         = "pam.session.ssh_signing_recovered"
	EventPAMSessionActivationReleased   = "pam.session.activation_released"
	EventPAMSessionTargetCleanup        = "pam.session.target_cleanup"
	EventPAMSessionExpired              = "pam.session.expired"
	EventPAMSessionRevocationRequested  = "pam.session.revocation_requested"
	EventPAMSessionRevocationFailed     = "pam.session.revocation_failed"
	EventPAMSessionRevoked              = "pam.session.revoked"
	EventPAMRecordingChunkStored        = "pam.session.recording_chunk_stored"
	EventPAMRecordingChunkRewrapped     = "pam.session.recording_chunk_rewrapped"
	EventPAMRecordingSealed             = "pam.session.recording_sealed"
	EventPAMSessionGatewayEnded         = "pam.session.gateway_ended"
	// A273-O4: the rotation a web console session's end queued for its
	// console account.
	EventPAMSessionAccountRotationQueued = "pam.session.account_rotation_queued"
	EventPAMRecordingLegalHold           = "pam.session.recording_legal_hold"
	EventPAMRecordingDeleted             = "pam.session.recording_deleted"
	EventPAMRecordingHoldAdded           = "pam.session.recording_hold_added"
	EventPAMRecordingHoldRemoved         = "pam.session.recording_hold_removed"
	// A274: the sign-ins a bypass detection run read, and their purge.
	EventPAMSignInsCollected = "pam.signin.collected"
	EventPAMSignInsPurged    = "pam.signin.records_purged"
	// A276: a brokered account flagged as orphaned or unused, the flag
	// cleared, and the approved action that resolved it.
	EventPAMAccountFlagged      = "pam.account.flagged"
	EventPAMAccountFlagCleared  = "pam.account.flag_cleared"
	EventPAMAccountFlagActioned = "pam.account.flag_actioned"
	EventPAMRecordingRead       = "pam.session.recording_read"
	// EventPAMRecordingSearched (A275): who searched the tenant's recordings,
	// for what (masked), and what the search found.
	EventPAMRecordingSearched    = "pam.recording.searched"
	EventPAMAccountHealthChecked = "pam.account.health_checked"
	EventPAMTemplateSaved        = "pam.template.saved"
	EventPAMCommandBlocked       = "pam.command.blocked"
	// EventPAMCommandAlerted (A275): a command only alert rules matched ran
	// once this was recorded; its projection queues the risk alert.
	EventPAMCommandAlerted         = "pam.command.alerted"
	EventPAMCommandReviewRequested = "pam.command.review_requested"
	EventPAMCommandReviewDecided   = "pam.command.review_decided"
	EventPAMTemplateDeleted        = "pam.template.deleted"
	EventPAMFolderSaved            = "pam.folder.saved"
	// A278: a gateway pool at a revision (its members, each draining or
	// not), and its deletion.
	EventPAMGatewayPoolSaved       = "pam.gateway_pool.saved"
	EventPAMGatewayPoolDeleted     = "pam.gateway_pool.deleted"
	EventPAMFolderDeleted          = "pam.folder.deleted"
	EventPAMTargetFolderSet        = "pam.target.folder_set"
	EventPAMEmergencyRespondersSet = "pam.emergency.responders_set"
	// A responder leaves the list on their own, leaving every other entry and
	// its author as they were: the member who named them was offboarded.
	EventPAMEmergencyResponderRemoved = "pam.emergency.responder_removed"
	EventPAMEmergencyOpened           = "pam.emergency.opened"
	// An emergency opening that could not complete: the grant says no access
	// was given.
	EventPAMEmergencyFailed        = "pam.emergency.failed"
	EventPAMEmergencyReviewed      = "pam.emergency.reviewed"
	EventPAMDiscoverySourceSaved   = "pam.discovery.source_saved"
	EventPAMDiscoverySourceDeleted = "pam.discovery.source_deleted"
	EventPAMDiscoveryRunCompleted  = "pam.discovery.run_completed"
	EventPAMDiscoveryImported      = "pam.discovery.imported"
	EventPAMDiscoveryDismissed     = "pam.discovery.dismissed"
	EventPAMCheckoutRevealed       = "pam.checkout.revealed"
	// EventPAMCheckoutEmergencyReleased (A272) is a break-glass account's
	// credential released once to a named responder under emergency access,
	// with no review; its grant notifies every approver.
	EventPAMCheckoutEmergencyReleased             = "pam.checkout.emergency_released"
	EventPAMCheckoutEnded                         = "pam.checkout.ended"
	EventMachineSessionStarted                    = "secrets.session.started"
	EventMachineSessionRevoked                    = "secrets.session.revoked"
	EventMachineAuthMethodDisabled                = "secrets.auth_method.disabled"
	EventMachineAuthMethodEnabled                 = "secrets.auth_method.enabled"
	EventNHIAccessReviewCampaignStarted           = "nhi.access_review.campaign.started"
	EventNHIAccessReviewItemDecided               = "nhi.access_review.item.decided"
	EventPQCMigrationCampaignStarted              = "pqc.migration_campaign.started"
	EventPQCMigrationCampaignUpdated              = "pqc.migration_campaign.updated"
	EventPQCMigrationCampaignFindingDispositioned = "pqc.migration_campaign.finding_dispositioned"
	EventPQCMigrationCampaignClosed               = "pqc.migration_campaign.closed"
	// PQC pilot waves (A28/A29): a staged post-quantum handshake proof that
	// halts the instant a wave's evidence says to.
	EventPQCPilotStarted                    = "pqc.pilot.started"
	EventPQCPilotWaveDispatched             = "pqc.pilot.wave_dispatched"
	EventPQCPilotWaveAssessed               = "pqc.pilot.wave_assessed"
	EventPQCPilotReportSigned               = "pqc.pilot.report_signed"
	EventPQCPilotWaveTrafficChecked         = "pqc.pilot.wave_traffic_checked" // X3-L5: a wave's observed-traffic gate closed
	EventAccessChangeRequestCreated         = "access.change_request.created"
	EventAccessChangeRequestDecided         = "access.change_request.decided"
	EventTenantKeyDomainMigrationStarted    = "tenant.key_domain.migration_started"
	EventTenantKeyDomainMigrationProgressed = "tenant.key_domain.migration_progressed"
	EventTenantKeyDomainMigrationCompleted  = "tenant.key_domain.migration_completed"
	EventTenantKeyDomainMigrationFailed     = "tenant.key_domain.migration_failed"
	EventTenantKeyDomainSealRequested       = "tenant.key_domain.seal_requested"
	EventTenantKeyDomainSealFailed          = "tenant.key_domain.seal_failed"
	EventTenantKeyDomainSealed              = "tenant.key_domain.sealed"
	EventTenantKeyDomainUnsealRequested     = "tenant.key_domain.unseal_requested"
	EventTenantKeyDomainUnsealed            = "tenant.key_domain.unsealed"
	EventTenantKeyDomainRotationStarted     = "tenant.key_domain.rotation_started"
	EventTenantKeyDomainRotationProgressed  = "tenant.key_domain.rotation_progressed"
	EventTenantKeyDomainRotationCompleted   = "tenant.key_domain.rotation_completed"
	EventTenantKeyDomainRotationFailed      = "tenant.key_domain.rotation_failed"
	EventRestoreDrillRecorded               = "backup.restore_drill.recorded"
	// A126: transit lifecycle facts. Schema 1 was an audit record naming only
	// the key and projects nothing; schema 2 is the fact (key, kind, version)
	// under the fact ID the transit service saved with the version's material.
	EventTransitKeyCreated = transit.EventKeyCreated
	EventTransitKeyRotated = transit.EventKeyRotated
	// C0104: a trim or delete of transit key material, recorded the same way.
	EventTransitKeyTrimmed = transit.EventKeyTrimmed
	EventTransitKeyDeleted = transit.EventKeyDeleted

	// initialIdentityStatus is the lifecycle status a newly-created identity
	// holds until a transition moves it (matches the identities.status column
	// default and orchestrator.StateRequested).
	initialIdentityStatus = "requested"
)

// ADCSTemplateDriftEventSchemaVersion is the first projectable AD CS drift
// shape. Legacy v1 events were append-only maps with no run/source authority;
// they remain replayable as no-ops instead of being fabricated into findings.
const ADCSTemplateDriftEventSchemaVersion = 2

// V1 horizon events were audit-only and followed the SQL stamp. V2 is the
// retained command authority for the stamp and notification outbox intent.
const CAAuthorityHorizonAlertEventSchemaVersion = 2

// ProfileEventSchemaVersion is the first profile event shape that carries the full
// certificate_profiles row. Version 1 profile events were audit-only
// name/version breadcrumbs.
const ProfileEventSchemaVersion = 2

// CRLPublishedEventSchemaVersion is the first ca.crl.published shape that carries
// CRL artifact metadata for full, sharded, and delta CRLs. Version 1 was
// audit-only metadata and version 2 rebuilt only the legacy full CRL row.
const CRLPublishedEventSchemaVersion = 3

// LifecycleEventSchemaVersion is the first identity lifecycle payload shape that
// can carry the served request Idempotency-Key used to bind async outbox effects.
const LifecycleEventSchemaVersion = 2

// LifecycleSideEffectEventSchemaVersion is the first identity lifecycle payload
// shape that carries the replayable outbox side-effect payload and event-derived
// idempotency key. Older lifecycle events are reconciled through the legacy
// metadata-only fallback.
const LifecycleSideEffectEventSchemaVersion = 3

// LifecycleApprovalEventSchemaVersion carries the exact one-shot approval use.
// Rebuild consumes the same request while applying the lifecycle event, so the
// live path and a zero-state replay produce identical authority state.
const LifecycleApprovalEventSchemaVersion = 4

// LifecycleIssuanceEventSchemaVersion carries the exact profile revision and
// clamped TTL for an issuance that does not require an approval. Like v4, its
// outbox body is derived from the canonical outer event instead of being copied
// into side_effect.payload.
const LifecycleIssuanceEventSchemaVersion = 5

// LifecycleOwnershipReadinessEventSchemaVersion binds a deployed/renewed/recovered event
// to the exact current owner attestation or active exception that authorized the
// steady-state edge. Earlier history remains readable; new served writes never
// emit a steady-state event without this proof when the cadence gate is enabled.
const LifecycleOwnershipReadinessEventSchemaVersion = 6

// LifecycleCompletedSideEffectEventSchemaVersion records that a trusted remote
// executor already completed the external connector operation before reporting
// the lifecycle edge. The event retains an event-derived side-effect identity as
// immutable audit evidence, but warm enqueue and boot reconciliation must never
// execute that effect a second time.
const LifecycleCompletedSideEffectEventSchemaVersion = 7

// LifecycleKeyCompromiseEventSchemaVersion binds CA publication and an exact
// host containment job to one reviewed revocation event. Each receiver keeps
// its own result; the queued host receipt is projected from this same event.
const LifecycleKeyCompromiseEventSchemaVersion = 8

// LifecycleRenewalFailureRefEventSchemaVersion is the identity.renewal_failed
// transition whose retained alert names the failed host job by the tenant's
// keyed reference instead of the raw outbox row (C0543, M0067). Only a failure
// that carries a host job is written at this version; the other transitions and
// a failure without a job keep their versions.
const LifecycleRenewalFailureRefEventSchemaVersion = 10

// LifecycleSelectedRenewalEventSchemaVersion pins an inventory-selected renewal to one leaf and route.
const LifecycleSelectedRenewalEventSchemaVersion = 11

// OwnerDepthEventSchemaVersion is the first owner.created/owner.updated shape
// that carries the complete I1 application model. V1 remains readable and is
// deliberately applied as a basic-field update so absent legacy fields cannot
// erase depth added after migration.
const OwnerDepthEventSchemaVersion = 2

// CAAuthorityCreatedEventSchemaVersion is the first CA create/import event shape
// that carries the full ca_authorities row. Version 1 events were audit-only
// breadcrumbs and cannot rebuild the authority read model.
const CAAuthorityCreatedEventSchemaVersion = caevent.CAAuthorityCreatedEventSchemaVersion

// PrivacySubjectErasedOperationEventSchemaVersion is the first
// privacy.subject.erased shape that binds the durable operation and canonical
// authenticated command. Version 1 events remain replayable but cannot act as
// an AN-5 receiver.
const PrivacySubjectErasedOperationEventSchemaVersion = 2

// PrivacySubjectErasedEventSchemaVersion is the current privacy.subject.erased
// shape. Version 3 adds the closed, non-PII disposition of every append-recovery
// fence changed by the SQL preparation, so cold history proves why no raw
// command can be resurrected after erasure.
const PrivacySubjectErasedEventSchemaVersion = 3

// Payloads. Each carries everything needed to reconstruct the read-model row
// (the surrogate id included), so a replay is deterministic. created_at is NOT a
// payload field: it is the event's own time, set by the projector, so a rebuild
// reproduces it exactly.

// OwnerCreated is the payload of an owner.created event.
type OwnerCreated struct {
	ID              string   `json:"id"`
	Kind            string   `json:"kind"`
	Name            string   `json:"name"`
	Email           string   `json:"email"`
	ApplicationID   string   `json:"application_id,omitempty"`
	Service         string   `json:"service,omitempty"`
	BusinessUnit    string   `json:"business_unit,omitempty"`
	Environment     string   `json:"environment,omitempty"`
	EscalationChain []string `json:"escalation_chain,omitempty"`
}

// OwnerUpdated is the payload of an owner.updated event.
type OwnerUpdated struct {
	ID              string   `json:"id"`
	Kind            string   `json:"kind"`
	Name            string   `json:"name"`
	Email           string   `json:"email"`
	ApplicationID   string   `json:"application_id,omitempty"`
	Service         string   `json:"service,omitempty"`
	BusinessUnit    string   `json:"business_unit,omitempty"`
	Environment     string   `json:"environment,omitempty"`
	EscalationChain []string `json:"escalation_chain,omitempty"`
}

type OwnershipAttested struct {
	OwnerID     string    `json:"owner_id"`
	AttestedBy  string    `json:"attested_by"`
	AttestedAt  time.Time `json:"attested_at"`
	ModelDigest string    `json:"model_digest"`
}

// OwnershipAssigned records one attributed bulk accountability decision. The
// canonical inventory ids keep the event independent of any one read-model
// table, while the projector synchronizes native identity/certificate owner
// fields where lifecycle admission depends on them.
type OwnershipAssigned struct {
	OwnerID      string    `json:"owner_id"`
	InventoryIDs []string  `json:"inventory_ids"`
	Reason       string    `json:"reason"`
	AssignedBy   string    `json:"assigned_by"`
	AssignedAt   time.Time `json:"assigned_at"`
}

const (
	MaxOwnershipAssignmentAssets            = 100
	MaxOwnershipAssignmentInventoryIDLength = 1024
	MaxOwnershipAssignmentSourceLength      = 128
	MaxOwnershipAssignmentReasonLength      = 2000
	MaxOwnershipAssignmentPrincipalLength   = 512
)

type OwnerReattestationRequested struct {
	OwnerID              string     `json:"owner_id"`
	VerifiedFor          *time.Time `json:"verified_for,omitempty"`
	DueAt                time.Time  `json:"due_at"`
	RequestedAt          time.Time  `json:"requested_at"`
	CadenceSeconds       int        `json:"cadence_seconds"`
	OwnerName            string     `json:"owner_name"`
	OwnerEmail           string     `json:"owner_email,omitempty"`
	EscalationRecipients []string   `json:"escalation_recipients,omitempty"`
	// Lapse is what a missing confirmation does to certificates in service: OwnershipLapseRenew
	// or OwnershipLapseStop. An event of version 0.7.5 or earlier does not say it.
	Lapse string `json:"lapse,omitempty"`
}

// What a missing confirmation of an owner record does to certificates in service.
const (
	OwnershipLapseRenew = "renew"
	OwnershipLapseStop  = "stop"
)

type OwnershipExceptionGranted struct {
	ID         string    `json:"id"`
	IdentityID string    `json:"identity_id"`
	Reason     string    `json:"reason"`
	GrantedBy  string    `json:"granted_by"`
	GrantedAt  time.Time `json:"granted_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Roles of a person in an owner record. A person answers for one role at a time.
const (
	OwnerRoleOwner  = "owner"
	OwnerRoleBackup = "backup"
)

// Answers a named person can give to a request for acceptance.
const (
	RoleAnswerAccepted = "accepted"
	RoleAnswerDeclined = "declined"
)

// MaxRoleAnswerReasonLength bounds the reason of a declined role.
const MaxRoleAnswerReasonLength = 2000

// OwnershipRoleAsked records that one named person was asked to accept a role in an owner
// record. The person is held by reference, as the responder of an expiry warning is. Reminder
// marks the second request that goes out when the first stayed unanswered.
type OwnershipRoleAsked struct {
	OwnerID   string `json:"owner_id"`
	Role      string `json:"role"`
	PersonRef string `json:"person_ref"`
	// AskedByRef is the reference of the person who made the request, empty for a reminder.
	AskedByRef string    `json:"asked_by_ref,omitempty"`
	AskedAt    time.Time `json:"asked_at"`
	Reminder   bool      `json:"reminder,omitempty"`
}

// OwnershipRoleAnswered records the answer of the named person themself.
type OwnershipRoleAnswered struct {
	OwnerID    string    `json:"owner_id"`
	Role       string    `json:"role"`
	PersonRef  string    `json:"person_ref"`
	Answer     string    `json:"answer"`
	Reason     string    `json:"reason,omitempty"`
	AnsweredAt time.Time `json:"answered_at"`
}

type OwnershipExceptionRevoked struct {
	ID        string    `json:"id"`
	RevokedBy string    `json:"revoked_by"`
	Reason    string    `json:"reason"`
	RevokedAt time.Time `json:"revoked_at"`
}

// AgentUpgradeCampaignOpened is the payload of agent.upgrade.campaign.opened (A5).
//
// Artifacts is the operator-published download set for the target version.
// Empty means an OBSERVE-ONLY campaign: rings gate on the versions the fleet
// reports, but nothing is dispatched — which is the only mode that existed
// before dispatch was built, and remains valid for fleets upgraded by an
// external mechanism.
type AgentUpgradeCampaignOpened struct {
	ID            string           `json:"id"`
	TargetVersion string           `json:"target_version"`
	CreatedBy     string           `json:"created_by,omitempty"`
	Artifacts     []fleet.Artifact `json:"artifacts,omitempty"`
	// SoakSeconds is the per-ring soak window (A70); zero or absent advances a
	// verified ring at once, which is what every campaign before it did.
	SoakSeconds int `json:"soak_seconds,omitempty"`
	// BatchSize and Windows pace the rollout; PreviousVersion is what going
	// back returns to. All optional: an older reader ignores them.
	BatchSize       int            `json:"batch_size,omitempty"`
	Windows         []fleet.Window `json:"maintenance_windows,omitempty"`
	PreviousVersion string         `json:"previous_version,omitempty"`
}

// AgentUpgradeCampaignAdvanced records every state change, including the halt.
//
// Reason is not decoration: "halted" alone sends an operator to read logs, and
// the whole point of an automatic halt is that it explains itself.
type AgentUpgradeCampaignAdvanced struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	CurrentRing  string `json:"current_ring,omitempty"`
	HaltedAtRing string `json:"halted_at_ring,omitempty"`
	Reason       string `json:"reason"`
}

// AgentUpgradeReported is the payload of agent.upgrade.reported. It is the
// agent's own account over its authenticated channel; it authorizes nothing.
type AgentUpgradeReported struct {
	AgentID string       `json:"agent_id"`
	Report  fleet.Report `json:"report"`
}

// AgentUpgradeRingAssigned places an agent in a rollout ring. Empty ring means
// UNASSIGNED and is never read as "broad".
type AgentUpgradeRingAssigned struct {
	AgentID string `json:"agent_id"`
	Ring    string `json:"ring"`
}

// IdentityRenewalPaused is the payload of identity.renewal_paused (B4-8): the
// identity, the target an operator rolled back, and why renewal is held.
type IdentityRenewalPaused struct {
	IdentityID string `json:"identity_id"`
	TargetID   string `json:"target_id"`
	Reason     string `json:"reason"`
}

// IdentityRenewalResumed is the payload of identity.renewal_resumed (B4-8).
type IdentityRenewalResumed struct {
	IdentityID string `json:"identity_id"`
	TargetID   string `json:"target_id"`
}

// IdentityReplacementEnded is the payload of identity.replacement_ended.
type IdentityReplacementEnded struct {
	IdentityID string `json:"identity_id"`
	OriginalID string `json:"original_identity_id"`
	TargetID   string `json:"target_id"`
	Reason     string `json:"reason"`
}

// IdentityProfileChanged is the payload of identity.profile_changed: the profile
// an identity follows from now on, the one it followed before (empty when it had
// none), and why an operator changed it.
type IdentityProfileChanged struct {
	IdentityID string `json:"identity_id"`
	Profile    string `json:"profile_name"`
	Previous   string `json:"previous_profile_name,omitempty"`
	Reason     string `json:"reason"`
	// Approval is the independent review that the change used, when the present
	// profile or the deployment asked for one.
	Approval *store.OperationApprovalUse `json:"approval,omitempty"`
}

// IdentityProfileApprovalState names a side of a reviewed profile change: the
// profile, or the deployment's default for an identity that names none.
func IdentityProfileApprovalState(profile string) string {
	if profile == "" {
		return "deployment default"
	}
	return profile
}

// AgentUpgradeRingDispatched records one ring's dispatch: which agents were
// handed an agent.upgrade job, under which round (A5).
//
// The job keys are IN the event because the outbox rows are enqueued in the
// same transaction this event projects in (AN-6), keyed deterministically —
// replaying the event re-derives exactly the same rows, so a crash between
// append and enqueue heals without dispatching anything twice.
type AgentUpgradeRingDispatched struct {
	CampaignID    string           `json:"campaign_id"`
	Ring          string           `json:"ring"`
	Round         int              `json:"round"`
	TargetVersion string           `json:"target_version"`
	Artifacts     []fleet.Artifact `json:"artifacts,omitempty"`
	Jobs          []UpgradeJobRef  `json:"jobs"`
}

// UpgradeJobRef names one dispatched agent and its outbox idempotency key.
type UpgradeJobRef struct {
	AgentID string `json:"agent_id"`
	JobKey  string `json:"job_key"`
}

// OwnershipConflictResolved is the payload of ownership.conflict.resolved (I2).
//
// Resolution is required and free-text on purpose: "resolved" with no reason
// tells the next reader nothing about which side was right, and a queue whose
// closed entries explain nothing is one people stop trusting.
type OwnershipConflictResolved struct {
	ID         string    `json:"id"`
	ResolvedBy string    `json:"resolved_by"`
	Resolution string    `json:"resolution"`
	ResolvedAt time.Time `json:"resolved_at"`
}

// ControlPlaneKeygenSet is the payload of tenant.control_plane_keygen.set:
// whether the control plane may generate a subject private key for a requester
// in this tenant. Source says who decided: registration (a new tenant),
// upgrade (a tenant that predates the switch, decided once from its own use,
// with that evidence), or operator.
type ControlPlaneKeygenSet struct {
	Enabled  bool                              `json:"enabled"`
	Source   string                            `json:"source"`
	Reason   string                            `json:"reason,omitempty"`
	SetBy    string                            `json:"set_by"`
	SetAt    time.Time                         `json:"set_at"`
	Evidence *store.ControlPlaneKeygenEvidence `json:"evidence,omitempty"`
}

// ACMECAAPolicySet is the payload of tenant.acme_caa_policy.set (M0084): the
// CA identifier that live CAA records must name before this tenant's ACME
// server finalizes an order. An empty issuer domain turns the check off.
type ACMECAAPolicySet struct {
	IssuerDomain string    `json:"issuer_domain"`
	SetBy        string    `json:"set_by"`
	SetAt        time.Time `json:"set_at"`
}

// SingleOperatorSet is the payload of tenant.single_operator.set: whether the
// only operator of the tenant may approve their own requests, and who decided.
type SingleOperatorSet struct {
	Enabled bool      `json:"enabled"`
	SetBy   string    `json:"set_by"`
	SetAt   time.Time `json:"set_at"`
	// Reason is why, when the operator gave one.
	Reason string `json:"reason,omitempty"`
}

// ProviderPermissionsSet is the payload of tenant.provider_permissions.set: the
// classes the tenant set (class to allow or refuse) and who decided.
type ProviderPermissionsSet struct {
	Operations map[string]string `json:"operations"`
	SetBy      string            `json:"set_by"`
	SetAt      time.Time         `json:"set_at"`
	// ByHost marks a change made with a token of the deployment host.
	ByHost            bool     `json:"by_host,omitempty"`
	WorkRoles         []string `json:"work_roles"`
	MaxHostTokenHours *int     `json:"max_host_token_hours,omitempty"`
}

// The host commands of a provider that are seen in the customer.
const (
	HostActionToken       = "token_create"
	HostActionSigninReset = "local_signin_reset"
	HostActionGrant       = "provider_grant"
)

// ProviderHostAction is the payload of tenant.provider_host_action.
type ProviderHostAction struct {
	Action    string     `json:"action"`
	By        string     `json:"by"`
	Subject   string     `json:"subject"`
	Scopes    []string   `json:"scopes,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Reason    string     `json:"reason"`
	At        time.Time  `json:"at"`
}

// ProviderWorkChanged is the payload of tenant.provider_work.opened and .ended.
type ProviderWorkChanged struct {
	ID         string    `json:"id"`
	OperatorID string    `json:"operator_id"`
	Operator   string    `json:"operator"`
	Role       string    `json:"role,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	At         time.Time `json:"at"`
	ExpiresAt  time.Time `json:"expires_at"`
	EndedBy    string    `json:"ended_by,omitempty"`
	// Action and Path say what a tenant.provider_work.action changed.
	Action string `json:"action,omitempty"`
	Path   string `json:"path,omitempty"`
}

// ProviderAccessPolicySet is the payload of tenant.provider_access.policy_set
// (A95): whether this tenant's own consent is required before a Provider
// emergency grant may be used, and how many distinct approvals it takes.
type ProviderAccessPolicySet struct {
	RequireTenantConsent bool      `json:"require_tenant_consent"`
	Approvals            int       `json:"approvals"`
	SetBy                string    `json:"set_by"`
	SetAt                time.Time `json:"set_at"`
}

// ProviderAccessConsented is the payload of tenant.provider_access.consented
// (A95): one tenant subject's decision on one Provider grant.
type ProviderAccessConsented struct {
	GrantID   string    `json:"grant_id"`
	Subject   string    `json:"subject"`
	Approve   bool      `json:"approve"`
	Reason    string    `json:"reason"`
	DecidedAt time.Time `json:"decided_at"`
}

// MDMDeviceCorrelated is the payload of an mdm.device.correlated event (I5).
//
// InstallState is 'ok' | 'failed' | 'unknown' and UNKNOWN IS NOT FAILED: an MDM
// we could not reach tells us nothing about the device, and recording that as a
// failure would send somebody to re-push a profile that is already installed.
type MDMDeviceCorrelated struct {
	MDM           string     `json:"mdm"`
	MDMDeviceID   string     `json:"mdm_device_id"`
	DeviceName    string     `json:"device_name,omitempty"`
	SerialNumber  string     `json:"serial_number,omitempty"`
	TransactionID string     `json:"transaction_id,omitempty"`
	IdentityID    string     `json:"identity_id,omitempty"`
	InstallState  string     `json:"install_state"`
	InstallDetail string     `json:"install_detail,omitempty"`
	ObservedAt    *time.Time `json:"observed_at,omitempty"`
}

// MDMPollConfigured is the payload of mdm.poll.configured (I5). TokenRef is a
// REFERENCE such as secret://mdm/graph-token; a token value in an event is a
// token value in every backup and replica of the log.
type MDMPollConfigured struct {
	MDM               string   `json:"mdm"`
	BaseURL           string   `json:"base_url"`
	TokenRef          string   `json:"token_ref"`
	RequiredAgentID   string   `json:"required_agent_id,omitempty"`
	Filter            string   `json:"filter,omitempty"`
	IntervalSeconds   int      `json:"interval_seconds"`
	Enabled           bool     `json:"enabled"`
	AllowPrivate      bool     `json:"allow_private_endpoint,omitempty"`
	PrivateCIDRs      []string `json:"private_egress_cidrs,omitempty"`
	Execution         string   `json:"execution,omitempty"`
	RenewalWindowDays int      `json:"renewal_window_days,omitempty"`
	// ClientCredentials names the Intune app registration whose client secret
	// TokenRef holds (A156): identifiers only, never the secret.
	ClientCredentials *MDMPollClientCredentials `json:"client_credentials,omitempty"`
	// JamfAPIClient names the Jamf Pro API client whose client secret
	// TokenRef holds (A156-L1): the client ID only, never the secret.
	JamfAPIClient *MDMPollJamfAPIClient `json:"jamf_api_client,omitempty"`
	// JamfMobileDevices has the relay read Jamf Pro's mobile device
	// inventory as well as its computers (N9-L1).
	JamfMobileDevices bool `json:"jamf_mobile_devices,omitempty"`
}

// MDMPollJamfAPIClient is a Jamf Pro API client's identifier (A156-L1).
type MDMPollJamfAPIClient struct {
	ClientID string `json:"client_id"`
}

// MDMPollClientCredentials is an Entra app registration's identifiers (A156).
type MDMPollClientCredentials struct {
	Authority         string `json:"authority,omitempty"`
	DirectoryTenantID string `json:"directory_tenant_id"`
	ClientID          string `json:"client_id"`
}

// IssuanceRequestOpened is the payload of an issuance.request.opened event (I3).
//
// CSRPEM carries a certificate signing request — public material by
// construction. It must never carry a private key, and nothing in this system
// puts one here: the requester keeps the key.
type IssuanceRequestOpened struct {
	ID             string                         `json:"id"`
	Subject        string                         `json:"subject"`
	OwnerID        string                         `json:"owner_id,omitempty"`
	Profile        string                         `json:"profile,omitempty"`
	IssuerSource   string                         `json:"issuer_source,omitempty"`
	IssuerID       string                         `json:"issuer_id,omitempty"`
	IssuerName     string                         `json:"issuer_name,omitempty"`
	CSRPEM         string                         `json:"csr_pem,omitempty"`
	CSRIdentifiers *IssuanceRequestCSRIdentifiers `json:"csr_identifiers,omitempty"`
	Requester      string                         `json:"requester"`
	Justification  string                         `json:"justification,omitempty"`
	Origin         string                         `json:"origin,omitempty"`
	TicketRef      string                         `json:"ticket_ref,omitempty"`
	TicketSource   string                         `json:"ticket_source,omitempty"`
	ExpiresAt      time.Time                      `json:"expires_at"`
}

// IssuanceRequestCSRIdentifiers retains the public names and key identity
// presented for review when the request was opened.
type IssuanceRequestCSRIdentifiers struct {
	CommonName     string   `json:"common_name"`
	DNSNames       []string `json:"dns_names"`
	IPAddresses    []string `json:"ip_addresses"`
	EmailAddresses []string `json:"email_addresses"`
	URIs           []string `json:"uris"`
	RequestedEKUs  []string `json:"requested_ekus"`
	KeyAlgorithm   string   `json:"key_algorithm"`
	SPKISHA256     string   `json:"spki_sha256"`
	CSRSHA256      string   `json:"csr_sha256"`
}

// TicketIntakeConfigured is the payload of ticket.intake.configured (I3).
// TokenRef is a REFERENCE, never a token value.
type TicketIntakeConfigured struct {
	Name               string   `json:"name,omitempty"`
	ReauthorizeOnly    bool     `json:"reauthorize_only,omitempty"`
	OwnerField         string   `json:"owner_field,omitempty"`
	System             string   `json:"system"`
	InstanceURL        string   `json:"instance_url"`
	TokenRef           string   `json:"token_ref"`
	SNTable            string   `json:"sn_table,omitempty"`
	JiraProject        string   `json:"jira_project,omitempty"`
	Query              string   `json:"query,omitempty"`
	SubjectField       string   `json:"subject_field"`
	ProfileField       string   `json:"profile_field"`
	RequesterField     string   `json:"requester_field,omitempty"`
	JustificationField string   `json:"justification_field,omitempty"`
	IntervalSeconds    int      `json:"interval_seconds"`
	Enabled            bool     `json:"enabled"`
	AllowPrivate       bool     `json:"allow_private_endpoint,omitempty"`
	PrivateCIDRs       []string `json:"private_egress_cidrs,omitempty"`
}

type TicketIntakeSweepDispatched struct {
	Intent       ticketintake.SyncIntent `json:"intent"`
	DispatchedAt time.Time               `json:"dispatched_at"`
}

type TicketIntakeSweepPageObserved struct {
	Intent        ticketintake.SyncIntent  `json:"intent"`
	ObservedAt    time.Time                `json:"observed_at"`
	SourceRefs    []string                 `json:"source_refs"`
	ReadCount     int                      `json:"read_count"`
	ExpectedCount *int                     `json:"expected_count,omitempty"`
	Complete      bool                     `json:"complete"`
	NextCursor    string                   `json:"next_cursor,omitempty"`
	Eligible      int                      `json:"eligible"`
	Skipped       int                      `json:"skipped"`
	NextIntent    *ticketintake.SyncIntent `json:"next_intent,omitempty"`
}

type TicketIntakeSweepFailed struct {
	Schedule string    `json:"schedule,omitempty"`
	System   string    `json:"system"`
	SweepID  string    `json:"sweep_id"`
	Cursor   string    `json:"cursor,omitempty"`
	FailedAt time.Time `json:"failed_at"`
	Detail   string    `json:"detail"`
}

// ADCSDatabaseIngested is the payload of adcs.ca_database.ingested (F4): the
// per-disposition summary of one CA-database sweep. The counts are the whole
// point — a single "certificates found" number would hide that half are
// pending approval, which is the one thing an operator ingesting the database
// needs to see.
type ADCSDatabaseIngested struct {
	CAConfig     string `json:"ca_config"`
	Issued       int    `json:"issued"`
	Pending      int    `json:"pending"`
	Revoked      int    `json:"revoked"`
	Denied       int    `json:"denied"`
	Failed       int    `json:"failed"`
	Unknown      int    `json:"unknown"`
	Unparsed     int    `json:"unparsed"`
	Total        int    `json:"total"`
	RowsRead     int    `json:"rows_read"`
	RowsRejected int    `json:"rows_rejected"`
	Source       string `json:"source,omitempty"`
	LastError    string `json:"last_error,omitempty"`
	// PendingRequests are the requests the CA holds for a manager's approval,
	// from a relay's read (N1-L2): newest first, at most 500. PendingListed
	// says the read listed them (a relay from before N1-L2 only counted them),
	// and PendingTruncated that the CA holds more.
	PendingRequests  []ADCSPendingRequest `json:"pending_requests,omitempty"`
	PendingListed    bool                 `json:"pending_listed,omitempty"`
	PendingTruncated bool                 `json:"pending_truncated,omitempty"`
}

// addADCSDatabasePrivacyPolicies classifies adcs.ca_database.ingested: counts
// and identifiers are opaque; a pending request's requested name is a subject
// token and its requester an exact identity, so subject erasure reaches them
// (N1-L2).
func addADCSDatabasePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const (
		opaque = events.PrivacyFieldOpaqueExact
		exact  = events.PrivacyFieldIdentityExact
		token  = events.PrivacyFieldSubjectToken
		clear  = events.PrivacyFieldFreeTextClear
	)
	policies[privacyEventPolicyKey{EventADCSDatabaseIngested, 1}] = privacyRules(
		privacyRule("/ca_config", opaque), privacyRule("/issued", opaque), privacyRule("/pending", opaque),
		privacyRule("/revoked", opaque), privacyRule("/denied", opaque), privacyRule("/failed", opaque),
		privacyRule("/unknown", opaque), privacyRule("/unparsed", opaque), privacyRule("/total", opaque),
		privacyRule("/rows_read", opaque), privacyRule("/rows_rejected", opaque), privacyRule("/source", opaque),
		privacyRule("/last_error", clear), privacyRule("/pending_listed", opaque), privacyRule("/pending_truncated", opaque),
		privacyRule("/pending_requests/*/request_id", opaque), privacyRule("/pending_requests/*/template", opaque),
		privacyRule("/pending_requests/*/common_name", token), privacyRule("/pending_requests/*/requester", exact))
}

// ADCSPendingRequest is one request a CA holds for a manager's approval, as an
// operator needs it to decide (N1-L2).
type ADCSPendingRequest struct {
	RequestID  int    `json:"request_id"`
	Template   string `json:"template,omitempty"`
	CommonName string `json:"common_name,omitempty"`
	Requester  string `json:"requester,omitempty"`
}

// ADCSDatabaseCollectionRequested is the payload of
// adcs.ca_database.collection_requested (A162): the read queued for one exact
// domain-joined relay. The queued command itself is the outbox row written in
// the same transaction; the counts arrive later as adcs.ca_database.ingested.
type ADCSDatabaseCollectionRequested struct {
	CollectionID string `json:"collection_id"`
	CAConfig     string `json:"ca_config"`
	AgentID      string `json:"agent_id"`
}

// RogueCertificateRevocationRequested is the payload of
// rogue.certificate.revocation_requested (A163): one CT finding's certificate,
// by serial, to be revoked at one external authority. The revocation.publish
// outbox row written in the same transaction carries it to the authority.
type RogueCertificateRevocationRequested struct {
	DiscoveryID string `json:"discovery_id"`
	AuthorityID string `json:"authority_id"`
	Serial      string `json:"serial"`
	Reason      string `json:"reason"`
	ReasonCode  int    `json:"reason_code"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// RogueCertificateRevokedAtIssuer is the payload of
// rogue.certificate.revoked_at_issuer: the authority confirmed the revocation
// the named request asked for.
type RogueCertificateRevokedAtIssuer struct {
	DiscoveryID    string `json:"discovery_id"`
	AuthorityID    string `json:"authority_id"`
	RequestEventID string `json:"request_event_id"`
	Serial         string `json:"serial"`
}

// ADCSTemplateDriftObserved is one source/run-bound semantic difference between
// consecutive relay sweeps. It carries canonical directory facts only: trustee
// SIDs and normalized template attributes, never bind credentials or raw
// security-descriptor bytes.
type ADCSTemplateDriftObserved struct {
	RunID      string                          `json:"run_id"`
	SourceID   string                          `json:"source_id"`
	Domain     string                          `json:"domain"`
	AgentID    string                          `json:"agent_id"`
	ObservedBy string                          `json:"observed_by"`
	Direction  adcsdiscovery.DriftDirection    `json:"direction"`
	Worsened   bool                            `json:"worsened"`
	Changes    []adcsdiscovery.TemplateChange  `json:"changes"`
	Lifecycle  []adcsdiscovery.LifecycleChange `json:"lifecycle"`
}

// EdgeSegmentPolicySet is the payload of edge.segment.policy_set (B6).
// Version 2 adds the explicit edge key-provider allowlist. Version 1 remains
// replayable as TPM2-only so old history cannot gain a software exception.
const EdgeCustodyEventSchemaVersion = 2

type EdgeSegmentPolicySet struct {
	SegmentID           string   `json:"segment_id"`
	Enabled             bool     `json:"enabled"`
	AttestationRootsPEM []string `json:"attestation_roots_pem,omitempty"`
	PermittedDNSDomains []string `json:"permitted_dns_domains,omitempty"`
	ExcludedDNSDomains  []string `json:"excluded_dns_domains,omitempty"`
	AllowedKeyProviders []string `json:"allowed_key_providers,omitempty"`
	// RenewalEnabled and RenewalWindowDays (A220) let hosts renew over the
	// agent channel; absent on older events, which therefore stay off.
	RenewalEnabled    bool   `json:"renewal_enabled,omitempty"`
	RenewalWindowDays int    `json:"renewal_window_days,omitempty"`
	SetBy             string `json:"set_by,omitempty"`
	// PKCS11AttestationRootsPEM and RequirePKCS11Attestation (A175) pin token
	// vendor roots; absent on older events, which therefore pin none.
	PKCS11AttestationRootsPEM []string `json:"pkcs11_attestation_roots_pem,omitempty"`
	RequirePKCS11Attestation  bool     `json:"require_pkcs11_attestation,omitempty"`
}

type edgeSegmentPolicySetV1 struct {
	SegmentID           string   `json:"segment_id"`
	Enabled             bool     `json:"enabled"`
	AttestationRootsPEM []string `json:"attestation_roots_pem,omitempty"`
	PermittedDNSDomains []string `json:"permitted_dns_domains,omitempty"`
	ExcludedDNSDomains  []string `json:"excluded_dns_domains,omitempty"`
	SetBy               string   `json:"set_by,omitempty"`
}

// EdgeDelegationIssued is the payload of edge.delegation.issued (B6).
type EdgeDelegationIssued struct {
	ID                    string    `json:"id"`
	SegmentID             string    `json:"segment_id"`
	CAID                  string    `json:"ca_id"`
	Host                  string    `json:"host"`
	CommonName            string    `json:"common_name"`
	Serial                string    `json:"serial"`
	CertificatePEM        string    `json:"certificate_pem"`
	PermittedDNSDomains   []string  `json:"permitted_dns_domains"`
	ExcludedDNSDomains    []string  `json:"excluded_dns_domains,omitempty"`
	AttestedKeySHA256     string    `json:"attested_key_sha256"`
	AttestationCertSHA256 string    `json:"attestation_cert_sha256"`
	CSRKeySHA256          string    `json:"csr_key_sha256,omitempty"`
	KeyProvider           string    `json:"key_provider,omitempty"`
	KeyStorage            string    `json:"key_storage,omitempty"`
	KeyExportable         bool      `json:"key_exportable"`
	CustodyAssurance      string    `json:"custody_assurance,omitempty"`
	NotBefore             time.Time `json:"not_before"`
	NotAfter              time.Time `json:"not_after"`
	// RenewedFrom is the delegation a host renewed over the agent channel with
	// fresh attestation (A220); empty for a mint.
	RenewedFrom string `json:"renewed_from,omitempty"`
	// TokenAttestation is the PKCS#11 token's verified attestation of the
	// delegated key (A175); absent otherwise.
	TokenAttestation *EdgeTokenAttestation `json:"token_attestation,omitempty"`
}

// EdgeTokenAttestation is what a verified PKCS#11 token attestation named.
type EdgeTokenAttestation struct {
	RootSHA256  string `json:"root_sha256"`
	Serial      string `json:"serial,omitempty"`
	PINPolicy   string `json:"pin_policy,omitempty"`
	TouchPolicy string `json:"touch_policy,omitempty"`
}

type edgeDelegationIssuedV1 struct {
	ID                    string    `json:"id"`
	SegmentID             string    `json:"segment_id"`
	CAID                  string    `json:"ca_id"`
	Host                  string    `json:"host"`
	CommonName            string    `json:"common_name"`
	Serial                string    `json:"serial"`
	CertificatePEM        string    `json:"certificate_pem"`
	PermittedDNSDomains   []string  `json:"permitted_dns_domains"`
	ExcludedDNSDomains    []string  `json:"excluded_dns_domains,omitempty"`
	AttestedKeySHA256     string    `json:"attested_key_sha256"`
	AttestationCertSHA256 string    `json:"attestation_cert_sha256"`
	NotBefore             time.Time `json:"not_before"`
	NotAfter              time.Time `json:"not_after"`
}

// EdgeDelegationRevoked is the payload of edge.delegation.revoked (B6).
type EdgeDelegationRevoked struct {
	ID        string    `json:"id"`
	CAID      string    `json:"ca_id"`
	Serial    string    `json:"serial"`
	Reason    string    `json:"reason"`
	RevokedAt time.Time `json:"revoked_at"`
}

// EdgeIssuanceReconciled is the payload of edge.issuance.reconciled (B6): one
// leaf a delegated CA issued while its host had no path to the brain, verified
// on receipt (signature chains to the delegated CA; names checked against its
// constraints). WithinConstraints=false is a recorded VIOLATION, not a
// rejection — refusing the report would leave the shadow issuance invisible.
type EdgeIssuanceReconciled struct {
	DelegationID      string    `json:"delegation_id"`
	Host              string    `json:"host"`
	Serial            string    `json:"serial"`
	Subject           string    `json:"subject"`
	DNSNames          []string  `json:"dns_names,omitempty"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	IssuedAt          time.Time `json:"issued_at"`
	CertificateDER    []byte    `json:"certificate_der"`
	CertificatePEM    string    `json:"certificate_pem"`
	Fingerprint       string    `json:"fingerprint"`
	WithinConstraints bool      `json:"within_constraints"`
	Violation         string    `json:"violation,omitempty"`
}

// IssuanceRequestDecided is the payload of an issuance.request.decided event.
//
// DecidedBy is EMPTY for an expiry, and that is load-bearing: nobody decided,
// and attributing an expiry to a person would put a decision in the audit trail
// that no human ever made.
type IssuanceRequestDecided struct {
	ID         string    `json:"id"`
	Status     string    `json:"status"`
	CSRSHA256  string    `json:"csr_sha256,omitempty"`
	DecidedBy  string    `json:"decided_by,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	IdentityID string    `json:"identity_id,omitempty"`
	DecidedAt  time.Time `json:"decided_at"`
	// SoleOperator marks the requester's own approval under single-operator mode.
	SoleOperator bool `json:"sole_operator,omitempty"`
	// Names are the certificate names that were decided on.
	Names []string `json:"names,omitempty"`
}

// IssuanceRequestPrepared links an approved business request to the exact
// requested identity that will enter the existing guarded issuance path.
type IssuanceRequestPrepared struct {
	ID         string    `json:"id"`
	IdentityID string    `json:"identity_id"`
	PreparedBy string    `json:"prepared_by"`
	PreparedAt time.Time `json:"prepared_at"`
}

// IssuanceRequestIssued records fulfillment only after signer-backed
// certificate evidence exists for the linked identity and stable issue key.
type IssuanceRequestIssued struct {
	ID         string    `json:"id"`
	IdentityID string    `json:"identity_id"`
	IssuedBy   string    `json:"issued_by"`
	IssuedAt   time.Time `json:"issued_at"`
}

// EnrollmentDiagnosticObserved is the immutable, secret-free diagnosis emitted
// at a protocol refusal boundary (I4). Tenant and observation time live in the
// event envelope so a producer cannot smuggle a different tenant into payload.
type EnrollmentDiagnosticObserved struct {
	DiagnosticID           string `json:"diagnostic_id"`
	Protocol               string `json:"protocol"`
	Step                   string `json:"step"`
	Cause                  string `json:"cause"`
	Summary                string `json:"summary"`
	Remediation            string `json:"remediation,omitempty"`
	OperationRef           string `json:"operation_ref,omitempty"`
	IdentityRef            string `json:"identity_ref,omitempty"`
	EndpointRef            string `json:"endpoint_ref,omitempty"`
	VerificationKind       string `json:"verification_kind,omitempty"`
	VerificationAddress    string `json:"verification_address,omitempty"`
	VerificationServerName string `json:"verification_server_name,omitempty"`
	// RefinedCause and RefinedRemediation hold a cause that the last release does not
	// know. The record then says "unknown" to that release, which gives no remediation.
	RefinedCause       string `json:"refined_cause,omitempty"`
	RefinedRemediation string `json:"refined_remediation,omitempty"`
}

// enrollmentDiagnosticObservedV1 is the replay-only shape written before
// AUD-49 added exact workflow evidence. Keep it separate so privacy/schema
// validation cannot silently bless v2 fields under the old contract.
type enrollmentDiagnosticObservedV1 struct {
	Protocol    string `json:"protocol"`
	Step        string `json:"step"`
	Cause       string `json:"cause"`
	Summary     string `json:"summary"`
	Remediation string `json:"remediation,omitempty"`
}

const EnrollmentDiagnosticEventSchemaVersion = 2

// EnrollmentDiagnosticVerificationQueued is both the immutable action receipt
// and the complete authority needed to recreate a missing outbox row after a
// crash. The relay intent is deliberately one endpoint, never a guessed sweep.
type EnrollmentDiagnosticVerificationQueued struct {
	DiagnosticID           string `json:"diagnostic_id"`
	VerificationEndpointID string `json:"verification_endpoint_id"`
	Address                string `json:"address"`
	ServerName             string `json:"server_name,omitempty"`
	ExpectedFingerprint    string `json:"expected_fingerprint,omitempty"`
}

// OwnershipReconciled is the payload of an ownership.reconciled event (I2).
type OwnershipReconciled struct {
	OwnerID string `json:"owner_id"`
	// Source is where the claim came from: "csv-import" or "cmdb". Never
	// "manual" — a reconcile is by definition not a human answering.
	Source     string                    `json:"source"`
	SourceRef  string                    `json:"source_ref"`
	ObservedAt time.Time                 `json:"observed_at"`
	Applied    []OwnershipFieldChange    `json:"applied,omitempty"`
	Conflicts  []OwnershipConflictRecord `json:"conflicts,omitempty"`
}

// OwnershipFieldChange is one field a reconcile set.
type OwnershipFieldChange struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// OwnershipConflictRecord is one disagreement a reconcile recorded. CurrentAttested
// says why: a refused change had an attested value on the stored side.
type OwnershipConflictRecord struct {
	Field           string `json:"field"`
	CurrentValue    string `json:"current_value"`
	CurrentSource   string `json:"current_source"`
	IncomingValue   string `json:"incoming_value"`
	IncomingSource  string `json:"incoming_source"`
	IncomingRef     string `json:"incoming_ref"`
	CurrentAttested bool   `json:"current_attested"`
}

// OwnershipReconciledFrom builds the event from a reconcile plan.
//
// ONE definition, called by both ingest paths (the CSV import and the CMDB
// scheduler). Two constructors for the same fact would drift, and a replay
// could then reconstruct one ingest path's history and not the other's.
func OwnershipReconciledFrom(ownerID, source, ref string, observed time.Time, plan ownership.Plan) OwnershipReconciled {
	ev := OwnershipReconciled{OwnerID: ownerID, Source: source, SourceRef: ref, ObservedAt: observed}
	for _, u := range plan.Apply {
		ev.Applied = append(ev.Applied, OwnershipFieldChange{Field: u.Field, Value: u.Value})
	}
	for _, c := range plan.Conflicts {
		ev.Conflicts = append(ev.Conflicts, OwnershipConflictRecord{
			Field: c.Field, CurrentValue: c.CurrentValue, CurrentSource: string(c.CurrentSource),
			IncomingValue: c.IncomingValue, IncomingSource: string(c.IncomingSource),
			IncomingRef: c.IncomingRef, CurrentAttested: c.CurrentAttested,
		})
	}
	return ev
}

// CMDBScheduleConfigured is the payload of a cmdb.schedule.configured event (I2).
// TokenRef is a REFERENCE such as env:TRSTCTL_SERVICENOW_TOKEN; a token value in
// an event is a token value in every backup and every replica of the log.
type CMDBScheduleConfigured struct {
	InstanceURL          string `json:"instance_url"`
	TokenRef             string `json:"token_ref"`
	CIQuery              string `json:"ci_query"`
	AllowPrivateEndpoint bool   `json:"allow_private_endpoint"`
	IntervalSeconds      int    `json:"interval_seconds"`
	Enabled              bool   `json:"enabled"`
	// Execution is the sync vantage (I2): "" / "control_plane", or "relay" to
	// dispatch the read to a network relay inside the segment. Absent on old
	// events, which decodes to "" — the control-plane behavior they had.
	Execution string `json:"execution,omitempty"`
}

// CMDBSweepDispatched is the immutable authority for the first bounded page.
// TokenRef is a secret:// reference, never token material.
type CMDBSweepDispatched struct {
	Intent       ownership.CMDBSyncIntent `json:"intent"`
	DispatchedAt time.Time                `json:"dispatched_at"`
}

// CMDBCIObservation is the tiny source inventory needed to make a later
// deletion or owner move reversible. OwnerID is a trstctl identifier; a blank
// value means the CI was unowned or named no unique local owner.
type CMDBCIObservation struct {
	SourceRef     string `json:"source_ref"`
	OwnerID       string `json:"owner_id,omitempty"`
	ApplicationID string `json:"application_id,omitempty"`
	Service       string `json:"service,omitempty"`
	BusinessUnit  string `json:"business_unit,omitempty"`
	Environment   string `json:"environment,omitempty"`
}

// CMDBSweepPageObserved commits one bounded page. Intent is the page that was
// executed; NextIntent, when present, is the exact outbox command a restart
// must reconstruct. A terminal event omits it.
type CMDBSweepPageObserved struct {
	Intent        ownership.CMDBSyncIntent  `json:"intent"`
	ObservedAt    time.Time                 `json:"observed_at"`
	Observations  []CMDBCIObservation       `json:"observations"`
	ReadCount     int                       `json:"read_count"`
	ExpectedCount *int                      `json:"expected_count,omitempty"`
	Complete      bool                      `json:"complete"`
	Unattributed  int                       `json:"unattributed"`
	NextIntent    *ownership.CMDBSyncIntent `json:"next_intent,omitempty"`
}

// CMDBSweepFailed records a closed relay failure while deliberately retaining
// the cursor. Failure is evidence about an attempt, not terminal coverage.
type CMDBSweepFailed struct {
	SweepID    string    `json:"sweep_id"`
	AfterSysID string    `json:"after_sys_id,omitempty"`
	FailedAt   time.Time `json:"failed_at"`
	Detail     string    `json:"detail"`
}

// OwnerDeleted is the payload of an owner.deleted event.
type OwnerDeleted struct {
	ID string `json:"id"`
}

// IssuerCreated is the payload of an issuer.created event.
type IssuerCreated struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Chain     []string `json:"chain"`
	PublicKey string   `json:"public_key"`
	Internal  bool     `json:"internal"`
}

// IdentityCreated is the payload of an identity.created event.
type IdentityCreated struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	OwnerID    string          `json:"owner_id"`
	IssuerID   *string         `json:"issuer_id"`
	Attributes json.RawMessage `json:"attributes"`
}

// CertificateRecorded is the payload of a certificate.recorded event.
//
// ReplacesID is optional (omitted on a first issuance, set when this certificate
// is the successor produced by a renewal/rotation, CORRECT-002): carrying the
// predecessor link in the event keeps the successor's replaces_id reconstructable
// from the log on a Rebuild(). Its projection also supersedes the predecessor in
// the same transaction as the successor insert. Adding this optional field is
// backward-compatible — older v1 events without it decode to nil — so the schema
// version is unchanged.
type CertificateRecorded struct {
	ID                 string     `json:"id"`
	CAID               string     `json:"ca_id,omitempty"`
	OwnerID            *string    `json:"owner_id"`
	Subject            string     `json:"subject"`
	SANs               []string   `json:"sans"`
	Issuer             string     `json:"issuer"`
	Serial             string     `json:"serial"`
	Fingerprint        string     `json:"fingerprint"`
	KeyAlgorithm       string     `json:"key_algorithm"`
	KeyBits            int        `json:"key_bits,omitempty"`
	SignatureAlgorithm string     `json:"signature_algorithm,omitempty"`
	NotBefore          *time.Time `json:"not_before"`
	NotAfter           *time.Time `json:"not_after"`
	ValidityAnchor     *time.Time `json:"validity_anchor,omitempty"`
	DeploymentLocation string     `json:"deployment_location"`
	Source             string     `json:"source"`
	ObservationOnly    bool       `json:"observation_only,omitempty"`
	// Imported marks an import by a person, under whatever source label they gave.
	Imported   bool    `json:"imported,omitempty"`
	ReplacesID *string `json:"replaces_id,omitempty"`
	// RetiresIDs names earlier certificates of the same host site that were signed
	// and never installed. The projection supersedes those that are still active, in
	// the transaction that supersedes the predecessor. Schema versions 1, 4 and 6 carry it.
	RetiresIDs             []string              `json:"retires_ids,omitempty"`
	CertificateDER         []byte                `json:"certificate_der,omitempty"`
	CertificatePEM         []byte                `json:"certificate_pem,omitempty"`
	IssuanceResponse       []byte                `json:"issuance_response,omitempty"`
	IssuanceIdempotencyKey string                `json:"issuance_idempotency_key,omitempty"`
	IssuanceRequestBinding string                `json:"issuance_request_binding,omitempty"`
	BrokerIssuance         *store.BrokerIssuance `json:"broker_issuance,omitempty"`
	// Approval and ApprovalBinding are present only on schema v3. The projector
	// recomputes the binding from the public certificate before consuming the
	// exact request/digest in the same PostgreSQL transaction as the row.
	Approval        *store.OperationApprovalUse   `json:"approval,omitempty"`
	ApprovalBinding *ephemerallib.ApprovalBinding `json:"approval_binding,omitempty"`
	// KeyOrigin records whose process generated this certificate's private key
	// (epic B5's vocabulary, internal/custody).
	//
	// It travels in the EVENT, not merely on the struct the issuing code built.
	// It was previously absent here, so every issuing path that set
	// Certificate.KeyOrigin — the CSR-first mint, and B2's host-generated
	// renewal — had the value silently dropped at the projection boundary and
	// wrote an empty column. The custody claim existed in the code and in the
	// documentation and nowhere an auditor could read it.
	//
	// Event-sourced state means a Rebuild() must reproduce it too, which is the
	// other reason it belongs on the event rather than being written directly.
	KeyOrigin string `json:"key_origin,omitempty"`
	// KeyStorage, KeyExportable and KeyGeneratedBy are the rest of the custody
	// record (B5).
	//
	// They were added to the schema and to the issuing code and to the served
	// API, and never to this event — so every one of them projected as empty
	// while three layers of the system agreed they had been recorded. The
	// key_origin half of the same bug was found while implementing B2; these
	// three were found by going back and looking, which is the only way this
	// class of defect ever is.
	KeyStorage     string `json:"key_storage,omitempty"`
	KeyExportable  string `json:"key_exportable,omitempty"`
	KeyGeneratedBy string `json:"key_generated_by,omitempty"`
	// EnrollmentProtocol is the enrollment path that issued the certificate
	// (api, acme, est, scep, cmp, agent, ...), as its front end named it to
	// the profile check (A244-L4). Optional on every schema version: an event
	// without it projects an unrecorded path, and the first recorded path
	// stays.
	EnrollmentProtocol string `json:"enrollment_protocol,omitempty"`
	// IssuanceProfile is the certificate profile the enrollment protocol applied; empty is
	// unknown.
	IssuanceProfile string `json:"issuance_profile,omitempty"`
}

// CertificateCustodyAttested is the signed host-agent terminal receipt that
// upgrades an issued certificate from partial origin evidence to a complete
// post-install custody record.
type CertificateCustodyAttested struct {
	Fingerprint    string `json:"fingerprint"`
	KeyOrigin      string `json:"key_origin"`
	KeyStorage     string `json:"key_storage"`
	KeyExportable  string `json:"key_exportable"`
	KeyGeneratedBy string `json:"key_generated_by"`
	Agent          string `json:"agent"`
	// JobRef is the tenant's keyed reference for the outbox row of the job the
	// host agent reported on (version 2), or that raw row ID (version 1).
	// Resolve it with Job (C0543).
	JobRef                   int64  `json:"job_id"`
	Attempt                  int    `json:"attempt"`
	ReceiptStatement         string `json:"receipt_statement"`
	ReceiptSignature         string `json:"receipt_signature"`
	ReceiptSignerFingerprint string `json:"receipt_signer_fingerprint"`
}

func init() {
	knownSchemaVersions[EventCertificateCustodyAttested][CertificateCustodyAttestedRefSchemaVersion] = true
}

// Job is the raw outbox row ID of the job the receipt names, resolved under the
// strict shape rule of the event's schema version (C0543).
func (pl CertificateCustodyAttested) Job(tenantID string, schemaVersion int) (int64, bool) {
	return OutboxRowAt(tenantID, EventCertificateCustodyAttested, schemaVersion, pl.JobRef)
}

// CertificateCustodyDeviceAttested is the payload of
// certificate.custody.device_attested: at issuance, the TPM holding the
// certificate's key attested it as a key the TPM generated and will not
// release. Credential and Binding are the evidence exactly as verified, so
// the claim can be re-checked offline against the operator's TPM roots.
type CertificateCustodyDeviceAttested struct {
	Fingerprint                  string    `json:"fingerprint"`
	Source                       string    `json:"source"`
	Format                       string    `json:"format"`
	KeyGeneratedBy               string    `json:"key_generated_by"`
	Credential                   []byte    `json:"credential"`
	Binding                      []byte    `json:"binding"`
	PublicKeySHA256              []byte    `json:"public_key_sha256"`
	AttestationCertificateSHA256 []byte    `json:"attestation_certificate_sha256"`
	TrustedRootsSHA256           []byte    `json:"trusted_roots_sha256"`
	VerifiedAt                   time.Time `json:"verified_at"`
}

// CertificateDeviceAttestationSourceACME is a device-bound claim from an ACME
// device-attest-01 order: the requesting device generated the key.
const CertificateDeviceAttestationSourceACME = "acme_device_attest"

// deviceHeldHostKeyReceipt is an agent's receipt for a host renewal key its
// host's TPM made (TPM-O1): a device-origin key the device will not export.
// The control plane accepts such a receipt only for a job queued for a
// TPM-held key, whose attestation it verified before signing.
func deviceHeldHostKeyReceipt(record custody.Record) bool {
	return record.Origin == custody.OriginDevice && record.Storage == custody.StorageDeviceBound &&
		record.Exportable == custody.NonExportable
}

// CertificateDeviceAttestationSourceHostAgentTPM is a device-bound claim from
// a host-generated renewal whose key the host's TPM created at its agent's
// request (TPM-O1); the generator is that agent.
const CertificateDeviceAttestationSourceHostAgentTPM = "host_agent_tpm"

// CertificateApprovalEventID is the only target-event identity allowed to
// spend one approved certificate command. It is derived from the request and
// intent digest, so a second retained event cannot choose another identity to
// reuse the same capability.
func CertificateApprovalEventID(tenantID string, approval store.OperationApprovalUse) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("approved-certificate-event\x00"+tenantID+"\x00"+
		approval.RequestID+"\x00"+approval.IntentDigest)).String()
}

// CertificateApprovalRowID gives the approved command one stable inventory row
// across request retries, tail replay, and a cold rebuild.
func CertificateApprovalRowID(tenantID string, approval store.OperationApprovalUse) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("approved-certificate-row\x00"+tenantID+"\x00"+
		approval.RequestID+"\x00"+approval.IntentDigest)).String()
}

// ValidateApprovedCertificatePayload performs the command-side-safe half of the
// v3 projection checks. Producers call it before appending, and the projector
// repeats it for retained events and cold rebuilds.
func ValidateApprovedCertificatePayload(event events.Event, payload CertificateRecorded) error {
	use := payload.Approval
	binding := payload.ApprovalBinding
	if use == nil || binding == nil {
		return fmt.Errorf("%w: approved certificate has no exact authority", store.ErrApprovalNotReady)
	}
	if use.ResourceKind != "ephemeral" || use.Action != "issue" ||
		use.FromState != "attested" || use.TargetVersion != 0 ||
		!strings.HasPrefix(use.ResourceID, "ephemeral:") ||
		strings.TrimPrefix(use.ResourceID, "ephemeral:") == "" {
		return fmt.Errorf("%w: approved certificate resource is not an ephemeral issuance", store.ErrApprovalDrifted)
	}
	toState, err := binding.ToState()
	if err != nil {
		return fmt.Errorf("%w: %v", store.ErrApprovalDrifted, err)
	}
	if use.ToState != toState || event.ID != CertificateApprovalEventID(event.TenantID, *use) ||
		payload.ID != CertificateApprovalRowID(event.TenantID, *use) ||
		payload.IssuanceIdempotencyKey != "ephemeral-issue:"+use.RequestID ||
		payload.CAID != binding.CAID {
		return fmt.Errorf("%w: approved certificate command identity changed", store.ErrApprovalDrifted)
	}
	info, err := binding.ValidateCertificate(payload.CertificateDER, payload.Source, event.TenantID, event.Time)
	if err != nil {
		if errors.Is(err, ephemerallib.ErrApprovalCertificateLifetime) {
			return fmt.Errorf("%w: %w", store.ErrApprovalDrifted, err)
		}
		return fmt.Errorf("%w: %v", store.ErrApprovalDrifted, err)
	}
	if payload.Fingerprint != info.SHA256Fingerprint || payload.Serial != info.SerialNumber ||
		payload.KeyAlgorithm != info.KeyAlgorithm || payload.NotBefore == nil || payload.NotAfter == nil ||
		!payload.NotBefore.Equal(info.NotBefore) || !payload.NotAfter.Equal(info.NotAfter) {
		return fmt.Errorf("%w: approved certificate projection metadata differs from DER", store.ErrApprovalDrifted)
	}
	if !approvedCertificateTextMetadataMatches(event.TenantID, payload, info) {
		return fmt.Errorf("%w: approved certificate subject, issuer, or SAN metadata differs from DER", store.ErrApprovalDrifted)
	}
	if payload.OwnerID != nil || payload.DeploymentLocation != "" || payload.ReplacesID != nil ||
		len(payload.CertificatePEM) != 0 || len(payload.IssuanceResponse) != 0 ||
		payload.IssuanceRequestBinding != "" || payload.KeyOrigin != string(custody.OriginRequester) ||
		payload.KeyStorage != "" || payload.KeyExportable != "" || payload.KeyGeneratedBy != "" {
		return fmt.Errorf("%w: approved ephemeral certificate carries unsupported projection metadata", store.ErrApprovalDrifted)
	}
	return nil
}

// ApprovedCertificateSemanticDigest is the immutable target-event identity kept
// beside the first-command fence. It includes the DER and every non-erasable
// envelope/payload field. Requester and certificate text columns are normalized:
// privacy erasure may pseudonymize those spellings, while the DER, approval
// command digest, public key, CA, lifetime, and event time remain unchanged.
func ApprovedCertificateSemanticDigest(event events.Event, payload CertificateRecorded) (string, error) {
	if payload.Approval == nil || payload.ApprovalBinding == nil {
		return "", errors.New("projections: approved certificate semantic digest lacks authority")
	}
	info, err := payload.ApprovalBinding.ValidateCertificate(payload.CertificateDER, payload.Source, event.TenantID, event.Time)
	if err != nil {
		return "", err
	}
	normalized := payload
	if payload.Approval != nil {
		use := *payload.Approval
		use.Requester = ""
		use.Reason = ""
		use.EvidenceRefs = nil
		normalized.Approval = &use
	}
	normalized.Subject = info.Subject
	normalized.Issuer = info.Issuer
	normalized.SANs = certificateInfoSANs(info)
	var actor *events.Actor
	if event.Actor != nil {
		copyActor := *event.Actor
		copyActor.Subject = ""
		copyActor.Roles = append([]string(nil), event.Actor.Roles...)
		actor = &copyActor
	}
	basis := struct {
		ID            string              `json:"id"`
		Type          string              `json:"type"`
		TenantID      string              `json:"tenant_id"`
		Time          time.Time           `json:"time"`
		SchemaVersion int                 `json:"schema_version"`
		Actor         *events.Actor       `json:"actor,omitempty"`
		Payload       CertificateRecorded `json:"payload"`
	}{event.ID, event.Type, event.TenantID, event.Time.UTC(), schemaVersionOf(event), actor, normalized}
	raw, err := json.Marshal(basis)
	if err != nil {
		return "", err
	}
	return cryptoboundary.SHA256Hex(append([]byte("trstctl:approved-certificate-event:v1\x00"), raw...)), nil
}

func certificateInfoSANs(info certinfo.Info) []string { return info.Names() }

func (p *Projector) validateApprovedCertificateTx(ctx context.Context, tx pgx.Tx, event events.Event, payload CertificateRecorded) error {
	if err := ValidateApprovedCertificatePayload(event, payload); err != nil {
		return err
	}
	request, err := p.store.GetOperationApprovalForUpdateTx(ctx, tx, event.TenantID, payload.Approval.RequestID)
	if err != nil {
		return err
	}
	expectedEvidence, err := payload.ApprovalBinding.EvidenceRefs()
	if err != nil {
		return fmt.Errorf("%w: %v", store.ErrApprovalDrifted, err)
	}
	// A rewritten history may intentionally clear old evidence before a
	// zero-state rebuild sees this target. In that case ToState still carries the
	// same command digest checked against Binding + DER above. When evidence is
	// retained, require exact parity as an additional corruption check.
	if len(request.EvidenceRefs) != 0 && !sameCertificateApprovalStrings(request.EvidenceRefs, expectedEvidence) {
		return fmt.Errorf("%w: approved certificate evidence changed", store.ErrApprovalDrifted)
	}
	return nil
}

func (p *Projector) resolveApprovedCertificateFenceUseTx(
	ctx context.Context,
	tx pgx.Tx,
	event events.Event,
	payload *CertificateRecorded,
) error {
	fence, currentUse, privacyRewritten, err := p.store.LockApprovedTargetFenceTx(ctx, tx,
		event.TenantID, store.ApprovedTargetEphemeralCertificate,
		payload.ApprovalBinding.ClientRequestIDSHA256)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	semantic, err := ApprovedCertificateSemanticDigest(event, *payload)
	if err != nil || semantic != fence.SemanticDigest {
		if err == nil {
			err = store.ErrIdempotencyConflict
		}
		return fmt.Errorf("%w: retained approved certificate differs from durable fence", err)
	}
	if !privacyRewritten {
		if !reflect.DeepEqual(event.Actor, fence.Actor) {
			return fmt.Errorf("%w: retained approved certificate actor differs from durable fence", store.ErrIdempotencyConflict)
		}
		return nil
	}
	if err := store.ValidateApprovedTargetActorPrivacyRewrite(event.TenantID,
		fence.Actor, currentUse.Requester, event.Actor); err != nil {
		return fmt.Errorf("%w: approved certificate actor privacy recovery differs", err)
	}
	var original CertificateRecorded
	if err := json.Unmarshal(fence.Payload, &original); err != nil {
		return fmt.Errorf("projections: decode approved certificate fence: %w", err)
	}
	if original.Approval == nil || payload.Approval == nil {
		return fmt.Errorf("%w: approved certificate privacy recovery lacks authority", store.ErrApprovalDrifted)
	}
	if err := store.ValidateApprovedTargetPrivacyRewrite(event.TenantID,
		*original.Approval, currentUse, *payload.Approval); err != nil {
		return fmt.Errorf("%w: approved certificate privacy recovery differs", err)
	}
	payload.Approval = &currentUse
	return nil
}

func approvedCertificateTextMetadataMatches(tenantID string, payload CertificateRecorded, info certinfo.Info) bool {
	wantSANs := certificateInfoSANs(info)
	if payload.Subject == info.Subject && payload.Issuer == info.Issuer &&
		sameCertificateApprovalStrings(payload.SANs, wantSANs) {
		return true
	}
	if len(info.URIs) != 1 {
		return false
	}
	subject, err := ephemerallib.SubjectFromSPIFFEID(info.URIs[0])
	if err != nil {
		return false
	}
	placeholder := privacyref.Placeholder(privacyref.SubjectRef(tenantID, subject))
	redact := func(value string) string { return strings.ReplaceAll(value, subject, placeholder) }
	redactedSANs := make([]string, len(wantSANs))
	for i := range wantSANs {
		redactedSANs[i] = redact(wantSANs[i])
	}
	return payload.Subject == redact(info.Subject) && payload.Issuer == redact(info.Issuer) &&
		sameCertificateApprovalStrings(payload.SANs, redactedSANs)
}

func sameCertificateApprovalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// CertificateRevoked is the payload of a certificate.revoked event. The
// inventoried certificate is keyed by fingerprint; the projector sets its status
// to revoked with the reason and time. Driving the status change through an event
// (rather than a direct read-table UPDATE) keeps it reconstructable from the log
// on a Rebuild() (AN-2).
type CertificateRevoked struct {
	Fingerprint string    `json:"fingerprint"`
	CAID        string    `json:"ca_id,omitempty"`
	Serial      string    `json:"serial"`
	Reason      string    `json:"reason"`
	ReasonCode  int       `json:"reason_code,omitempty"`
	RevokedAt   time.Time `json:"revoked_at"`
}

// KeyCompromiseCAEffectCompleted is a retained terminal worker receipt for one
// exact compound command. It records worker completion, not relying-party CRL
// enforcement or host containment. The event ID is derived from SourceEventID;
// an indexed EventByID read remains possible after outbox retention cleanup.
type KeyCompromiseCAEffectCompleted struct {
	SourceEventID string `json:"source_event_id"`
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Resolve with OutboxRow.
	OutboxRef   int64  `json:"outbox_id"`
	Destination string `json:"destination"`
	Status      string `json:"status"`
	Attempts    int    `json:"attempts"`
}

// OutboxRow is the raw outbox row ID the receipt names, under the shape its
// envelope version requires.
func (v KeyCompromiseCAEffectCompleted) OutboxRow(tenantID string, schemaVersion int) (int64, bool) {
	return OutboxRowAt(tenantID, EventKeyCompromiseCAEffectCompleted, schemaVersion, v.OutboxRef)
}

func ValidateKeyCompromiseCAEffectCompleted(value KeyCompromiseCAEffectCompleted) error {
	if _, err := uuid.Parse(value.SourceEventID); err != nil || value.OutboxRef <= 0 ||
		value.Destination != "revocation.publish" || value.Status != "delivered" || value.Attempts < 1 {
		return fmt.Errorf("projections: key-compromise CA effect receipt has no exact completed command")
	}
	return nil
}

// KeyCompromiseEffectRetried records one operator-requested retry of a single
// effect of a retained compound key-compromise command. A host retry names the
// fresh endpoint.contain outbox row that replaces the failed one on the same
// receipt; a CA retry names the dead-lettered revocation.publish row that was
// re-armed. The event ID derives from (source event, effect, attempt), so a
// lost HTTP result replays the same retry instead of queueing another.
type KeyCompromiseEffectRetried struct {
	SourceEventID string `json:"source_event_id"`
	IdentityID    string `json:"identity_id"`
	RequestKey    string `json:"request_key"`
	Effect        string `json:"effect"`
	Attempt       int    `json:"attempt"`
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Resolve with OutboxRow.
	OutboxRef   int64  `json:"outbox_id"`
	ReceiptID   string `json:"receipt_id,omitempty"`
	RequestedBy string `json:"requested_by"`
}

// OutboxRow is the raw outbox row ID the retry names, under the shape its
// envelope version requires.
func (v KeyCompromiseEffectRetried) OutboxRow(tenantID string, schemaVersion int) (int64, bool) {
	return OutboxRowAt(tenantID, EventKeyCompromiseEffectRetried, schemaVersion, v.OutboxRef)
}

// KeyCompromiseEffect names the two independent receivers of one compound command.
const (
	KeyCompromiseEffectHost = "host"
	KeyCompromiseEffectCA   = "ca"
)

func ValidateKeyCompromiseEffectRetried(value KeyCompromiseEffectRetried) error {
	if _, err := uuid.Parse(value.SourceEventID); err != nil || value.IdentityID == "" ||
		value.RequestKey == "" || value.Attempt < 1 || value.OutboxRef <= 0 || value.RequestedBy == "" {
		return fmt.Errorf("projections: key-compromise effect retry has no exact source command, attempt, outbox row or requester")
	}
	switch value.Effect {
	case KeyCompromiseEffectHost:
		if _, err := uuid.Parse(value.ReceiptID); err != nil {
			return fmt.Errorf("projections: key-compromise host retry needs the exact receipt id")
		}
	case KeyCompromiseEffectCA:
		if value.ReceiptID != "" {
			return fmt.Errorf("projections: key-compromise CA retry carries no host receipt")
		}
	default:
		return fmt.Errorf("projections: key-compromise effect retry has an unknown effect %q", value.Effect)
	}
	return nil
}

// PrivacySubjectErased is the payload of a privacy.subject.erased event. It
// carries only tenant-bound subject references and stable row selectors, never
// the raw subject value being erased.
type PrivacySubjectErased struct {
	OperationID           string                                           `json:"operation_id,omitempty"`
	RequestBinding        string                                           `json:"request_binding,omitempty"`
	SubjectRef            string                                           `json:"subject_ref"`
	RequestedByRef        string                                           `json:"requested_by_ref,omitempty"`
	Reason                string                                           `json:"reason,omitempty"`
	Selectors             store.PrivacyErasureSelectors                    `json:"selectors"`
	Counts                map[string]int                                   `json:"counts,omitempty"`
	RecoveryFences        []store.PrivacyRecoveryFenceDisposition          `json:"recovery_fences"`
	SchedulerDispositions []store.SecretRotationSchedulePrivacyDisposition `json:"scheduler_dispositions"`
	// PersonColumnRows counts the rows of the registry of person columns. The last
	// release refuses a count that it does not know, so it is not one of Counts.
	PersonColumnRows *int `json:"person_column_rows,omitempty"`
}

// personColumnsCount names PersonColumnRows among the counts of an erasure.
const personColumnsCount = "person_columns"

// SetCounts records the counts of an erasure in the form that the last release reads.
func (p *PrivacySubjectErased) SetCounts(counts map[string]int) {
	p.Counts, p.PersonColumnRows = maps.Clone(counts), nil
	if rows, ok := counts[personColumnsCount]; ok {
		p.PersonColumnRows = &rows
		delete(p.Counts, personColumnsCount)
	}
}

// AllCounts is every count of the erasure.
func (p PrivacySubjectErased) AllCounts() map[string]int {
	if p.PersonColumnRows == nil {
		return p.Counts
	}
	counts := maps.Clone(p.Counts)
	if counts == nil {
		counts = map[string]int{}
	}
	counts[personColumnsCount] = *p.PersonColumnRows
	return counts
}

// ValidatePrivacySubjectErasedPayload applies the versioned privacy payload
// contract before any projection or idempotent recovery trusts its selectors.
// v1/v2 remain replayable; every newly emitted v3 payload is restricted to
// schema-proven row keys, bounded count labels, and closed fence evidence.
func ValidatePrivacySubjectErasedPayload(e events.Event, payload PrivacySubjectErased) error {
	version := schemaVersionOf(e)
	if version >= PrivacySubjectErasedEventSchemaVersion {
		if !store.IsPrivacyReference(payload.SubjectRef) {
			return fmt.Errorf("projections: %s v%d requires a one-way subject_ref", e.Type, version)
		}
		if payload.RequestedByRef != "" && !store.IsPrivacyReference(payload.RequestedByRef) {
			return fmt.Errorf("projections: %s v%d requested_by_ref is not a one-way reference", e.Type, version)
		}
	} else if payload.SubjectRef == "" {
		return fmt.Errorf("projections: %s requires subject_ref", e.Type)
	}
	if version >= PrivacySubjectErasedOperationEventSchemaVersion &&
		(payload.OperationID == "" || payload.RequestBinding == "") {
		return fmt.Errorf("projections: %s v%d requires operation_id and request_binding", e.Type, version)
	}
	if version < PrivacySubjectErasedEventSchemaVersion {
		return nil
	}
	if payload.RecoveryFences == nil {
		return fmt.Errorf("projections: %s v%d requires recovery_fences", e.Type, version)
	}
	if payload.SchedulerDispositions == nil {
		return fmt.Errorf("projections: %s v%d requires scheduler_dispositions", e.Type, version)
	}
	if err := store.ValidatePrivacyErasureSelectorsV3(payload.Selectors); err != nil {
		return fmt.Errorf("projections: %s v%d selectors: %w", e.Type, version, err)
	}
	if err := store.ValidatePrivacyErasureCountsV3(payload.Counts); err != nil {
		return fmt.Errorf("projections: %s v%d counts: %w", e.Type, version, err)
	}
	if err := store.ValidatePrivacyRecoveryFenceDispositionsV3(payload.RecoveryFences); err != nil {
		return fmt.Errorf("projections: %s v%d recovery fences: %w", e.Type, version, err)
	}
	if err := store.ValidateSecretRotationSchedulePrivacyEvidenceV3(
		payload.Counts, payload.SchedulerDispositions,
	); err != nil {
		return fmt.Errorf("projections: %s v%d scheduler dispositions: %w", e.Type, version, err)
	}
	return nil
}

// PrivacyRetentionEnforced is the payload of a privacy.retention.enforced event.
// It carries policy cutoffs and counts, not the personal values being removed.
type PrivacyRetentionEnforced struct {
	RunID          string                        `json:"run_id"`
	RequestedByRef string                        `json:"requested_by_ref,omitempty"`
	Cutoffs        store.PrivacyRetentionCutoffs `json:"cutoffs"`
	Counts         map[string]int                `json:"counts,omitempty"`
}

// PrivacyArchiveErasureAttested is the payload of a
// privacy.archive_erasure.attested event. It carries subject_ref and operator
// evidence refs for backups/archives, never the raw erased subject.
type PrivacyArchiveErasureAttested struct {
	AttestationID  string     `json:"attestation_id"`
	SubjectRef     string     `json:"subject_ref"`
	RequestedByRef string     `json:"requested_by_ref,omitempty"`
	ArtifactType   string     `json:"artifact_type"`
	ArtifactURI    string     `json:"artifact_uri,omitempty"`
	Action         string     `json:"action"`
	Reason         string     `json:"reason,omitempty"`
	EvidenceRefs   []string   `json:"evidence_refs,omitempty"`
	HeldUntil      *time.Time `json:"held_until,omitempty"`
}

// NHIAccessReviewCampaignStarted is the payload of
// nhi.access_review.campaign.started. It carries non-secret NHI/resource/
// entitlement facts so the campaign read model rebuilds from the log.
type NHIAccessReviewCampaignStarted struct {
	ID              string                `json:"id"`
	Name            string                `json:"name"`
	Scope           string                `json:"scope"`
	ReviewerSubject string                `json:"reviewer_subject"`
	RequestedBy     string                `json:"requested_by"`
	DueAt           *time.Time            `json:"due_at,omitempty"`
	Items           []NHIAccessReviewItem `json:"items"`
	// SoleOperator is true when the tenant's only operator named themself
	// the reviewer (single-operator mode, checked live when started).
	SoleOperator bool `json:"sole_operator,omitempty"`
}

// NHIAccessReviewItem is one campaign item in
// nhi.access_review.campaign.started.
type NHIAccessReviewItem struct {
	ItemID       string   `json:"item_id"`
	NHIID        string   `json:"nhi_id"`
	NHIKind      string   `json:"nhi_kind"`
	DisplayName  string   `json:"display_name"`
	OwnerRef     string   `json:"owner_ref,omitempty"`
	Resource     string   `json:"resource"`
	Entitlement  string   `json:"entitlement"`
	Risk         string   `json:"risk,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

// NHIAccessReviewItemDecided is the payload of
// nhi.access_review.item.decided.
type NHIAccessReviewItemDecided struct {
	CampaignID           string    `json:"campaign_id"`
	ItemID               string    `json:"item_id"`
	Decision             string    `json:"decision"`
	ReviewerSubject      string    `json:"reviewer_subject"`
	Reason               string    `json:"reason,omitempty"`
	DecisionEvidenceRefs []string  `json:"decision_evidence_refs,omitempty"`
	DecidedAt            time.Time `json:"decided_at,omitempty"`
	// NextReviewAt is a keep decision's next review date (Q1).
	NextReviewAt *time.Time `json:"next_review_at,omitempty"`
	// SoleOperator is true when the requester decided their own campaign as
	// the tenant's only operator.
	SoleOperator bool `json:"sole_operator,omitempty"`
}

// PQCPilotStarted is the full rebuildable plan of a staged post-quantum
// handshake proof (A28): ordered waves of endpoint targets, the first being
// the canary, each bound to the exact leaf it must present.
type PQCPilotStarted struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	AuthorityID    string         `json:"authority_id,omitempty"`
	RequestedBy    string         `json:"requested_by,omitempty"`
	TimeoutSeconds int            `json:"timeout_seconds,omitempty"`
	Waves          []PQCPilotWave `json:"waves"`
	// RequireObservedTraffic holds each wave after its probe until an
	// observer agent has seen real clients connect at every target; a target
	// still unobserved ObservedTrafficWindowSeconds after the probe halts the
	// pilot (X3-L5).
	RequireObservedTraffic       bool `json:"require_observed_traffic,omitempty"`
	ObservedTrafficWindowSeconds int  `json:"observed_traffic_window_seconds,omitempty"`
}

type PQCPilotWave struct {
	Name    string           `json:"name"`
	Targets []PQCPilotTarget `json:"targets"`
}

type PQCPilotTarget struct {
	TargetID    string `json:"target_id"`
	Address     string `json:"address"`
	ServerName  string `json:"server_name,omitempty"`
	Connector   string `json:"connector,omitempty"`
	Fingerprint string `json:"fingerprint"`
	// ObservedAddresses are where an observer sees the target's traffic
	// behind NAT or a load balancer (X3-L2).
	ObservedAddresses []string `json:"observed_addresses,omitempty"`
}

// PQCPilotWaveDispatched retains the exact outbox row a wave's relay probe
// rides on, so a retry restores the same job rather than a second one.
type PQCPilotWaveDispatched struct {
	PilotID string `json:"pilot_id"`
	Wave    int    `json:"wave"`
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Resolve with OutboxRowID.
	OutboxRef      int64     `json:"outbox_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	DispatchedAt   time.Time `json:"dispatched_at"`
}

// PQCPilotWaveAssessed carries the wave's classified evidence and the verdict
// over everything accumulated through it; a canary refusal halts the pilot
// (A29) and later waves never run.
type PQCPilotWaveAssessed struct {
	PilotID      string           `json:"pilot_id"`
	Wave         int              `json:"wave"`
	Results      []PQCPilotResult `json:"results"`
	Verdict      PQCPilotVerdict  `json:"verdict"`
	Status       string           `json:"status"`
	HaltedAtWave string           `json:"halted_at_wave,omitempty"`
	AssessedAt   time.Time        `json:"assessed_at"`
	// AwaitingTraffic holds the wave at its observed-traffic gate: the probe
	// passed, the pilot stays running, and no later wave is dispatched until
	// a wave_traffic_checked event closes the gate (X3-L5).
	AwaitingTraffic bool `json:"awaiting_traffic,omitempty"`
}

// PQCPilotWaveTrafficChecked closes a wave's observed-traffic gate (X3-L5):
// the wave's results with each target's traffic evidence, the verdict over
// everything accumulated through the wave, and the pilot's status after it.
type PQCPilotWaveTrafficChecked struct {
	PilotID      string           `json:"pilot_id"`
	Wave         int              `json:"wave"`
	Results      []PQCPilotResult `json:"results"`
	Verdict      PQCPilotVerdict  `json:"verdict"`
	Status       string           `json:"status"`
	HaltedAtWave string           `json:"halted_at_wave,omitempty"`
	CheckedAt    time.Time        `json:"checked_at"`
}

// PQCPilotTraffic is one target's observed-traffic evidence (X3-L5): the
// observer finding that saw real clients connect at the target after its
// probe, with what they negotiated, or that none did within the window.
type PQCPilotTraffic struct {
	Outcome    string     `json:"outcome"`
	FindingID  string     `json:"finding_id,omitempty"`
	Server     string     `json:"server,omitempty"`
	TLSVersion string     `json:"tls_version,omitempty"`
	Group      string     `json:"group,omitempty"`
	PQHybrid   bool       `json:"pq_hybrid,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
}

type PQCPilotResult struct {
	TargetID        string    `json:"target_id"`
	Outcome         string    `json:"outcome"`
	HandshakeMillis int64     `json:"handshake_ms"`
	ChainBytes      int       `json:"chain_bytes"`
	Detail          string    `json:"detail,omitempty"`
	EvidenceDigest  string    `json:"evidence_digest,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
	// Traffic is the observed-traffic gate's evidence for this target
	// (X3-L5); absent until the gate closes, and for a pilot without it.
	Traffic *PQCPilotTraffic `json:"traffic,omitempty"`
}

type PQCPilotVerdict struct {
	Ready           bool   `json:"ready"`
	Halt            bool   `json:"halt"`
	Summary         string `json:"summary"`
	Negotiated      int    `json:"negotiated"`
	Rejected        int    `json:"rejected"`
	Unreachable     int    `json:"unreachable"`
	NotAttempted    int    `json:"not_attempted"`
	AwaitingTraffic int    `json:"awaiting_traffic,omitempty"`
	Unobserved      int    `json:"unobserved,omitempty"`
}

// PQCPilotReportSigned retains the signer-signed readiness report (M1) as its
// canonical JSON, verifiable offline from the report alone.
type PQCPilotReportSigned struct {
	PilotID          string    `json:"pilot_id"`
	SignedReportJSON string    `json:"signed_report_json"`
	SignedAt         time.Time `json:"signed_at"`
}

// PQCMigrationCampaignStarted is the full rebuildable snapshot of a core
// campaign over CBOM findings. It tracks work; it never invokes the licensed
// fleet execution engine.
type PQCMigrationCampaignStarted struct {
	ID                string                        `json:"id"`
	Name              string                        `json:"name"`
	OwnerRef          string                        `json:"owner_ref"`
	Deadline          time.Time                     `json:"deadline"`
	Wave              string                        `json:"wave"`
	ReadinessCriteria []string                      `json:"readiness_criteria"`
	Findings          []PQCMigrationCampaignFinding `json:"findings"`
}

type PQCMigrationCampaignFinding struct {
	FindingID       string `json:"finding_id"`
	FindingDigest   string `json:"finding_digest"`
	ReadinessDigest string `json:"readiness_digest,omitempty"`
	Kind            string `json:"kind"`
	Location        string `json:"location"`
	Algorithm       string `json:"algorithm,omitempty"`
	KeyBits         int    `json:"key_bits,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	Cipher          string `json:"cipher,omitempty"`
}

type PQCMigrationCampaignUpdated struct {
	CampaignID            string    `json:"campaign_id"`
	OwnerRef              string    `json:"owner_ref"`
	Deadline              time.Time `json:"deadline"`
	Wave                  string    `json:"wave"`
	ReadinessCriteria     []string  `json:"readiness_criteria"`
	ReadinessStatus       string    `json:"readiness_status"`
	ReadinessEvidenceRefs []string  `json:"readiness_evidence_refs,omitempty"`
	UpdatedAt             time.Time `json:"updated_at,omitempty"`
}

type PQCMigrationCampaignFindingDispositioned struct {
	CampaignID        string    `json:"campaign_id"`
	FindingID         string    `json:"finding_id"`
	Disposition       string    `json:"disposition"`
	RemediationMethod string    `json:"remediation_method"`
	Reason            string    `json:"reason"`
	EvidenceRefs      []string  `json:"evidence_refs"`
	EvidenceDigests   []string  `json:"evidence_digests"`
	DispositionedAt   time.Time `json:"dispositioned_at,omitempty"`
}

type PQCMigrationCampaignClosed struct {
	CampaignID string          `json:"campaign_id"`
	SignedJWS  string          `json:"signed_jws"`
	PublicJWKS json.RawMessage `json:"public_jwks"`
	ClosedBy   string          `json:"closed_by"`
	ClosedAt   time.Time       `json:"closed_at,omitempty"`
}

// TenantKeyDomainSnapshot is the one complete payload contract shared by every
// tenant.key_domain.* lifecycle event. Each event carries the wrapped domain KEK
// as bytes plus all resumable state required to rebuild tenant_key_domains from
// an empty PostgreSQL database. A missing record is not represented here: it is
// the explicit legacy deployment-KEK mode synthesized by the service/API.
type TenantKeyDomainSnapshot struct {
	DomainID              string     `json:"domain_id"`
	Generation            int64      `json:"generation"`
	ProtectionMode        string     `json:"protection_mode"`
	State                 string     `json:"state"`
	WrapperKind           string     `json:"wrapper_kind"`
	WrapperID             string     `json:"wrapper_id"`
	WrappedDomainKEK      []byte     `json:"wrapped_domain_kek"`
	OperationID           *string    `json:"operation_id,omitempty"`
	OperationKind         string     `json:"operation_kind"`
	OperationStatus       string     `json:"operation_status"`
	MigrationStage        string     `json:"migration_stage,omitempty"`
	ProgressCompleted     int64      `json:"progress_completed"`
	ProgressTotal         int64      `json:"progress_total"`
	ProgressCursor        string     `json:"progress_cursor,omitempty"`
	Retryable             bool       `json:"retryable"`
	LastErrorCode         string     `json:"last_error_code,omitempty"`
	LastError             string     `json:"last_error,omitempty"`
	LegacyHistoryExposure string     `json:"legacy_history_exposure"`
	MigrationStartedAt    *time.Time `json:"migration_started_at,omitempty"`
	MigrationCompletedAt  *time.Time `json:"migration_completed_at,omitempty"`
	SealedAt              *time.Time `json:"sealed_at,omitempty"`
	UnsealedAt            *time.Time `json:"unsealed_at,omitempty"`
	// The next generation exists only while a rotation runs: its wrapped KEK
	// rides in every rotation snapshot so replay can resume with both
	// generations openable. RotatedAt is the last completed rotation.
	NextGeneration       int64      `json:"next_generation,omitempty"`
	NextWrapperKind      string     `json:"next_wrapper_kind,omitempty"`
	NextWrapperID        string     `json:"next_wrapper_id,omitempty"`
	NextWrappedDomainKEK []byte     `json:"next_wrapped_domain_kek,omitempty"`
	RotatedAt            *time.Time `json:"rotated_at,omitempty"`
	// SealIdempotencyKey and SealRequestBinding exist only on
	// tenant.key_domain.seal_requested. They let exact event replay rebuild the
	// derived bounded-worker command after a projection/outbox crash. Neither is
	// key material; RequestBinding is already a non-secret digest.
	SealIdempotencyKey     string    `json:"seal_idempotency_key,omitempty"`
	SealRequestBinding     string    `json:"seal_request_binding,omitempty"`
	TransitionEvidenceRefs []string  `json:"transition_evidence_refs,omitempty"`
	CreatedAt              time.Time `json:"created_at,omitempty"`
	UpdatedAt              time.Time `json:"updated_at,omitempty"`
}

// AccessChangeRequestCreated is the payload of
// access.change_request.created. It carries only non-secret request metadata,
// PR/change references, and evidence refs.
type AccessChangeRequestCreated struct {
	ID                string   `json:"id"`
	RequestedAction   string   `json:"requested_action"`
	RequesterSubject  string   `json:"requester_subject"`
	NHIID             string   `json:"nhi_id"`
	NHIKind           string   `json:"nhi_kind"`
	DisplayName       string   `json:"display_name"`
	OwnerRef          string   `json:"owner_ref,omitempty"`
	Resource          string   `json:"resource"`
	Entitlement       string   `json:"entitlement"`
	ChangeRef         string   `json:"change_ref"`
	ChangeSystem      string   `json:"change_system,omitempty"`
	ChangeURL         string   `json:"change_url,omitempty"`
	Risk              string   `json:"risk,omitempty"`
	Reason            string   `json:"reason"`
	EvidenceRefs      []string `json:"evidence_refs,omitempty"`
	RequiredApprovals int      `json:"required_approvals,omitempty"`
}

// AccessChangeRequestDecided is the payload of
// access.change_request.decided.
type AccessChangeRequestDecided struct {
	RequestID            string    `json:"request_id"`
	Decision             string    `json:"decision"`
	ApproverSubject      string    `json:"approver_subject"`
	Reason               string    `json:"reason,omitempty"`
	DecisionEvidenceRefs []string  `json:"decision_evidence_refs,omitempty"`
	DecidedAt            time.Time `json:"decided_at,omitempty"`
	// SoleOperator marks the requester's own approval under single-operator mode.
	SoleOperator bool `json:"sole_operator,omitempty"`
}

// CAIssuedCertificateEvidenceSchemaVersion declares retained public leaf proof.
const CAIssuedCertificateEvidenceSchemaVersion = caevent.CAIssuedCertificateEvidenceSchemaVersion

// CASecretInventorySchemaVersion binds a PKI-secret mint to one public
// inventory row, its subject-key custody, and the same responder serial.
// Historical v1/v2 events keep their responder-only replay contract.
const CASecretInventorySchemaVersion = caevent.CASecretInventorySchemaVersion

// CAEndEntityInventorySchemaVersion makes one managed leaf event the authority
// for both inventory and the CA responder serial. Older responder-only events
// retain their original projection contract during replay.
const CAEndEntityInventorySchemaVersion = caevent.CAEndEntityInventorySchemaVersion
const CAEndEntityApprovedInventorySchemaVersion = caevent.CAEndEntityApprovedInventorySchemaVersion

type CAEndEntityInventoried struct {
	ID                      string                      `json:"id"`
	CAID                    string                      `json:"ca_id"`
	Subject                 string                      `json:"subject"`
	SANs                    []string                    `json:"sans"`
	Issuer                  string                      `json:"issuer"`
	Serial                  string                      `json:"serial"`
	Fingerprint             string                      `json:"fingerprint"`
	KeyAlgorithm            string                      `json:"key_algorithm"`
	NotBefore               *time.Time                  `json:"not_before"`
	NotAfter                *time.Time                  `json:"not_after"`
	CertificateDER          []byte                      `json:"certificate_der"`
	CertificatePEM          []byte                      `json:"certificate_pem"`
	KeyOrigin               string                      `json:"key_origin"`
	RequestedCAID           string                      `json:"requested_ca_id,omitempty"`
	RotationRouted          bool                        `json:"rotation_routed,omitempty"`
	MigrationExactAuthority bool                        `json:"migration_exact_authority,omitempty"`
	Approval                *store.OperationApprovalUse `json:"approval,omitempty"`
	CSRSHA256               string                      `json:"csr_sha256,omitempty"`
	RequestedTTLSeconds     int64                       `json:"requested_ttl_seconds,omitempty"`
	ProfileName             string                      `json:"profile_name,omitempty"`
	ProfileID               string                      `json:"profile_id,omitempty"`
	ProfileVersion          int                         `json:"profile_version,omitempty"`
	ProfileSpecDigest       string                      `json:"profile_spec_digest,omitempty"`
}

// ValidateManagedLeafApprovalBinding keeps the reviewed request and the
// certificate event on the same immutable issuer, CSR, validity and profile.
func ValidateManagedLeafApprovalBinding(pl CAEndEntityInventoried, schemaVersion int) error {
	if schemaVersion != CAEndEntityApprovedInventorySchemaVersion {
		if pl.Approval != nil || pl.CSRSHA256 != "" || pl.RequestedTTLSeconds != 0 ||
			pl.ProfileName != "" || pl.ProfileID != "" || pl.ProfileVersion != 0 || pl.ProfileSpecDigest != "" {
			return errors.New("projections: managed CA inventory version has undeclared approval evidence")
		}
		return nil
	}
	if pl.Approval == nil || pl.Approval.RequestID == "" || pl.CSRSHA256 == "" ||
		pl.RequestedTTLSeconds <= 0 || pl.Approval.ResourceKind != "ca_authority" ||
		pl.Approval.ResourceID != pl.CAID || pl.Approval.Action != "issue" ||
		pl.Approval.FromState != "active" || pl.Approval.ToState != "issued" ||
		pl.Approval.TargetVersion != 1 ||
		!slices.Equal(pl.Approval.EvidenceRefs, caevent.ManagedLeafApprovalEvidence(
			pl.CSRSHA256, pl.RequestedTTLSeconds, pl.ProfileName, pl.ProfileID,
			pl.ProfileVersion, pl.ProfileSpecDigest, pl.RequestedCAIDOrCAID(), pl.CAID)) {
		return errors.New("projections: managed CA approval does not bind the issued leaf")
	}
	return nil
}

func (pl CAEndEntityInventoried) RequestedCAIDOrCAID() string {
	if pl.RequestedCAID != "" {
		return pl.RequestedCAID
	}
	return pl.CAID
}

// CAIssuedCertificate is a responder-only issued-serial event. It is used by
// issuance surfaces that do not create an inventory certificate row (for example
// dynamic PKI secrets) but still need OCSP/CRL to answer from the event log.
type CAIssuedCertificate struct {
	CAID           string    `json:"ca_id"`
	Serial         string    `json:"serial"`
	IssuedAt       time.Time `json:"issued_at,omitempty"`
	Source         string    `json:"source,omitempty"`
	CertificateDER []byte    `json:"certificate_der,omitempty"`
	Fingerprint    string    `json:"fingerprint,omitempty"`
}

type CASecretCertificateInventoried struct {
	CAIssuedCertificate
	IssuerCertificateDER []byte `json:"issuer_certificate_der"`
	KeyOrigin            string `json:"key_origin"`
}

// CACertificateInventoryRecovered gives a historical leaf whose mint projected
// only its responder serial the inventory row it never had: a PKI-secret leaf
// minted by a v1 or v2 ca.certificate.issued event (A111), or a managed CA
// leaf minted by a v2 responder-form ca.endentity.issued event (A113). The
// server appends it only after checking the leaf against that mint's CA and
// serial; the projector checks the same facts again. Subject-key custody is
// unknown and stays unknown: it is never inferred.
type CACertificateInventoryRecovered struct {
	OriginalEventID      string    `json:"original_event_id"`
	CAID                 string    `json:"ca_id"`
	Serial               string    `json:"serial"`
	Fingerprint          string    `json:"fingerprint"`
	CertificateDER       []byte    `json:"certificate_der"`
	IssuerCertificateDER []byte    `json:"issuer_certificate_der"`
	Evidence             string    `json:"evidence"`
	RecoveredAt          time.Time `json:"recovered_at"`
}

// Where a recovered leaf came from.
const (
	// RecoveredFromRetainedLeaf: the v2 mint event retained the public leaf.
	RecoveredFromRetainedLeaf = "retained_v2_leaf"
	// RecoveredFromOperatorLeaf: the v1 mint kept only a serial, and an
	// operator supplied the public leaf, which the CA's signature and the
	// serial ledger confirm.
	RecoveredFromOperatorLeaf = "operator_public_leaf"
	// RecoveredFromRetainedResponderLeaf: a managed CA's v2 responder-form
	// ca.endentity.issued mint retained the public leaf (A113).
	RecoveredFromRetainedResponderLeaf = "retained_v2_responder_leaf"
	// RecoveredFromOperatorManagedLeaf: a managed CA's v1 ca.endentity.issued
	// mint kept only a serial, and an operator supplied the public leaf, which
	// that CA's stored certificate and the serial ledger confirm (A209).
	RecoveredFromOperatorManagedLeaf = "operator_public_managed_leaf"
)

// RecoveredInventoryID is the inventory ID a recovery event projects: the
// identity bound to the original mint for that kind of leaf.
func RecoveredInventoryID(tenantID string, recovered CACertificateInventoryRecovered) string {
	if recovered.Evidence == RecoveredFromRetainedResponderLeaf || recovered.Evidence == RecoveredFromOperatorManagedLeaf {
		return caevent.RecoveredManagedResponderInventoryID(tenantID, recovered.OriginalEventID)
	}
	return RecoveredSecretPKIInventoryID(tenantID, recovered.OriginalEventID)
}

// RecoveredSecretPKIInventoryID is the inventory ID of a recovered leaf: the
// one its original mint event would have had.
func RecoveredSecretPKIInventoryID(tenantID, originalEventID string) string {
	return caevent.RecoveredSecretPKIInventoryID(tenantID, originalEventID)
}

// CACertificateRevoked is a responder-only revocation event. Reason is kept for
// legacy v1 emitters that used {"reason": <int>}; ReasonCode is the canonical RFC
// 5280 code for new emitters.
type CACertificateRevoked struct {
	CAID       string    `json:"ca_id"`
	Serial     string    `json:"serial"`
	Reason     int       `json:"reason,omitempty"`
	ReasonCode int       `json:"reason_code,omitempty"`
	RevokedAt  time.Time `json:"revoked_at,omitempty"`
	Source     string    `json:"source,omitempty"`
}

func (r CACertificateRevoked) code() int {
	if r.ReasonCode != 0 {
		return r.ReasonCode
	}
	return r.Reason
}

// CACeremonyStarted is the payload of ca.ceremony.started. The ceremony id is
// generated before append so the event log alone can rebuild the ceremony row.
type CACeremonyStarted struct {
	CeremonyID string `json:"ceremony_id"`
	Purpose    string `json:"purpose"`
	Threshold  int    `json:"threshold"`
	Opener     string `json:"opener,omitempty"`
	// Reviewed is the reviewed CA settings as JSON text, so that a later request that differs
	// from them can name the setting.
	Reviewed string `json:"reviewed,omitempty"`
}

// CACeremonyApproved is the payload of ca.ceremony.approved. The immutable event
// id/sequence are intentionally envelope fields, not payload fields; the projector
// binds them into the approval row as quorum evidence.
type CACeremonyApproved struct {
	CeremonyID string `json:"ceremony_id"`
	Custodian  string `json:"custodian"`
	Approvals  int    `json:"approvals,omitempty"`
	// SoleOperator marks the opener's own approval under single-operator
	// standing; it stands for the ceremony's whole threshold.
	SoleOperator bool `json:"sole_operator,omitempty"`
}

// CACeremonyCancelled permanently closes a pending ceremony without consuming
// its purpose. Its actor and reason remain in the immutable audit event.
type CACeremonyCancelled struct {
	CeremonyID string `json:"ceremony_id"`
	Actor      string `json:"actor"`
	Reason     string `json:"reason"`
}

// BreakglassCeremonyCompleted is the projector-owned portion shared by online
// issue, CA rotation, and CA cross-sign events. The full event retains the public
// certificate evidence; this minimal shape consumes the exact ceremony on replay.
type BreakglassCeremonyCompleted struct {
	CeremonyID string `json:"ceremony_id"`
}

// CAAuthorityCreated is the v2 payload shared by ca.root.created,
// ca.intermediate.created, and ca.authority.imported. It carries the complete
// authority row plus the consumed ceremony id, so replay can rebuild both the CA
// read model and the governance gate from immutable events.
type CAAuthorityCreated struct {
	CAID              string    `json:"ca_id"`
	ParentID          *string   `json:"parent_id,omitempty"`
	CommonName        string    `json:"common_name"`
	Kind              string    `json:"kind"`
	CertificatePEM    string    `json:"certificate_pem"`
	SignerHandle      string    `json:"signer_handle,omitempty"`
	Serial            string    `json:"serial"`
	NotAfter          time.Time `json:"not_after"`
	MaxPathLen        int       `json:"max_path_len"`
	PermittedDNSNames []string  `json:"permitted_dns_names,omitempty"`
	EKUs              []string  `json:"extended_key_usages,omitempty"`
	CeremonyID        string    `json:"ceremony_id"`
	OfflineRoot       bool      `json:"offline_root,omitempty"`
	ChainSHA256       string    `json:"chain_sha256,omitempty"`
	// PossessionProof records how possession of the authority's key was
	// established at creation (self_signature, signer_challenge,
	// offline_signature, not_proven). Events written before eMudhra Part 4
	// carry none.
	PossessionProof string `json:"possession_proof,omitempty"`
}

// CAAuthorityRotated is the payload of ca.authority.rotated. It carries the
// predecessor/successor link the projector needs to keep the old issue URL
// routable while the active signer advances to the successor CA.
type CAAuthorityRotated struct {
	PredecessorCAID string `json:"predecessor_ca_id"`
	SuccessorCAID   string `json:"successor_ca_id"`
	Reason          string `json:"reason,omitempty"`
	IssuePath       string `json:"issue_path,omitempty"`
	ActiveIssuePath string `json:"active_issue_path,omitempty"`
}

// CAAuthorityLastCRLPublished is the payload of ca.authority.last_crl_published.
type CAAuthorityLastCRLPublished struct {
	ID               string    `json:"id"`
	CeremonyID       string    `json:"ceremony_id"`
	CRLNumber        int64     `json:"crl_number"`
	NextUpdate       time.Time `json:"next_update"`
	ApprovalEventIDs []string  `json:"approval_event_ids,omitempty"`
}

// CAAuthorityRevoked is the payload of ca.authority.revoked: a revoke_ca
// ceremony's execution. The signer revoked the authority's key, the authority
// stops issuing, and under a managed parent its certificate joins the parent's
// revocation list.
type CAAuthorityRevoked struct {
	ID                 string    `json:"id"`
	SignerHandle       string    `json:"signer_handle"`
	Serial             string    `json:"serial"`
	Reason             string    `json:"reason"`
	ReasonCode         int       `json:"reason_code"`
	CeremonyID         string    `json:"ceremony_id"`
	ApprovalEventIDs   []string  `json:"approval_event_ids"`
	SignerOperationID  string    `json:"signer_operation_id"`
	RevokedAt          time.Time `json:"revoked_at"`
	ParentID           string    `json:"parent_id,omitempty"`
	RevokedOnParentCRL bool      `json:"revoked_on_parent_crl,omitempty"`
}

// CAAuthorityRekeyed is the payload of ca.authority.rekeyed. It carries the full
// successor authority row so event replay creates the same id/certificate/signing
// handle and then supersedes the predecessor in one projection step.
type CAAuthorityRekeyed struct {
	ID                     string    `json:"id"`
	PredecessorCAID        string    `json:"predecessor_ca_id"`
	ParentID               *string   `json:"parent_id,omitempty"`
	CommonName             string    `json:"common_name"`
	Kind                   string    `json:"kind"`
	CertificatePEM         string    `json:"certificate_pem"`
	SignerHandle           string    `json:"signer_handle"`
	Serial                 string    `json:"serial"`
	NotAfter               time.Time `json:"not_after"`
	MaxPathLen             int       `json:"max_path_len"`
	PermittedDNSNames      []string  `json:"permitted_dns_names,omitempty"`
	EKUs                   []string  `json:"extended_key_usages,omitempty"`
	CeremonyID             string    `json:"ceremony_id"`
	Reason                 string    `json:"reason,omitempty"`
	IssuePath              string    `json:"issue_path,omitempty"`
	ActiveIssuePath        string    `json:"active_issue_path,omitempty"`
	OfflineRoot            bool      `json:"offline_root,omitempty"`
	NewSignedByPreviousDER []byte    `json:"new_signed_by_previous_der,omitempty"`
	PreviousSignedByNewDER []byte    `json:"previous_signed_by_new_der,omitempty"`
}

// CAAuthorityHorizonAlerted is the immutable v2 CA-calendar decision. The
// notifier body is reconstructed from these exact facts on command retry and
// outbox reconciliation, so a later clock or policy change cannot rewrite it.
type CAAuthorityHorizonAlerted struct {
	CAAuthorityID         string    `json:"ca_authority_id"`
	CommonName            string    `json:"common_name"`
	Kind                  string    `json:"kind"`
	NotAfter              time.Time `json:"not_after"`
	HorizonMonths         int       `json:"horizon_months"`
	MonthsRemaining       int       `json:"months_remaining"`
	RenewBy               time.Time `json:"renew_by"`
	ValidityCompressed    bool      `json:"validity_compressed"`
	DependentCertificates int       `json:"dependent_certificates"`
	AlertKind             string    `json:"alert_kind"`
	AlertDetail           string    `json:"alert_detail"`
	Severity              string    `json:"severity"`
	// ExpiryUnknown marks the one-time alert for an authority with no recorded
	// or derivable expiry (A22): not_after and renew_by are then zero.
	ExpiryUnknown bool `json:"expiry_unknown,omitempty"`
	// TruncatedLeaves counts active leaves already clamped to the authority's
	// expiry when a compression alert was decided (A24).
	TruncatedLeaves int `json:"truncated_leaves,omitempty"`
}

func ValidateCAAuthorityHorizonAlerted(p CAAuthorityHorizonAlerted) error {
	if _, err := uuid.Parse(p.CAAuthorityID); err != nil {
		return fmt.Errorf("projections: CA horizon authority id is invalid: %w", err)
	}
	if strings.TrimSpace(p.CommonName) == "" || (p.Kind != "root" && p.Kind != "intermediate") ||
		p.DependentCertificates < 0 || p.TruncatedLeaves < 0 || strings.TrimSpace(p.AlertDetail) == "" {
		return fmt.Errorf("projections: CA horizon event has incomplete authority or alert facts")
	}
	if p.ExpiryUnknown {
		// A22: the unknown-expiry alert carries no dates and no compression.
		if p.HorizonMonths != 1200 || !p.NotAfter.IsZero() || !p.RenewBy.IsZero() || p.ValidityCompressed || p.MonthsRemaining != 0 {
			return fmt.Errorf("projections: CA horizon unknown-expiry event contradicts its facts")
		}
	} else if p.NotAfter.IsZero() || p.RenewBy.IsZero() || !p.RenewBy.Before(p.NotAfter) {
		return fmt.Errorf("projections: CA horizon event has incomplete authority or alert facts")
	}
	switch p.HorizonMonths {
	case 0, 3, 6, 12, 24, 36:
	case 37: // A23: first sight beyond the widest planning band.
	case 1200: // A22: unknown expiry.
		if !p.ExpiryUnknown {
			return fmt.Errorf("projections: CA horizon band 1200 is reserved for an unknown expiry")
		}
	default:
		return fmt.Errorf("projections: CA horizon band %d is invalid", p.HorizonMonths)
	}
	if p.ValidityCompressed != (p.AlertKind == "ca.validity_compression") ||
		(p.AlertKind != "ca.horizon" && p.AlertKind != "ca.validity_compression") {
		return fmt.Errorf("projections: CA horizon alert kind contradicts compression")
	}
	switch p.Severity {
	case "low", "warning", "critical":
	default:
		return fmt.Errorf("projections: CA horizon severity is invalid")
	}
	return nil
}

// CRLPublished is the payload of a ca.crl.published event. V2 carries the full DER
// bytes, so ca_crls is a projection instead of independent PostgreSQL state.
type CRLPublished struct {
	CAID            string    `json:"ca_id"`
	Number          int64     `json:"crl_number"`
	DER             []byte    `json:"crl_der,omitempty"`
	ThisUpdate      time.Time `json:"this_update,omitempty"`
	NextUpdate      time.Time `json:"next_update,omitempty"`
	RevokedCount    int       `json:"revoked_count,omitempty"`
	Kind            string    `json:"kind,omitempty"`
	ShardIndex      int       `json:"shard_index,omitempty"`
	ShardCount      int       `json:"shard_count,omitempty"`
	DeltaBaseNumber *int64    `json:"delta_base_number,omitempty"`
	ParentNumber    *int64    `json:"parent_crl_number,omitempty"`
	// A CRL too large for one event is published as PartCount ordered events
	// that share every other field; DER is then this part's bytes and DERSHA256
	// the digest of the whole list (C0182). Both are zero for a one-event CRL.
	PartIndex int    `json:"part_index,omitempty"`
	PartCount int    `json:"part_count,omitempty"`
	DERSHA256 string `json:"crl_der_sha256,omitempty"`
}

// CRLEventPartBytes is the most CRL DER one ca.crl.published event carries.
// Base64 and a protected envelope can triple it, which still fits the default
// 1 MiB event limit.
const CRLEventPartBytes = 192 << 10

// CRLPublishedPayloads returns the event payloads that publish one CRL: one
// when it fits a single event, otherwise ordered parts (C0182).
func CRLPublishedPayloads(pl CRLPublished) ([][]byte, error) {
	return crlPublishedPayloads(pl, CRLEventPartBytes)
}

func crlPublishedPayloads(pl CRLPublished, partBytes int) ([][]byte, error) {
	der := pl.DER
	pl.PartIndex, pl.PartCount, pl.DERSHA256 = 0, 0, ""
	if len(der) <= partBytes {
		payload, err := json.Marshal(pl)
		if err != nil {
			return nil, err
		}
		return [][]byte{payload}, nil
	}
	pl.DERSHA256 = cryptoboundary.SHA256Hex(der)
	pl.PartCount = (len(der) + partBytes - 1) / partBytes
	out := make([][]byte, 0, pl.PartCount)
	for i := 0; i < pl.PartCount; i++ {
		end := min((i+1)*partBytes, len(der))
		pl.PartIndex, pl.DER = i+1, der[i*partBytes:end]
		payload, err := json.Marshal(pl)
		if err != nil {
			return nil, err
		}
		out = append(out, payload)
	}
	return out, nil
}

// crlPartPosition validates the part fields of a ca.crl.published payload and
// reports whether it is one part of several.
func crlPartPosition(pl CRLPublished) (multipart bool, err error) {
	if pl.PartCount == 0 && pl.PartIndex == 0 && pl.DERSHA256 == "" {
		return false, nil
	}
	if pl.PartCount < 2 || pl.PartIndex < 1 || pl.PartIndex > pl.PartCount || len(pl.DERSHA256) != 64 {
		return false, fmt.Errorf("projections: %s part fields are invalid", EventCRLPublished)
	}
	return true, nil
}

// OCSPResponderRotated is the payload of ca.ocsp_responder.rotated. It carries
// the full responder certificate so the active responder read model rebuilds from
// the event log rather than from independent PostgreSQL state.
type OCSPResponderRotated struct {
	CAID              string    `json:"ca_id"`
	Serial            string    `json:"serial"`
	CertDER           []byte    `json:"cert_der"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	RotatedFromSerial string    `json:"rotated_from_serial,omitempty"`
}

// CertificateSuperseded is the payload of a certificate.superseded event
// (CORRECT-002): a certificate retired because a renewal/rotation produced a
// successor. The inventoried certificate is keyed by fingerprint; the projector
// sets its status to superseded and stamps renewed_at. Driving the supersession
// through an event (rather than a direct read-table UPDATE) keeps it
// reconstructable from the log on a Rebuild() (AN-2), exactly like the revoked
// transition.
type CertificateSuperseded struct {
	Fingerprint  string    `json:"fingerprint"`
	Serial       string    `json:"serial"`
	SupersededBy string    `json:"superseded_by,omitempty"` // successor serial, for the audit trail
	RenewedAt    time.Time `json:"renewed_at"`
}

// CertificateReprotectionCutover is emitted only after a signed host receipt
// proves the successor is served. Projection updates predecessor status,
// successor link and the identity's selected CA together.
type CertificateReprotectionCutover = store.CertificateReprotectionCutover

// AgentHeartbeat is the payload of an agent.heartbeat event. The event carries
// the deterministic agents.id, so replay does not depend on server-package helper
// code to reconstruct the row.
type AgentHeartbeat struct {
	ID         string `json:"id"`
	Agent      string `json:"agent"`
	Version    string `json:"version"`
	Status     string `json:"status"`
	CertSerial string `json:"cert_serial,omitempty"`
	// Roles is the capability grant read off the certificate the agent presented
	// on this call (epic A2), so the fleet view reflects what the agent actually
	// holds rather than what it was granted at some earlier enrollment. It is
	// carried on the event so a replay reconstructs the same row.
	Roles []string `json:"roles,omitempty"`
	// WorkloadAPIServed and WorkloadAPISVIDs are this host's SPIFFE Workload API
	// posture (epic B3), carried on the event so a replay reconstructs the row.
	//
	// A POINTER for the boolean, because three states matter: serving, not
	// serving, and never reported. An older agent that does not know about this
	// feature sends nothing, and rendering that as "not serving" would tell an
	// operator their host declined to serve when it simply cannot say.
	WorkloadAPIServed *bool  `json:"workload_api_served,omitempty"`
	WorkloadAPISVIDs  *int64 `json:"workload_api_svids,omitempty"`
	// EnrollmentProxy is nil for an older agent and present for a current build,
	// including when that build explicitly reports that its relay is off.
	EnrollmentProxy *EnrollmentProxyReport `json:"enrollment_proxy,omitempty"`
	// RelayPlugins is present only on v2 events after the server verified the
	// report against the exact mTLS peer certificate and freshness window.
	RelayPlugins *AgentRelayPluginCensus `json:"relay_plugins,omitempty"`
	// RevocationCaches is present only on v3 events after the server verified
	// the report against the exact mTLS peer certificate and freshness window.
	RevocationCaches *AgentRevocationCachePosture `json:"revocation_caches,omitempty"`
	// Executors is present only on v4 events: the enrolled binary's own
	// executor census (A62), bounded by the server before it is recorded.
	Executors *AgentExecutorCensus `json:"executors,omitempty"`
	// SSHKRL is present only on v5 events: the host's signed receipt for the
	// OpenSSH KRL its sshd enforces (A109), verified against the exact mTLS
	// peer certificate and freshness window before it is recorded.
	SSHKRL *AgentSSHKRLReceipt `json:"ssh_krl,omitempty"`
	// AgentTimeUnixMilli is the agent's clock when it sent the heartbeat, on
	// v6 events (A194). The projection compares it with the event's time to
	// record how far the agent's clock is from the control plane's.
	AgentTimeUnixMilli int64 `json:"agent_time_unix_ms,omitempty"`
}

// AgentHeartbeatClockSchemaVersion adds the agent's clock reading (A194). It is
// introduced by that reading; every earlier report stays independently
// optional.
const AgentHeartbeatClockSchemaVersion = 6

// validateAgentHeartbeatClock binds the clock reading to the schema version
// that introduced it.
func validateAgentHeartbeatClock(schemaVersion int, heartbeat AgentHeartbeat) error {
	if schemaVersion == AgentHeartbeatSSHTrustSchemaVersion || schemaVersion == AgentHeartbeatRelayEgressSchemaVersion {
		if heartbeat.AgentTimeUnixMilli < 0 {
			return errors.New("agent clock reading cannot be negative")
		}
		return nil
	}
	switch schemaVersion {
	case events.DefaultSchemaVersion, AgentHeartbeatPluginCensusSchemaVersion, AgentHeartbeatRevocationCacheSchemaVersion,
		AgentHeartbeatExecutorCensusSchemaVersion, AgentHeartbeatSSHKRLSchemaVersion:
		if heartbeat.AgentTimeUnixMilli != 0 {
			return fmt.Errorf("projections: agent.heartbeat v%d cannot carry a clock reading", schemaVersion)
		}
	case AgentHeartbeatClockSchemaVersion:
		if heartbeat.AgentTimeUnixMilli <= 0 {
			return errors.New("projections: agent.heartbeat v6 requires the agent's clock reading")
		}
	default:
		return fmt.Errorf("projections: unsupported agent heartbeat schema v%d", schemaVersion)
	}
	return nil
}

// AgentSSHKRLReceipt preserves a host's KRL receipt with the evidence needed
// to audit it later: the signed statement, its signature, and the signer.
type AgentSSHKRLReceipt struct {
	Receipt           sshkrlreceipt.Receipt `json:"receipt"`
	IssuedAtUnix      int64                 `json:"issued_at_unix"`
	Signature         []byte                `json:"signature"`
	Statement         string                `json:"statement"`
	SignerFingerprint string                `json:"signer_fingerprint"`
}

// AgentHeartbeatSSHKRLSchemaVersion adds a host's signed KRL receipt (A109).
// The executor census, plugin census, and cache posture stay independently
// optional on v5.
const AgentHeartbeatSSHKRLSchemaVersion = 5

func validateAgentHeartbeatSSHKRL(schemaVersion int, tenantID string, heartbeat AgentHeartbeat) error {
	report := heartbeat.SSHKRL
	switch schemaVersion {
	case events.DefaultSchemaVersion, AgentHeartbeatPluginCensusSchemaVersion, AgentHeartbeatRevocationCacheSchemaVersion, AgentHeartbeatExecutorCensusSchemaVersion:
		if report != nil {
			return fmt.Errorf("projections: agent.heartbeat v%d cannot carry an SSH KRL receipt", schemaVersion)
		}
		return nil
	case AgentHeartbeatSSHKRLSchemaVersion:
		if report == nil {
			return errors.New("projections: agent.heartbeat v5 requires an SSH KRL receipt")
		}
	case AgentHeartbeatClockSchemaVersion, AgentHeartbeatSSHTrustSchemaVersion, AgentHeartbeatRelayEgressSchemaVersion:
		// A v6 heartbeat is introduced by the agent's clock reading; the KRL
		// receipt stays independently optional.
		if report == nil {
			return nil
		}
	default:
		return fmt.Errorf("projections: unsupported agent heartbeat schema v%d", schemaVersion)
	}
	canonical, err := (sshkrlreceipt.Statement{
		TenantID: tenantID, AgentCommonName: heartbeat.Agent,
		Receipt: report.Receipt, IssuedAtUnix: report.IssuedAtUnix,
	}).Canonical()
	if err != nil {
		return fmt.Errorf("projections: SSH KRL receipt metadata: %w", err)
	}
	if report.Statement != string(canonical) || len(report.Signature) == 0 {
		return errors.New("projections: SSH KRL receipt evidence is incomplete or does not match metadata")
	}
	fingerprint, err := hex.DecodeString(report.SignerFingerprint)
	if err != nil || len(fingerprint) != 32 || report.SignerFingerprint != strings.ToLower(report.SignerFingerprint) {
		return errors.New("projections: SSH KRL receipt signer fingerprint is invalid")
	}
	return nil
}

// AgentExecutorCensus is what one agent process says it ships and has enabled.
// It is a self-report over the authenticated channel, read by the console and
// authorizing nothing; the certificate role and the server census still gate
// every claim.
type AgentExecutorCensus struct {
	SSHTrust *sshtrustrollout.Readiness `json:"ssh_trust,omitempty"`
	Version  string                     `json:"version"`
	Kinds    []AgentExecutorKind        `json:"kinds"`
	// HostTLSProbe: the host exec profile pins tls_probe_openssl (B6-1).
	HostTLSProbe bool `json:"host_tls_probe,omitempty"`
	// HostProfileError: why the host exec profile could not be loaded (B7);
	// empty when it loaded.
	HostProfileError string `json:"host_profile_error,omitempty"`
	// HostRoots: the folders the host exec profile lets the agent write in, as a fact about the
	// host. Older agents report none.
	HostRoots []string `json:"host_roots,omitempty"`
	// PendingReportError: why the agent has paused job claims over a pending
	// report it cannot send under its current registration (B13-R1); empty
	// while claims run.
	PendingReportError string `json:"pending_report_error,omitempty"`
	// RelayCABundle: the --relay-ca-bundle in force on the relay (A86).
	RelayCABundle *AgentRelayCABundle `json:"relay_ca_bundle,omitempty"`
	// RelayEgress: the egress policy a relay's job connections follow, on
	// v8 events only (A190-L1).
	RelayEgress *AgentRelayEgress `json:"relay_egress,omitempty"`
}

// AgentRelayCABundle is the relay's self-reported appliance CA bundle: the
// digest and load time of the bundle in force and the last reload error.
type AgentRelayCABundle struct {
	SHA256   string    `json:"sha256"`
	LoadedAt time.Time `json:"loaded_at"`
	Error    string    `json:"error,omitempty"`
}

// AgentExecutorKind is one job kind in an agent's self-reported census.
type AgentExecutorKind struct {
	Kind         string   `json:"kind"`
	Connectors   []string `json:"connectors,omitempty"`
	MissingFlags []string `json:"missing_flags,omitempty"`
}

// AgentHeartbeatExecutorCensusSchemaVersion adds the enrolled binary's own
// executor census (A62). Plugin census and cache posture stay independently
// optional, as on v3.
const AgentHeartbeatExecutorCensusSchemaVersion = 4

// Bounds on a self-reported executor census: a census is a short list of
// kinds and families, and the heartbeat is not a channel for anything bigger.
const (
	maxAgentExecutorKinds      = 64
	maxAgentExecutorConnectors = 64
	maxAgentExecutorFlags      = 16
	maxAgentExecutorName       = 128
)

// validateAgentHeartbeatExecutors binds the executor census to the schema
// version that introduced it and bounds its size.
func validateAgentHeartbeatExecutors(schemaVersion int, heartbeat AgentHeartbeat) error {
	report := heartbeat.Executors
	switch schemaVersion {
	case events.DefaultSchemaVersion, AgentHeartbeatPluginCensusSchemaVersion, AgentHeartbeatRevocationCacheSchemaVersion:
		if report != nil {
			return fmt.Errorf("projections: agent.heartbeat v%d cannot carry an executor census", schemaVersion)
		}
		return nil
	case AgentHeartbeatExecutorCensusSchemaVersion:
		if report == nil {
			return errors.New("projections: agent.heartbeat v4 requires an executor census")
		}
	case AgentHeartbeatSSHKRLSchemaVersion, AgentHeartbeatClockSchemaVersion, AgentHeartbeatSSHTrustSchemaVersion, AgentHeartbeatRelayEgressSchemaVersion:
		// A v5 heartbeat is introduced by an SSH KRL receipt and a v6 by the
		// agent's clock reading; the executor census stays independently
		// optional (a v8 one carries it, which validateAgentHeartbeatRelayEgress
		// requires).
		if report == nil {
			return nil
		}
	default:
		return fmt.Errorf("projections: unsupported agent heartbeat schema v%d", schemaVersion)
	}
	if len(report.Version) > maxAgentExecutorName || len(report.Kinds) > maxAgentExecutorKinds {
		return errors.New("projections: agent executor census exceeds its bounds")
	}
	if len(report.HostProfileError) > 512 || len(report.PendingReportError) > 512 ||
		(report.RelayCABundle != nil && (len(report.RelayCABundle.SHA256) > 64 || len(report.RelayCABundle.Error) > 512)) {
		return errors.New("projections: agent executor census diagnostics exceed their bounds")
	}
	seen := make(map[string]bool, len(report.Kinds))
	for _, kind := range report.Kinds {
		if strings.TrimSpace(kind.Kind) == "" || len(kind.Kind) > maxAgentExecutorName || seen[kind.Kind] {
			return errors.New("projections: agent executor census names an empty, oversized or repeated kind")
		}
		seen[kind.Kind] = true
		if len(kind.Connectors) > maxAgentExecutorConnectors || len(kind.MissingFlags) > maxAgentExecutorFlags {
			return errors.New("projections: agent executor census exceeds its bounds")
		}
		for _, name := range append(append([]string(nil), kind.Connectors...), kind.MissingFlags...) {
			if strings.TrimSpace(name) == "" || len(name) > maxAgentExecutorName {
				return errors.New("projections: agent executor census carries an empty or oversized name")
			}
		}
	}
	return nil
}

// AgentHeartbeatPluginCensusSchemaVersion adds signed relay-plugin metadata to
// the legacy heartbeat without changing how v1 history replays.
const AgentHeartbeatPluginCensusSchemaVersion = 2

// AgentHeartbeatRevocationCacheSchemaVersion adds signed per-cache CRL/OCSP
// posture while keeping v1/v2 append-only history replayable.
const AgentHeartbeatRevocationCacheSchemaVersion = 3

// AgentRelayPluginCensus preserves the evidence needed to audit the projection.
// Publisher and digest fields inside Plugins are fingerprints only.
type AgentRelayPluginCensus struct {
	Plugins           []plugincensus.Entry `json:"plugins"`
	IssuedAtUnix      int64                `json:"issued_at_unix"`
	Signature         []byte               `json:"signature"`
	Statement         string               `json:"statement"`
	SignerFingerprint string               `json:"signer_fingerprint"`
}

// AgentRevocationCachePosture preserves the verified evidence needed to audit
// and replay one metadata-only per-cache view.
type AgentRevocationCachePosture struct {
	Entries           []revcacheposture.Entry `json:"entries"`
	IssuedAtUnix      int64                   `json:"issued_at_unix"`
	Signature         []byte                  `json:"signature"`
	Statement         string                  `json:"statement"`
	SignerFingerprint string                  `json:"signer_fingerprint"`
}

func validateAgentHeartbeatPluginCensus(schemaVersion int, tenantID string, heartbeat AgentHeartbeat) error {
	report := heartbeat.RelayPlugins
	switch schemaVersion {
	case events.DefaultSchemaVersion:
		if report != nil {
			return errors.New("projections: agent.heartbeat v1 cannot carry relay plugin census")
		}
		return nil
	case AgentHeartbeatPluginCensusSchemaVersion:
		if report == nil {
			return errors.New("projections: agent.heartbeat v2 requires relay plugin census")
		}
	case AgentHeartbeatRevocationCacheSchemaVersion, AgentHeartbeatExecutorCensusSchemaVersion, AgentHeartbeatSSHKRLSchemaVersion, AgentHeartbeatClockSchemaVersion, AgentHeartbeatSSHTrustSchemaVersion, AgentHeartbeatRelayEgressSchemaVersion:
		// A v3 heartbeat is introduced by revocation-cache posture, a v4 by
		// the executor census, a v5 by an SSH KRL receipt and a v6 by the
		// agent's clock reading. Plugin census
		// remains independently optional so a compatible relay need not
		// invent a plugin report merely to publish other state.
		if report == nil {
			return nil
		}
	default:
		return fmt.Errorf("projections: unsupported agent heartbeat schema v%d", schemaVersion)
	}
	canonical, err := (plugincensus.Statement{
		TenantID: tenantID, AgentCommonName: heartbeat.Agent,
		Plugins: report.Plugins, IssuedAtUnix: report.IssuedAtUnix,
	}).Canonical()
	if err != nil {
		return fmt.Errorf("projections: relay plugin census metadata: %w", err)
	}
	if report.Statement != string(canonical) || len(report.Signature) == 0 {
		return errors.New("projections: relay plugin census evidence is incomplete or does not match metadata")
	}
	fingerprint, err := hex.DecodeString(report.SignerFingerprint)
	if err != nil || len(fingerprint) != 32 || report.SignerFingerprint != strings.ToLower(report.SignerFingerprint) {
		return errors.New("projections: relay plugin census signer fingerprint is invalid")
	}
	return nil
}

func validateAgentHeartbeatRevocationCaches(schemaVersion int, tenantID string, heartbeat AgentHeartbeat) error {
	report := heartbeat.RevocationCaches
	switch schemaVersion {
	case events.DefaultSchemaVersion, AgentHeartbeatPluginCensusSchemaVersion:
		if report != nil {
			return fmt.Errorf("projections: agent.heartbeat v%d cannot carry revocation cache posture", schemaVersion)
		}
		return nil
	case AgentHeartbeatRevocationCacheSchemaVersion:
		if report == nil {
			return errors.New("projections: agent.heartbeat v3 requires revocation cache posture")
		}
	case AgentHeartbeatExecutorCensusSchemaVersion, AgentHeartbeatSSHKRLSchemaVersion, AgentHeartbeatClockSchemaVersion, AgentHeartbeatSSHTrustSchemaVersion, AgentHeartbeatRelayEgressSchemaVersion:
		// A v4 heartbeat is introduced by the executor census, a v5 by an SSH
		// KRL receipt and a v6 by the agent's clock reading; cache posture stays
		// independently optional.
		if report == nil {
			return nil
		}
	default:
		return fmt.Errorf("projections: unsupported agent heartbeat schema v%d", schemaVersion)
	}
	canonical, err := (revcacheposture.Statement{
		TenantID: tenantID, AgentCommonName: heartbeat.Agent,
		Entries: report.Entries, IssuedAtUnix: report.IssuedAtUnix,
	}).Canonical()
	if err != nil {
		return fmt.Errorf("projections: revocation cache posture metadata: %w", err)
	}
	if report.Statement != string(canonical) || len(report.Signature) == 0 {
		return errors.New("projections: revocation cache posture evidence is incomplete or does not match metadata")
	}
	fingerprint, err := hex.DecodeString(report.SignerFingerprint)
	if err != nil || len(fingerprint) != 32 || report.SignerFingerprint != strings.ToLower(report.SignerFingerprint) {
		return errors.New("projections: revocation cache posture signer fingerprint is invalid")
	}
	return nil
}

// ValidateAgentHeartbeat applies the same event-shape checks before append
// and during replay. A malformed agent report must never enter the shared log.
func ValidateAgentHeartbeat(schemaVersion int, tenantID string, heartbeat AgentHeartbeat) error {
	if err := validateAgentHeartbeatPluginCensus(schemaVersion, tenantID, heartbeat); err != nil {
		return err
	}
	if err := validateAgentHeartbeatRevocationCaches(schemaVersion, tenantID, heartbeat); err != nil {
		return err
	}
	if err := validateAgentHeartbeatSSHTrust(schemaVersion, heartbeat); err != nil {
		return err
	}
	if err := validateAgentHeartbeatExecutors(schemaVersion, heartbeat); err != nil {
		return err
	}
	if err := validateAgentHeartbeatSSHKRL(schemaVersion, tenantID, heartbeat); err != nil {
		return err
	}
	if err := validateAgentHeartbeatClock(schemaVersion, heartbeat); err != nil {
		return err
	}
	if err := validateAgentHeartbeatRelayEgress(schemaVersion, heartbeat); err != nil {
		return err
	}
	return validateAgentHeartbeatHostRoots(heartbeat)
}

// EnrollmentProxyReport is the durable, replayable topology/health evidence
// carried by one agent. It authorizes nothing; the heartbeat's authenticated
// tenant and agent identity remain envelope/transport facts.
type EnrollmentProxyReport struct {
	Serving            bool       `json:"serving"`
	Segment            string     `json:"segment,omitempty"`
	PublicURL          string     `json:"public_url,omitempty"`
	HealthyUpstreams   int        `json:"healthy_upstreams"`
	UnhealthyUpstreams int        `json:"unhealthy_upstreams"`
	UnknownUpstreams   int        `json:"unknown_upstreams"`
	UpstreamFailures   int64      `json:"upstream_failures"`
	ForwardedRequests  int64      `json:"forwarded_requests"`
	RefusedRequests    int64      `json:"refused_requests"`
	LastForwardedAt    *time.Time `json:"last_forwarded_at,omitempty"`
	LastFailoverAt     *time.Time `json:"last_failover_at,omitempty"`
}

// AgentCertEnrolled binds one fresh agent identity to its CA-issued certificate.
// A name cannot gain a second active bootstrap certificate by presenting a new
// token. Serial and fingerprint are public metadata, never private key bytes.
type AgentCertEnrolled struct {
	ID          string    `json:"id"`
	Agent       string    `json:"agent"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"not_after"`
}

// AgentCertEnrolledPublicIDsSchemaVersion separates public certificate hex into
// short chunks on the event wire. The projector restores the exact identifiers
// before applying the binding; version-one events remain replayable unchanged.
const AgentCertEnrolledPublicIDsSchemaVersion = 2

// AgentCertEnrolledPublicWire prepares a newly issued certificate's public
// identifiers for an event payload without long runs that resemble secrets.
func AgentCertEnrolledPublicWire(value AgentCertEnrolled) AgentCertEnrolled {
	value.Serial = chunkAgentCertPublicHex(value.Serial)
	value.Fingerprint = chunkAgentCertPublicHex(value.Fingerprint)
	return value
}

func chunkAgentCertPublicHex(value string) string {
	if len(value) < 24 {
		return value
	}
	var out strings.Builder
	out.Grow(len(value) + len(value)/16)
	for start := 0; start < len(value); start += 16 {
		if start > 0 {
			out.WriteByte(':')
		}
		end := min(start+16, len(value))
		out.WriteString(value[start:end])
	}
	return out.String()
}

func canonicalAgentCertEnrolledV2(value *AgentCertEnrolled) error {
	serial, err := canonicalAgentCertPublicHex(value.Serial, 1, 32)
	if err != nil {
		return fmt.Errorf("agent enrollment serial: %w", err)
	}
	fingerprint, err := canonicalAgentCertPublicHex(value.Fingerprint, 64, 64)
	if err != nil {
		return fmt.Errorf("agent enrollment fingerprint: %w", err)
	}
	value.Serial, value.Fingerprint = serial, fingerprint
	return nil
}

func canonicalAgentCertPublicHex(wire string, minLength, maxLength int) (string, error) {
	plain := strings.ReplaceAll(wire, ":", "")
	if len(plain) < minLength || len(plain) > maxLength || chunkAgentCertPublicHex(plain) != wire {
		return "", errors.New("invalid public certificate identifier encoding")
	}
	for _, digit := range plain {
		if (digit < '0' || digit > '9') && (digit < 'a' || digit > 'f') {
			return "", errors.New("invalid public certificate identifier encoding")
		}
	}
	return plain, nil
}

// AgentCertRenewed is the payload of an agent.cert.renewed event. The projector
// uses it as a liveness touch; certificate inventory itself is represented by the
// public renewal event and the renewed cert returned to the agent.
//
// Schema 2 (A191) adds the roles the renewed certificate carries and, when the
// renewal signed an operator's grant, the grant's event ID, which marks that
// grant applied. Schema 1 carries neither.
type AgentCertRenewed struct {
	ID               string     `json:"id"`
	Agent            string     `json:"agent"`
	OldSerial        string     `json:"old_serial"`
	OldFingerprint   string     `json:"old_fingerprint,omitempty"`
	OldNotAfter      *time.Time `json:"old_not_after,omitempty"`
	NewSerial        string     `json:"new_serial"`
	NewFingerprint   string     `json:"new_fingerprint,omitempty"`
	NotAfter         *time.Time `json:"not_after,omitempty"`
	Roles            []string   `json:"roles,omitempty"`
	RoleGrantEventID string     `json:"role_grant_event_id,omitempty"`
}

// AgentCertRenewedRolesSchemaVersion is the agent.cert.renewed schema that
// records the renewed certificate's roles (A191).
const AgentCertRenewedRolesSchemaVersion = 2

// Schema 3 also binds the newly issued certificate, including its exact DER
// fingerprint and expiry, to the already authenticated agent identity.
const AgentCertRenewedBindingSchemaVersion = 3

// AgentRolesGranted is the payload of an agent.roles.granted event (A191): the
// complete role set the agent's next certificate carries. It grants nothing by
// itself; the served renewal signs the roles into the certificate's SANs.
type AgentRolesGranted struct {
	ID        string   `json:"id"`
	Agent     string   `json:"agent"`
	Roles     []string `json:"roles"`
	Reason    string   `json:"reason,omitempty"`
	GrantedBy string   `json:"granted_by,omitempty"`
}

// KMIPClientRegistered is the payload of kmip.client.registered (A197): a
// tenant's KMIP client with the SHA-256 of its one-time enrollment secret.
type KMIPClientRegistered struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	EnrollmentHash      string    `json:"enrollment_hash"`
	EnrollmentExpiresAt time.Time `json:"enrollment_expires_at"`
	RegisteredBy        string    `json:"registered_by,omitempty"`
}

// KMIPClientEnrollmentIssued is the payload of kmip.client.enrollment_issued:
// a new enrollment secret for a client moving to a new certificate.
type KMIPClientEnrollmentIssued struct {
	ID                  string    `json:"id"`
	EnrollmentHash      string    `json:"enrollment_hash"`
	EnrollmentExpiresAt time.Time `json:"enrollment_expires_at"`
	IssuedBy            string    `json:"issued_by,omitempty"`
}

// KMIPClientEnrolled is the payload of kmip.client.enrolled: the certificate
// that presented the enrollment secret, now bound to the client.
type KMIPClientEnrolled struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	Subject     string    `json:"subject"`
	NotAfter    time.Time `json:"not_after"`
}

// KMIPClientRemoved is the payload of kmip.client.removed.
type KMIPClientRemoved struct {
	ID        string `json:"id"`
	RemovedBy string `json:"removed_by,omitempty"`
}

// AgentCertRevoked is the payload of an agent.cert.revoked event. It projects a
// tenant-scoped deny-list selector for an agent mTLS certificate; either Serial or
// Fingerprint (or both) must be present. The agent channel derives both values
// from the verified TLS leaf before it does RPC work.
type AgentCertRevoked struct {
	ID          string    `json:"id"`
	Agent       string    `json:"agent,omitempty"`
	Serial      string    `json:"serial,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	RevokedAt   time.Time `json:"revoked_at"`
}

// AgentOffboarded is the payload of an agent.offboarded event. It leaves a
// tombstone in the agent inventory and makes the served mTLS channel reject the
// agent identity before heartbeat, renewal, or inventory work.
type AgentOffboarded struct {
	ID           string `json:"id"`
	Agent        string `json:"agent,omitempty"`
	Reason       string `json:"reason,omitempty"`
	OffboardedBy string `json:"offboarded_by,omitempty"`
}

// ProfileVersioned is the schema-v2 payload of profile.created/profile.updated.
// Version 1 of those events carried only name/version as an audit breadcrumb and
// cannot rebuild certificate_profiles. Version 2 carries the full read-model row so
// profiles are a pure projection of the event log.
type ProfileVersioned struct {
	ID                    string          `json:"id"`
	Name                  string          `json:"name"`
	Version               int             `json:"version"`
	Spec                  json.RawMessage `json:"spec"`
	Active                bool            `json:"active"`
	CreatedBy             string          `json:"created_by"`
	RestoredFromVersion   int             `json:"restored_from_version,omitempty"`
	RestoreReason         string          `json:"restore_reason,omitempty"`
	ExpectedActiveVersion int             `json:"expected_active_version,omitempty"`
	// ApprovalRequestID names the parked dual-control request this version
	// closes (profile.edit_approval.requested), so the projection can mark it
	// issued from the event stream alone (OPP-R09).
	ApprovalRequestID string `json:"approval_request_id,omitempty"`
}

// Profile edit approval events (dual control on profiles whose spec carries
// requires_approval). The orchestrator emits them; the projector keeps the
// parked request in profile_edit_approvals so it survives restarts and is
// visible to every replica.
const (
	EventProfileEditApprovalRequested = "profile.edit_approval.requested"
	EventProfileEditApprovalApproved  = "profile.edit_approval.approved"
	EventProfileEditApprovalRefused   = "profile.edit_approval.refused"
	// EventProfileEditApprovalDenied ends a parked request without applying it: a
	// reviewer refused it, or the person who proposed it took it back.
	EventProfileEditApprovalDenied = "profile.edit_approval.denied"
)

// ProfileEditApprovalRequested is the payload of profile.edit_approval.requested
// (the orchestrator's parked entry: the approval request plus the queued spec).
type ProfileEditApprovalRequested struct {
	Request struct {
		ID                string          `json:"id"`
		TenantID          string          `json:"tenant_id"`
		Kind              string          `json:"kind"`
		Resource          string          `json:"resource"`
		Requester         string          `json:"requester"`
		RequiredApprovals int             `json:"required_approvals"`
		State             string          `json:"state"`
		CreatedAt         time.Time       `json:"created_at"`
		ExpiresAt         time.Time       `json:"expires_at"`
		Payload           json.RawMessage `json:"payload,omitempty"`
	} `json:"request"`
	Name                  string          `json:"name"`
	Spec                  json.RawMessage `json:"spec"`
	RestoredFromVersion   int             `json:"restored_from_version,omitempty"`
	RestoreReason         string          `json:"restore_reason,omitempty"`
	ExpectedActiveVersion int             `json:"expected_active_version,omitempty"`
}

// ProfileEditApprovalApproved is the payload of profile.edit_approval.approved.
type ProfileEditApprovalApproved struct {
	ID        string `json:"id"`
	Approver  string `json:"approver"`
	Requester string `json:"requester"`
	Resource  string `json:"resource"`
	// SoleOperator marks the requester's own approval under single-operator mode.
	SoleOperator bool `json:"sole_operator,omitempty"`
}

// ProfileEditApprovalDenied is the payload of profile.edit_approval.denied.
type ProfileEditApprovalDenied struct {
	ID        string `json:"id"`
	Approver  string `json:"approver"`
	Requester string `json:"requester"`
	Resource  string `json:"resource"`
	Reason    string `json:"reason"`
	// Withdrawn marks the requester taking their own request back.
	Withdrawn bool `json:"withdrawn,omitempty"`
}

// DiscoverySourceUpserted is the payload of discovery.source.upserted.
type DiscoverySourceUpserted struct {
	ID                    string          `json:"id"`
	Kind                  string          `json:"kind"`
	Name                  string          `json:"name"`
	Config                json.RawMessage `json:"config"`
	PreparationAuthorized bool            `json:"preparation_authorized,omitempty"`
}

// DiscoverySegmentUpserted is the operator-declared scan denominator. Sweep
// observations are separate completion events, so editing a boundary cannot
// make it look freshly observed.
type DiscoverySegmentUpserted struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Ranges          []string `json:"ranges"`
	StalenessHours  int      `json:"staleness_hours"`
	Excluded        bool     `json:"excluded"`
	ExclusionReason string   `json:"exclusion_reason,omitempty"`
}

// DiscoveryScheduleUpserted is the payload of discovery.schedule.upserted.
type DiscoveryScheduleUpserted struct {
	ID              string `json:"id"`
	SourceID        string `json:"source_id"`
	Name            string `json:"name"`
	IntervalSeconds int    `json:"interval_seconds"`
	Enabled         bool   `json:"enabled"`
}

// DiscoveryScheduleControlled records an operator's future-run eligibility
// decision. The event envelope carries the authenticated actor and timestamp.
type DiscoveryScheduleControlled struct {
	ID         string `json:"id"`
	Action     string `json:"action"`
	ReasonCode string `json:"reason_code"`
}

// DiscoveryScheduleControlledV2 retains the exact first response of an
// authenticated control command. A no-op still has a receipt, so a lost HTTP
// response cannot make a later retry act on a different schedule state.
type DiscoveryScheduleControlledV2 struct {
	ID         string                         `json:"id"`
	Action     string                         `json:"action"`
	ReasonCode string                         `json:"reason_code"`
	Binding    string                         `json:"binding"`
	Applied    bool                           `json:"applied"`
	Result     DiscoveryScheduleControlResult `json:"result"`
}

type DiscoveryScheduleControlResult struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	SourceID        string     `json:"source_id"`
	Name            string     `json:"name"`
	IntervalSeconds int        `json:"interval_seconds"`
	Enabled         bool       `json:"enabled"`
	RetiredAt       *time.Time `json:"retired_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// DiscoveryRunQueued is the payload of discovery.run.queued. Network and SSH
// rows carry the resolved relay command; other source kinds leave those fields
// empty and execute on the control plane.
type DiscoveryRunQueued = segmentscan.Intent

// RevocationProbeQueued and RevocationHealthObserved use the same bounded
// public contract at producer, relay, ingestion, and replay boundaries.
type RevocationProbeQueued = revocationhealth.Intent
type RevocationHealthObserved = revocationhealth.Observed

// MigrationRunRecorded is a complete aggregate snapshot plus only the newly
// licensed effects. The snapshot rebuilds operator state; Actions bridge the
// append-before-SQL crash window through outbox reconciliation.
type MigrationRunRecorded struct {
	Run     migration.Run      `json:"run"`
	Actions []migration.Action `json:"actions"`
}

// DiscoveryRunStarted is the payload of discovery.run.started.
type DiscoveryRunStarted struct {
	ID string `json:"id"`
}

// DiscoveryFindingRecorded is the payload of discovery.finding.recorded.
type DiscoveryFindingRecorded struct {
	ID          string          `json:"id"`
	RunID       string          `json:"run_id"`
	SourceID    string          `json:"source_id"`
	Kind        string          `json:"kind"`
	Ref         string          `json:"ref"`
	Provenance  string          `json:"provenance"`
	Fingerprint string          `json:"fingerprint,omitempty"`
	RiskScore   int             `json:"risk_score,omitempty"`
	Metadata    json.RawMessage `json:"metadata"`
}

// DiscoveryAttackPathFindingRecorded is the worker's provider-verdict receipt.
type DiscoveryAttackPathFindingRecorded struct {
	DiscoveryFindingRecorded
	RefusedOrigin string `json:"refused_origin,omitempty"`
}

// DiscoveryFindingProviderAction is the payload of
// discovery.finding.provider_action (A170, A171).
type DiscoveryFindingProviderAction struct {
	FindingID string `json:"finding_id"`
	Action    string `json:"action"`
	Status    string `json:"status"`
	Provider  string `json:"provider"`
	Detail    string `json:"detail,omitempty"`
	RequestID string `json:"request_id"`
	Reason    string `json:"reason,omitempty"`
	Actor     string `json:"actor,omitempty"`
	// ProviderRef is the provider's own reference for what it did: a Slack
	// reply's ts, a Jira comment, a commit status, a referrer digest (A174).
	ProviderRef string `json:"provider_ref,omitempty"`
}

// DiscoveryFindingTriageChanged is the payload of discovery.finding.triage_changed.
type DiscoveryFindingTriageChanged struct {
	ID                string          `json:"id"`
	Status            string          `json:"status"`
	ManagedIdentityID *string         `json:"managed_identity_id,omitempty"`
	Actor             string          `json:"actor,omitempty"`
	Reason            string          `json:"reason,omitempty"`
	MetadataPatch     json.RawMessage `json:"metadata_patch,omitempty"`
	// A106 resolution: who investigates and by when, the evidence of a fix,
	// and when an accepted risk's acceptance expires.
	Assignee          string     `json:"assignee,omitempty"`
	DueAt             *time.Time `json:"due_at,omitempty"`
	EvidenceRef       string     `json:"evidence_ref,omitempty"`
	RiskAcceptedUntil *time.Time `json:"risk_accepted_until,omitempty"`
}

// DiscoveryRunCompleted is the payload of discovery.run.completed.
type DiscoveryRunCompleted struct {
	ID                string                  `json:"id"`
	Status            string                  `json:"status"`
	Targets           int                     `json:"targets"`
	Discovered        int                     `json:"discovered"`
	Failed            int                     `json:"failed"`
	Rejected          int                     `json:"rejected"`
	Blocked           int                     `json:"blocked,omitempty"`
	Error             string                  `json:"error,omitempty"`
	Segment           string                  `json:"segment,omitempty"`
	ExecutedByAgentID string                  `json:"executed_by_agent_id,omitempty"`
	TargetResults     []DiscoveryTargetResult `json:"target_results,omitempty"`
}

// DiscoveryTargetResult is one bounded target outcome. It is immutable event
// evidence; projectors decide which read model, if any, the result may update.
type DiscoveryTargetResult struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Status string `json:"status"`
	Cursor int64  `json:"cursor"`
	Error  string `json:"error,omitempty"`
}

// ACMEDNS01ProviderConfigUpserted is the payload of
// acme.dns01.provider_config.upserted. It carries only provider metadata and
// secret references; raw provider credentials must never appear in this event.
type ACMEDNS01ProviderConfigUpserted struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Provider         string          `json:"provider"`
	Zone             string          `json:"zone,omitempty"`
	ChallengeDomain  string          `json:"challenge_domain,omitempty"`
	DelegationTarget string          `json:"delegation_target,omitempty"`
	CredentialRefs   json.RawMessage `json:"credential_refs"`
	Config           json.RawMessage `json:"config"`
	CAAIssuerDomain  string          `json:"caa_issuer_domain,omitempty"`
	AllowedMethods   []string        `json:"allowed_methods,omitempty"`
	AllowWildcards   bool            `json:"allow_wildcards,omitempty"`
	// AllowUpstreamDV is additive at schema v1 and omitempty: an event written
	// before epic B7 replays as false, which is the correct default — an
	// operator who configured this before upstream DV existed cannot have
	// consented to it.
	AllowUpstreamDV               bool     `json:"allow_upstream_dv,omitempty"`
	AllowPrivateEndpoint          bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs            []string `json:"private_egress_cidrs,omitempty"`
	PrivateEgressAdmissionVersion int      `json:"private_egress_admission_version,omitempty"`
	// PersistDelegationTarget (P1-L4) is the CNAME target of a delegated
	// config's _validation-persist names, when it is not DelegationTarget.
	PersistDelegationTarget string `json:"persist_delegation_target,omitempty"`
}

// ACMEDNS01ProviderConfigDeleted is the payload of
// acme.dns01.provider_config.deleted.
type ACMEDNS01ProviderConfigDeleted struct {
	ID string `json:"id"`
}

// ACMEUpstreamAuthorizationObserved is the payload of
// acme.dns01.upstream.authorization.observed (epic B7).
//
// Reused is the field this event exists for. An authority that already
// considers an identifier authorized issues without a challenge, which is
// normal and also the thing that hides a validation path that has quietly
// stopped working: nothing fails until the reuse window closes, and then it
// fails for every identifier at once, because they were all authorized in the
// same original burst.
type ACMEUpstreamAuthorizationObserved struct {
	Identifier string `json:"identifier"`
	// Issuer is the authority. The same name authorized at two CAs has two
	// independent reuse windows, and reporting their union would hide whichever
	// one is about to lapse.
	Issuer string `json:"issuer"`
	// ChallengeType is empty when the authorization was reused. The emptiness
	// is the signal, not a missing field.
	ChallengeType string    `json:"challenge_type,omitempty"`
	Reused        bool      `json:"reused"`
	ExpiresAt     time.Time `json:"expires_at,omitzero"`
}

// EndpointVerificationObserved is the payload of endpoint.verification.observed
// (epic D2).
//
// It is an OBSERVATION, so every field describes what a handshake established
// rather than what the platform intended. Reached is the load-bearing one: when
// it is false nothing below it means anything, and the projector refuses a
// payload that claims otherwise — an endpoint nobody could connect to must
// never become a verified one.
// EndpointTrafficObserved is the wire evidence for a replaced endpoint still
// serving Fingerprint: the observer finding and when it saw new connections.
type EndpointTrafficObserved struct {
	EndpointID  string    `json:"endpoint_id"`
	Vantage     string    `json:"vantage"`
	Fingerprint string    `json:"fingerprint"`
	FindingID   string    `json:"finding_id"`
	ObservedAt  time.Time `json:"observed_at"`
}

// EndpointTrafficUnobserved says a replaced endpoint's window passed without
// wire evidence for Fingerprint.
type EndpointTrafficUnobserved struct {
	EndpointID  string    `json:"endpoint_id"`
	Vantage     string    `json:"vantage"`
	Fingerprint string    `json:"fingerprint"`
	Since       time.Time `json:"since"`
}

type EndpointVerificationObserved struct {
	EndpointID string `json:"endpoint_id"`
	Address    string `json:"address"`
	// Vantage is "local" or "relay". The two are never merged: a local pass
	// means the serving host thinks it is fine, a relay pass means a client
	// could actually get it, and an appliance has only the second.
	Vantage             string `json:"vantage"`
	Reached             bool   `json:"reached"`
	Mismatch            string `json:"mismatch,omitempty"`
	ExpectedFingerprint string `json:"expected_fingerprint,omitempty"`
	ObservedFingerprint string `json:"observed_fingerprint,omitempty"`
	CheckedSANs         bool   `json:"checked_sans,omitempty"`
	CheckedChain        bool   `json:"checked_chain,omitempty"`
	// NotBefore/NotAfter are the SERVED validity window, which is not
	// necessarily the issued certificate's — that difference is the point.
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	Detail    string    `json:"detail,omitempty"`
	// EvidenceDigest is the probe transcript digest carried inside the agent's
	// signed receipt.
	EvidenceDigest  string    `json:"evidence_digest,omitempty"`
	AgentCommonName string    `json:"agent_common_name,omitempty"`
	ObservedAt      time.Time `json:"observed_at,omitzero"`
}

// ACMEDNS01Preflighted is the payload of acme.dns01.preflighted. It records the
// served readiness/policy decision without storing provider credentials or raw
// DNS-provider tokens.
type ACMEDNS01Preflighted struct {
	ConfigID       string   `json:"config_id,omitempty"`
	Domain         string   `json:"domain"`
	RecordName     string   `json:"record_name"`
	SelectedMethod string   `json:"selected_method,omitempty"`
	Ready          bool     `json:"ready"`
	FailedChecks   []string `json:"failed_checks,omitempty"`
}

// ACMEDNS01RecordChanged is the audit payload for order-time DNS-01 publish and
// cleanup. It intentionally omits the TXT value and all credential references.
type ACMEDNS01RecordChanged struct {
	ConfigID        string `json:"config_id"`
	Provider        string `json:"provider"`
	Domain          string `json:"domain"`
	RecordName      string `json:"record_name"`
	OutboxID        int64  `json:"outbox_id"`
	QualificationID string `json:"qualification_id,omitempty"`
}

// MDMSCEPPolicyUpserted is the payload of mdm.scep_policy.upserted. It carries
// enrollment policy metadata and reference names only; raw MDM connector secrets
// and SCEP challenge values must never appear in this event.
type MDMSCEPPolicyUpserted struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Provider         string          `json:"provider"`
	SCEPProfile      string          `json:"scep_profile"`
	SCEPEndpoint     string          `json:"scep_endpoint"`
	ExpectedAudience string          `json:"expected_audience,omitempty"`
	ChallengeMode    string          `json:"challenge_mode"`
	TrustAnchorRefs  json.RawMessage `json:"trust_anchor_refs"`
	ProfileGuidance  json.RawMessage `json:"profile_guidance"`
	Enabled          bool            `json:"enabled"`
	RotationVersion  int             `json:"rotation_version,omitempty"`
	// ChallengeCredentialRef is the hmac-dynamic challenge credential's
	// secret:// reference (A154), never its value.
	ChallengeCredentialRef string `json:"challenge_credential_ref,omitempty"`
}

// MDMSCEPPolicyDeleted is the payload of mdm.scep_policy.deleted.
type MDMSCEPPolicyDeleted struct {
	ID string `json:"id"`
}

// MDMSCEPChallengeRotated is the payload of mdm.scep_challenge.rotated. It records
// a policy rotation version, not a raw challenge or signing credential.
type MDMSCEPChallengeRotated struct {
	ID              string `json:"id"`
	RotationVersion int    `json:"rotation_version"`
}

// WorkloadAttesterTrustSourceUpserted is the payload of
// workload.attester_trust_source.upserted. It carries public trust material and
// policy metadata only; private keys, bearer tokens, and cloud credentials must
// never appear in this event.
type WorkloadAttesterTrustSourceUpserted struct {
	ID                  string          `json:"id"`
	Name                string          `json:"name"`
	Method              string          `json:"method"`
	Issuer              string          `json:"issuer,omitempty"`
	Audience            string          `json:"audience,omitempty"`
	JWKS                json.RawMessage `json:"jwks"`
	RootCertsPEM        []string        `json:"root_certs_pem,omitempty"`
	ExpectedNonceBase64 string          `json:"expected_nonce_base64,omitempty"`
	Enabled             bool            `json:"enabled"`
	// V2 is emitted only after issuers:write admission. Historical V1 events
	// remain replayable but cannot authorize attested issuance until reviewed.
	IssuerAdminApproved bool `json:"issuer_admin_approved,omitempty"`
	RotationVersion     int  `json:"rotation_version,omitempty"`
	// A self-authenticating source can act as a bearer credential with an
	// immutable pin. Historical events without pins remain replayable.
	SelfAuthenticating   bool     `json:"self_authenticating,omitempty"`
	AllowedOwners        []string `json:"allowed_owners,omitempty"`
	AllowedOwnerIDs      []string `json:"allowed_owner_ids,omitempty"`
	AllowedRepositoryIDs []string `json:"allowed_repository_ids,omitempty"`
	// AllowedAccounts names the AWS accounts, Google Cloud projects or Azure
	// subscriptions a cloud source serves. Historical events without it remain
	// replayable; their source verifies no proof until it is updated.
	AllowedAccounts []string `json:"allowed_accounts,omitempty"`
	// AllowedNamespaces limits a k8s_sat source to these namespaces. Events
	// without it keep the older any-namespace behavior (C0066).
	AllowedNamespaces []string `json:"allowed_namespaces,omitempty"`
	// AllowedServiceAccounts limits a k8s_sat source to these service
	// accounts, each as namespace/name.
	AllowedServiceAccounts []string `json:"allowed_service_accounts,omitempty"`
	// MaxAgeSeconds bounds the age of an aws_iid or azure_imds document
	// (M0037). Events without it keep the older no-age-limit behavior.
	MaxAgeSeconds int `json:"max_age_seconds,omitempty"`
}

// WorkloadAttesterTrustSourceRotated is the payload of
// workload.attester_trust_source.rotated. It replaces the public trust material
// for an existing source and records the next rotation version.
type WorkloadAttesterTrustSourceRotated struct {
	ID                  string          `json:"id"`
	Issuer              string          `json:"issuer,omitempty"`
	Audience            string          `json:"audience,omitempty"`
	JWKS                json.RawMessage `json:"jwks"`
	RootCertsPEM        []string        `json:"root_certs_pem,omitempty"`
	ExpectedNonceBase64 string          `json:"expected_nonce_base64,omitempty"`
	RotationVersion     int             `json:"rotation_version"`
	Reason              string          `json:"reason,omitempty"`
}

// WorkloadAttesterTrustSourceRevoked is the payload of
// workload.attester_trust_source.revoked.
type WorkloadAttesterTrustSourceRevoked struct {
	ID     string `json:"id"`
	Reason string `json:"reason,omitempty"`
}

// WorkloadAttesterTrustSourceDeleted is the payload of
// workload.attester_trust_source.deleted.
type WorkloadAttesterTrustSourceDeleted struct {
	ID string `json:"id"`
}

// ComplianceReportScheduleUpserted is the payload of
// compliance.report_schedule.upserted.
type ComplianceReportScheduleUpserted struct {
	ID              string `json:"id"`
	Framework       string `json:"framework"`
	Name            string `json:"name"`
	ReportType      string `json:"report_type"`
	IntervalSeconds int    `json:"interval_seconds"`
	Enabled         bool   `json:"enabled"`
	Delivery        string `json:"delivery"`
	RecipientRef    string `json:"recipient_ref,omitempty"`
	// Dispatch names the channels and ticket a completed run is announced to
	// (A103); absent means archive only.
	Dispatch *store.ComplianceReportDispatch `json:"dispatch,omitempty"`
	// RunNow makes the schedule due at the event's time instead of one
	// interval later: an operator asked for a run now. The interval after that
	// run is unchanged.
	RunNow bool `json:"run_now,omitempty"`
}

// ComplianceReportRunRecorded is one durable state transition for an exact
// schedule due edge. A completed run binds an archive reference and digest;
// signed wire bytes stay outside replay payloads.
type ComplianceReportRunRecorded struct {
	ID              string    `json:"id"`
	ScheduleID      string    `json:"schedule_id"`
	DueAt           time.Time `json:"due_at"`
	Framework       string    `json:"framework"`
	ReportType      string    `json:"report_type"`
	Status          string    `json:"status"`
	RetryGeneration int       `json:"retry_generation"`
	Attempt         int       `json:"attempt"`
	NextAttemptAt   time.Time `json:"next_attempt_at,omitempty"`
	ErrorCode       string    `json:"error_code,omitempty"`
	ArtifactRef     string    `json:"artifact_ref,omitempty"`
	ArtifactDigest  string    `json:"artifact_digest,omitempty"`
	CompletedAt     time.Time `json:"completed_at,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	// Dispatch is set only on a completed transition whose schedule announces
	// runs (A103). The notices and ticket are enqueued in the transaction that
	// projects this event, and outbox reconciliation restores them from it.
	Dispatch *store.ComplianceReportRunDispatch `json:"dispatch,omitempty"`
}

// SecretRotationScheduleUpserted is the payload of
// secret.rotation_schedule.upserted. It carries references only; generated
// credential material remains inside the configured rotator/provider.
// SecretStaticRotationQueued opens one durable static-provider rotation command
// (A14/A15). It carries identifiers and the request binding only; the staged
// credential appears later, sealed, on the staged advance.
type SecretStaticRotationQueued struct {
	DependentChangeID    string `json:"dependent_change_id,omitempty"`
	ProviderBinding      string `json:"provider_binding,omitempty"`
	CloudChangeID        string `json:"cloud_change_id,omitempty"`
	ID                   string `json:"id"`
	TenantEpoch          string `json:"tenant_epoch"`
	Provider             string `json:"provider"`
	Key                  string `json:"key"`
	OldRef               string `json:"old_ref"`
	ExpectedVersion      int    `json:"expected_version"`
	IdempotencyKeyDigest string `json:"idempotency_key_digest"`
	RequestBinding       string `json:"request_binding"`
	ScheduleID           string `json:"schedule_id,omitempty"`
	// TTLSeconds is a dynamic-lease rotation's requested new-lease lifetime
	// (A201); absent for a static rotation.
	TTLSeconds int `json:"ttl_seconds,omitempty"`
	// Consumers, RetireAfterSeconds and RetireApprovedBy are the retirement
	// gate (A240): retire once every named consumer reports the result version
	// verified, or RetireAfterSeconds after verification, a deadline approved
	// by RetireApprovedBy.
	Consumers          []string `json:"consumers,omitempty"`
	RetireAfterSeconds int      `json:"retire_after_seconds,omitempty"`
	RetireApprovedBy   string   `json:"retire_approved_by,omitempty"`
	// SinglePhaseAcknowledged records that the request accepted a provider
	// that invalidates the current credential when it issues the next (A240).
	SinglePhaseAcknowledged bool `json:"single_phase_acknowledged,omitempty"`
	// ReviewedAs names the access that this rotation ends: a check-out, a console
	// session or an approved action on an account. The review of that access covers
	// the change of the secret, which is not asked for again.
	ReviewedAs string `json:"reviewed_as,omitempty"`
}

// SecretStaticRotationAdvanced records one phase transition of a static
// rotation command. SealedNew and SealedOld are tenant-sealed containers (AN-8)
// so a restarted worker resumes without a second provider call.
type SecretStaticRotationAdvanced struct {
	WindowsLocalIntent *hostaccounts.RotationIntent `json:"windows_local_intent,omitempty"`
	SealedPreparation  []byte                       `json:"sealed_preparation,omitempty"`
	ID                 string                       `json:"id"`
	TenantEpoch        string                       `json:"tenant_epoch"`
	FromPhase          string                       `json:"from_phase"`
	Phase              string                       `json:"phase"`
	ProviderType       string                       `json:"provider_type,omitempty"`
	NewRef             string                       `json:"new_ref,omitempty"`
	SealedNew          []byte                       `json:"sealed_new,omitempty"`
	SealedOld          []byte                       `json:"sealed_old,omitempty"`
	ResultVersion      int                          `json:"result_version,omitempty"`
	RestoredVersion    int                          `json:"restored_version,omitempty"`
	VerifyMode         string                       `json:"verify_mode,omitempty"`
	Error              string                       `json:"error,omitempty"`
	// NewExpiresAt is when a dynamic-lease rotation's new lease expires.
	NewExpiresAt *time.Time `json:"new_expires_at,omitempty"`
	// RetireNotBefore is the approved retirement deadline, fixed when the
	// successor verifies (A240).
	RetireNotBefore *time.Time `json:"retire_not_before,omitempty"`
	// RetireAttempt numbers a later try of a retirement that ended as
	// retire_pending. The event that goes back from retire_pending to verified
	// asks for that try.
	RetireAttempt int `json:"retire_attempt,omitempty"`
}

type SecretRotationScheduleUpserted struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Provider        string    `json:"provider"`
	Key             string    `json:"key"`
	OldRef          string    `json:"old_ref"`
	IntervalSeconds int       `json:"interval_seconds"`
	Enabled         bool      `json:"enabled"`
	NextRunAt       time.Time `json:"next_run_at,omitempty"`
	// Consumers and RetireAfterSeconds are the retirement gate every static
	// command the schedule queues carries (A240).
	Consumers               []string `json:"consumers,omitempty"`
	RetireAfterSeconds      int      `json:"retire_after_seconds,omitempty"`
	SinglePhaseAcknowledged bool     `json:"single_phase_acknowledged,omitempty"`
	// ValueFormAccepted records that the first run may change what the secret holds, such as
	// from a password to a connection URL.
	ValueFormAccepted bool `json:"value_form_accepted,omitempty"`
	// TTLSeconds is the lease lifetime every scheduled dynamic-lease
	// rotation requests (A201-L1).
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

// SecretRotationScheduleControlled changes future eligibility without
// rewriting the immutable due edge or predecessor of an in-flight command.
// ReasonCode is a closed audit class, never free-form operator text.
type SecretRotationScheduleControlled struct {
	ID         string `json:"id"`
	Action     string `json:"action"`
	ReasonCode string `json:"reason_code"`
}

// SecretRotationScheduleControlledV2 retains an authenticated control's exact
// first public response. A successful no-op also has a receipt; otherwise a
// lost response retried after another operator action could become a new effect.
type SecretRotationScheduleControlledV2 struct {
	ID         string                              `json:"id"`
	Action     string                              `json:"action"`
	ReasonCode string                              `json:"reason_code"`
	Binding    string                              `json:"binding"`
	Applied    bool                                `json:"applied"`
	Result     SecretRotationScheduleControlResult `json:"result"`
}

// The result carries references and run metadata only, never a secret value.
type SecretRotationScheduleControlResult struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	Name            string     `json:"name"`
	Provider        string     `json:"provider"`
	Key             string     `json:"key"`
	OldRef          string     `json:"old_ref"`
	IntervalSeconds int        `json:"interval_seconds"`
	Enabled         bool       `json:"enabled"`
	NextRunAt       time.Time  `json:"next_run_at"`
	RetiredAt       *time.Time `json:"retired_at,omitempty"`
	LastRunID       *string    `json:"last_run_id,omitempty"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastRunStatus   string     `json:"last_run_status"`
	LastNewRef      string     `json:"last_new_ref,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// SecretRotationScheduleRanEventSchemaVersion adds the exact immutable due-edge
// tuple. Version 1 used event wall time as cadence authority and remains readable
// only for pre-command-table history.
const SecretRotationScheduleRanEventSchemaVersion = rotationcommand.EventSchemaVersion

// SecretRotationScheduleRanRefSchemaVersion names the tenant registration event
// and the schedule's configuration event by the tenant's keyed reference (C0543,
// M0067), and derives the run identity from the reference. Version 3 stays
// readable for retained history and for a due edge an older replica claimed.
const SecretRotationScheduleRanRefSchemaVersion = rotationcommand.RefEventSchemaVersion

// SecretRotationScheduleRan is the payload of secret.rotation_schedule.ran.
// Version 2 records the exact due edge. Version 3 also names the canonical
// tenant.registered event so a reused tenant UUID has a disjoint command history.
// Version 4 names both stream positions by reference.
type SecretRotationScheduleRan struct {
	ScheduleID                string `json:"schedule_id"`
	RunID                     string `json:"run_id"`
	TenantRegistrationEventID string `json:"tenant_registration_event_id,omitempty"`
	// TenantRegistrationRef is the tenant's keyed reference for the stream
	// sequence of the registration event (version 4), or that raw sequence
	// (version 3). Resolve both fields with Resolve.
	TenantRegistrationRef uint64    `json:"tenant_registration_event_sequence,omitempty"`
	DueAt                 time.Time `json:"due_at,omitempty"`
	Provider              string    `json:"provider,omitempty"`
	Key                   string    `json:"key,omitempty"`
	OldRef                string    `json:"old_ref,omitempty"`
	IntervalSeconds       int       `json:"interval_seconds,omitempty"`
	// ConfigRef is the reference (version 4) or raw stream sequence (versions 2
	// and 3) of the schedule configuration event.
	ConfigRef      uint64 `json:"config_event_sequence,omitempty"`
	CommandKey     string `json:"command_key,omitempty"`
	RequestBinding string `json:"request_binding,omitempty"`
	Status         string `json:"status"`
	NewRef         string `json:"new_ref,omitempty"`
	Error          string `json:"error,omitempty"`
	// MissedEdges is how many further due times had passed when this run began. The run
	// stands for them, so the schedule goes on at the next one. Earlier releases recorded
	// none and ran once for each.
	MissedEdges int `json:"missed_edges,omitempty"`
}

// Resolve returns the raw registration and configuration stream sequences the
// payload names, under the strict shape rule of its schema version. A field that
// is absent resolves to zero; ok is false for a value of the wrong shape or one
// this deployment did not make for the tenant.
func (pl SecretRotationScheduleRan) Resolve(tenantID string, schemaVersion int) (registration, config uint64, ok bool) {
	resolve := func(value uint64) (uint64, bool) {
		if value == 0 {
			return 0, true
		}
		return SequenceAt(tenantID, EventSecretRotationScheduleRan, schemaVersion, value)
	}
	registration, ok = resolve(pl.TenantRegistrationRef)
	if !ok {
		return 0, 0, false
	}
	config, ok = resolve(pl.ConfigRef)
	if !ok {
		return 0, 0, false
	}
	return registration, config, true
}

// NotificationThresholdDelivered is the payload of
// notification.threshold.delivered.
type NotificationThresholdDelivered struct {
	Subject       string    `json:"subject"`
	ThresholdDays int       `json:"threshold_days"`
	Channel       string    `json:"channel"`
	SentAt        time.Time `json:"sent_at,omitempty"`
}

// NotificationTestQueued is the immutable authenticated command for an
// operator-requested channel test. Payload is the exact credential-free Alert
// placed on the outbox; the projector creates the durable operation and intent
// atomically.
type NotificationTestQueued struct {
	ID                   string          `json:"id"`
	RequestBinding       string          `json:"request_binding"`
	ChannelID            string          `json:"channel_id"`
	Destination          string          `json:"destination"`
	EffectLane           string          `json:"effect_lane"`
	CredentialConfigured bool            `json:"credential_configured"`
	Payload              json.RawMessage `json:"payload"`
}

// NotificationDeliveryRecorded is one successful notification receiver effect.
// It stores only deterministic routing/payload digests, never the raw
// Idempotency-Key, alert body, endpoint, or channel credential.
type NotificationDeliveryRecorded struct {
	ID                    string `json:"id"`
	Destination           string `json:"destination"`
	NotificationKeyDigest string `json:"notification_key_digest"`
	PayloadDigest         string `json:"payload_digest"`
	Channel               string `json:"channel"`
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Resolve with OutboxRowIDPtr.
	OutboxRef           *int64    `json:"outbox_id,omitempty"`
	Attempts            int       `json:"attempts,omitempty"`
	DeliveredAt         time.Time `json:"delivered_at,omitempty"`
	RoutingSource       string    `json:"routing_source,omitempty"`
	RoutingPolicyID     string    `json:"routing_policy_id,omitempty"`
	RoutingPolicyScope  string    `json:"routing_policy_scope,omitempty"`
	RoutingPolicyDigest string    `json:"routing_policy_digest,omitempty"`
	// RefinedRoutingSource is a source that the last release does not know;
	// RoutingSource then holds one that it does.
	RefinedRoutingSource string `json:"refined_routing_source,omitempty"`
}

// NotificationDeliveryRoutingSchemaVersion adds dispatch-time routing evidence.
// Version 1 receipts have no evidence about the policy selected by the sender.
const NotificationDeliveryRoutingSchemaVersion = 2

// NotificationChannelUpserted is the payload of notification.channel.upserted.
// It stores delivery metadata plus a credential reference, never credential
// values.
type NotificationChannelUpserted struct {
	ID          string `json:"id"`
	ChannelType string `json:"channel_type"`
	Label       string `json:"label"`
	// EndpointURL is the redacted endpoint (scheme and host) once
	// EndpointURLSealed carries the full URL sealed under the tenant key (C0294).
	// An event appended before that holds the clear URL here and no sealed value.
	EndpointURL       string `json:"endpoint_url,omitempty"`
	EndpointURLSealed []byte `json:"endpoint_url_sealed,omitempty"`
	CredentialRef     string `json:"credential_ref,omitempty"`
	Enabled           bool   `json:"enabled"`
}

// NotificationChannelDeleted is the payload of notification.channel.deleted.
type NotificationChannelDeleted struct {
	ID string `json:"id"`
}

// NotificationRoutingPolicyUpserted is the payload of
// notification.routing_policy.upserted. It stores channel names and operator
// metadata only; channel credentials stay in configured notifier backends.
type NotificationRoutingPolicyUpserted struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	ScopeKind          string              `json:"scope_kind,omitempty"`
	ScopeRef           string              `json:"scope_ref,omitempty"`
	ChannelsBySeverity map[string][]string `json:"channels_by_severity"`
	DefaultChannels    []string            `json:"default_channels"`
	OwnerRef           string              `json:"owner_ref,omitempty"`
	OwnerEmail         string              `json:"owner_email,omitempty"`
	DigestInterval     int                 `json:"digest_interval_seconds,omitempty"`
	DigestTimezone     string              `json:"digest_timezone,omitempty"`
}

// NotificationRoutingPolicyDeleted is the payload of
// notification.routing_policy.deleted.
type NotificationRoutingPolicyDeleted struct {
	ID string `json:"id"`
}

// NotificationRead is the payload of notification.read. It marks one notification
// outbox item as read by an operator. The outbox row remains the delivery source
// of truth; this projection only records inbox read state.
type NotificationRead struct {
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Resolve with OutboxRowID.
	OutboxRef int64     `json:"outbox_id"`
	ReadAt    time.Time `json:"read_at,omitempty"`
}

// CBOMAssetObserved is the payload of cbom.asset.observed. It contains only
// observed public cryptographic facts and classification labels, never key
// material. The projector rebuilds crypto_assets from these events.
type CBOMAssetObserved struct {
	Supplier               *store.CBOMSupplierObservation `json:"supplier_observation,omitempty"`
	CertificateFingerprint string                         `json:"certificate_fingerprint,omitempty"`
	ID                     string                         `json:"id"`
	Kind                   string                         `json:"kind"`
	Location               string                         `json:"location"`
	Algorithm              string                         `json:"algorithm,omitempty"`
	KeyBits                int                            `json:"key_bits,omitempty"`
	Protocol               string                         `json:"protocol,omitempty"`
	Cipher                 string                         `json:"cipher,omitempty"`
	Library                string                         `json:"library,omitempty"`
	Strength               string                         `json:"strength"`
	QuantumVulnerable      bool                           `json:"quantum_vulnerable"`
	OutOfPolicy            bool                           `json:"out_of_policy"`
	Reasons                []string                       `json:"reasons,omitempty"`
	// ImportSource is the CBOM import source (vendor:…, source:…, image:…)
	// whose import observed this fact (X6-L3); empty for trstctl's own scans.
	ImportSource string `json:"import_source,omitempty"`
	// ConfigSource is "default" for a host-config fact a product reaches
	// only through its built-in default, and ProductVersion the installed
	// package whose default it is (X2-L7; optional, schema 1). An event from
	// before them is a stated fact.
	ConfigSource   string `json:"config_source,omitempty"`
	ProductVersion string `json:"product_version,omitempty"`
	// ObservedBy names the agent whose report this fact came from.
	ObservedBy string `json:"observed_by,omitempty"`
}

// CBOMAssetsObserved records a batch of a CBOM import's observations in one
// event (X6-O1): each is applied as cbom.asset.observed would be, in order,
// under the batch's sequence, so a large image scan is a few events instead of
// one per finding.
type CBOMAssetsObserved struct {
	Assets []CBOMAssetObserved `json:"assets"`
}

// MaxCBOMAssetsPerEvent bounds a cbom.assets.observed batch.
const MaxCBOMAssetsPerEvent = 500

// CBOMImportReconciled records that an import of Source took in every
// finding of its BOM as the observations from ObservedFromSequence on (X6-L3).
// The source's facts that this import did not observe again — what a newer
// BOM dropped — are inactive after it, while their rows and immutable events
// remain for audit and replay.
type CBOMImportReconciled struct {
	Source string `json:"source"`
	RunID  string `json:"run_id"`
	// ObservedFromRef is the tenant's keyed reference for the stream sequence of
	// the import's first observation (version 2, C0543), or that raw sequence
	// (version 1). Resolve it with SequenceAt; the projection compares raw
	// positions, never references.
	ObservedFromRef uint64 `json:"observed_from_sequence"`
}

// CBOMSourceReconciled records one fully observed source snapshot. Older facts
// from this exact location are inactive after the listed observations, while
// their rows and immutable events remain available for audit and replay.
type CBOMSourceReconciled struct {
	SourceKind       string   `json:"source_kind"`
	Location         string   `json:"location"`
	ObservedAssetIDs []string `json:"observed_asset_ids"`
}

// LicensedCryptoMigrationStarted records the tenant-scoped operator intent to
// re-issue CBOM assets toward a proprietary crypto target. The side effect
// itself is still an outbox row; this event is the immutable request fact.
type LicensedCryptoMigrationStarted struct {
	RunID              string                              `json:"run_id"`
	AssetIDs           []string                            `json:"asset_ids"`
	TargetAlgorithm    string                              `json:"target_algorithm"`
	EffectiveAlgorithm string                              `json:"effective_algorithm"`
	Protocol           string                              `json:"protocol"`
	RollbackOnFailure  bool                                `json:"rollback_on_failure"`
	Queued             int                                 `json:"queued"`
	Reissues           []LicensedCryptoMigrationReissue    `json:"reissues,omitempty"`
	TLSPostures        []LicensedCryptoMigrationTLSPosture `json:"tls_postures,omitempty"`
	// Approval is the exact single-use start approval consumed with this
	// event when a reissue runs under an approval-required profile (A40).
	Approval *store.OperationApprovalUse `json:"approval,omitempty"`
}

// migrationEventNamespace and MigrationEventID are the deterministic ids of
// migration run events; the orchestrator mints them and the projector
// recognizes the run's start event by the same rule.
var migrationEventNamespace = uuid.MustParse("c6bf2f04-3314-5ed8-926d-64fc97f0aa40")

// MigrationEventID is the stable id of one migration run event for a purpose.
func MigrationEventID(tenantID, runID, purpose string) string {
	return uuid.NewSHA1(migrationEventNamespace, []byte(tenantID+"\x00"+runID+"\x00"+purpose)).String()
}

// MigrationApprovalUse maps the aggregate's storage-independent approval use
// onto the store's single-use authority.
func MigrationApprovalUse(a migration.ApprovalUse) store.OperationApprovalUse {
	use := store.OperationApprovalUse{
		RequestID: a.RequestID, IntentDigest: a.IntentDigest, Requester: a.Requester,
		ResourceKind: a.ResourceKind, ResourceID: a.ResourceID, Action: a.Action,
		FromState: a.FromState, ToState: a.ToState, TargetVersion: a.TargetVersion,
		RequiredApprovals: a.RequiredApprovals, Reason: a.Reason,
		EvidenceRefs: append([]string(nil), a.EvidenceRefs...),
	}
	if a.Issuance != nil {
		use.Issuance = &store.OperationApprovalIssuanceBinding{
			ProfileName: a.Issuance.ProfileName, ProfileID: a.Issuance.ProfileID,
			ProfileVersion: a.Issuance.ProfileVersion, ProfileSpecDigest: a.Issuance.ProfileSpecDigest,
			RequestedTTLSeconds: a.Issuance.RequestedTTLSeconds, EffectiveTTLSeconds: a.Issuance.EffectiveTTLSeconds,
		}
	}
	return use
}

// LicensedCryptoMigrationTLSPosture is the replayable external-mutation binding
// for one selected CBOM protocol/cipher finding. TargetConfig is populated only
// while constructing the sealed outbox plaintext and is cleared before an
// event is appended. Events retain the public immutable target revision plus
// SealedOutboxPayload, so reconciliation reproduces exact ciphertext without
// exposing redirect-capable connector configuration.
type LicensedCryptoMigrationTLSPosture struct {
	RunID               string               `json:"run_id"`
	AssetID             string               `json:"asset_id"`
	Kind                string               `json:"kind"`
	FindingKind         string               `json:"finding_kind"`
	Location            string               `json:"location"`
	Algorithm           string               `json:"algorithm,omitempty"`
	KeyBits             int                  `json:"key_bits,omitempty"`
	AssetProtocol       string               `json:"asset_protocol,omitempty"`
	Cipher              string               `json:"cipher,omitempty"`
	Library             string               `json:"library,omitempty"`
	Strength            string               `json:"strength"`
	QuantumVulnerable   bool                 `json:"quantum_vulnerable"`
	OutOfPolicy         bool                 `json:"out_of_policy"`
	Reasons             []string             `json:"reasons,omitempty"`
	TargetID            string               `json:"target_id"`
	TargetRevision      string               `json:"target_revision"`
	Connector           string               `json:"connector"`
	Target              string               `json:"target"`
	TargetConfig        json.RawMessage      `json:"target_config,omitempty"`
	RequiredAgentID     string               `json:"required_agent_id,omitempty"`
	RequiredAgentRole   string               `json:"required_agent_role,omitempty"`
	Desired             connector.TLSPosture `json:"desired"`
	RollbackOnFailure   bool                 `json:"rollback_on_failure"`
	SealedOutboxPayload json.RawMessage      `json:"sealed_outbox_payload,omitempty"`
}

// LicensedCryptoMigrationReissue is the replayable side-effect payload for a migration
// started event. If the process crashes after appending licensed_crypto.migration.started but
// before committing the outbox rows, the boot reconciler can recreate the exact
// tenant-scoped reissue intents from these public CBOM facts.
type LicensedCryptoMigrationReissue struct {
	RunID                  string                 `json:"run_id"`
	AssetID                string                 `json:"asset_id"`
	IdentityID             string                 `json:"identity_id,omitempty"`
	TargetID               string                 `json:"target_id,omitempty"`
	TargetRevision         string                 `json:"target_revision,omitempty"`
	RequiredAgentID        string                 `json:"required_agent_id,omitempty"`
	PredecessorFingerprint string                 `json:"predecessor_fingerprint,omitempty"`
	HostJobPayload         *LicensedCryptoHostJob `json:"host_job_payload,omitempty"`
	Kind                   string                 `json:"kind"`
	Location               string                 `json:"location"`
	Algorithm              string                 `json:"algorithm"`
	KeyBits                int                    `json:"key_bits,omitempty"`
	AssetProtocol          string                 `json:"asset_protocol,omitempty"`
	Cipher                 string                 `json:"cipher,omitempty"`
	Library                string                 `json:"library,omitempty"`
	Strength               string                 `json:"strength"`
	QuantumVulnerable      bool                   `json:"quantum_vulnerable"`
	OutOfPolicy            bool                   `json:"out_of_policy"`
	Reasons                []string               `json:"reasons,omitempty"`
	TargetAlgorithm        string                 `json:"target_algorithm"`
	EffectiveAlgorithm     string                 `json:"effective_algorithm"`
	Protocol               string                 `json:"protocol"`
	RollbackOnFailure      bool                   `json:"rollback_on_failure"`
	// Cutover marks a hybrid leaf's move to pure ML-DSA (A217): its host job
	// is held until the identity's relying-party acknowledgment quorum is
	// met, then queued unchanged.
	Cutover bool `json:"cutover,omitempty"`
}

// LicensedCryptoHostJob is the closed, reference-only host intent retained for
// event replay. The target's private credentials are absent; the host agent
// uses its operator-owned path and command allowlist for the local effect.
type LicensedCryptoHostJob struct {
	Connector                 string                                 `json:"connector"`
	Target                    string                                 `json:"target"`
	TargetID                  string                                 `json:"target_id"`
	TargetRevision            string                                 `json:"target_revision"`
	IdentityID                string                                 `json:"identity_id"`
	TargetConfig              LicensedCryptoHostTargetConfig         `json:"target_config"`
	VerifyAddress             string                                 `json:"verify_address"`
	VerifyServerName          string                                 `json:"verify_server_name"`
	SubjectKeyAlgorithm       string                                 `json:"subject_key_algorithm"`
	SubjectCommonName         string                                 `json:"subject_common_name"`
	SubjectDNSNames           []string                               `json:"subject_dns_names"`
	PQCRunID                  string                                 `json:"pqc_run_id"`
	PQCAssetID                string                                 `json:"pqc_asset_id"`
	PQCPredecessorFingerprint string                                 `json:"pqc_predecessor_fingerprint"`
	IssuingAuthoritySource    string                                 `json:"issuing_authority_source"`
	IssuingAuthorityID        string                                 `json:"issuing_authority_id"`
	RequiredAgentID           string                                 `json:"required_agent_id"`
	Issuance                  store.OperationApprovalIssuanceBinding `json:"issuance"`
}

type LicensedCryptoHostTargetConfig struct {
	Executor          string `json:"executor"`
	CertPath          string `json:"cert_path"`
	KeyPath           string `json:"key_path"`
	ConfigPath        string `json:"config_path,omitempty"`
	ReloadAction      string `json:"reload_action,omitempty"`
	VerifyAddress     string `json:"verify_address"`
	VerifyServerName  string `json:"verify_server_name"`
	RequiredAgentID   string `json:"required_agent_id"`
	RequiredAgentRole string `json:"required_agent_role"`
}

// LicensedCryptoMigrationAssetCompleted projects a migrated CBOM row after the outbox worker
// has minted the replacement certificate through the served protocol path.
type LicensedCryptoMigrationAssetCompleted struct {
	RunID                     string   `json:"run_id"`
	AssetID                   string   `json:"asset_id"`
	Kind                      string   `json:"kind"`
	Location                  string   `json:"location"`
	OriginalAlgorithm         string   `json:"original_algorithm"`
	OriginalKeyBits           int      `json:"original_key_bits,omitempty"`
	OriginalProtocol          string   `json:"original_protocol,omitempty"`
	OriginalCipher            string   `json:"original_cipher,omitempty"`
	OriginalLibrary           string   `json:"original_library,omitempty"`
	OriginalStrength          string   `json:"original_strength"`
	OriginalQuantumVulnerable bool     `json:"original_quantum_vulnerable"`
	OriginalOutOfPolicy       bool     `json:"original_out_of_policy"`
	OriginalReasons           []string `json:"original_reasons,omitempty"`
	TargetAlgorithm           string   `json:"target_algorithm"`
	EffectiveAlgorithm        string   `json:"effective_algorithm"`
	EffectiveKeyBits          int      `json:"effective_key_bits,omitempty"`
	Protocol                  string   `json:"protocol"`
	CertificateFingerprint    string   `json:"certificate_fingerprint"`
	RollbackRef               string   `json:"rollback_ref"`
}

// LicensedCryptoMigrationRollbackCompleted projects the original CBOM row back after an
// operator rollback drill or break-glass rollback.
type LicensedCryptoMigrationRollbackCompleted struct {
	RunID             string   `json:"run_id"`
	AssetID           string   `json:"asset_id"`
	Kind              string   `json:"kind"`
	Location          string   `json:"location"`
	Algorithm         string   `json:"algorithm"`
	KeyBits           int      `json:"key_bits,omitempty"`
	Protocol          string   `json:"protocol,omitempty"`
	Cipher            string   `json:"cipher,omitempty"`
	Library           string   `json:"library,omitempty"`
	Strength          string   `json:"strength"`
	QuantumVulnerable bool     `json:"quantum_vulnerable"`
	OutOfPolicy       bool     `json:"out_of_policy"`
	Reasons           []string `json:"reasons,omitempty"`
	Reason            string   `json:"reason,omitempty"`
}

// ConnectorReceiverCompletionSchemaVersion binds terminal delivery to one invocation.
const ConnectorReceiverCompletionSchemaVersion = 2

// ConnectorDeliveryTargetSchemaVersion retains the intended listener and
// original queue time after the completed outbox job has expired.
const ConnectorDeliveryTargetSchemaVersion = 4

type ConnectorDeliveryAtTarget struct {
	ConnectorDeliveryRecorded
	BoundTargetID   string    `json:"bound_target_id"`
	CommandQueuedAt time.Time `json:"command_queued_at"`
}

// AtTarget selects the event shape supported by the dispatch evidence.
func (r ConnectorDeliveryRecorded) AtTarget(targetID string, queuedAt time.Time) (int, any) {
	// Older commands can name a connector's routing label without a
	// registered target. Keep their original result and wire shape.
	id, err := uuid.Parse(targetID)
	if err != nil || id == uuid.Nil || queuedAt.IsZero() {
		return ConnectorDeliveryRefSchemaVersion, r
	}
	return ConnectorDeliveryTargetSchemaVersion, ConnectorDeliveryAtTarget{r, id.String(), queuedAt.UTC()}
}

// ConnectorDeliveryRecorded is the payload of connector.delivery.recorded.
// It is delivery evidence only: no certificate PEM, key PEM, token, or secret
// bytes may appear here.
type ConnectorDeliveryRecorded struct {
	// Optional for historical receipts. A terminal result proves only this
	// exact receiver invocation has stopped, not any other retry's lifetime.
	ReceiverAttemptID string `json:"receiver_attempt_id,omitempty"`
	ID                string `json:"id"`
	// OutboxRef is the outbox row this receipt follows: a tenant's keyed
	// reference in new events, the raw row ID in events written before C0543.
	// Resolve it with OutboxRowIDPtr before using it as a key.
	OutboxRef        *int64  `json:"outbox_id,omitempty"`
	IdentityID       *string `json:"identity_id,omitempty"`
	RemediationRunID string  `json:"remediation_run_id,omitempty"`
	Destination      string  `json:"destination"`
	Connector        string  `json:"connector"`
	Target           string  `json:"target"`
	Fingerprint      string  `json:"fingerprint,omitempty"`
	Status           string  `json:"status"`
	Attempts         int     `json:"attempts,omitempty"`
	Reason           string  `json:"reason,omitempty"`
	Detail           string  `json:"detail,omitempty"`
	RollbackRef      string  `json:"rollback_ref,omitempty"`
	IdempotencyKey   string  `json:"idempotency_key,omitempty"`
	// AdoptedPredecessorFingerprint is the pair a host agent found installed
	// before its first deploy and retained as the rollback predecessor (A45).
	AdoptedPredecessorFingerprint string `json:"adopted_predecessor_fingerprint,omitempty"`
}

// DeploymentTargetUpserted is the payload of deployment_target.upserted.
type DeploymentTargetUpserted struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Connector string          `json:"connector"`
	Config    json.RawMessage `json:"config"`
	// Enabled is optional only for replay compatibility with events written
	// before deployment-target readiness existed. Old events remain enabled;
	// every newly emitted event carries an explicit value.
	Enabled *bool `json:"enabled,omitempty"`
}

// DeploymentTargetDeleted is the payload of deployment_target.deleted.
type DeploymentTargetDeleted struct {
	ID string `json:"id"`
}

// ApplicationBackendsReviewed freezes the destinations a certificate change
// must reach. The stored revisions retain names and verification addresses.
type ApplicationBackendsReviewed struct {
	IdentityID       string                  `json:"identity_id"`
	PreviousReviewID string                  `json:"previous_review_id,omitempty"`
	Backends         []store.BackendRevision `json:"backends"`
}

// IdentityConnectorTargetBound is the payload of identity.connector_target_bound.
type IdentityConnectorTargetBound struct {
	IdentityID string                        `json:"identity_id"`
	TargetID   string                        `json:"target_id"`
	Connector  string                        `json:"connector"`
	Target     string                        `json:"target"`
	Route      string                        `json:"route,omitempty"`
	Issuer     *store.IdentityEndpointIssuer `json:"issuer,omitempty"`
}

// LifecycleRotationRecorded is the payload of lifecycle.rotation.recorded.
type LifecycleRotationRecorded struct {
	ID         string `json:"id"`
	IdentityID string `json:"identity_id"`
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Resolve with OutboxRowIDPtr.
	OutboxRef              *int64     `json:"outbox_id,omitempty"`
	Status                 string     `json:"status"`
	Trigger                string     `json:"trigger"`
	Reason                 string     `json:"reason,omitempty"`
	PredecessorFingerprint string     `json:"predecessor_fingerprint,omitempty"`
	SuccessorFingerprint   string     `json:"successor_fingerprint,omitempty"`
	RollbackRef            string     `json:"rollback_ref,omitempty"`
	Error                  string     `json:"error,omitempty"`
	IdempotencyKey         string     `json:"idempotency_key,omitempty"`
	CompletedAt            *time.Time `json:"completed_at,omitempty"`
}

// OutboxReconciliationConflictRecorded is fail-closed recovery evidence. The
// original command remains in outbox and the refused candidate remains in its
// source event; this event binds their identities and digests without creating a
// second executable command.
type OutboxReconciliationConflictRecorded struct {
	SourceEventID string `json:"source_event_id"`
	// SourceEventRef is the tenant's keyed reference for the source event's
	// stream sequence (version 3, C0543), or that raw sequence (versions 1 and
	// 2). Resolve it with SequenceAt.
	SourceEventRef  uint64 `json:"source_event_sequence"`
	SourceEventType string `json:"source_event_type"`
	IdempotencyKey  string `json:"idempotency_key"`
	// ExistingOutboxRef is the tenant's keyed reference for the outbox row
	// (C0543), or the raw row ID in events written before. Resolve with
	// OutboxRowID.
	ExistingOutboxRef          int64  `json:"existing_outbox_id"`
	ExistingDestination        string `json:"existing_destination"`
	ExistingEffectLane         string `json:"existing_effect_lane"`
	ExistingPayloadSHA256      string `json:"existing_payload_sha256"`
	ExistingRequiredAgentRole  string `json:"existing_required_agent_role,omitempty"`
	ExistingRequiredAgentID    string `json:"existing_required_agent_id,omitempty"`
	CandidateDestination       string `json:"candidate_destination"`
	CandidateEffectLane        string `json:"candidate_effect_lane"`
	CandidatePayloadSHA256     string `json:"candidate_payload_sha256"`
	CandidateRequiredAgentRole string `json:"candidate_required_agent_role,omitempty"`
	CandidateRequiredAgentID   string `json:"candidate_required_agent_id,omitempty"`
	Reason                     string `json:"reason"`
	Status                     string `json:"status"`
}

// IncidentExecutionRecorded is the payload of incident.execution.recorded. It is
// operational evidence only: identities, graph impact, delivery receipt ids,
// rollback references, failed targets, and a signed audit bundle reference.
type IncidentExecutionRecorded struct {
	ID                    string          `json:"id"`
	CompromisedIdentityID string          `json:"compromised_identity_id"`
	ReplacementIdentityID *string         `json:"replacement_identity_id,omitempty"`
	ConnectorDeliveryID   *string         `json:"connector_delivery_id,omitempty"`
	Status                string          `json:"status"`
	Phase                 string          `json:"phase"`
	Reason                string          `json:"reason,omitempty"`
	BlastRadius           json.RawMessage `json:"blast_radius"`
	RevocationStatus      string          `json:"revocation_status,omitempty"`
	EvidenceBundleFormat  string          `json:"evidence_bundle_format,omitempty"`
	EvidenceBundle        string          `json:"evidence_bundle,omitempty"`
	FailedTargets         []string        `json:"failed_targets,omitempty"`
	RollbackRefs          []string        `json:"rollback_refs,omitempty"`
	IdempotencyKey        string          `json:"idempotency_key,omitempty"`
	CreatedBy             string          `json:"created_by,omitempty"`
}

// FleetReissuanceHealthGate is one recorded health gate in a compromised-issuer
// fleet run.
type FleetReissuanceHealthGate struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// FleetReissuanceBatch is one batch processed by a compromised-issuer fleet run.
type FleetReissuanceBatch struct {
	Index                  int      `json:"index"`
	Status                 string   `json:"status"`
	IdentityIDs            []string `json:"identity_ids"`
	ReplacementIdentityIDs []string `json:"replacement_identity_ids"`
	HealthGate             string   `json:"health_gate,omitempty"`
}

// IncidentFleetReissuanceRecorded is the payload of
// incident.fleet_reissuance.recorded. It is operational evidence only: issuer and
// identity ids, graph impact, batch metadata, delivery receipt ids, rollback
// references, failed targets, and a signed audit bundle reference.
type IncidentFleetReissuanceRecorded struct {
	ID                     string                      `json:"id"`
	IssuerID               string                      `json:"issuer_id"`
	MigrationRunID         string                      `json:"migration_run_id,omitempty"`
	ReplacementAuthorityID string                      `json:"replacement_authority_id,omitempty"`
	Mode                   string                      `json:"mode,omitempty"`
	PlanDigest             string                      `json:"plan_digest,omitempty"`
	ExactTrustStoreIDs     []string                    `json:"exact_trust_store_ids,omitempty"`
	ExactTrustHosts        []string                    `json:"exact_trust_hosts,omitempty"`
	CandidateTrustStoreIDs []string                    `json:"candidate_trust_store_ids,omitempty"`
	CandidateTrustHosts    []string                    `json:"candidate_trust_hosts,omitempty"`
	Status                 string                      `json:"status"`
	Phase                  string                      `json:"phase"`
	Reason                 string                      `json:"reason,omitempty"`
	BatchSize              int                         `json:"batch_size,omitempty"`
	NextBatchIndex         int                         `json:"next_batch_index,omitempty"`
	HaltedReason           string                      `json:"halted_reason,omitempty"`
	Connector              string                      `json:"connector,omitempty"`
	Target                 string                      `json:"target,omitempty"`
	GraphImpact            json.RawMessage             `json:"graph_impact"`
	AffectedIdentityIDs    []string                    `json:"affected_identity_ids,omitempty"`
	ReplacementIdentityIDs []string                    `json:"replacement_identity_ids,omitempty"`
	RevokedIdentityIDs     []string                    `json:"revoked_identity_ids,omitempty"`
	ConnectorDeliveryIDs   []string                    `json:"connector_delivery_ids,omitempty"`
	Batches                []FleetReissuanceBatch      `json:"batches,omitempty"`
	HealthGates            []FleetReissuanceHealthGate `json:"health_gates,omitempty"`
	FailedTargets          []string                    `json:"failed_targets,omitempty"`
	RollbackRefs           []string                    `json:"rollback_refs,omitempty"`
	EvidenceBundleFormat   string                      `json:"evidence_bundle_format,omitempty"`
	EvidenceBundle         string                      `json:"evidence_bundle,omitempty"`
	IdempotencyKey         string                      `json:"idempotency_key,omitempty"`
	CreatedBy              string                      `json:"created_by,omitempty"`
}

// RemediationPlaybookRunRecorded is the payload of
// remediation.playbook_run.recorded. It is operational evidence only: target ids,
// action phase, scope delta, outbox/connector evidence ids, rollback references,
// and the operator/idempotency metadata needed to audit a served remediation run.
type RemediationPlaybookRunRecorded struct {
	ID               string `json:"id"`
	PlaybookID       string `json:"playbook_id"`
	TargetIdentityID string `json:"target_identity_id,omitempty"`
	InventoryID      string `json:"inventory_id,omitempty"`
	Status           string `json:"status"`
	Phase            string `json:"phase"`
	Action           string `json:"action"`
	Reason           string `json:"reason,omitempty"`
	Connector        string `json:"connector,omitempty"`
	Target           string `json:"target,omitempty"`
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Resolve with OutboxRowIDPtr.
	OutboxRef            *int64          `json:"outbox_id,omitempty"`
	ConnectorDeliveryID  *string         `json:"connector_delivery_id,omitempty"`
	ScopeDelta           json.RawMessage `json:"scope_delta"`
	EvidenceRefs         []string        `json:"evidence_refs,omitempty"`
	RollbackRefs         []string        `json:"rollback_refs,omitempty"`
	IdempotencyKey       string          `json:"idempotency_key,omitempty"`
	RequestBinding       string          `json:"request_binding,omitempty"`
	InitialHTTPStatus    int             `json:"initial_http_status,omitempty"`
	InitialResponse      json.RawMessage `json:"initial_response,omitempty"`
	TerminalReason       string          `json:"terminal_reason,omitempty"`
	OutboxIdempotencyKey string          `json:"outbox_idempotency_key,omitempty"`
	CreatedBy            string          `json:"created_by,omitempty"`
}

// ResponseIntegrationDispatched is the payload of response.integration.dispatched.
// It is an event-sourced audit fact for CAP-REM-03; delivery state lives in outbox
// rows keyed from the event id.
type ResponseIntegrationDispatched struct {
	ID               string                                     `json:"id"`
	IncidentID       string                                     `json:"incident_id,omitempty"`
	CertificateID    string                                     `json:"certificate_id,omitempty"`
	RemediationRunID string                                     `json:"remediation_run_id,omitempty"`
	Title            string                                     `json:"title"`
	Summary          string                                     `json:"summary,omitempty"`
	Severity         string                                     `json:"severity,omitempty"`
	CorrelationID    string                                     `json:"correlation_id,omitempty"`
	EvidenceRefs     []string                                   `json:"evidence_refs,omitempty"`
	Destinations     []ResponseIntegrationDispatchedDestination `json:"destinations"`
	RequestedBy      string                                     `json:"requested_by,omitempty"`
}

type ResponseIntegrationDispatchedDestination struct {
	ID                   string `json:"id,omitempty"`
	Provider             string `json:"provider"`
	EndpointURL          string `json:"endpoint_url,omitempty"`
	InstanceURL          string `json:"instance_url,omitempty"`
	TokenRef             string `json:"token_ref,omitempty"`
	ProjectKey           string `json:"project_key,omitempty"`
	IssueType            string `json:"issue_type,omitempty"`
	Table                string `json:"table,omitempty"`
	Channel              string `json:"channel,omitempty"`
	AllowPrivateEndpoint bool   `json:"allow_private_endpoint,omitempty"`
	// PrivateEgressCIDRs bounds a private-endpoint destination to the operator's
	// declared egress ranges; the dispatch command carries them and the recorded
	// event must keep them so replay reproduces the same egress decision.
	PrivateEgressCIDRs []string `json:"private_egress_cidrs,omitempty"`
}

// AuditFeedDestinationConfigured is the standing tenant instruction. TokenRef
// is an opaque credential pointer, never an authentication value.
type AuditFeedDestinationConfigured struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	Provider             string   `json:"provider"`
	EndpointURL          string   `json:"endpoint_url"`
	TokenRef             string   `json:"token_ref"`
	IntervalSeconds      int      `json:"interval_seconds"`
	BatchSize            int      `json:"batch_size"`
	Enabled              bool     `json:"enabled"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
	// AuthScheme is how an Elasticsearch feed presents its credential
	// (P5-L4): api_key (empty), basic or bearer.
	AuthScheme string `json:"auth_scheme,omitempty"`
	// ClientCertRef names the certificate and key a syslog feed presents to
	// its receiver for RFC 5425 mutual TLS (P5-L2); a reference only.
	ClientCertRef string `json:"client_cert_ref,omitempty"`
}

// AuditFeedScheduleChecked advances an empty schedule through the immutable
// stream. It prevents an empty feed from being re-read on every scheduler tick.
type AuditFeedScheduleChecked struct {
	DestinationID string `json:"destination_id"`
	// ConfigRef is the tenant's keyed reference for the stream sequence of the
	// feed's configuration event (version 2, C0543), or that raw sequence
	// (version 1). Resolve it with SequenceAt.
	ConfigRef       uint64 `json:"config_event_sequence"`
	Cursor          uint64 `json:"cursor"`
	IntervalSeconds int    `json:"interval_seconds"`
	ScheduledFor    string `json:"scheduled_for"`
}

// AuditFeedBatchQueued binds one exact audit range to one exact outbox command.
// RecordIDs let recovery reject a changed reconstruction without duplicating
// tenant audit payloads inside this control event.
type AuditFeedBatchQueued struct {
	BatchID              string   `json:"batch_id"`
	DestinationID        string   `json:"destination_id"`
	Provider             string   `json:"provider"`
	EndpointURL          string   `json:"endpoint_url"`
	TokenRef             string   `json:"token_ref"`
	AuthScheme           string   `json:"auth_scheme,omitempty"`
	ClientCertRef        string   `json:"client_cert_ref,omitempty"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
	IntervalSeconds      int      `json:"interval_seconds"`
	StartSequence        uint64   `json:"start_sequence"`
	EndSequence          uint64   `json:"end_sequence"`
	RecordCount          int      `json:"record_count"`
	RecordIDs            []string `json:"record_ids"`
	PrevHash             string   `json:"prev_hash,omitempty"`
	ChainHead            string   `json:"chain_head"`
	OutboxIdempotencyKey string   `json:"outbox_idempotency_key"`
}

type AuditFeedBatchDelivered struct {
	BatchID              string `json:"batch_id"`
	DestinationID        string `json:"destination_id"`
	Provider             string `json:"provider"`
	StartSequence        uint64 `json:"start_sequence"`
	EndSequence          uint64 `json:"end_sequence"`
	RecordCount          int    `json:"record_count"`
	ChainHead            string `json:"chain_head"`
	OutboxIdempotencyKey string `json:"outbox_idempotency_key"`
	CollectorRequestID   string `json:"collector_request_id,omitempty"`
}

type AuditFeedBatchFailed struct {
	BatchID              string `json:"batch_id"`
	DestinationID        string `json:"destination_id"`
	OutboxIdempotencyKey string `json:"outbox_idempotency_key"`
	ErrorCode            string `json:"error_code"`
}

// RestoreDrillAttestationKind is the immutable evidence projection discriminator.
// It is not credential-issuance attestation data even though it shares the
// generic append-only evidence table.
const RestoreDrillAttestationKind = "backup.restore_drill"

type RestoreDrillAlertReason = backup.DrillAlertReason

const (
	RestoreDrillAlertFailed   = backup.DrillAlertFailed
	RestoreDrillAlertSkipped  = backup.DrillAlertSkipped
	RestoreDrillAlertOverRPO  = backup.DrillAlertOverRPO
	RestoreDrillAlertOverRTO  = backup.DrillAlertOverRTO
	RestoreDrillAlertOverBoth = backup.DrillAlertOverBoth
)

// RestoreDrillRecorded is the v1 immutable event payload. The tenant lives in
// the envelope; the signed evidence is deployment-scoped because one physical
// recovery exercise proves the shared control plane and is projected once into
// each tenant's isolated operational history.
type RestoreDrillRecorded struct {
	AttestationID string                     `json:"attestation_id"`
	Evidence      backup.SignedDrillEvidence `json:"evidence"`
}

var restoreDrillAttestationNamespace = uuid.MustParse("0aa27380-373f-5e0f-97a7-ef3027281c36")

// RestoreDrillAttestationID binds one deployment drill to exactly one history
// row per tenant. The signed DrillID supplies the immutable command identity;
// deriving the row ID prevents replaying the same proof under arbitrary IDs to
// manufacture duplicate history or notification intents.
func RestoreDrillAttestationID(tenantID, drillID string) string {
	return uuid.NewSHA1(restoreDrillAttestationNamespace, []byte(tenantID+"\x1f"+drillID)).String()
}

// identityTransition decodes the orchestrator's lifecycle event payload. The
// projector applies the new status to the identity row AND appends the full
// transition to the identity_transitions read model (SPINE-001), so History/State
// read an indexed, tenant-scoped projection instead of replaying the whole log.
// (The contract is the JSON, so the projector does not import the orchestrator.)
type identityTransition struct {
	SelectedRenewal       *store.ReviewedCertificateRenewal       `json:"origin,omitempty"`
	IdentityID            string                                  `json:"identity_id"`
	From                  string                                  `json:"from"`
	To                    string                                  `json:"to"`
	Reason                string                                  `json:"reason,omitempty"`
	IdempotencyKey        string                                  `json:"idempotency_key,omitempty"`
	SubjectCSRPEM         string                                  `json:"subject_csr_pem,omitempty"`
	SideEffect            *identityTransitionEffect               `json:"side_effect,omitempty"`
	CompromiseContainment *identityCompromiseContainment          `json:"compromise_containment,omitempty"`
	Approval              *store.OperationApprovalUse             `json:"approval,omitempty"`
	Issuance              *store.OperationApprovalIssuanceBinding `json:"issuance,omitempty"`
	OwnershipReadiness    *store.OwnershipReadinessEvidence       `json:"ownership_readiness,omitempty"`
}

type identityCompromiseContainment struct {
	TargetID            string `json:"target_id"`
	TargetRevision      string `json:"target_revision"`
	IdentityID          string `json:"identity_id"`
	ExpectedFingerprint string `json:"expected_fingerprint"`
	RequiredAgentID     string `json:"required_agent_id"`
	Connector           string `json:"connector"`
	Target              string `json:"target"`
	Reason              string `json:"reason"`
	RequestedBy         string `json:"requested_by"`
	IdempotencyKey      string `json:"idempotency_key"`
	// OutboxRef is the tenant's keyed reference for the outbox row (C0543), or
	// the raw row ID in events written before. Check with outboxRowValidAt.
	OutboxRef int64  `json:"outbox_id"`
	ReceiptID string `json:"receipt_id"`
}

// outboxRowValidAt applies the strict shape rule for the event's version.
func (c identityCompromiseContainment) outboxRowValidAt(tenantID string, schemaVersion int) bool {
	_, ok := OutboxRowAt(tenantID, EventIdentityRevoked, schemaVersion, c.OutboxRef)
	return ok
}

// IsKeyCompromiseLifecycleVersion reports whether a lifecycle envelope version
// is a key-compromise revocation: the raw-row version or the reference version.
func IsKeyCompromiseLifecycleVersion(v int) bool {
	return v == LifecycleKeyCompromiseEventSchemaVersion || v == LifecycleKeyCompromiseRefEventSchemaVersion
}

// IsRenewalFailureLifecycleVersion reports whether a lifecycle envelope version
// can be a renewal failure that carries a failed host job: the raw-row version
// (the side-effect version) or the reference version. A retained event of one
// is the same command as a candidate of the other.
func IsRenewalFailureLifecycleVersion(v int) bool {
	return v == LifecycleSideEffectEventSchemaVersion || v == LifecycleRenewalFailureRefEventSchemaVersion
}

// identityTransitionEffect mirrors the lifecycle event's durable AN-6 intent
// without importing the orchestrator package (which already imports projections).
// Approval schema v4 deliberately carries no nested Payload: its outbox body is
// derived by removing SideEffect from the one canonical outer event.
type identityTransitionEffect struct {
	Destination       string `json:"destination"`
	IdempotencyKey    string `json:"idempotency_key"`
	Payload           []byte `json:"payload,omitempty"`
	RequiredAgentRole string `json:"required_agent_role,omitempty"`
	Completed         bool   `json:"completed,omitempty"`
	// ConfirmedBy names the check that completed the effect when no connector delivered
	// it. The last release knows only the destination of the edge, and skips this field.
	ConfirmedBy string `json:"confirmed_by,omitempty"`
}

// Projector derives PostgreSQL read models from the event stream (AN-2). The
// read model is always a projection of the log; nothing writes the served
// domain read model except through here.
type Projector struct {
	eventProtectionErasurePlanner *eventprivacy.ErasurePlanner
	store                         *store.Store
	eventProjections              []EventProjection
	// extensionRebuildMu serializes a catch-up's reset-and-replay of the
	// in-memory extension folds against the live tail's apply of the same
	// events. Without it the tail can fold an event between the reset and the
	// replay reaching it, and the fold refuses the replay as a regression
	// ("xrec drift: replay watermark regressed"), failing the catch-up and
	// whatever waited on it (a first issuance's CRL step, in CI).
	// extensionsFoldedThrough is the highest sequence the last replay folded;
	// the tail skips events at or below it, which the replay already holds.
	extensionRebuildMu      sync.RWMutex
	extensionsFoldedThrough atomic.Uint64
	// catchUpKept is what the last catch-up learned of the retained history. catchUpMu
	// guards it: the projection lock lives in the database, where Go does not see it.
	catchUpMu                                sync.Mutex
	catchUpKept                              *catchUpMemory
	catchUpReread                            func(reason string)
	allowSecretSyncRecoveryBootstrap         bool
	ownershipAttestationCadence              time.Duration
	restoreDrillVerificationKeys             *jose.JWKSet
	eventProtectionActivationVerifier        EventProtectionActivationVerifier
	eventProtectionCompletionVerifier        EventProtectionCompletionVerifier
	eventProtectionOffboardPolicy            EventProtectionOffboardPolicy
	applicationSecretReceiptVerifier         func(context.Context, string, ApplicationSecretMutation) error
	rewrapPairVerifier                       func(context.Context, string, []byte, []byte, []byte) (bool, error)
	applicationSecretRecoveryVerifierFactory func(string) (func(context.Context, string, ApplicationSecretMutation) error, error)
	rewrapRecoveryPairVerifierFactory        func(string) (func(context.Context, string, []byte, []byte, []byte) (bool, error), error)
	protectedStagedDigest                    func([]byte) ([]byte, error)
	canonicalEventSource                     *events.Log
}

// Option customizes the generic projector without coupling core to any
// edition package.
type Option func(*Projector)

// WithProtectedStagedDigest supplies the deployment's purpose-bound digest
// for exact protected-event projection receipts. It must remain stable across
// deployment key rotations and retain no plaintext event bytes.
func WithProtectedStagedDigest(digest func([]byte) ([]byte, error)) Option {
	return func(p *Projector) { p.protectedStagedDigest = digest }
}

// WithApplicationSecretReceiptVerifier supplies the tenant-key custody needed
// when a retained v1 receipt names the same v2 payload after a key rewrap. The
// callback must authenticate every present sealed container under its exact
// field AAD. Without it, a differing v1 receipt remains a conflict.
func WithApplicationSecretReceiptVerifier(verify func(context.Context, string, ApplicationSecretMutation) error) Option {
	return func(p *Projector) { p.applicationSecretReceiptVerifier = verify }
}

// WithRewrapPairVerifier supplies current tenant-key custody for two
// independently retained ciphertext copies. It must authenticate both copies
// under the supplied exact AAD before accepting a DEK-only rewrap difference.
func WithRewrapPairVerifier(verify func(context.Context, string, []byte, []byte, []byte) (bool, error)) Option {
	return func(p *Projector) { p.rewrapPairVerifier = verify }
}

// WithApplicationSecretRecoveryVerifierFactory builds a verifier tied to the
// exact event-derived key snapshots staged for one atomic rebuild operation.
// It keeps the verifier off the read model that rebuild truncates.
func WithApplicationSecretRecoveryVerifierFactory(
	factory func(string) (func(context.Context, string, ApplicationSecretMutation) error, error),
) Option {
	return func(p *Projector) { p.applicationSecretRecoveryVerifierFactory = factory }
}

// WithRewrapRecoveryPairVerifierFactory supplies custody from the staged,
// event-derived key history for one atomic rebuild. Its callback must not read
// the key-domain read model that the rebuild truncates.
func WithRewrapRecoveryPairVerifierFactory(
	factory func(string) (func(context.Context, string, []byte, []byte, []byte) (bool, error), error),
) Option {
	return func(p *Projector) { p.rewrapRecoveryPairVerifierFactory = factory }
}

// WithCanonicalEventSource supplies the retained event view used to refuse a
// cached direct-apply object after the tenant's first completed key rewrap.
func WithCanonicalEventSource(source *events.Log) Option {
	return func(p *Projector) { p.canonicalEventSource = source }
}

var ErrCanonicalEventRequired = errors.New("projections: refetch the current canonical event before projection after rewrap")

type canonicalReplayContextKey struct{}

func canonicalEventDigest(e events.Event) (string, error) {
	wire, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	return cryptoboundary.SHA256Hex(wire), nil
}

func (p *Projector) requireCurrentCanonicalEvent(ctx context.Context, e events.Event) error {
	if p.canonicalEventSource == nil {
		return ErrCanonicalEventRequired
	}
	canonical, found, err := p.canonicalEventSource.EventByID(ctx, e.ID)
	if err != nil {
		return fmt.Errorf("%w: canonical source unavailable: %v", ErrCanonicalEventRequired, err)
	}
	if !found {
		return ErrCanonicalEventRequired
	}
	want, err := canonicalEventDigest(canonical)
	if err != nil {
		return err
	}
	got, err := canonicalEventDigest(e)
	if err != nil {
		return err
	}
	if want != got {
		return ErrCanonicalEventRequired
	}
	return nil
}

func (p *Projector) withCurrentCanonicalEvent(ctx context.Context, e events.Event,
	fn func(context.Context) error,
) error {
	if _, err := uuid.Parse(e.TenantID); err != nil {
		return fn(ctx)
	}
	gate, found, err := p.store.GetTenantApplicationSecretRewrapGate(ctx, e.TenantID)
	if err != nil {
		return err
	}
	if !found || gate.Generation == 0 && !gate.InProgress {
		return fn(ctx)
	}
	if gate.InProgress {
		return store.ErrApplicationSecretRewrapInProgress
	}
	if p.canonicalEventSource == nil {
		return ErrCanonicalEventRequired
	}
	return p.canonicalEventSource.WithHistoryRead(ctx, func(readCtx context.Context) error {
		if err := p.requireCurrentCanonicalEvent(readCtx, e); err != nil {
			return err
		}
		return fn(readCtx)
	})
}

func (p *Projector) requireCurrentCanonicalEventTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	if _, err := uuid.Parse(e.TenantID); err != nil {
		return nil
	}
	gate, found, err := p.store.GetTenantApplicationSecretRewrapGateTx(ctx, tx, e.TenantID)
	if err != nil {
		return err
	}
	return p.requireCanonicalUnderGateTx(ctx, tx, e, gate, found)
}

// requireCanonicalUnderGateTx is requireCurrentCanonicalEventTx for a caller that
// has just read the tenant's rewrap gate in this transaction.
func (p *Projector) requireCanonicalUnderGateTx(ctx context.Context, tx pgx.Tx, e events.Event, gate store.ApplicationSecretRewrapGate, found bool) error {
	if !found || gate.Generation == 0 && !gate.InProgress {
		return nil
	}
	if ctx.Value(preappendPreviewContextKey{}) == true {
		if gate.InProgress {
			return p.store.RequireRewrapCoordinatorEventTx(ctx, tx, e.TenantID, e.Type)
		}
		return nil
	}
	if gate.InProgress {
		if err := p.store.RequireRewrapCoordinatorEventTx(ctx, tx, e.TenantID, e.Type); err != nil {
			return err
		}
		return p.requireCurrentCanonicalEvent(ctx, e)
	}
	if ctx.Value(canonicalReplayContextKey{}) == true {
		return nil // the internal replay already holds the pinned validated log view
	}
	mode := store.KeyStateShared
	if isKeyStateMutationEventType(e.Type) {
		mode = store.KeyStateExclusive
	}
	if err := p.store.RequireKeyStateOwnerTx(ctx, tx, e.TenantID, mode); err != nil {
		return fmt.Errorf("%w: %v", ErrCanonicalEventRequired, err)
	}
	return p.requireCurrentCanonicalEvent(ctx, e)
}

type rewrapRecoveryPairVerifierContextKey struct{}

func (p *Projector) pairVerifierFor(ctx context.Context) func(context.Context, string, []byte, []byte, []byte) (bool, error) {
	if recovery, ok := ctx.Value(rewrapRecoveryPairVerifierContextKey{}).(func(context.Context, string, []byte, []byte, []byte) (bool, error)); ok {
		return recovery
	}
	return p.rewrapPairVerifier
}

// EventProjection is a feature-neutral registration seam for derived projections
// that consume the AN-2 event stream but own their own materialization. Edition
// packages can register one through the tagged attach path; core only calls the
// interface and does not know the projection's domain. A projection attached
// to a served event source must also implement TransactionalEventProjection,
// PreappendTransactionalEventProjection or PreappendValidatingEventProjection
// so append admission can validate it before the immutable event is published.
type EventProjection interface {
	Name() string
	Reset(context.Context) error
	Apply(context.Context, eventspec.Event) error
}

// WatermarkedEventProjection lets the generic projector skip at-least-once tail
// duplicates that were already covered by a full replay during boot.
type WatermarkedEventProjection interface {
	ReplayWatermark() uint64
}

// TransactionalEventProjection lets a persistent edition projection join the
// SAME PostgreSQL transaction as an explicit full read-model rebuild. Without
// this seam an extension's Reset/Apply would commit on another connection; a
// later malformed event could roll core back while leaving the edition view
// truncated or partially replayed. Core knows only this feature-neutral
// interface and never imports an edition package (AN-9). ApplyTx must keep
// persistent changes in tx and must not expose irreversible state before commit.
type TransactionalEventProjection interface {
	EventProjection
	ResetTx(context.Context, pgx.Tx) error
	ApplyTx(context.Context, pgx.Tx, eventspec.Event) error
}

// PreappendTransactionalEventProjection validates a candidate using the
// producer's tenant transaction without changing its live in-memory fold.
// It does not claim the atomic rebuild contract of TransactionalEventProjection.
type PreappendTransactionalEventProjection interface {
	EventProjection
	PreviewTx(context.Context, pgx.Tx, eventspec.Event) error
}

// PreappendValidatingEventProjection is for an in-memory fold with no SQL read
// model to stage. Validate must perform every fallible input check in Apply
// without changing state; a rejected candidate then never reaches the log.
type PreappendValidatingEventProjection interface {
	EventProjection
	Validate(context.Context, eventspec.Event) error
}

// TransactionalTenantLifecycleProjection is the explicit opt-in for an
// extension that materializes tenant.registered or tenant.offboarded. Those two
// events change whether the tenant exists, so their extension state must join
// the SAME short lifecycle-fenced transaction as the core tenants row. ApplyTx
// must therefore be rollback-safe: it may change state through tx, but it must
// not advance an in-memory watermark (or expose any other irreversible state)
// before the caller commits.
//
// Boot catch-up is different: extension state is rebuilt from sequence zero
// while the durable core read model may already be at a later checkpoint.
// ReplayTenantLifecycleTx is that explicit extension-only replay path. It must
// derive only the extension's state from event and tx; it must not inspect or
// mutate core tables as though they represented this historical sequence.
// Keeping the methods separate prevents a historical registration from being
// handed to live ApplyTx while the core tenants row still represents a later
// offboard or re-registration.
//
// Extensions that do not implement this marker never receive tenant lifecycle
// events from the live command path. In particular, they are not called through
// Apply after the lifecycle fence has been released.
type TransactionalTenantLifecycleProjection interface {
	TransactionalEventProjection
	ProjectsTenantLifecycle()
	ReplayTenantLifecycleTx(context.Context, pgx.Tx, eventspec.Event) error
}

// WithEventProjection registers an additional event-stream projection. Nil
// projections are ignored so callers can assemble optional licensed components
// without branching in core.
func WithEventProjection(proj EventProjection) Option {
	return func(p *Projector) {
		if proj != nil {
			p.eventProjections = append(p.eventProjections, proj)
		}
	}
}

// WithSecretSyncRecoveryBootstrap permits only the offline restore coordinator
// to rebuild projections while the durable secret-sync receiver fence is red.
// It also lets that destructive rebuild discard the temporary job/outbox joins
// created between the event and PostgreSQL phases; the rebuilt result still runs
// the complete retained-history validation. It never authorizes receiver I/O;
// the store repeats that check immediately before every external-call start.
// Ordinary startup must not use this option.
func WithSecretSyncRecoveryBootstrap() Option {
	return func(p *Projector) {
		p.allowSecretSyncRecoveryBootstrap = true
	}
}

// WithOwnershipAttestationCadence supplies the same validated cadence used by
// the command side. It lets v6 steady-state events verify their immutable proof
// during live projection, restart catch-up, and zero-state rebuild.
func WithOwnershipAttestationCadence(cadence time.Duration) Option {
	return func(p *Projector) {
		if cadence > 0 {
			p.ownershipAttestationCadence = cadence
		}
	}
}

// WithRestoreDrillVerificationKeys supplies deployment-trusted public keys for
// immutable restore-drill evidence. Embedded record keys remain portability
// material and can never choose projection authority.
func WithRestoreDrillVerificationKeys(keys *jose.JWKSet) Option {
	return func(p *Projector) { p.restoreDrillVerificationKeys = keys }
}

// New returns a Projector that writes into s.
func New(s *store.Store, opts ...Option) *Projector {
	p := &Projector{store: s}
	if s != nil {
		p.canonicalEventSource = s.CanonicalEventSource()
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

type tenantRegistered struct {
	Name string `json:"name"`
}

// managedTenantMetadata (A92) reads the managed-offering relationship a
// tenant.registered payload may carry (ManagedTenantRegistered). The plain
// registration shape stays as it is so the two privacy shapes remain
// mutually exclusive on managed_offering; a payload without it is simply not
// a managed customer.
func managedTenantMetadata(data []byte) (managed bool, providerTenantID string) {
	var payload struct {
		ManagedOffering *ManagedOfferingMetadata `json:"managed_offering"`
	}
	if err := json.Unmarshal(data, &payload); err != nil || payload.ManagedOffering == nil || !payload.ManagedOffering.Enabled {
		return false, ""
	}
	return true, payload.ManagedOffering.ProviderTenantID
}

// applyRegisteredControlPlaneKeygenTx projects the control-plane key
// generation default a managed registration decided (owner decision
// 2026-10-24). Only a registration decision may ride on a registration.
func (p *Projector) applyRegisteredControlPlaneKeygenTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var registered ManagedTenantRegistered
	if err := json.Unmarshal(e.Data, &registered); err != nil {
		return fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	decision := registered.ControlPlaneKeygen
	if decision == nil {
		return nil
	}
	if decision.Source != store.ControlPlaneKeygenSourceRegistration || strings.TrimSpace(decision.SetBy) == "" ||
		decision.Evidence != nil {
		return fmt.Errorf("projections: %s carries a control-plane key generation decision that is not a registration default", e.Type)
	}
	return p.store.ApplyControlPlaneKeygenSetTx(ctx, tx, store.ControlPlaneKeygenPolicy{
		TenantID: e.TenantID, Enabled: decision.Enabled, Source: decision.Source,
		Reason: decision.Reason, SetBy: decision.SetBy, SetAt: e.Time,
	})
}

// tenantOffboarded is the payload of a tenant.offboarded event (TENANT-002). It
// carries no secret material — only the count of rows the command-side erase
// removed — so a replay does not need it to reproduce state (the projector
// re-runs the deterministic erase); it is retained for the audit trail. The
// tenant id is the event envelope's TenantID.
type tenantOffboarded struct {
	RowsDeleted int `json:"rows_deleted"`
}

// TenantMemberUpserted is the payload of a tenant.member.upserted event.
// TenantMemberSCIMSchemaVersion adds explicit provisioning identifiers while
// preserving the closed historical version-one member events.
const TenantMemberSCIMSchemaVersion = 2

type TenantMemberUpserted struct {
	SCIM        *store.SCIMIdentity `json:"scim,omitempty"`
	Subject     string              `json:"subject"`
	DisplayName string              `json:"display_name,omitempty"`
	Email       string              `json:"email,omitempty"`
	Roles       []string            `json:"roles,omitempty"`
	Source      string              `json:"source,omitempty"`
}

// SCIMWritebackRecorded is the payload of scim.writeback.recorded (A73).
type SCIMWritebackRecorded struct {
	Subject         string   `json:"subject"`
	UserName        string   `json:"user_name,omitempty"`
	DirectoryUserID string   `json:"directory_user_id,omitempty"`
	Change          string   `json:"change"`
	Active          bool     `json:"active"`
	Roles           []string `json:"roles,omitempty"`
	// Status is written or refused; Detail is a closed phrase, never the
	// directory's own words.
	Status        string `json:"status"`
	Detail        string `json:"detail,omitempty"`
	SourceEventID string `json:"source_event_id,omitempty"`
}

// LDAPWritebackRecorded is the payload of ldap.writeback.recorded (A83).
type LDAPWritebackRecorded struct {
	Subject string `json:"subject"`
	Change  string `json:"change"`
	Active  bool   `json:"active"`
	// Roles are the member's roles at writeback time; GroupsAdded and
	// GroupsRemoved are the directory group DNs the member DN was added to or
	// removed from.
	Roles         []string `json:"roles,omitempty"`
	GroupsAdded   []string `json:"groups_added,omitempty"`
	GroupsRemoved []string `json:"groups_removed,omitempty"`
	// Status is written or refused; Detail is a closed phrase.
	Status        string `json:"status"`
	Detail        string `json:"detail,omitempty"`
	SourceEventID string `json:"source_event_id,omitempty"`
}

// TenantMemberOffboarded is the payload of a tenant.member.offboarded event.
type TenantMemberOffboarded struct {
	SCIM              *store.SCIMIdentity `json:"scim,omitempty"`
	Subject           string              `json:"subject"`
	Reason            string              `json:"reason,omitempty"`
	OffboardedBy      string              `json:"offboarded_by,omitempty"`
	RevokedTokenCount int                 `json:"revoked_token_count"`
}

// TenantMemberLoginSourceBound is the payload of a
// tenant.member.login_source_bound event. Previous is set only when the record
// moves from a login method that is no longer enabled.
type TenantMemberLoginSourceBound struct {
	Subject  string `json:"subject"`
	Source   string `json:"source"`
	Previous string `json:"previous,omitempty"`
}

// APITokenCreated is the payload of an api_token.created event. It carries the
// token hash and metadata only; the raw bearer token is reveal-once response
// material and is never stored in the event log.
type APITokenCreated struct {
	ID        string     `json:"id"`
	TokenHash string     `json:"token_hash"`
	Subject   string     `json:"subject"`
	Scopes    []string   `json:"scopes,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// MintedVia is the ID of the API token or machine session the caller
	// authenticated with (M0021). Revoking that credential revokes this token.
	MintedVia string `json:"minted_via,omitempty"`
	// Origin is where the token was minted: store.APITokenOriginAPI or
	// store.APITokenOriginHostCLI. The projection also derives host_cli from the
	// event's actor, so a payload cannot claim api for a host-minted token.
	Origin string `json:"origin,omitempty"`
	// TenantClaimed is set on a host-origin token: whether the tenant already had
	// an active member when it was minted. False is the bootstrap case (the
	// provider setting a tenant up); true is a recovery or an intrusion, and the
	// tenant's history says which.
	TenantClaimed bool `json:"tenant_claimed,omitempty"`
	// MadeOnHostBy and MadeOnHost are the operating-system user and the host name of the host
	// command that made the token.
	MadeOnHostBy string `json:"made_on_host_by,omitempty"`
	MadeOnHost   string `json:"made_on_host,omitempty"`
	// AuthorityID and ProfileName limit the token to one certificate authority and one
	// certificate rule. Both are empty for a token without a limit.
	AuthorityID string `json:"authority_id,omitempty"`
	ProfileName string `json:"profile_name,omitempty"`
	// OwnerID names the owner record that answers for an assistant key. A release without
	// assistant keys ignores it, and cannot use the key either: it looks a key up by a
	// hash that an assistant key does not have.
	OwnerID string `json:"owner_id,omitempty"`
}

// apiTokenOrigin resolves a token's origin from its event: the fixed host
// command actor always means host_cli, otherwise the payload's origin
// (host_cli is inherited from a host-origin minting credential).
func apiTokenOrigin(actor *events.Actor, payloadOrigin string) string {
	if actor != nil && strings.TrimSpace(actor.Subject) == eventspec.LocalTokenCreateActor {
		return store.APITokenOriginHostCLI
	}
	if payloadOrigin == store.APITokenOriginHostCLI {
		return store.APITokenOriginHostCLI
	}
	return store.APITokenOriginAPI
}

// apiTokenMintedForAnother reports whether an authenticated person minted a
// token for a different subject (F262). The flag comes from the event's
// authenticated actor, so a rebuild recovers it for all retained history. A
// deployment-local system actor (the fixed custody-bound `trstctl token create`
// name, C0448) and an absent actor are not delegation. A subject that only
// starts with "trstctl:" is an ordinary minter.
func apiTokenMintedForAnother(actor *events.Actor, subject string) bool {
	if actor == nil {
		return false
	}
	minter := strings.TrimSpace(actor.Subject)
	return minter != "" && minter != eventspec.LocalTokenCreateActor && minter != subject
}

func apiTokenMinter(actor *events.Actor) string {
	if actor == nil {
		return ""
	}
	return strings.TrimSpace(actor.Subject)
}

// APITokenRevoked is the payload of an api_token.revoked event.
type APITokenRevoked struct {
	ID        string `json:"id"`
	Reason    string `json:"reason,omitempty"`
	RevokedBy string `json:"revoked_by,omitempty"`
}

// HoneyTokenCreated carries only the hash of the reveal-once decoy value.
type HoneyTokenCreated struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Placement string `json:"placement"`
	TokenHash string `json:"token_hash"`
	// SecretName makes the decoy a secret decoy watching that stored secret (Q6).
	SecretName string `json:"secret_name,omitempty"`
	// DBProviderID, DBLeaseID and DBRole make it a decoy database login (Q6):
	// the minting provider, the dynamic-secret lease and the login role.
	DBProviderID string `json:"db_provider_id,omitempty"`
	DBLeaseID    string `json:"db_lease_id,omitempty"`
	DBRole       string `json:"db_role,omitempty"`
	// FileHost, FilePath and FileKeyFingerprint make it a decoy file a host
	// agent planted (Q6-O1): the agent's certificate name, the absolute path
	// and the SHA-256 fingerprint of the decoy key's public half.
	FileHost           string `json:"file_host,omitempty"`
	FilePath           string `json:"file_path,omitempty"`
	FileKeyFingerprint string `json:"file_key_fingerprint,omitempty"`
	// K8sCluster, K8sNamespace, K8sServiceAccount and K8sSecret make it a
	// Kubernetes service account token decoy (Q6-O2): the registered cluster,
	// and the namespace, service account and token Secret.
	K8sCluster        string `json:"k8s_cluster,omitempty"`
	K8sNamespace      string `json:"k8s_namespace,omitempty"`
	K8sServiceAccount string `json:"k8s_service_account,omitempty"`
	K8sSecret         string `json:"k8s_secret,omitempty"`
}

type HoneyTokenTriggered struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	Path   string `json:"path"`
	// Reader is the authenticated principal that read a secret decoy's value
	// (Q6), the program that opened a decoy file, named with its host
	// (Q6-O1), or the principal or client a Kubernetes decoy's audit event
	// names (Q6-O2); a bearer decoy's use has no authenticated reader.
	Reader string `json:"reader,omitempty"`
}

type HoneyTokenRevoked struct {
	ID string `json:"id"`
}

// HoneyTokenWatchGapOpened records that the watcher has not been able to read
// a decoy login since Since, and why (Q6-L10).
type HoneyTokenWatchGapOpened struct {
	ID     string    `json:"id"`
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
	// StatsResetAt (Q6-L7) is the statistics reset of the decoy database
	// this gap records: a use before it is not counted. Set, it is the reset
	// the watcher has now acknowledged.
	StatsResetAt *time.Time `json:"stats_reset_at,omitempty"`
}

// HoneyTokenWatchGapClosed records that the watcher reads the decoy again.
type HoneyTokenWatchGapClosed struct {
	ID string `json:"id"`
}

// maxHoneyTokenWatchGapReason bounds a gap's recorded reason.
const maxHoneyTokenWatchGapReason = 512

// AWSHoneyTokenCreated contains IAM identity metadata, never access-key secret
// material. The durable dynamic lease event separately owns IAM creation.
type AWSHoneyTokenCreated struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Placement           string   `json:"placement"`
	AccountConfigID     string   `json:"account_config_id"`
	AccountID           string   `json:"account_id"`
	AccessKeyID         string   `json:"access_key_id"`
	LeaseID             string   `json:"lease_id"`
	Regions             []string `json:"regions"`
	PollIntervalSeconds int      `json:"poll_interval_seconds"`
}

type AWSHoneyTokenRearmed struct {
	ID                 string `json:"id"`
	ExpectedGeneration int    `json:"expected_generation"`
}

// PAMSessionStarted is the payload of pam.session.started. It carries only
// session metadata and backend revoke handles; the one-time credential bytes/DSN
// returned to the caller are intentionally omitted.
const PAMCommandRulesEventSchemaVersion = 2

type PAMSessionStarted struct {
	CommandPolicy *accessrules.Policy `json:"command_policy,omitempty"`
	// WebSignIn is the web console sign-in the session's reviewers approved
	// (A273).
	WebSignIn *accessweb.SignIn `json:"web_sign_in,omitempty"`
	// AccountRotationProvider is the in-place account provider a web console
	// session's target names: the console's account rotates through it once
	// after the session ends (A273-O4).
	AccountRotationProvider string              `json:"account_rotation_provider,omitempty"`
	ID                      string              `json:"id"`
	TargetType              string              `json:"target_type"`
	TargetID                string              `json:"target_id"`
	Role                    string              `json:"role"`
	Status                  string              `json:"status"`
	Subject                 string              `json:"subject"`
	RequestedBy             string              `json:"requested_by"`
	Reason                  string              `json:"reason,omitempty"`
	AttestationID           string              `json:"attestation_id,omitempty"`
	Attestation             *attest.Attestation `json:"attestation,omitempty"`
	BackendRef              string              `json:"backend_ref,omitempty"`
	SSHKeyID                string              `json:"ssh_key_id,omitempty"`
	SSHSerial               uint64              `json:"ssh_serial,omitempty"`
	IdempotencyKey          string              `json:"idempotency_key,omitempty"`
	Audit                   json.RawMessage     `json:"audit,omitempty"`
	StartedAt               time.Time           `json:"started_at"`
	ExpiresAt               time.Time           `json:"expires_at"`
	// ApprovalRequestID names the approval the activation consumed (G1); events
	// recorded before it existed carry none.
	ApprovalRequestID string `json:"approval_request_id,omitempty"`
	// Delivery is "gateway" for a session delivered through a gateway (A254);
	// events recorded before it existed carry none and read as direct.
	// GatewayTicketDigest is the SHA-256 of the requester's one-time ticket —
	// never the ticket.
	Delivery            string `json:"delivery,omitempty"`
	GatewayAgentID      string `json:"gateway_agent_id,omitempty"`
	GatewayTicketDigest string `json:"gateway_ticket_digest,omitempty"`
	// SSHPrincipal is the login a gateway SSH session's certificate names; the
	// gateway's own key is certified when it claims the session.
	SSHPrincipal string `json:"ssh_principal,omitempty"`
}

// PAMSessionActivationRequested consumes one exact approval before any target
// or signer effect. Retrying this same event may finish an interrupted grant;
// a different idempotency key cannot reuse the consumed authority.
type PAMSessionActivationRequested struct {
	ID             string                     `json:"id"`
	RequestID      string                     `json:"request_id"`
	TargetType     string                     `json:"target_type,omitempty"`
	CommandDigest  string                     `json:"command_digest"`
	IdempotencyKey string                     `json:"idempotency_key"`
	TTLSeconds     int64                      `json:"ttl_seconds"`
	Approval       store.OperationApprovalUse `json:"approval"`
}

// PAMSessionActivationReleased records that an activation failed before its
// person received any credential, and gives its approval back. Cause is one
// of the closed target causes, never text of the target.
type PAMSessionActivationReleased struct {
	ID                string `json:"id"`
	RequestID         string `json:"request_id"`
	ActivationEventID string `json:"activation_event_id"`
	ApprovalRequestID string `json:"approval_request_id"`
	Cause             string `json:"cause,omitempty"`
}

// PAM session target cleanup states.
const (
	PAMTargetCleanupWaiting = "waiting"
	PAMTargetCleanupRemoved = "removed"
)

// PAMSessionTargetCleanup records what became of a login that a failed try may
// have left at the target: it still waits for the target to answer, or it is
// removed. It changes no read model; the record is the answer.
type PAMSessionTargetCleanup struct {
	ID      string `json:"id"`
	LeaseID string `json:"lease_id"`
	Status  string `json:"status"`
}

// PAMSSHSigningRecovered closes an approved signing attempt for which no
// session was recorded. The deterministic key ID revokes every possible cert
// signed under that attempt, including a signature lost in a process crash.
type PAMSSHSigningRecovered struct {
	ID     string `json:"id"`
	KeyID  string `json:"key_id"`
	Reason string `json:"reason"`
}

// PAMSSHSigningRecoveryRequested is the durable KRL command. The completion
// event is separate so readback never calls an unavailable KRL "recovered".
type PAMSSHSigningRecoveryRequested struct {
	ID     string `json:"id"`
	KeyID  string `json:"key_id"`
	Reason string `json:"reason"`
}

// PAMDatabaseTargetType reports whether a PAM target type is provider-backed
// (A256): PostgreSQL, or ClickHouse, MongoDB, MySQL, Redis or a Kubernetes
// cluster through a gateway.
func PAMDatabaseTargetType(targetType string) bool {
	switch targetType {
	case "postgres", "clickhouse", "mongodb", "mysql", "redis", "kubernetes", "snowflake", "aws", "gcp", "azure", "aws-console", "rdp", "netdevice", "webconsole":
		return true
	}
	return false
}

// PAM targets contain only references and public routing metadata. Their
// immutable registration event prevents an approved target digest changing.
type PAMTargetRegistered struct {
	AllowPersonalSessions bool     `json:"allow_personal_sessions,omitempty"`
	TargetType            string   `json:"target_type"`
	ID                    string   `json:"id"`
	ProviderID            string   `json:"provider_id,omitempty"`
	AllowedRoles          []string `json:"allowed_roles,omitempty"`
	Host                  string   `json:"host,omitempty"`
	Port                  int      `json:"port,omitempty"`
	Principals            []string `json:"principals,omitempty"`
	RegisteredBy          string   `json:"registered_by"`
	// GatewayAgentID and GatewayAddress bind the target to the gateway that
	// serves it (A254); targets registered before carry none.
	GatewayAgentID string `json:"gateway_agent_id,omitempty"`
	GatewayAddress string `json:"gateway_address,omitempty"`
	// HostKeyFingerprints pin the host keys a gateway accepts from an SSH
	// target (A254).
	HostKeyFingerprints []string `json:"host_key_fingerprints,omitempty"`
	// AccountSecret names the application secret holding the vaulted
	// account a database target's sessions sign in as (A261).
	AccountSecret string `json:"account_secret,omitempty"`
	// Folder names the folder the target was registered into (A261 part 3).
	Folder string `json:"folder,omitempty"`
	// Web is a web console target's route (A273): public facts.
	Web *accessweb.Route `json:"web,omitempty"`
}

// PAMTargetUpdated replaces a registered target's changeable settings; its ID
// and type never change. A session request binds a digest of the settings, so
// one reviewed before the change no longer opens.
type PAMTargetUpdated struct {
	AllowPersonalSessions bool             `json:"allow_personal_sessions,omitempty"`
	TargetType            string           `json:"target_type"`
	ID                    string           `json:"id"`
	ProviderID            string           `json:"provider_id,omitempty"`
	AllowedRoles          []string         `json:"allowed_roles,omitempty"`
	Host                  string           `json:"host,omitempty"`
	Port                  int              `json:"port,omitempty"`
	Principals            []string         `json:"principals,omitempty"`
	GatewayAgentID        string           `json:"gateway_agent_id,omitempty"`
	GatewayAddress        string           `json:"gateway_address,omitempty"`
	HostKeyFingerprints   []string         `json:"host_key_fingerprints,omitempty"`
	AccountSecret         string           `json:"account_secret,omitempty"`
	Folder                string           `json:"folder,omitempty"`
	Web                   *accessweb.Route `json:"web,omitempty"`
	Revision              int64            `json:"revision"`
	UpdatedBy             string           `json:"updated_by"`
}

// PAMRecordingChunkStored records one sealed chunk of a gateway session's
// recording (A255): where it is stored, the SHA-256 of its masked plaintext
// and of the sealed object, and the chain through it, in storage order.
type PAMRecordingChunkStored struct {
	ID             string    `json:"id"`
	GatewayAgentID string    `json:"gateway_agent_id"`
	Ord            int       `json:"ord"`
	Attempt        int       `json:"attempt"`
	Seq            int       `json:"seq"`
	ObjectRef      string    `json:"object_ref"`
	SHA256         string    `json:"sha256"`
	SealedSHA256   string    `json:"sealed_sha256"`
	Chain          string    `json:"chain"`
	Size           int       `json:"size"`
	Final          bool      `json:"final,omitempty"`
	StoredAt       time.Time `json:"stored_at"`
}

// PAMRecordingChunkRewrapped changes only the envelope header of an immutable
// signed object. The original object digest binds this event to the index.
type PAMRecordingChunkRewrapped struct {
	ID           string `json:"id"`
	Ord          int    `json:"ord"`
	ObjectSHA256 string `json:"object_sha256"`
	HeaderHex    string `json:"header_hex"`
	OperationID  string `json:"operation_id"`
}

// PAMRecordingSealed closes a recording with its signed manifest.
type PAMRecordingSealed struct {
	ID                string    `json:"id"`
	ManifestRef       string    `json:"manifest_ref"`
	ManifestSHA256    string    `json:"manifest_sha256"`
	ManifestSignature string    `json:"manifest_signature"`
	SealedAt          time.Time `json:"sealed_at"`
	// Nil identifies an event recorded before completeness was carried in the
	// envelope. New seals always set this, including an explicit false.
	FinalReceived *bool `json:"final_received,omitempty"`
}

// PAMSessionGatewayEnded is the gateway's own report that it ended a
// session (A255): at its deadline, or recalled by a revocation or
// termination. It acknowledges a termination.
type PAMSessionGatewayEnded struct {
	ID          string    `json:"id"`
	Ended       string    `json:"ended"`
	Connections int       `json:"connections"`
	Attempt     int       `json:"attempt"`
	EndedAt     time.Time `json:"ended_at"`
}

// PAMSessionAccountRotationQueued records the rotation a web console
// session's end queued for its console account (A273-O4).
type PAMSessionAccountRotationQueued struct {
	ID                string    `json:"id"`
	Provider          string    `json:"provider"`
	RotationCommandID string    `json:"rotation_command_id"`
	At                time.Time `json:"at"`
}

// PAMAccountHealthChecked records one sign-in check of the credential a
// brokered account's provider holds (A258): its outcome class and how many
// sign-ins it took, never the credential.
// PAMSignInsCollected is one bypass detection run's sign-ins (A274):
// metadata only — the account, when, from where and how, and what explained
// each, if anything.
type PAMSignInsCollected struct {
	SourceID    string            `json:"source_id"`
	RunID       string            `json:"run_id"`
	ProviderID  string            `json:"provider_id"`
	Collector   string            `json:"collector"`
	CollectedAt time.Time         `json:"collected_at"`
	SignIns     []PAMSignInRecord `json:"sign_ins"`
	// Truncated counts the sign-ins past the event's bound, not recorded.
	Truncated int `json:"truncated,omitempty"`
}

// PAMSignInRecord is one sign-in a run read.
type PAMSignInRecord struct {
	Fingerprint  string     `json:"fingerprint"`
	Account      string     `json:"account"`
	At           time.Time  `json:"at"`
	Earliest     *time.Time `json:"earliest,omitempty"`
	Source       string     `json:"source,omitempty"`
	Method       string     `json:"method,omitempty"`
	KeyID        string     `json:"key_id,omitempty"`
	Ref          string     `json:"ref,omitempty"`
	ExplainedBy  string     `json:"explained_by,omitempty"`
	ExplainedRef string     `json:"explained_ref,omitempty"`
}

// PAMSignInsPurged removes a tenant's sign-ins recorded before a time: the
// deployment's retention (A274).
type PAMSignInsPurged struct {
	Before time.Time `json:"before"`
	At     time.Time `json:"at"`
}

type PAMAccountHealthChecked struct {
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	ProviderID string    `json:"provider_id"`
	Status     string    `json:"status"`
	Attempts   int       `json:"attempts"`
	CheckedAt  time.Time `json:"checked_at"`
	// RefinedStatus is a status that the last release does not know; Status then
	// holds the nearest one that it does.
	RefinedStatus string `json:"refined_status,omitempty"`
}

// PAMTemplateSaved records an access template at a revision (A258).
// PAMCommandBlocked is immutable occurrence metadata, with no traffic values.
type PAMCommandBlocked = accessrules.Decision

// PAMCommandAlerted is an alerted decision (A275) with what its alert names:
// the session's target, who held the session, and the highest severity of
// the alert rules it matched.
type PAMCommandAlerted struct {
	accessrules.Decision
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	Subject    string `json:"subject"`
	Severity   string `json:"severity"`
}
type PAMCommandReviewRequested = accessrules.Decision
type PAMCommandReviewDecided struct {
	accessrules.Decision
	Approval *store.OperationApprovalUse `json:"approval,omitempty"`
}

type PAMTemplateSaved struct {
	CommandRules      []accessrules.Rule `json:"command_rules,omitempty"`
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Reason            string             `json:"reason"`
	RequiredApprovals int                `json:"required_approvals"`
	MaxTTLSeconds     int                `json:"max_ttl_seconds"`
	// RequireRecording (A261 part 3) refuses an unrecorded session and every
	// check-out through the template.
	RequireRecording bool `json:"require_recording,omitempty"`
	// DesktopClipboard (A269) is the remote desktop clipboard policy.
	DesktopClipboard string `json:"desktop_clipboard,omitempty"`
	// WebSignIn (A273) is how the gateway signs in to a web console.
	WebSignIn *accessweb.SignIn `json:"web_sign_in,omitempty"`
	// ReauthenticateWithinSeconds (A277) is the high-risk template's
	// fresh-sign-in window; zero requires none.
	ReauthenticateWithinSeconds int       `json:"reauthenticate_within_seconds,omitempty"`
	Revision                    int64     `json:"revision"`
	Actor                       string    `json:"actor"`
	At                          time.Time `json:"at"`
}

// PAMFolderSaved records an account folder at a revision: the access
// template every account in it takes (A261 part 3).
type PAMFolderSaved struct {
	Name        string    `json:"name"`
	TemplateID  string    `json:"template_id"`
	Description string    `json:"description"`
	Revision    int64     `json:"revision"`
	Actor       string    `json:"actor"`
	At          time.Time `json:"at"`
}

// PAMFolderDeleted records an empty account folder's deletion (A261 part 3).
type PAMFolderDeleted struct {
	Name     string    `json:"name"`
	Revision int64     `json:"revision"`
	Actor    string    `json:"actor"`
	At       time.Time `json:"at"`
}

// PAMGatewayPoolMember is one gateway of a pool (A278).
type PAMGatewayPoolMember struct {
	AgentID  string `json:"agent_id"`
	Address  string `json:"address"`
	Draining bool   `json:"draining,omitempty"`
}

// PAMGatewayPoolSaved records a gateway pool at a revision (A278): the
// gateways that share sessions, each draining or not.
type PAMGatewayPoolSaved struct {
	Name     string                 `json:"name"`
	Members  []PAMGatewayPoolMember `json:"members"`
	Revision int64                  `json:"revision"`
	Actor    string                 `json:"actor"`
	At       time.Time              `json:"at"`
}

// PAMGatewayPoolDeleted records a gateway pool's deletion (A278).
type PAMGatewayPoolDeleted struct {
	Name     string    `json:"name"`
	Revision int64     `json:"revision"`
	Actor    string    `json:"actor"`
	At       time.Time `json:"at"`
}

// PAMTargetFolderSet records a registered target moved into a folder, or out
// of one when Folder is empty (A261 part 3).
type PAMTargetFolderSet struct {
	TargetType string    `json:"target_type"`
	ID         string    `json:"id"`
	Folder     string    `json:"folder"`
	Previous   string    `json:"previous"`
	Actor      string    `json:"actor"`
	At         time.Time `json:"at"`
}

// PAMTemplateDeleted records an access template's deletion (A258).
type PAMTemplateDeleted struct {
	ID    string    `json:"id"`
	Actor string    `json:"actor"`
	At    time.Time `json:"at"`
}

// PAMEmergencyRespondersSet records a tenant's whole list of named
// emergency responders (A258).
type PAMEmergencyRespondersSet struct {
	Subjects []string  `json:"subjects"`
	Actor    string    `json:"actor"`
	At       time.Time `json:"at"`
	// SoleOperator is true when the author named themself as the tenant's
	// only operator (single-operator mode, checked live when saved).
	SoleOperator bool `json:"sole_operator,omitempty"`
}

// PAMEmergencyResponderRemoved records that one named responder left the
// tenant's list; no other entry changes.
type PAMEmergencyResponderRemoved struct {
	Subject string    `json:"subject"`
	Actor   string    `json:"actor"`
	Reason  string    `json:"reason,omitempty"`
	At      time.Time `json:"at"`
}

// PAMEmergencyOpened records a session a named responder opened without
// waiting for approval; its post-incident review is pending (A258).
type PAMEmergencyOpened struct {
	SessionID  string    `json:"session_id"`
	Responder  string    `json:"responder"`
	Reason     string    `json:"reason"`
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	Role       string    `json:"role"`
	OpenedAt   time.Time `json:"opened_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	// NotifiedApprovers (A258-L2) are the members the grant's notice was also
	// addressed to by name; absent before A258-L2 and when no channel
	// addresses named recipients.
	NotifiedApprovers []string `json:"notified_approvers,omitempty"`
}

// PAMEmergencyFailed records that an emergency opening did not complete: the
// session, if one started, was ended, and no access was given.
type PAMEmergencyFailed struct {
	SessionID string    `json:"session_id"`
	Failure   string    `json:"failure"`
	At        time.Time `json:"at"`
}

// MaxPAMEmergencyNamedApprovers bounds the approvers one emergency grant's
// notice is addressed to by name (A258-L2, AN-7).
const MaxPAMEmergencyNamedApprovers = 50

// PAMEmergencyReviewed records an emergency grant's post-incident review by
// someone other than its responder (A258).
type PAMEmergencyReviewed struct {
	SessionID string    `json:"session_id"`
	Reviewer  string    `json:"reviewer"`
	Outcome   string    `json:"outcome"`
	Notes     string    `json:"notes"`
	At        time.Time `json:"at"`
	// SoleOperator is true when the grant's responder reviewed their own
	// emergency access as the tenant's only operator (single-operator mode).
	SoleOperator bool `json:"sole_operator,omitempty"`
}

// PAMDiscoverySourceSaved records a privileged account discovery source
// (A260): a dynamic-secret provider whose target is scanned on demand, or
// every interval when it is not zero.
type PAMDiscoverySourceSaved struct {
	ProviderID      string    `json:"provider_id"`
	ProviderType    string    `json:"provider_type"`
	IntervalSeconds int       `json:"interval_seconds"`
	Actor           string    `json:"actor"`
	At              time.Time `json:"at"`
}

// PAMDiscoverySourceDeleted records a discovery source's deletion (A260); its
// runs and staged accounts stay.
type PAMDiscoverySourceDeleted struct {
	ProviderID string    `json:"provider_id"`
	Actor      string    `json:"actor"`
	At         time.Time `json:"at"`
}

// PAMDiscoveryRunCompleted records one scan of a discovery source (A260): the
// privileged accounts it found, or the class of why it could not scan
// (failure). A completed run's accounts replace the source's staged view; a
// failed one changes none.
type PAMDiscoveryRunCompleted struct {
	RunID       string                 `json:"run_id"`
	ProviderID  string                 `json:"provider_id"`
	Status      string                 `json:"status"`
	Failure     string                 `json:"failure,omitempty"`
	RequestedBy string                 `json:"requested_by"`
	StartedAt   time.Time              `json:"started_at"`
	FinishedAt  time.Time              `json:"finished_at"`
	Accounts    []pamdiscovery.Account `json:"accounts"`
}

// PAMDiscoveryImported records an import of staged accounts into a folder
// (A260 part 2), applied after independent review: the operation approval it
// consumes. It grants nothing.
type PAMDiscoveryImported struct {
	RequestID  string                        `json:"request_id"`
	Folder     string                        `json:"folder"`
	TemplateID string                        `json:"template_id,omitempty"`
	Reason     string                        `json:"reason"`
	Accounts   []PAMDiscoveryImportedAccount `json:"accounts"`
	Approval   store.OperationApprovalUse    `json:"approval"`
	Actor      string                        `json:"actor"`
	At         time.Time                     `json:"at"`
}

// PAMDiscoveryImportedAccount is one account an import names, as reviewed.
type PAMDiscoveryImportedAccount struct {
	ID         string   `json:"id"`
	ProviderID string   `json:"provider_id"`
	Key        string   `json:"key"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Privileges []string `json:"privileges"`
}

// PAMDiscoveryDismissed records a staged account set aside, with why (A260
// part 2); a scan that finds it changed stages it again.
type PAMDiscoveryDismissed struct {
	AccountID  string    `json:"account_id"`
	ProviderID string    `json:"provider_id"`
	Key        string    `json:"key"`
	Reason     string    `json:"reason"`
	Actor      string    `json:"actor"`
	At         time.Time `json:"at"`
}

// PAMCheckoutRevealed records a vaulted account's credential revealed once to
// its requester after independent review (A261 part 2); it consumes the
// approval and never carries the credential.
type PAMCheckoutRevealed struct {
	RequestID     string                     `json:"request_id"`
	TargetType    string                     `json:"target_type"`
	TargetID      string                     `json:"target_id"`
	ProviderID    string                     `json:"provider_id"`
	AccountSecret string                     `json:"account_secret"`
	SecretVersion int                        `json:"secret_version"`
	Reason        string                     `json:"reason"`
	ExpiresAt     time.Time                  `json:"expires_at"`
	Approval      store.OperationApprovalUse `json:"approval"`
	Actor         string                     `json:"actor"`
	At            time.Time                  `json:"at"`
}

// PAMCheckoutEmergencyReleased records a break-glass account's credential
// released once to a named responder under its emergency grant (A272): the
// grant's ID is the check-out's request ID, and the secret version shown is
// recorded, never the credential.
type PAMCheckoutEmergencyReleased struct {
	RequestID     string    `json:"request_id"`
	TargetType    string    `json:"target_type"`
	TargetID      string    `json:"target_id"`
	ProviderID    string    `json:"provider_id"`
	AccountSecret string    `json:"account_secret"`
	SecretVersion int       `json:"secret_version"`
	Reason        string    `json:"reason"`
	ExpiresAt     time.Time `json:"expires_at"`
	Responder     string    `json:"responder"`
	At            time.Time `json:"at"`
}

// PAMCheckoutEnded records a check-out checked in or past its deadline, with
// the rotation queued to retire the revealed credential (A261 part 2).
type PAMCheckoutEnded struct {
	RequestID         string    `json:"request_id"`
	Status            string    `json:"status"`
	RotationCommandID string    `json:"rotation_command_id"`
	Actor             string    `json:"actor"`
	At                time.Time `json:"at"`
}

// PAMRecordingLegalHold places or releases a legal hold on a recording.
type PAMRecordingLegalHold struct {
	ID     string    `json:"id"`
	Hold   bool      `json:"hold"`
	Reason string    `json:"reason,omitempty"`
	Actor  string    `json:"actor"`
	At     time.Time `json:"at"`
}

// PAMRecordingHoldAdded adds one hold on a recording: of a case (CaseID), of a
// person (Subject), or, with neither, the one from before holds were rows.
type PAMRecordingHoldAdded struct {
	ID      string    `json:"id"`
	CaseID  string    `json:"case_id"`
	Subject string    `json:"subject"`
	Reason  string    `json:"reason"`
	Actor   string    `json:"actor"`
	At      time.Time `json:"at"`
}

// PAMRecordingHoldRemoved ends one hold on a recording.
type PAMRecordingHoldRemoved struct {
	ID      string    `json:"id"`
	CaseID  string    `json:"case_id"`
	Subject string    `json:"subject"`
	Actor   string    `json:"actor"`
	At      time.Time `json:"at"`
}

// PAMRecordingDeleted records retention removing a recording's objects.
type PAMRecordingDeleted struct {
	ID        string    `json:"id"`
	Objects   int       `json:"objects"`
	DeletedAt time.Time `json:"deleted_at"`
}

// PAMRecordingRead records one read of a recording's content: playback,
// export or live watching (A255). Reading a recording is itself audited.
type PAMRecordingRead struct {
	ID    string    `json:"id"`
	Actor string    `json:"actor"`
	Mode  string    `json:"mode"`
	At    time.Time `json:"at"`
}

// PAMAccountFlagged opens a brokered account's flag (A276): why — its owner
// is gone (orphaned) or it sat unused past the window — its owner then, and
// when it was last used.
type PAMAccountFlagged struct {
	TargetType string     `json:"target_type"`
	TargetID   string     `json:"target_id"`
	Reasons    []string   `json:"reasons"`
	Detail     string     `json:"detail,omitempty"`
	OwnerID    string     `json:"owner_id,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	At         time.Time  `json:"at"`
}

// PAMAccountFlagCleared closes a flag whose reasons no longer hold.
type PAMAccountFlagCleared struct {
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	At         time.Time `json:"at"`
}

// PAMAccountFlagActioned is the approved action applied to a flag: a new
// owner, or the account's credential rotation queued and the target
// disabled; it consumes the action's approval.
type PAMAccountFlagActioned struct {
	TargetType string                     `json:"target_type"`
	TargetID   string                     `json:"target_id"`
	Action     string                     `json:"action"`
	OwnerID    string                     `json:"owner_id,omitempty"`
	RotationID string                     `json:"rotation_id,omitempty"`
	Reason     string                     `json:"reason"`
	Approval   store.OperationApprovalUse `json:"approval"`
	Actor      string                     `json:"actor"`
	At         time.Time                  `json:"at"`
}

// PAMRecordingSearched is one search across a tenant's recordings (A275):
// the searcher, the query as masked, its filters, how many recordings it
// read, how many lines matched and in which sessions.
type PAMRecordingSearched struct {
	ID               string    `json:"id"`
	Actor            string    `json:"actor"`
	Query            string    `json:"query"`
	Since            time.Time `json:"since"`
	Until            time.Time `json:"until"`
	TargetType       string    `json:"target_type,omitempty"`
	TargetID         string    `json:"target_id,omitempty"`
	SessionsSearched int       `json:"sessions_searched"`
	Matches          int       `json:"matches"`
	MatchedSessions  []string  `json:"matched_sessions,omitempty"`
	Truncated        bool      `json:"truncated,omitempty"`
	At               time.Time `json:"at"`
}

type PAMTargetDisabled struct {
	TargetType string `json:"target_type"`
	ID         string `json:"id"`
	DisabledBy string `json:"disabled_by"`
	Reason     string `json:"reason"`
}

// PAMSessionExpired is the payload of pam.session.expired.
type PAMSessionExpired struct {
	ID      string    `json:"id"`
	EndedAt time.Time `json:"ended_at"`
	Reason  string    `json:"reason,omitempty"`
}

type PAMSessionRevocationRequested struct {
	ID             string    `json:"id"`
	RequestedBy    string    `json:"requested_by"`
	Reason         string    `json:"reason"`
	RequestedAt    time.Time `json:"requested_at"`
	IdempotencyKey string    `json:"idempotency_key,omitempty"`
	SSHSerial      uint64    `json:"ssh_serial,omitempty"`
	SSHKeyID       string    `json:"ssh_key_id,omitempty"`
}

type PAMSessionRevocationFailed struct {
	ID             string    `json:"id"`
	IdempotencyKey string    `json:"idempotency_key,omitempty"`
	Failure        string    `json:"failure"`
	FailedAt       time.Time `json:"failed_at"`
}

type PAMSessionRevoked struct {
	ID      string    `json:"id"`
	EndedAt time.Time `json:"ended_at"`
}

// MachineSessionStarted is the payload of secrets.session.started (C-S3,
// DA-02). It carries session metadata plus only the one-way hash of the issued
// API bearer. The raw credential never enters the event log (AN-8).
type MachineSessionStarted struct {
	ID        string    `json:"id"`
	Principal string    `json:"principal"`
	Method    string    `json:"method"`
	Scopes    []string  `json:"scopes,omitempty"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	TokenHash string    `json:"token_hash,omitempty"`
}

// MachineSessionRevoked is the payload of secrets.session.revoked.
type MachineSessionRevoked struct {
	ID        string    `json:"id"`
	RevokedBy string    `json:"revoked_by,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	RevokedAt time.Time `json:"revoked_at"`
}

// MachineAuthMethodOverride is the payload of secrets.auth_method.disabled and
// secrets.auth_method.enabled: the tenant-level overlay on the config-declared
// machine-auth method set. The event type carries the direction.
type MachineAuthMethodOverride struct {
	Name      string `json:"name"`
	UpdatedBy string `json:"updated_by,omitempty"`
}

// Apply applies a single event to the read model in its own tenant-scoped
// transaction. It is exported so the command side can project an event live,
// right after appending it, using the same logic a rebuild uses.
func (p *Projector) Apply(ctx context.Context, e events.Event) error {
	if isTenantLifecycleEventType(e.Type) && len(p.eventProjections) != 0 {
		return fmt.Errorf(
			"projections: %s requires transactional tenant lifecycle dispatch",
			e.Type,
		)
	}
	mode := store.KeyStateShared
	if isKeyStateMutationEventType(e.Type) {
		mode = store.KeyStateExclusive
	}
	activityTenant := e.TenantID
	if _, err := uuid.Parse(activityTenant); err != nil {
		activityTenant = store.RestoreControlTenantID
	}
	return p.store.WithRestoreProjectionAdmission(ctx, activityTenant, e.ID, func(restored context.Context) error {
		return p.store.WithGlobalKeyStateAdmission(restored, mode, func(admitted context.Context) error {
			if activityTenant == e.TenantID {
				needsHistory, err := p.store.ProjectionReplayNeedsHistory(admitted, activityTenant, e.ID)
				if err != nil {
					return err
				}
				if !needsHistory {
					return p.applyAndSettleReplay(admitted, e, activityTenant, nil)
				}
			}
			return p.withCurrentCanonicalEvent(admitted, e, func(current context.Context) error {
				pending, err := p.store.PendingCommandProjectionOperations(current, activityTenant, e.ID)
				if err != nil {
					return err
				}
				return p.applyAndSettleReplay(current, e, activityTenant, pending)
			})
		})
	})
}

// applyAndSettleReplay runs under restore and key-state admission. Only the
// command attempts observed before projection may be settled on success.
func (p *Projector) applyAndSettleReplay(ctx context.Context, e events.Event, activityTenant string, pending []string) error {
	if len(pending) > 0 {
		if err := p.requireCurrentCanonicalEvent(ctx, e); err != nil {
			return err
		}
	}
	if err := p.applyCore(ctx, e); err != nil {
		return err
	}
	if err := p.applyEventProjections(ctx, e); err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	return p.canonicalEventSource.WithHistoryRead(ctx, func(readCtx context.Context) error {
		if err := p.requireCurrentCanonicalEvent(readCtx, e); err != nil {
			return err
		}
		return p.store.SettleReplayedCommandProjection(readCtx, activityTenant, e.ID, pending)
	})
}

func isKeyStateMutationEventType(eventType string) bool {
	return events.RequiresExclusiveKeyStateAdmission(eventType)
}

type governanceDecisionHistoryReplayKey struct{}

func governanceDecisionHistoryReplay(ctx context.Context) context.Context {
	return context.WithValue(ctx, governanceDecisionHistoryReplayKey{}, true)
}

func isGovernanceDecisionHistoryReplay(ctx context.Context) bool {
	return ctx.Value(governanceDecisionHistoryReplayKey{}) == true
}

func (p *Projector) applyCore(ctx context.Context, e events.Event) error {
	// Legacy Provider events without a tenant UUID have no tenant read model.
	// audit.archived is the exception: it seals the served audit boundary and
	// must rebuild under its dedicated UUID RLS partition.
	if events.IsLegacyProviderCoreProjectionNoop(e) {
		return ValidateSchemaVersion(e)
	}
	if e.Type == EventProjectionTenantQuarantineResolved {
		// Replay reads resolutions before it projects; they own no tenant rows.
		return nil
	}
	if e.Type == EventTenantRegistered {
		if err := ValidateSchemaVersion(e); err != nil {
			return err
		}
		var payload tenantRegistered
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		managed, providerTenantID := managedTenantMetadata(e.Data)
		if err := p.store.UpsertTenant(ctx, store.Tenant{
			TenantID: e.TenantID, Name: payload.Name, EventSeq: e.Sequence, CreatedAt: e.Time,
			Managed: managed, ProviderTenantID: providerTenantID,
		}); err != nil || !managed {
			return err
		}
		return p.store.WithTenant(ctx, e.TenantID, func(tx pgx.Tx) error {
			return p.applyRegisteredControlPlaneKeygenTx(ctx, tx, e)
		})
	}
	if e.Type == EventTenantOffboarded {
		if err := ValidateSchemaVersion(e); err != nil {
			return err
		}
		// Validate the payload shape (the event contract) before acting; the projector
		// does not need its fields to reproduce state, but a malformed payload signals a
		// producer bug we want to surface rather than silently ignore.
		var payload tenantOffboarded
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		// Tenant offboarding (TENANT-002, AN-2): the event is the source of truth, so
		// the projector erases the tenant's rows by re-running the same RLS-scoped,
		// fail-closed deletion the command side ran. This makes a Rebuild honest — a
		// rebuilt read model does not resurrect a tenant whose deletion is recorded in
		// the log. OffboardTenant is idempotent on an already-erased tenant (every
		// per-table count is 0 and the verify pass still passes), so replaying the
		// event after the rows are gone is a safe no-op.
		if err := p.store.WithTenant(ctx, e.TenantID, func(tx pgx.Tx) error {
			owned, err := p.store.BindKeyStateOwnerTx(ctx, tx, e.TenantID, store.KeyStateExclusive)
			if err != nil {
				return err
			}
			_, err = p.offboardTenantTx(owned, tx, e)
			return err
		}); err != nil {
			return fmt.Errorf("projections: apply %s: %w", e.Type, err)
		}
		return nil
	}
	if e.Type == EventSecretSyncDelivered || e.Type == EventSecretSyncFailed ||
		e.Type == EventSecretSyncReceiverSettled || e.Type == EventSecretRotationScheduleRan {
		return p.store.WithTenantProjection(ctx, e.TenantID, func(tx pgx.Tx) error {
			owned, err := p.store.BindKeyStateOwnerTx(ctx, tx, e.TenantID, store.KeyStateShared)
			if err != nil {
				return err
			}
			return p.ApplyTx(owned, tx, e)
		})
	}
	// Archive checkpoints retain legacy administrative scope strings in their
	// signed event while the SQL receiver uses a stable UUID RLS partition.
	storageTenant := e.TenantID
	if e.Type == audit.EventTypeArchived {
		var err error
		storageTenant, err = store.AuditCheckpointRLSID(e.TenantID)
		if err != nil {
			return err
		}
	}
	// Domain entity events apply under the tenant's RLS context.
	return p.store.WithTenant(ctx, storageTenant, func(tx pgx.Tx) error {
		mode := store.KeyStateShared
		if isKeyStateMutationEventType(e.Type) {
			mode = store.KeyStateExclusive
		}
		owned, err := p.store.BindKeyStateOwnerTx(ctx, tx, storageTenant, mode)
		if err != nil {
			return err
		}
		return p.ApplyTx(owned, tx, e)
	})
}

func (p *Projector) applyEventProjections(ctx context.Context, e events.Event) error {
	for _, proj := range p.eventProjections {
		if proj == nil {
			continue
		}
		p.extensionRebuildMu.RLock()
		var err error
		if watermarked, ok := proj.(WatermarkedEventProjection); !ok || e.Sequence == 0 || e.Sequence > watermarked.ReplayWatermark() {
			if e.Sequence == 0 || e.Sequence > p.extensionsFoldedThrough.Load() {
				err = proj.Apply(ctx, e)
			}
		}
		p.extensionRebuildMu.RUnlock()
		if err != nil {
			return fmt.Errorf("projections: apply extension %s seq %d: %w", proj.Name(), e.Sequence, err)
		}
	}
	return nil
}

// ApplyEventProjections applies only the configured non-core projections. Tenant
// lifecycle command paths must use ApplyTenantLifecycleTx instead: dispatching a
// registration or offboard here would let a late extension resurrect or erase a
// newer lifecycle after the exclusive fence was released.
func (p *Projector) ApplyEventProjections(ctx context.Context, e events.Event) error {
	if isTenantLifecycleEventType(e.Type) {
		return fmt.Errorf("projections: %s extensions require ApplyTenantLifecycleTx", e.Type)
	}
	activityTenant := e.TenantID
	if _, err := uuid.Parse(activityTenant); err != nil {
		activityTenant = store.RestoreControlTenantID
	}
	mode := store.KeyStateShared
	if isKeyStateMutationEventType(e.Type) {
		mode = store.KeyStateExclusive
	}
	return p.store.WithRestoreProjectionAdmission(ctx, activityTenant, e.ID,
		func(restored context.Context) error {
			return p.store.WithGlobalKeyStateAdmission(restored, mode,
				func(admitted context.Context) error {
					return p.withCurrentCanonicalEvent(admitted, e,
						func(current context.Context) error { return p.applyEventProjections(current, e) })
				})
		})
}

func isTenantLifecycleEventType(eventType string) bool {
	return eventType == EventTenantRegistered || eventType == EventTenantOffboarded
}

// ApplyTenantLifecycleTx applies the core tenant existence change and every
// explicitly lifecycle-aware extension on the caller's one transaction. It is
// the only live projection entry point for tenant.registered/offboarded.
func (p *Projector) ApplyTenantLifecycleTx(
	ctx context.Context,
	tx pgx.Tx,
	event events.Event,
) error {
	if p == nil || tx == nil || !isTenantLifecycleEventType(event.Type) {
		return errors.New("projections: transactional tenant lifecycle projection is incomplete")
	}
	if err := p.ApplyTx(ctx, tx, event); err != nil {
		return err
	}
	return p.applyTenantLifecycleEventProjectionsTx(ctx, tx, event)
}

func (p *Projector) applyTenantLifecycleEventProjectionsTx(
	ctx context.Context,
	tx pgx.Tx,
	event events.Event,
) error {
	for _, proj := range p.eventProjections {
		lifecycle, ok := proj.(TransactionalTenantLifecycleProjection)
		if !ok || lifecycle == nil {
			continue
		}
		if err := lifecycle.ApplyTx(ctx, tx, event); err != nil {
			return &erasureStepError{step: proj.Name(), err: fmt.Errorf(
				"projections: transactionally apply tenant lifecycle extension %s seq %d: %w",
				proj.Name(), event.Sequence, err,
			)}
		}
	}
	return nil
}

func (p *Projector) replayRetainedTenantLifecycleEventProjections(
	ctx context.Context,
	event events.Event,
) error {
	if p == nil || p.store == nil || !isTenantLifecycleEventType(event.Type) {
		return errors.New("projections: retained tenant lifecycle extension replay is incomplete")
	}
	return p.store.WithTenantRegistrationFence(ctx, event.TenantID, func(tx pgx.Tx) error {
		for _, proj := range p.eventProjections {
			lifecycle, ok := proj.(TransactionalTenantLifecycleProjection)
			if !ok || lifecycle == nil {
				continue
			}
			if err := lifecycle.ReplayTenantLifecycleTx(ctx, tx, event); err != nil {
				return &erasureStepError{step: proj.Name(), err: fmt.Errorf(
					"projections: replay tenant lifecycle extension %s seq %d: %w",
					proj.Name(), event.Sequence, err,
				)}
			}
		}
		return nil
	})
}

// ApplyImported projects one event taken from another cluster's log. An
// organization's creation and removal commit with every extension in one
// transaction, as they do when recorded here. A repeated registration of an
// organization that is already here, as older histories hold, only updates it.
func (p *Projector) ApplyImported(ctx context.Context, event events.Event) error {
	if !isTenantLifecycleEventType(event.Type) || len(p.eventProjections) == 0 {
		return p.Apply(ctx, event)
	}
	err := p.ApplyRetainedTenantLifecycle(ctx, event)
	if !errors.Is(err, store.ErrTenantRegistrationConflict) {
		return err
	}
	return p.store.WithGlobalKeyStateAdmission(ctx, store.KeyStateShared, func(admitted context.Context) error {
		return p.applyCore(admitted, event)
	})
}

// ApplyRetainedTenantLifecycle is the replay/tail entry point for a lifecycle
// event already fixed by a history read. It opens one short tenant transaction;
// core and explicitly opted-in extensions commit or roll back together while the
// missing-row-capable lifecycle fence is held.
func (p *Projector) ApplyRetainedTenantLifecycle(ctx context.Context, event events.Event) error {
	if p == nil || p.store == nil || !isTenantLifecycleEventType(event.Type) {
		return errors.New("projections: retained tenant lifecycle projection is incomplete")
	}
	mode := store.KeyStateShared
	if event.Type == EventTenantOffboarded {
		mode = store.KeyStateExclusive
	}
	return p.store.WithGlobalKeyStateAdmission(ctx, mode, func(admitted context.Context) error {
		apply := func(tx pgx.Tx) error {
			owned, err := p.store.BindKeyStateOwnerTx(admitted, tx, event.TenantID, mode)
			if err != nil {
				return err
			}
			return p.ApplyTenantLifecycleTx(owned, tx, event)
		}
		if event.Type == EventTenantRegistered {
			return p.store.WithTenantRegistrationFence(admitted, event.TenantID, apply)
		}
		return p.store.WithTenant(admitted, event.TenantID, apply)
	})
}

func (p *Projector) resetEventProjections(ctx context.Context) error {
	p.extensionsFoldedThrough.Store(0)
	for _, proj := range p.eventProjections {
		if proj == nil {
			continue
		}
		if err := proj.Reset(ctx); err != nil {
			return fmt.Errorf("projections: reset extension %s: %w", proj.Name(), err)
		}
	}
	return nil
}

func (p *Projector) resetEventProjectionsTx(ctx context.Context, tx pgx.Tx) error {
	p.extensionsFoldedThrough.Store(0)
	for _, proj := range p.eventProjections {
		if proj == nil {
			continue
		}
		if transactional, ok := proj.(TransactionalEventProjection); ok {
			if err := transactional.ResetTx(ctx, tx); err != nil {
				return fmt.Errorf("projections: transactionally reset extension %s: %w", proj.Name(), err)
			}
			continue
		}
		if err := proj.Reset(ctx); err != nil {
			return fmt.Errorf("projections: reset extension %s: %w", proj.Name(), err)
		}
	}
	return nil
}

func (p *Projector) applyEventProjectionsTx(ctx context.Context, tx pgx.Tx, event events.Event) error {
	if isTenantLifecycleEventType(event.Type) {
		return p.applyTenantLifecycleEventProjectionsTx(ctx, tx, event)
	}
	for _, proj := range p.eventProjections {
		if proj == nil {
			continue
		}
		if transactional, ok := proj.(TransactionalEventProjection); ok {
			if err := transactional.ApplyTx(ctx, tx, event); err != nil {
				return fmt.Errorf("projections: transactionally apply extension %s seq %d: %w", proj.Name(), event.Sequence, err)
			}
			continue
		}
		p.extensionRebuildMu.RLock()
		var err error
		if event.Sequence == 0 || event.Sequence > p.extensionsFoldedThrough.Load() {
			err = proj.Apply(ctx, event)
		}
		p.extensionRebuildMu.RUnlock()
		if err != nil {
			return fmt.Errorf("projections: apply extension %s seq %d: %w", proj.Name(), event.Sequence, err)
		}
	}
	return nil
}

// knownSchemaVersions records, per event type the projector decodes, the set of
// payload-shape versions it knows how to apply (SCHEMA-001). A *known* type that
// arrives with a version not in its set is rejected rather than decoded with the
// wrong shape — the failure mode the version field exists to prevent on a replay
// or rebuild. Adding a new payload shape for an existing type means adding its
// version here together with a decoder branch that handles it.
//
// An event type absent from this map is not version-gated: it is an unknown type
// (ignored, keeping projections forward-compatible to new types). Only types with
// an explicit decoder are gated, because only they would mis-project silently.
var knownSchemaVersions = map[string]map[int]bool{
	eventprivacy.EventAuthorizationDecision:       {1: true, 2: true},
	EventSSHTrustFleetStarted:                     {1: true},
	EventSSHTrustFleetObserved:                    {1: true},
	EventSSHKRLAdoptionAuthorized:                 {1: true},
	EventAgentManagedFilesObserved:                {1: true},
	EventAgentManagedFileReleased:                 {1: true},
	EventOutboxUncertainDeliveryReleased:          {1: true},
	EventOutboxUncertainDeliverySettled:           {1: true},
	EventMCPToolAuthorized:                        {1: true},
	EventPKIEngineRequestAuthorized:               {1: true},
	EventPersonalKeysSet:                          {1: true},
	EventGovernanceChangeAuthorized:               {1: true},
	"cmdb.certificate_export.requested":           {1: true},
	"cmdb.certificate_export.verified":            {1: true},
	audit.EventTypeArchived:                       {audit.ArchivedEventSchemaVersion: true, audit.ArchivedEventRefSchemaVersion: true},
	audit.EventTypeArchiveDownloaded:              {audit.ArchiveDownloadedSchemaVersion: true},
	auditanchor.EventTypeAnchored:                 {auditanchor.AnchoredEventSchemaVersion: true},
	EventTSACertificateRegistered:                 {1: true},
	EventObserverRegistered:                       {1: true},
	EventObserverUpdated:                          {1: true},
	EventObservationRecorded:                      {1: true},
	EventSPIFFEUpstreamJWTKeyPublished:            {1: true},
	EventSPIFFEUpstreamJWTKeyRevoked:              {1: true},
	EventCAUpstreamStandingApprovalGranted:        {1: true},
	EventCAUpstreamStandingApprovalRevoked:        {1: true},
	EventCAUpstreamStandingApprovalSigned:         {1: true},
	EventAccessBundleStandingApprovalGranted:      {1: true},
	EventAccessBundleStandingApprovalRevoked:      {1: true},
	EventAccessBundleStandingApprovalUsed:         {1: true},
	EventBillingSyncQueued:                        {1: true},
	EventBillingSyncHeld:                          {1: true},
	EventBillingSyncDelivered:                     {1: true},
	EventBillingSyncFailed:                        {1: true},
	EventPSATicketRequested:                       {1: true},
	EventPSATicketRecorded:                        {1: true},
	EventRMMDeviceObserved:                        {1: true},
	EventRMMDeviceActionRequested:                 {1: true},
	EventRMMDeviceActionRecorded:                  {1: true},
	EventDocRecordRecorded:                        {1: true},
	EventWorkloadJWTKeyRotated:                    {1: true},
	EventComplianceReportLegalHoldPlaced:          {1: true},
	EventComplianceReportLegalHoldReleased:        {1: true},
	EventComplianceReportArtifactExpiryRequested:  {1: true},
	EventComplianceReportArtifactExpired:          {1: true},
	EventComplianceReportArtifactExpiryDeferred:   {1: true},
	EventArchiveLegalHoldPlaced:                   {1: true},
	EventArchiveLegalHoldReleaseRequested:         {1: true},
	EventArchiveLegalHoldRecorded:                 {1: true},
	EventProfileEvaluated:                         {1: true},
	EventInstallationCheckRequested:               {1: true},
	EventInstallationCheckAnswered:                {1: true},
	EventEndpointRecoveryCheckRequested:           {1: true},
	EventEndpointRecoveryChecked:                  {1: true},
	EventEndpointRecoveryCheckFailed:              {1: true},
	EventScannedCertificateChainObserved:          {1: true},
	EventCertificateSCTRecorded:                   {1: true},
	EventCertificateSCTInclusion:                  {1: true},
	EventCertificateDERRecovered:                  {1: true},
	EventCertificatePresenceChanged:               {1: true},
	EventCertificateInServiceAgain:                {1: true},
	EventCARolloverDrafted:                        {1: true},
	EventTenantCustomRoleUpserted:                 {1: true},
	EventTenantCustomRoleDeleted:                  {1: true},
	EventTenantCustomRoleDefined:                  {1: true},
	EventTSACertificateRevoked:                    {1: true},
	EventTenantRegistered:                         {1: true},
	EventTenantOffboarded:                         {1: true},
	EventTenantEventProtectionRequested:           {1: true},
	EventTenantEventProtectionActivated:           {eventprivacy.ActivatedSchemaV1: true, eventprivacy.ActivatedSchemaV2: true},
	EventTenantEventProtectionDestroyed:           {1: true},
	EventTenantEventProtectionHoldsCleared:        {1: true},
	EventRestoreDrillRecorded:                     {1: true},
	EventOwnerCreated:                             {1: true, OwnerDepthEventSchemaVersion: true},
	EventOwnerUpdated:                             {1: true, OwnerDepthEventSchemaVersion: true},
	EventOwnershipAttested:                        {1: true},
	EventOwnerReattestationRequested:              {1: true},
	EventOwnershipAssigned:                        {1: true},
	EventOwnershipExceptionGranted:                {1: true},
	EventOwnershipExceptionRevoked:                {1: true},
	EventOwnershipRoleAsked:                       {1: true},
	EventOwnershipRoleAnswered:                    {1: true},
	EventOwnershipReconciled:                      {1: true},
	EventCMDBScheduleConfigured:                   {1: true},
	EventCMDBSweepDispatched:                      {1: true},
	EventCMDBSweepPageObserved:                    {1: true},
	EventCMDBSweepFailed:                          {1: true},
	EventIssuanceRequestOpened:                    {1: true},
	EventIssuanceRequestDecided:                   {1: true},
	EventIssuanceRequestPrepared:                  {1: true},
	EventIssuanceRequestIssued:                    {1: true},
	EventFirstIssuanceRetryRequested:              {1: true, FirstIssuanceRetryRefSchemaVersion: true},
	EventApprovalRequested:                        {1: true},
	EventPAMCommandApprovalRequested:              {1: true},
	EventApprovalDecisionRecorded:                 {1: true},
	EventApprovalStatusChanged:                    {1: true},
	EventApprovalCSRAttached:                      {1: true},
	EventApprovalSelfRefused:                      {1: true},
	EventTicketIntakeConfigured:                   {1: true, 2: true},
	EventTicketIntakeDeleted:                      {1: true},
	EventTicketIntakeSweepDispatched:              {1: true, 2: true},
	EventTicketIntakeSweepPageObserved:            {1: true, 2: true},
	EventTicketIntakeSweepFailed:                  {1: true, 2: true},
	EventEnrollmentDiagnosticObserved:             {1: true, EnrollmentDiagnosticEventSchemaVersion: true},
	EventEnrollmentDiagnosticVerificationQueued:   {1: true},
	EventMDMDeviceCorrelated:                      {1: true},
	EventMDMPollConfigured:                        {1: true},
	EventEdgeSegmentPolicySet:                     {1: true, EdgeCustodyEventSchemaVersion: true},
	EventEdgeDelegationIssued:                     {1: true, EdgeCustodyEventSchemaVersion: true},
	EventEdgeDelegationRevoked:                    {1: true},
	EventEdgeIssuanceReconciled:                   {1: true},
	EventADCSDatabaseIngested:                     {1: true},
	EventADCSDatabaseCollectionRequested:          {1: true},
	EventRogueCertificateRevocationRequested:      {1: true},
	EventRogueCertificateRevokedAtIssuer:          {1: true},
	EventOwnershipConflictResolved:                {1: true},
	EventProviderAccessPolicySet:                  {1: true},
	EventProviderAccessConsented:                  {1: true},
	EventControlPlaneKeygenSet:                    {1: true},
	EventACMECAAPolicySet:                         {1: true},
	EventSingleOperatorSet:                        {1: true},
	EventSetupSecretIssued:                        {1: true},
	EventSetupSecretRevoked:                       {1: true},
	EventInstallClaimed:                           {1: true},
	EventTenantRenamed:                            {1: true},
	EventSetupGuideCompletionSet:                  {1: true},
	EventSetupIssuerSelected:                      {1: true},
	EventLocalSigninPolicySet:                     {1: true},
	EventKeyBackupConfirmed:                       {1: true},
	EventKeyBackupReminder:                        {1: true},
	EventProviderPermissionsSet:                   {1: true},
	EventProviderWorkOpened:                       {1: true},
	EventProviderWorkEnded:                        {1: true},
	EventProviderWorkAction:                       {1: true},
	EventProviderHostAction:                       {1: true},
	EventAgentUpgradeCampaignOpened:               {1: true},
	EventAgentUpgradeCampaignAdvanced:             {1: true},
	EventAgentUpgradeRingAssigned:                 {1: true},
	EventAgentUpgradeReported:                     {1: true},
	EventIdentityRenewalPaused:                    {1: true},
	EventIdentityRenewalResumed:                   {1: true},
	EventIdentityReplacementEnded:                 {1: true},
	EventIdentityProfileChanged:                   {1: true},
	EventAgentUpgradeRingDispatched:               {1: true},
	EventOwnerDeleted:                             {1: true},
	EventIssuerCreated:                            {1: true},
	EventIdentityCreated:                          {1: true},
	EventIdentityIssued:                           {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true, LifecycleIssuanceEventSchemaVersion: true, LifecycleCompletedSideEffectEventSchemaVersion: true},
	EventIdentityDeployed:                         {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true, LifecycleOwnershipReadinessEventSchemaVersion: true, LifecycleCompletedSideEffectEventSchemaVersion: true},
	EventIdentityUndeployed:                       {LifecycleCompletedSideEffectEventSchemaVersion: true},
	EventIdentityRevoked:                          {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true, LifecycleKeyCompromiseEventSchemaVersion: true, LifecycleKeyCompromiseRefEventSchemaVersion: true},
	EventIdentityRenewing:                         {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true, LifecycleSelectedRenewalEventSchemaVersion: true},
	EventIdentityRenewed:                          {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true, LifecycleOwnershipReadinessEventSchemaVersion: true, LifecycleCompletedSideEffectEventSchemaVersion: true},
	EventIdentityRenewalFailed:                    {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true, LifecycleRenewalFailureRefEventSchemaVersion: true},
	EventIdentityRenewalRecovered:                 {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true, LifecycleOwnershipReadinessEventSchemaVersion: true},
	EventIdentityRetired:                          {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true},
	EventIdentityHandedOver:                       {1: true, LifecycleEventSchemaVersion: true, LifecycleSideEffectEventSchemaVersion: true, LifecycleApprovalEventSchemaVersion: true},
	EventIdentityTakenBack:                        {1: true},
	EventIdentityHandOverBatchAuthorized:          {1: true},
	EventCertificateRecorded:                      {1: true, CertificateApprovalEventSchemaVersion: true, CertificateValidityEventSchemaVersion: true, CertificateObservationEventSchemaVersion: true},
	EventCertificateCustodyAttested:               {1: true},
	EventCertificateCustodyDeviceAttested:         {1: true},
	EventCertificateRevoked:                       {1: true},
	EventCertificateSubjectKeyCompromised:         {1: true},
	EventKeyCompromiseCAEffectCompleted:           {1: true, KeyCompromiseCAEffectCompletedRefSchemaVersion: true},
	EventKeyCompromiseEffectRetried:               {1: true, KeyCompromiseEffectRetriedRefSchemaVersion: true},
	EventCertificateRevocationBatchApplied:        {1: true, CertificateExternalRevocationSchemaVersion: true},
	EventIdentityRevocationBatchAuthorized:        {1: true},
	EventCertificateExpiring:                      {1: true},
	EventCertificateSuperseded:                    {1: true},
	EventCertificateReprotectionCutover:           {1: true},
	EventCAIssuedCertificate:                      {1: true, CAIssuedCertificateEvidenceSchemaVersion: true, CASecretInventorySchemaVersion: true},
	EventCACertificateInventoryRecovered:          {1: true},
	EventCACertificateTakenBack:                   {1: true},
	EventCACertificateRevoked:                     {1: true},
	EventCACeremonyStarted:                        {1: true},
	EventCACeremonyApproved:                       {1: true},
	EventCACeremonyCancelled:                      {1: true},
	EventCARootCreated:                            {1: true, CAAuthorityCreatedEventSchemaVersion: true},
	EventCAAuthorityImported:                      {1: true, CAAuthorityCreatedEventSchemaVersion: true},
	EventCAIntermediateCreated:                    {1: true, CAAuthorityCreatedEventSchemaVersion: true},
	EventCAEndEntityIssued:                        {1: true, CAIssuedCertificateEvidenceSchemaVersion: true, CAEndEntityInventorySchemaVersion: true, CAEndEntityApprovedInventorySchemaVersion: true},
	EventCAIntermediateCSRIssued:                  {1: true},
	EventCAAuthorityRotated:                       {1: true},
	EventCAAuthorityRekeyed:                       {1: true},
	EventCAAuthorityRevoked:                       {1: true},
	EventCAAuthorityLastCRLPublished:              {1: true},
	EventCAAuthorityHorizonAlerted:                {1: true, CAAuthorityHorizonAlertEventSchemaVersion: true},
	EventCACrossSigned:                            {1: true},
	EventBreakglassIssued:                         {1: true, BreakglassReconcileEventSchemaVersion: true, BreakglassOfflineEvidenceEventSchemaVersion: true},
	EventBreakglassCARotated:                      {1: true},
	EventBreakglassCACrossSigned:                  {1: true},
	EventCRLPublished:                             {1: true, 2: true, 3: true},
	EventOCSPResponderRotated:                     {1: true},
	EventAgentHeartbeat:                           {1: true, AgentHeartbeatPluginCensusSchemaVersion: true, AgentHeartbeatRevocationCacheSchemaVersion: true, AgentHeartbeatExecutorCensusSchemaVersion: true, AgentHeartbeatSSHKRLSchemaVersion: true, AgentHeartbeatClockSchemaVersion: true, AgentHeartbeatSSHTrustSchemaVersion: true, AgentHeartbeatRelayEgressSchemaVersion: true},
	EventAgentCertEnrolled:                        {1: true, AgentCertEnrolledPublicIDsSchemaVersion: true},
	EventAgentCertLegacyBound:                     {1: true},
	EventAgentCertRenewed:                         {1: true, AgentCertRenewedRolesSchemaVersion: true, AgentCertRenewedBindingSchemaVersion: true},
	EventAgentRolesGranted:                        {1: true},
	EventKMIPClientRegistered:                     {1: true},
	EventKMIPClientEnrollmentIssued:               {1: true},
	EventKMIPClientEnrolled:                       {1: true},
	EventKMIPClientRemoved:                        {1: true},
	EventAgentCertRevoked:                         {1: true},
	EventAgentOffboarded:                          {1: true},
	EventKubernetesControllerPostureReported:      {1: true},
	EventKubernetesControllerPostureObserved:      {1: true},
	EventKubernetesTrustRolloutStarted:            {1: true, KubernetesTrustRolloutStartedSchemaVersion: true},
	EventKubernetesTrustRolloutPaused:             {1: true},
	EventKubernetesTrustRolloutResumed:            {1: true},
	EventProfileCreated:                           {1: true, 2: true},
	EventProfileUpdated:                           {1: true, 2: true},
	EventProfileEditApprovalRequested:             {1: true},
	EventProfileEditApprovalApproved:              {1: true},
	EventProfileEditApprovalRefused:               {1: true},
	EventProfileEditApprovalDenied:                {1: true},
	EventDiscoverySegmentUpserted:                 {1: true},
	EventDiscoverySourceDeleted:                   {1: true},
	EventDiscoverySourceUpserted:                  {1: true},
	EventDiscoveryScheduleUpserted:                {1: true},
	EventDiscoverySchedulePaused:                  {1: true, 2: true},
	EventDiscoveryScheduleResumed:                 {1: true, 2: true},
	EventDiscoveryScheduleRetired:                 {1: true, 2: true},
	EventDiscoveryRunQueued:                       {1: true, DiscoveryEnrollmentGroupsQueuedSchemaVersion: true, DiscoveryEndpointProbeQueuedSchemaVersion: true, DiscoveryDirectoryTLSQueuedSchemaVersion: true},
	EventSSHTrustCollectionQueued:                 {1: true},
	EventInspectionDiscoveryQueued:                {1: true},
	EventDiscoveryRunStarted:                      {1: true},
	EventDiscoveryFindingRecorded:                 {1: true, DiscoveryAttackPathFindingSchemaVersion: true},
	EventDiscoveryFindingTriageChanged:            {1: true},
	EventDiscoveryFindingProviderAction:           {1: true},
	EventDiscoveryRunCompleted:                    {1: true, DiscoveryTargetResultsEventSchemaVersion: true, DiscoveryDiagnosticsSchemaVersion: true},
	EventADCSInventoryObserved:                    {1: true, 2: true, adcsdiscovery.InventoryMembershipSchemaVersion: true, adcsdiscovery.InventoryEventSchemaVersion: true},
	EventADCSTemplateDriftObserved:                {1: true, ADCSTemplateDriftEventSchemaVersion: true},
	EventADCSTemplateDriftWorsened:                {1: true, ADCSTemplateDriftEventSchemaVersion: true},
	EventRevocationProbeQueued:                    {1: true, RevocationDirectoryTLSQueuedSchemaVersion: true},
	EventRevocationHealthObserved:                 {1: true},
	EventMigrationRunRecorded:                     {1: true},
	EventMigrationLedRunStarted:                   {1: true},
	EventMigrationLedRunAdvanced:                  {1: true},
	EventACMEDNS01ProviderConfigUpserted:          {1: true},
	EventACMEDNS01ProviderConfigDeleted:           {1: true},
	EventACMEDNS01Preflighted:                     {1: true},
	EventACMEDNS01RecordPresented:                 {1: true},
	EventACMEDNS01RecordCleaned:                   {1: true},
	EventACMEUpstreamAuthorizationObserved:        {1: true},
	EventACMEUpstreamARIRequested:                 {1: true},
	EventACMEUpstreamARIObserved:                  {1: true},
	EventEndpointVerified:                         {1: true, endpointVerificationAlertEventSchemaVersionV2: true, EndpointVerificationAlertEventSchemaVersion: true},
	EventEndpointTrafficObserved:                  {1: true},
	EventEndpointTrafficUnobserved:                {1: true},
	EventMDMSCEPPolicyUpserted:                    {1: true},
	EventMDMSCEPPolicyDeleted:                     {1: true},
	EventMDMSCEPChallengeRotated:                  {1: true},
	EventWorkloadAttesterTrustSourceUpserted:      {1: true, 2: true},
	EventWorkloadAttesterTrustSourceRotated:       {1: true},
	EventWorkloadAttesterTrustSourceRevoked:       {1: true},
	EventWorkloadAttesterTrustSourceDeleted:       {1: true},
	EventComplianceReportScheduleUpserted:         {1: true},
	EventComplianceReportRunRecorded:              {1: true},
	EventSecretRotationScheduleUpserted:           {1: true, SecretRotationScheduleReferenceSchemaVersion: true},
	EventSecretRotationSchedulePaused:             {1: true, 2: true, SecretRotationScheduleControlViewSchemaVersion: true},
	EventSecretRotationScheduleResumed:            {1: true, 2: true, SecretRotationScheduleControlViewSchemaVersion: true},
	EventSecretRotationScheduleRetired:            {1: true, 2: true, SecretRotationScheduleControlViewSchemaVersion: true},
	EventSecretRotationScheduleRan:                {1: true, rotationcommand.LegacyBoundEventSchemaVersion: true, SecretRotationScheduleRanEventSchemaVersion: true, SecretRotationScheduleRanRefSchemaVersion: true},
	EventSecretStaticRotationQueued:               {1: true, SecretStaticRotationReferenceQueueSchemaVersion: true, SecretStaticRotationBoundQueueSchemaVersion: true},
	EventSecretStaticRotationAdvanced:             {1: true, 2: true, SecretStaticRotationHostedStageSchemaVersion: true},
	EventNotificationRetryRequested:               {1: true},
	EventNotificationRead:                         {1: true, NotificationReadRefSchemaVersion: true},
	EventNotificationChannelUpserted:              {1: true},
	EventNotificationChannelDeleted:               {1: true},
	EventNotificationRoutingPolicyUpserted:        {1: true},
	EventNotificationRoutingPolicyDeleted:         {1: true},
	EventNotificationThresholdDelivered:           {1: true},
	EventNotificationTestQueued:                   {1: true},
	EventNotificationDeliveryRecorded:             {1: true, NotificationDeliveryRoutingSchemaVersion: true, NotificationDeliveryRefSchemaVersion: true},
	EventCBOMAssetObserved:                        {1: true},
	EventCBOMAssetsObserved:                       {1: true},
	EventCBOMTLSAssessed:                          {1: true},
	EventCBOMSourceReconciled:                     {1: true},
	EventCBOMImportReconciled:                     {1: true, CBOMImportReconciledRefSchemaVersion: true},
	EventDeploymentTargetUpserted:                 {1: true},
	EventDeploymentTargetDeleted:                  {1: true},
	EventIdentityConnectorTargetBound:             {1: true, 2: true},
	EventApplicationCatalogReviewed:               {1: true},
	EventApplicationBackendsReviewed:              {1: true},
	EventApplicationRecheckRequested:              {1: true},
	EventConnectorDeliveryRecorded:                {1: true, ConnectorReceiverCompletionSchemaVersion: true, ConnectorDeliveryRefSchemaVersion: true, ConnectorDeliveryTargetSchemaVersion: true},
	"endpoint.containment.requested":              {1: true, 2: true, EndpointContainmentRequestedRefSchemaVersion: true},
	"endpoint.purge.requested":                    {1: true, EndpointPurgeRequestedRefSchemaVersion: true},
	"connector.takedown.requested":                {1: true, ConnectorTakedownRequestedRefSchemaVersion: true},
	EventLifecycleRotationRecorded:                {1: true, LifecycleRotationRefSchemaVersion: true},
	EventOutboxReconciliationConflictRecorded:     {1: true, OutboxReconciliationConflictRefSchemaVersion: true, OutboxReconciliationConflictStreamRefSchemaVersion: true},
	EventIncidentExecutionRecorded:                {1: true},
	EventIncidentFleetReissuanceRecorded:          {1: true},
	EventRemediationPlaybookRunRecorded:           {1: true, RemediationPlaybookRunRefSchemaVersion: true},
	EventResponseIntegrationDispatched:            {1: true},
	EventAuditFeedDestinationConfigured:           {1: true},
	EventAuditFeedScheduleChecked:                 {1: true, AuditFeedScheduleCheckedRefSchemaVersion: true},
	EventAuditFeedBatchQueued:                     {1: true},
	EventAuditFeedBatchDelivered:                  {1: true},
	EventAuditFeedBatchFailed:                     {1: true},
	EventPrivacySubjectErased:                     {1: true, PrivacySubjectErasedOperationEventSchemaVersion: true, PrivacySubjectErasedEventSchemaVersion: true},
	EventHistoryTenantDataRewriteContinuity:       {1: true},
	EventPrivacyRetentionEnforced:                 {1: true},
	EventPrivacyArchiveErasureAttested:            {1: true},
	EventTenantMemberUpserted:                     {1: true, TenantMemberSCIMSchemaVersion: true},
	EventTenantMemberOffboarded:                   {1: true, TenantMemberSCIMSchemaVersion: true},
	EventTenantMemberLoginSourceBound:             {1: true},
	EventSCIMWritebackRecorded:                    {1: true},
	EventLDAPWritebackRecorded:                    {1: true},
	EventAPITokenCreated:                          {1: true},
	EventAPITokenRevoked:                          {1: true},
	EventHoneyTokenCreated:                        {1: true},
	EventHoneyTokenTriggered:                      {1: true},
	EventHoneyTokenRevoked:                        {1: true},
	EventHoneyTokenWatchGapOpened:                 {1: true},
	EventHoneyTokenWatchGapClosed:                 {1: true},
	EventAWSHoneyTokenCreated:                     {1: true},
	EventAWSHoneyScanPage:                         {1: true},
	EventAWSHoneyTrailObjectScanned:               {1: true},
	EventAWSHoneyTokenRearmed:                     {1: true},
	EventPAMSessionStarted:                        {1: true, PAMCommandRulesEventSchemaVersion: true, PAMDatabaseGatewayStartSchemaVersion: true},
	EventPAMTargetRegistered:                      {1: true},
	EventPAMTargetDisabled:                        {1: true},
	EventPAMTargetUpdated:                         {1: true},
	EventPAMRecordingChunkStored:                  {1: true},
	EventPAMRecordingChunkRewrapped:               {1: true},
	EventPAMRecordingSealed:                       {1: true},
	EventPAMSessionGatewayEnded:                   {1: true},
	EventPAMSessionAccountRotationQueued:          {1: true},
	EventPAMRecordingLegalHold:                    {1: true},
	EventPAMRecordingDeleted:                      {1: true},
	EventPAMRecordingHoldAdded:                    {1: true},
	EventPAMRecordingHoldRemoved:                  {1: true},
	EventPAMSignInsCollected:                      {1: true},
	EventPAMSignInsPurged:                         {1: true},
	EventPAMAccountFlagged:                        {1: true},
	EventPAMAccountFlagCleared:                    {1: true},
	EventPAMAccountFlagActioned:                   {1: true},
	EventPAMRecordingRead:                         {1: true},
	EventPAMRecordingSearched:                     {1: true},
	EventPAMAccountHealthChecked:                  {1: true},
	EventPAMTemplateSaved:                         {1: true, PAMCommandRulesEventSchemaVersion: true},
	EventPAMCommandBlocked:                        {1: true},
	EventPAMCommandAlerted:                        {1: true},
	EventPAMCommandReviewRequested:                {1: true},
	EventPAMCommandReviewDecided:                  {1: true},
	EventPAMTemplateDeleted:                       {1: true},
	EventPAMAutoApprovalRuleSaved:                 {1: true},
	EventCloudMachineChangeProposed:               {1: true},
	EventCloudMachineChangeProgressed:             {1: true},
	EventPAMAutoApprovalRuleDeleted:               {1: true},
	EventPAMAutoApprovalEvaluated:                 {1: true},
	EventPAMAutoApprovalApplied:                   {1: true},
	EventPAMFolderSaved:                           {1: true},
	EventPAMGatewayPoolSaved:                      {1: true},
	EventPAMGatewayPoolDeleted:                    {1: true},
	EventPAMFolderDeleted:                         {1: true},
	EventPAMTargetFolderSet:                       {1: true},
	EventPAMEmergencyRespondersSet:                {1: true},
	EventPAMEmergencyResponderRemoved:             {1: true},
	EventPAMEmergencyFailed:                       {1: true},
	EventPAMEmergencyOpened:                       {1: true},
	EventPAMEmergencyReviewed:                     {1: true},
	EventServiceReconciliationReviewProposed:      {1: true, ServiceDependentManifestReviewSchemaVersion: true},
	EventServiceDependentRotationQueued:           {1: true, ServiceDependentReconcileSchemaVersion: true, ServiceDependentManifestSchemaVersion: true},
	EventServiceDependentRotationInverse:          {1: true},
	EventServiceDependentDirectoryRestored:        {1: true},
	EventServiceDependentDirectoryApplyStarted:    {1: true},
	EventServiceDependentStepQueued:               {1: true, ServiceDependentManifestStepSchemaVersion: true},
	EventServiceDependentManifestOpened:           {1: true},
	EventServiceDependentManifestPageRecorded:     {1: true},
	EventServiceDependentManifestSealed:           {1: true},
	EventServiceDependentStepRecoveryQueued:       {1: true, ServiceDependentManifestStepSchemaVersion: true},
	EventServiceDependentCursorAdvanced:           {1: true},
	EventServiceDependentStepObserved:             {1: true},
	EventServiceDependentHostSaved:                {1: true},
	EventServiceDependentScanQueued:               {1: true},
	EventWindowsLocalRotationObserved:             {1: true},
	EventWindowsLocalRestoreQueued:                {1: true},
	EventWindowsLocalAccountScanQueued:            {1: true},
	EventWindowsLocalAccountScanObserved:          {1: true},
	EventWindowsLocalAccountScanFailed:            {1: true},
	EventServiceDependentScanObserved:             {1: true},
	EventServiceDependentScanFailed:               {1: true},
	EventPAMDiscoverySourceSaved:                  {1: true},
	EventPAMDiscoverySourceDeleted:                {1: true},
	EventPAMDiscoveryRunCompleted:                 {1: true},
	EventPAMDiscoveryScanQueued:                   {1: true},
	EventPAMDiscoveryImported:                     {1: true},
	EventPAMDiscoveryDismissed:                    {1: true},
	EventPAMCheckoutRevealed:                      {1: true},
	EventPAMCheckoutEmergencyReleased:             {1: true},
	EventPAMCheckoutEnded:                         {1: true},
	EventPAMSessionActivationRequested:            {1: true},
	EventPAMSessionActivationRepeated:             {1: true},
	EventPAMSSHSigningRecoveryRequested:           {1: true},
	EventPAMSSHSigningRecovered:                   {1: true},
	EventPAMSessionActivationReleased:             {1: true},
	EventPAMSessionTargetCleanup:                  {1: true},
	EventMachineSessionStarted:                    {1: true},
	EventMachineSessionRevoked:                    {1: true},
	EventMachineAuthMethodDisabled:                {1: true},
	EventMachineAuthMethodEnabled:                 {1: true},
	EventPAMSessionExpired:                        {1: true},
	EventPAMSessionRevocationRequested:            {1: true},
	EventPAMSessionRevocationFailed:               {1: true},
	EventPAMSessionRevoked:                        {1: true},
	EventNHIAccessReviewCampaignStarted:           {1: true},
	EventNHIAccessReviewItemDecided:               {1: true},
	EventNHIAccessReviewItemRevocationRecorded:    {1: true},
	EventNHIAccessReviewItemClosed:                {1: true},
	EventPQCMigrationCampaignStarted:              {1: true},
	EventPQCMigrationCampaignUpdated:              {1: true},
	EventPQCMigrationCampaignFindingDispositioned: {1: true},
	EventPQCMigrationCampaignClosed:               {1: true},
	EventPQCPilotStarted:                          {1: true},
	EventPQCPilotWaveDispatched:                   {1: true, PQCPilotWaveDispatchedRefSchemaVersion: true},
	EventPQCPilotWaveAssessed:                     {1: true},
	EventPQCPilotReportSigned:                     {1: true},
	EventPQCPilotWaveTrafficChecked:               {1: true},
	EventAccessChangeRequestCreated:               {1: true},
	EventAccessChangeRequestDecided:               {1: true},
	EventTenantKeyDomainMigrationStarted:          {1: true},
	EventTenantKeyDomainMigrationProgressed:       {1: true},
	EventTenantKeyDomainMigrationCompleted:        {1: true},
	EventTenantKeyDomainMigrationFailed:           {1: true},
	EventTenantKeyDomainSealRequested:             {1: true},
	EventTenantKeyDomainSealFailed:                {1: true},
	EventTenantKeyDomainSealed:                    {1: true},
	EventTenantKeyDomainUnsealRequested:           {1: true},
	EventTenantKeyDomainUnsealed:                  {1: true},
	EventTenantKeyDomainRotationStarted:           {1: true},
	EventTenantKeyDomainRotationProgressed:        {1: true},
	EventTenantKeyDomainRotationCompleted:         {1: true},
	EventTenantKeyDomainRotationFailed:            {1: true},
	EventTransitKeyCreated:                        {1: true, transit.FactSchemaVersion: true},
	EventTransitKeyRotated:                        {1: true, transit.FactSchemaVersion: true},
	EventTransitKeyTrimmed:                        {1: true, transit.FactSchemaVersion: true},
	EventTransitKeyDeleted:                        {1: true, transit.FactSchemaVersion: true},
	EventDeploymentKEKRotationStarted:             {1: true},
	EventDeploymentKEKRotationProgressed:          {1: true},
	EventDeploymentKEKRotationCompleted:           {1: true},
	EventDeploymentKEKRotationFailed:              {1: true},
}

func init() {
	knownSchemaVersions[EventLicensedCryptoMigrationStarted] = map[int]bool{1: true}
	knownSchemaVersions[EventLicensedCryptoMigrationAssetCompleted] = map[int]bool{1: true}
	knownSchemaVersions[EventLicensedCryptoMigrationRollbackCompleted] = map[int]bool{1: true}
}

var lifecycleEventTypes = map[string]bool{
	EventIdentityIssued:     true,
	EventIdentityDeployed:   true,
	EventIdentityUndeployed: true,
	EventIdentityRevoked:    true,
	EventIdentityRenewing:   true,
	EventIdentityRenewed:    true,
	// renewal_failed / renewal_recovered were emitted by the orchestrator's
	// state machine but never registered here (AUD-201 follow-up D1/V1), so
	// ApplyTx fell through to nil: a served renewing -> renewal_failed
	// transition reported success while the read model stayed 'renewing',
	// retry edges could never fire, and accepting the standing certificate
	// computed as renewing -> deployed — re-pushing a certificate that was
	// never renewed. TestProjectorDecodesEveryLifecycleEvent (in the
	// orchestrator package, beside the table that emits) now cross-checks the
	// two registries so a new transition cannot repeat this.
	EventIdentityRenewalFailed:    true,
	EventIdentityRenewalRecovered: true,
	EventIdentityRetired:          true,
	EventIdentityHandedOver:       true,
	EventIdentityTakenBack:        true,
}

// LifecycleEventRegistered reports whether the projector decodes eventType as
// an identity lifecycle transition. The orchestrator's completeness guard uses
// it to prove every event type its transition table can emit is projected —
// the mechanism that failed in D1/V1 was exactly this registration.
func LifecycleEventRegistered(eventType string) bool { return lifecycleEventTypes[eventType] }

// ErrUnknownSchemaVersion is returned by ApplyTx when a known event type carries
// a schema version the projector does not understand (SCHEMA-001). Failing here —
// rather than decoding the wrong shape — keeps a rebuild correct across schema
// evolution: a forgotten projector update surfaces as a hard error on replay, not
// a silently wrong read model.
var ErrUnknownSchemaVersion = errors.New("projections: unknown event schema version")

// schemaVersionOf normalizes the envelope version: a legacy/zero version is the
// baseline (DefaultSchemaVersion), matching how the event log reconstructs it.
func schemaVersionOf(e events.Event) int {
	if e.SchemaVersion == 0 {
		return events.DefaultSchemaVersion
	}
	return e.SchemaVersion
}

// ValidateSchemaVersion checks the envelope version for event types the projector
// knows how to decode. Unknown event types stay forward-compatible and are ignored
// by old projectors; known types at unknown versions fail closed (SCHEMA-001/002).
func ValidateSchemaVersion(e events.Event) error {
	return validateSchemaVersionAgainst(knownSchemaVersions, e)
}

// validateSchemaVersionAgainst is ValidateSchemaVersion over a given table of
// known versions, so a test can state what an older binary's table rejects.
func validateSchemaVersionAgainst(known map[string]map[int]bool, e events.Event) error {
	// The signer derives CA retirement dependencies without linking this
	// projector. Validate its shared CA contract here as well, including the
	// intermediate-CSR event that is not a relational projection itself.
	if err := caevent.ValidateSchemaVersion(e); err != nil {
		return fmt.Errorf("%w: %v", ErrUnknownSchemaVersion, err)
	}
	if versions, gated := known[e.Type]; gated {
		if v := schemaVersionOf(e); !versions[v] {
			return fmt.Errorf("%w: type %q v%d (seq %d)", ErrUnknownSchemaVersion, e.Type, v, e.Sequence)
		}
	}
	return nil
}

// CoreEventTypeKnown reports whether this binary has a versioned core contract
// for the event. Forward-compatible unknown types must retain ordinary replay:
// a future binary may assign them a read-model projection.
func CoreEventTypeKnown(eventType string) bool {
	_, known := knownSchemaVersions[eventType]
	return known
}

// isLifecycleEvent reports whether eventType is one of the current identity
// lifecycle transition events. It intentionally does not match every "identity.*"
// string: a new future lifecycle event must be registered before this projector
// attempts to decode it.
func isLifecycleEvent(eventType string) bool {
	return lifecycleEventTypes[eventType]
}

// applyCoreEventTx applies an admitted event to the read model on the caller's
// transaction. The orchestrator uses it to project a lifecycle transition in the
// same transaction as the outbox enqueue (AN-6). Unknown event types are
// ignored, so projections are forward-compatible to *new* types; a *known* type
// carrying an unknown schema version is rejected (SCHEMA-001), so a payload-shape
// change to an existing type cannot silently mis-project on replay/rebuild.
func (p *Projector) applyCoreEventTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	// Version gate (SCHEMA-001): for a type this projector decodes, the envelope's
	// schema version must be one it knows. An unrecognized version fails closed
	// rather than being decoded against the wrong struct.
	if err := ValidateSchemaVersion(e); err != nil {
		return err
	}
	if handled, err := p.applyEventProtectionTx(ctx, tx, e); handled {
		return err
	}
	if err := p.applyCompromiseIncidentTx(ctx, tx, e); err != nil {
		return err
	}
	if handled, err := p.applyOrderedRolloutTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyIncidentDeclarationTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyBreakglassOfflineTx(ctx, tx, e); handled {
		return err
	}
	switch e.Type {
	case eventprivacy.EventAuthorizationDecision:
		if schemaVersionOf(e) == eventprivacy.MinimalAuthzSchemaVersion {
			_, err := eventprivacy.ParseMinimalAuthzDecision(e)
			return err
		}
		return nil
	case EventTenantRegistered:
		var payload tenantRegistered
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		managed, providerTenantID := managedTenantMetadata(e.Data)
		if err := p.store.RegisterTenantTx(ctx, tx, store.Tenant{
			TenantID: e.TenantID, Name: payload.Name, EventSeq: e.Sequence, CreatedAt: e.Time,
			Managed: managed, ProviderTenantID: providerTenantID,
		}); err != nil {
			return err
		}
		if !managed {
			return nil
		}
		return p.applyRegisteredControlPlaneKeygenTx(ctx, tx, e)
	case EventTenantOffboarded:
		var payload tenantOffboarded
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if _, err := p.offboardTenantTx(ctx, tx, e); err != nil {
			return fmt.Errorf("projections: apply %s: %w", e.Type, err)
		}
		return nil
	case EventRestoreDrillRecorded:
		return p.applyRestoreDrillRecordedTx(ctx, tx, e)
	}
	if handled, err := p.applyOperationApprovalTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyApplicationSecretTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyApplicationSecretBatchImportTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyApplicationSecretBatchVersionTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySecretIntegrationTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySecretReadTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCredentialUsageTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyTokenExchangedTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyLocalSignInTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySSOSignInTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySignInCheckTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyRestoreNoticeTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyDiscoverySecretMoveTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySecretProjectTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyRehearsalTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyAccessBundleTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySwitchingImportTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySwitchingWaveTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyITSMTicketTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyIssuerMoveTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyWorkloadIdentityTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyBrokerAgentTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyManagedKeyTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyADCSDecisionTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySSHCertificateRevocationTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyListenerSessionsTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyExternalCAHeldTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyInstallationRetryTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyDestinationCertificateTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyKeyStorageTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyExternalCAAnswersTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyMDMCheckInTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyMDMCheckInWaveTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyFactoryTx(ctx, tx, e); handled {
		return err
	}
	if e.Type == EventExpiryCoverageChanged {
		return p.applyExpiryCoverageTx(ctx, tx, e)
	}
	if e.Type == EventExpiryResponse {
		return p.applyExpiryResponseTx(ctx, tx, e)
	}
	if handled, err := p.applyIncidentClosedTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyKeyVaultDisableTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySlackAppTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCodeSigningTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyKubernetesPostureTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyKubernetesTrustRolloutTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyAuditAnchorTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyTSACertificateTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyExternalObservationTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySPIFFEUpstreamJWTKeyTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCAUpstreamStandingApprovalTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyAccessBundleStandingApprovalTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyBillingSyncTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyPSATicketTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyRMMDeviceTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyDocRecordTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyWorkloadJWTKeyTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyComplianceReportRetentionTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyArchiveLegalHoldTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyServiceDependentRotationTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyWindowsLocalRotationTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyWindowsLocalAccountsTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyServiceDependentsTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySSHTrustFleetTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyHostFilesTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applySSHKRLAdoptionTx(ctx, tx, e); handled {
		return err
	}
	if e.Type == EventPKIEngineRequestAuthorized {
		return p.applyPKIEngineRequestAuthorizedTx(ctx, tx, e)
	}
	if e.Type == EventGovernanceChangeAuthorized {
		return p.applyGovernanceChangeAuthorizedTx(ctx, tx, e)
	}
	if e.Type == EventMCPToolAuthorized {
		return p.applyMCPToolAuthorizedTx(ctx, tx, e)
	}
	if handled, err := p.applyUncertainDeliverySettledTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyUncertainDeliveryReleasedTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyProfileEvaluatedTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyInstallationCheckTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyEndpointRecoveryCheckTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyScannedCertificateChainTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCertificateSCTTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCertificateInServiceAgainTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCertificatePresenceChangedTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCertificateDERRecoveredTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyCARolloverDraftedTx(ctx, tx, e); handled {
		return err
	}
	if handled, err := p.applyTenantCustomRoleTx(ctx, tx, e); handled {
		return err
	}
	switch e.Type {
	case audit.EventTypeArchiveDownloaded:
		// A234: audit-only evidence that a tenant segment was released.
		return nil
	case audit.EventTypeArchived:
		var pl audit.ArchivedEvent
		if err := decode(e, &pl); err != nil {
			return err
		}
		if !pl.SourceHistoryRetained {
			return errors.New("projections: audit.archived does not attest retained AN-2 source history")
		}
		boundary, ok := pl.Boundary(e.TenantID, schemaVersionOf(e))
		if !ok {
			return errors.New("projections: audit.archived names a boundary this deployment did not reference for the tenant")
		}
		return p.store.ApplyAuditCheckpointTx(ctx, tx, audit.Checkpoint{
			TenantID: e.TenantID, BoundarySeq: boundary,
			BoundaryHash: pl.BoundaryHash, RecordCount: pl.Count,
			ArchiveURI: pl.ArchiveURI,
		})
	case EventOwnerCreated:
		var pl OwnerCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		escalation, err := json.Marshal(pl.EscalationChain)
		if err != nil {
			return err
		}
		return p.store.ApplyOwnerCreatedTx(ctx, tx, store.Owner{
			ID: pl.ID, TenantID: e.TenantID, Kind: store.OwnerKind(pl.Kind),
			Name: pl.Name, Email: pl.Email, ApplicationID: pl.ApplicationID,
			Service: pl.Service, BusinessUnit: pl.BusinessUnit, Environment: pl.Environment,
			EscalationChain: escalation, CreatedAt: e.Time,
		})
	case EventOwnerUpdated:
		var pl OwnerUpdated
		if err := decode(e, &pl); err != nil {
			return err
		}
		owner := store.Owner{
			ID: pl.ID, TenantID: e.TenantID, Kind: store.OwnerKind(pl.Kind), Name: pl.Name, Email: pl.Email,
		}
		if schemaVersionOf(e) == 1 {
			return p.store.ApplyOwnerUpdatedLegacyTx(ctx, tx, owner)
		}
		escalation, err := json.Marshal(pl.EscalationChain)
		if err != nil {
			return err
		}
		owner.ApplicationID, owner.Service = pl.ApplicationID, pl.Service
		owner.BusinessUnit, owner.Environment = pl.BusinessUnit, pl.Environment
		owner.EscalationChain = escalation
		return p.store.ApplyOwnerUpdatedTx(ctx, tx, owner)
	case EventOwnershipAttested:
		var pl OwnershipAttested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.OwnerID == "" || pl.AttestedBy == "" || pl.ModelDigest == "" || pl.AttestedAt.IsZero() || !pl.AttestedAt.Equal(e.Time) {
			return fmt.Errorf("projections: %s requires owner, authenticated attestor, event time, and model digest", e.Type)
		}
		return p.store.ApplyOwnershipAttestedTx(ctx, tx, e.TenantID, pl.OwnerID, pl.AttestedBy, pl.ModelDigest, pl.AttestedAt)
	case EventOwnerReattestationRequested:
		var pl OwnerReattestationRequested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.OwnerID == "" || pl.RequestedAt.IsZero() || !pl.RequestedAt.Equal(e.Time) || pl.CadenceSeconds <= 0 {
			return fmt.Errorf("projections: %s requires owner, event time, and positive cadence", e.Type)
		}
		return p.store.ApplyOwnerReattestationRequestedTx(
			ctx, tx, e.TenantID, pl.OwnerID, pl.VerifiedFor, pl.DueAt, pl.RequestedAt,
			time.Duration(pl.CadenceSeconds)*time.Second,
		)
	case EventOwnershipAssigned:
		var pl OwnershipAssigned
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.OwnerID == "" || len(pl.InventoryIDs) == 0 || len(pl.InventoryIDs) > MaxOwnershipAssignmentAssets ||
			strings.TrimSpace(pl.Reason) == "" || len(pl.Reason) > MaxOwnershipAssignmentReasonLength ||
			strings.TrimSpace(pl.AssignedBy) == "" || len(pl.AssignedBy) > MaxOwnershipAssignmentPrincipalLength ||
			pl.AssignedAt.IsZero() || !pl.AssignedAt.Equal(e.Time) {
			return fmt.Errorf("projections: %s requires an owner, 1-100 assets, attributed reason, and event time", e.Type)
		}
		seen := make(map[string]bool, len(pl.InventoryIDs))
		for _, inventoryID := range pl.InventoryIDs {
			parts := strings.SplitN(inventoryID, "/", 2)
			if inventoryID != strings.TrimSpace(inventoryID) || len(inventoryID) > MaxOwnershipAssignmentInventoryIDLength ||
				len(parts) != 2 || len(parts[0]) > MaxOwnershipAssignmentSourceLength ||
				strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" || seen[inventoryID] {
				return fmt.Errorf("projections: %s carries an invalid or duplicate inventory id", e.Type)
			}
			seen[inventoryID] = true
			if err := p.store.ApplyOwnershipAssignmentTx(ctx, tx, store.OwnershipAssignment{
				TenantID: e.TenantID, InventoryID: inventoryID, Source: parts[0], OwnerID: pl.OwnerID,
				AssignedAt: pl.AssignedAt, SourceEventID: e.ID, LastEventSeq: e.Sequence,
			}); err != nil {
				return err
			}
		}
		return nil
	case EventOwnershipRoleAsked:
		var pl OwnershipRoleAsked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.OwnerID == "" || !validOwnerRole(pl.Role) || pl.PersonRef == "" || (strings.TrimSpace(pl.AskedByRef) == "" && !pl.Reminder) ||
			pl.AskedAt.IsZero() || !pl.AskedAt.Equal(e.Time) {
			return fmt.Errorf("projections: %s requires owner, role, person, asker (except for a reminder) and event time", e.Type)
		}
		return p.store.ApplyOwnerRoleAskedTx(ctx, tx, e.TenantID, pl.OwnerID, pl.Role, pl.PersonRef, pl.AskedByRef, pl.AskedAt, pl.Reminder, e.Sequence)
	case EventOwnershipRoleAnswered:
		var pl OwnershipRoleAnswered
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.OwnerID == "" || !validOwnerRole(pl.Role) || pl.PersonRef == "" || pl.AnsweredAt.IsZero() || !pl.AnsweredAt.Equal(e.Time) ||
			(pl.Answer != RoleAnswerAccepted && pl.Answer != RoleAnswerDeclined) || len(pl.Reason) > MaxRoleAnswerReasonLength ||
			(pl.Answer == RoleAnswerDeclined && strings.TrimSpace(pl.Reason) == "") {
			return fmt.Errorf("projections: %s requires owner, role, person, answer, a reason for a decline, and event time", e.Type)
		}
		return p.store.ApplyOwnerRoleAnsweredTx(ctx, tx, e.TenantID, pl.OwnerID, pl.Role, pl.PersonRef, pl.Answer, pl.Reason, pl.AnsweredAt, e.Sequence)
	case EventOwnershipExceptionGranted:
		var pl OwnershipExceptionGranted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.IdentityID == "" || strings.TrimSpace(pl.Reason) == "" || strings.TrimSpace(pl.GrantedBy) == "" ||
			pl.GrantedAt.IsZero() || !pl.GrantedAt.Equal(e.Time) || !pl.ExpiresAt.After(pl.GrantedAt) {
			return fmt.Errorf("projections: %s requires identity, attributed reason, event time, and future expiry", e.Type)
		}
		return p.store.ApplyOwnershipExceptionGrantedTx(ctx, tx, store.OwnershipException{
			ID: pl.ID, TenantID: e.TenantID, IdentityID: pl.IdentityID, Reason: pl.Reason,
			GrantedBy: pl.GrantedBy, GrantedAt: pl.GrantedAt, ExpiresAt: pl.ExpiresAt,
			CreatedEventID: e.ID, LastEventSeq: e.Sequence,
		})
	case EventOwnershipExceptionRevoked:
		var pl OwnershipExceptionRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || strings.TrimSpace(pl.RevokedBy) == "" || strings.TrimSpace(pl.Reason) == "" ||
			pl.RevokedAt.IsZero() || !pl.RevokedAt.Equal(e.Time) {
			return fmt.Errorf("projections: %s requires exception, attributed reason, and event time", e.Type)
		}
		return p.store.ApplyOwnershipExceptionRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.RevokedBy, pl.Reason, pl.RevokedAt, e.Sequence)
	case EventAgentUpgradeCampaignOpened:
		var pl AgentUpgradeCampaignOpened
		if err := decode(e, &pl); err != nil {
			return err
		}
		artifacts, err := fleet.EncodeArtifacts(pl.Artifacts)
		if err != nil {
			return err
		}
		var windows []byte
		if len(pl.Windows) > 0 {
			if windows, err = json.Marshal(pl.Windows); err != nil {
				return err
			}
		}
		if err := p.store.ApplyAgentUpgradeCampaignOpenedTx(ctx, tx, e.TenantID, pl.ID, pl.TargetVersion, pl.CreatedBy, artifacts, pl.SoakSeconds, e.Time); err != nil {
			return err
		}
		return p.store.ApplyAgentUpgradeCampaignPacingTx(ctx, tx, e.TenantID, pl.ID, pl.BatchSize, windows, pl.PreviousVersion)
	case EventAgentUpgradeRingDispatched:
		var pl AgentUpgradeRingDispatched
		if err := decode(e, &pl); err != nil {
			return err
		}
		jobs := make([]store.UpgradeDispatchJob, 0, len(pl.Jobs))
		for _, j := range pl.Jobs {
			jobs = append(jobs, store.UpgradeDispatchJob{AgentID: j.AgentID, JobKey: j.JobKey})
		}
		return p.store.ApplyAgentUpgradeRingDispatchedTx(ctx, tx, e.TenantID, pl.CampaignID, pl.Ring, pl.Round, jobs, e.Time)
	case EventAgentUpgradeCampaignAdvanced:
		var pl AgentUpgradeCampaignAdvanced
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyAgentUpgradeCampaignAdvancedTx(ctx, tx, e.TenantID, pl.ID, pl.Status, pl.CurrentRing, pl.HaltedAtRing, pl.Reason)
	case EventAgentUpgradeReported:
		var pl AgentUpgradeReported
		if err := json.Unmarshal(e.Data, &pl); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		report, err := json.Marshal(pl.Report)
		if err != nil {
			return err
		}
		return p.store.ApplyAgentUpgradeReportedTx(ctx, tx, e.TenantID, pl.AgentID, report)
	case EventAgentUpgradeRingAssigned:
		var pl AgentUpgradeRingAssigned
		if err := decode(e, &pl); err != nil {
			return err
		}
		// Older logs may already contain an invalid ID from the served route.
		// PostgreSQL cannot cast it to uuid. Absorb that historical no-op so one
		// tenant's bad event cannot stop the shared projection tail on replay.
		if _, err := uuid.Parse(pl.AgentID); err != nil {
			return nil
		}
		return p.store.ApplyAgentUpgradeRingAssignedTx(ctx, tx, e.TenantID, pl.AgentID, pl.Ring)
	case EventSCIMWritebackRecorded, EventLDAPWritebackRecorded:
		// Audit evidence only (A73/A83): the member row is the directory's and
		// trstctl's shared truth already; nothing here changes a projection.
		return nil
	case EventIdentityRenewalPaused:
		var pl IdentityRenewalPaused
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyIdentityRenewalPauseTx(ctx, tx, e.TenantID, pl.IdentityID, pl.TargetID, true, pl.Reason, e.Time)
	case EventIdentityRenewalResumed:
		var pl IdentityRenewalResumed
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyIdentityRenewalPauseTx(ctx, tx, e.TenantID, pl.IdentityID, pl.TargetID, false, "", e.Time)
	case EventIdentityReplacementEnded:
		var pl IdentityReplacementEnded
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyIdentityReplacementEndedTx(ctx, tx, e.TenantID, pl.IdentityID, pl.Reason, e.Time)
	case EventIdentityProfileChanged:
		var pl IdentityProfileChanged
		if err := decode(e, &pl); err != nil {
			return err
		}
		if use := pl.Approval; use != nil {
			if use.ResourceKind != "identity_profile" || use.ResourceID != pl.IdentityID || use.Action != "change" ||
				use.FromState != IdentityProfileApprovalState(pl.Previous) || use.ToState != pl.Profile || use.Reason != pl.Reason {
				return fmt.Errorf("projections: %s does not match its approval", e.Type)
			}
			if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *use, e.ID, e.Time); err != nil {
				return err
			}
		}
		return p.store.ApplyIdentityProfileChangedTx(ctx, tx, e.TenantID, pl.IdentityID, pl.Profile)
	case EventOwnershipConflictResolved:
		var pl OwnershipConflictResolved
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyOwnershipConflictResolvedTx(ctx, tx, e.TenantID, pl.ID, pl.ResolvedBy, pl.Resolution, pl.ResolvedAt)
	case EventPersonalKeysSet:
		return p.applyPersonalKeysSetTx(ctx, tx, e)
	case EventControlPlaneKeygenSet:
		var pl ControlPlaneKeygenSet
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyControlPlaneKeygenSetTx(ctx, tx, store.ControlPlaneKeygenPolicy{
			TenantID: e.TenantID, Enabled: pl.Enabled, Source: pl.Source, Reason: pl.Reason, SetBy: pl.SetBy,
			SetAt: pl.SetAt, Evidence: pl.Evidence,
		})
	case EventACMECAAPolicySet:
		var pl ACMECAAPolicySet
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyACMECAAPolicySetTx(ctx, tx, store.ACMECAAPolicy{
			TenantID: e.TenantID, IssuerDomain: pl.IssuerDomain, SetBy: pl.SetBy, SetAt: pl.SetAt,
		})
	case EventSingleOperatorSet:
		var pl SingleOperatorSet
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplySingleOperatorSetTx(ctx, tx, store.SingleOperatorPolicy{
			TenantID: e.TenantID, Enabled: pl.Enabled, SetBy: pl.SetBy, SetAt: pl.SetAt,
		})
	case EventSetupSecretIssued:
		var pl SetupSecretIssued
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplySetupSecretIssuedTx(ctx, tx, e.TenantID, store.SetupSecret{
			SecretID: pl.SecretID, Hash: pl.Hash, IssuedAt: pl.IssuedAt, ExpiresAt: pl.ExpiresAt, Delivery: pl.Delivery,
		})
	case EventSetupSecretRevoked:
		var pl SetupSecretRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplySetupSecretRevokedTx(ctx, tx, e.TenantID, pl.SecretID, pl.RevokedAt)
	case EventTenantRenamed:
		var pl TenantRenamed
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyTenantRenamedTx(ctx, tx, e.TenantID, pl.Name)
	case EventLocalSigninPolicySet:
		var pl LocalSigninPolicySet
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Enabled == nil {
			return errors.New("local sign-in policy needs an explicit enabled setting")
		}
		return p.store.ApplyLocalSigninPolicyTx(ctx, tx, e.TenantID, e.ID, e.Sequence, *pl.Enabled)
	case EventSetupIssuerSelected:
		var pl SetupIssuerSelected
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplySetupIssuerSelectionTx(ctx, tx, e.TenantID, pl.Source, pl.ID)
	case EventSetupGuideCompletionSet:
		var pl SetupGuideCompletionSet
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplySetupGuideCompletionTx(ctx, tx, e.TenantID, pl.Completed)
	case EventKeyBackupReminder:
		var pl KeyBackupReminder
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyKeyBackupReminderTx(ctx, tx, e.TenantID, e.ID, pl.Day)
	case EventKeyBackupConfirmed:
		var pl KeyBackupConfirmed
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyKeyBackupConfirmedTx(ctx, tx, e.TenantID)
	case EventInstallClaimed:
		var pl InstallClaimed
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyInstallClaimedTx(ctx, tx, e.TenantID, pl.SecretID, pl.ClaimedBy, pl.ClaimDigest, pl.ClaimedAt)
	case EventProviderPermissionsSet:
		var pl ProviderPermissionsSet
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyProviderPermissionsSetTx(ctx, tx, store.ProviderPermissions{
			TenantID: e.TenantID, Operations: pl.Operations, SetBy: pl.SetBy, SetAt: pl.SetAt, ByHost: pl.ByHost,
			WorkRoles: pl.WorkRoles, MaxHostTokenHours: pl.MaxHostTokenHours,
		})
	case EventProviderWorkOpened:
		var pl ProviderWorkChanged
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyProviderWorkOpenedTx(ctx, tx, e.TenantID, store.ProviderWork{
			ID: pl.ID, OperatorID: pl.OperatorID, Operator: pl.Operator, Role: pl.Role, Reason: pl.Reason,
			OpenedAt: pl.At, ExpiresAt: pl.ExpiresAt,
		})
	case EventProviderWorkEnded:
		var pl ProviderWorkChanged
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyProviderWorkEndedTx(ctx, tx, e.TenantID, pl.ID, pl.EndedBy, pl.At)
	case EventProviderHostAction:
		return nil
	case EventProviderWorkAction:
		var pl ProviderWorkChanged
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyProviderWorkActionTx(ctx, tx, e.TenantID, pl.ID, e.Sequence, store.ProviderWorkAction{At: pl.At, Action: pl.Action, Path: pl.Path})
	case EventProviderAccessPolicySet:
		var pl ProviderAccessPolicySet
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyProviderAccessPolicySetTx(ctx, tx, store.ProviderAccessPolicy{
			TenantID: e.TenantID, RequireTenantConsent: pl.RequireTenantConsent, Approvals: pl.Approvals, SetBy: pl.SetBy, SetAt: pl.SetAt,
		})
	case EventProviderAccessConsented:
		var pl ProviderAccessConsented
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.GrantID == "" || pl.Subject == "" {
			return fmt.Errorf("projections: %s requires grant_id and subject", e.Type)
		}
		return p.store.ApplyProviderAccessConsentedTx(ctx, tx, store.ProviderAccessConsent{
			TenantID: e.TenantID, GrantID: pl.GrantID, Subject: pl.Subject, Approve: pl.Approve, Reason: pl.Reason, DecidedAt: pl.DecidedAt,
		})

	case EventTicketIntakeConfigured:
		var pl TicketIntakeConfigured
		if err := decode(e, &pl); err != nil {
			return err
		}
		configuredBy := ""
		if e.Actor != nil {
			configuredBy = e.Actor.Subject
		}
		schedule := store.TicketIntakeSchedule{
			Name: pl.Name, OwnerField: pl.OwnerField,
			ConfiguredBy: configuredBy, ConfigRevision: e.ID,
			System: pl.System, InstanceURL: pl.InstanceURL, TokenRef: pl.TokenRef,
			SNTable: pl.SNTable, JiraProject: pl.JiraProject, Query: pl.Query,
			SubjectField: pl.SubjectField, ProfileField: pl.ProfileField,
			RequesterField: pl.RequesterField, JustificationField: pl.JustificationField,
			IntervalSeconds: pl.IntervalSeconds, Enabled: pl.Enabled,
			AllowPrivateEndpoint: pl.AllowPrivate, PrivateEgressCIDRs: pl.PrivateCIDRs,
		}
		if pl.ReauthorizeOnly {
			return p.store.ApplyTicketIntakeReauthorizedTx(ctx, tx, e.TenantID, schedule)
		}
		return p.store.ApplyTicketIntakeConfiguredTx(ctx, tx, e.TenantID, schedule)
	case EventTicketIntakeSweepDispatched:
		var pl TicketIntakeSweepDispatched
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyTicketIntakeSweepDispatchedTx(ctx, tx, e.TenantID, pl.Intent, pl.DispatchedAt)
	case EventTicketIntakeSweepPageObserved:
		var pl TicketIntakeSweepPageObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyTicketIntakeSweepPageTx(ctx, tx, e.TenantID, store.TicketIntakeSweepPage{
			Schedule: pl.Intent.Schedule, System: pl.Intent.System, SweepID: pl.Intent.SweepID, Cursor: pl.Intent.Cursor,
			ReadBefore: pl.Intent.ReadCount, PageLimit: pl.Intent.PageLimit, ObservedAt: pl.ObservedAt,
			ReadCount: pl.ReadCount, ExpectedCount: pl.ExpectedCount, Complete: pl.Complete,
			NextCursor: pl.NextCursor, Eligible: pl.Eligible, Skipped: pl.Skipped,
		})
	case EventTicketIntakeSweepFailed:
		var pl TicketIntakeSweepFailed
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyTicketIntakeSweepFailedTx(ctx, tx, e.TenantID, pl.System, pl.SweepID, pl.Cursor, pl.FailedAt, pl.Detail, pl.Schedule)
	case EventTicketIntakeDeleted:
		var pl TicketIntakeDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyTicketIntakeDeletedTx(ctx, tx, e.TenantID, pl.System, pl.Name)
	case EventEnrollmentDiagnosticObserved:
		var pl EnrollmentDiagnosticObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if e.SchemaVersion == 1 && pl.DiagnosticID == "" {
			pl.DiagnosticID = "legacy:" + pl.Protocol + ":" + pl.Step + ":" + pl.Cause
		}
		if err := validateEnrollmentDiagnosticObserved(pl); err != nil {
			return err
		}
		if pl.RefinedCause != "" {
			if pl.Cause != "unknown" || !enrollmentdiag.KnownCause(pl.RefinedCause) {
				return fmt.Errorf("projections: enrollment diagnostic refined cause %q is not known", pl.RefinedCause)
			}
			pl.Cause, pl.Remediation = pl.RefinedCause, pl.RefinedRemediation
		}
		return p.store.ApplyEnrollmentDiagnosticObservedTx(ctx, tx, store.EnrollmentDiagnostic{
			TenantID: e.TenantID, DiagnosticID: pl.DiagnosticID, Protocol: pl.Protocol, Step: pl.Step, Cause: pl.Cause,
			Summary: pl.Summary, Remediation: pl.Remediation,
			OperationRef: pl.OperationRef, IdentityRef: pl.IdentityRef, EndpointRef: pl.EndpointRef,
			VerificationKind: pl.VerificationKind, VerificationAddress: pl.VerificationAddress,
			VerificationServerName: pl.VerificationServerName,
			Actionable:             pl.Cause != "unknown" && strings.TrimSpace(pl.Remediation) != "",
			ObservedAt:             e.Time, SourceEventID: e.ID, EventSequence: e.Sequence,
		})
	case EventEnrollmentDiagnosticVerificationQueued:
		var pl EnrollmentDiagnosticVerificationQueued
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.DiagnosticID == "" || pl.VerificationEndpointID == "" || pl.Address == "" || pl.ExpectedFingerprint == "" {
			return fmt.Errorf("projections: %s requires diagnostic, endpoint, address, and expected fingerprint", e.Type)
		}
		return p.store.ApplyEnrollmentDiagnosticVerificationQueuedTx(ctx, tx, e.TenantID,
			pl.DiagnosticID, pl.VerificationEndpointID, pl.ExpectedFingerprint, e.Time, e.Sequence)
	case EventADCSDatabaseCollectionRequested:
		// A162: audit evidence of the request; its status is the outbox row
		// written in the same transaction.
		return nil
	case EventRogueCertificateRevocationRequested:
		var pl RogueCertificateRevocationRequested
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyRogueCertificateRevocationRequestedTx(ctx, tx, store.RogueCertificateRevocation{
			TenantID: e.TenantID, DiscoveryID: pl.DiscoveryID, AuthorityID: pl.AuthorityID, RequestEventID: e.ID,
			Serial: pl.Serial, Reason: pl.Reason, RequestedAt: e.Time,
		}, e.Sequence)
	case EventRogueCertificateRevokedAtIssuer:
		var pl RogueCertificateRevokedAtIssuer
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyRogueCertificateRevokedAtIssuerTx(ctx, tx, e.TenantID, pl.DiscoveryID, pl.AuthorityID,
			pl.RequestEventID, e.Time, e.Sequence)
	case EventADCSDatabaseIngested:
		var pl ADCSDatabaseIngested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := p.store.ApplyADCSDatabaseIngestedTx(ctx, tx, store.ADCSDatabaseSummary{
			TenantID: e.TenantID, CAConfig: pl.CAConfig,
			Issued: pl.Issued, Pending: pl.Pending, Revoked: pl.Revoked,
			Denied: pl.Denied, Failed: pl.Failed, Unknown: pl.Unknown,
			Unparsed: pl.Unparsed, Total: pl.Total,
			RowsRead: pl.RowsRead, RowsRejected: pl.RowsRejected,
			Source: pl.Source, LastError: pl.LastError, IngestedAt: e.Time,
		}, e.Sequence); err != nil || !pl.PendingListed {
			return err
		}
		// N1-L2: the read's pending requests replace the CA's previous list.
		requests := make([]store.ADCSPendingRequest, 0, len(pl.PendingRequests))
		for _, r := range pl.PendingRequests {
			requests = append(requests, store.ADCSPendingRequest{RequestID: r.RequestID, Template: r.Template, CommonName: r.CommonName, Requester: r.Requester})
		}
		return p.store.ReplaceADCSPendingRequestsTx(ctx, tx, e.TenantID, pl.CAConfig, requests, pl.PendingTruncated, e.Time, e.Sequence)
	case EventEdgeSegmentPolicySet:
		var pl EdgeSegmentPolicySet
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyEdgeSegmentPolicyTx(ctx, tx, store.EdgeSegmentPolicy{
			TenantID: e.TenantID, SegmentID: pl.SegmentID, Enabled: pl.Enabled,
			AttestationRootsPEM: pl.AttestationRootsPEM,
			PermittedDNSDomains: pl.PermittedDNSDomains,
			ExcludedDNSDomains:  pl.ExcludedDNSDomains,
			AllowedKeyProviders: pl.AllowedKeyProviders,
			RenewalEnabled:      pl.RenewalEnabled, RenewalWindowDays: pl.RenewalWindowDays,
			PKCS11AttestationRootsPEM: pl.PKCS11AttestationRootsPEM, RequirePKCS11Attestation: pl.RequirePKCS11Attestation,
			UpdatedAt: e.Time,
		}, e.Sequence)
	case EventEdgeDelegationIssued:
		var pl EdgeDelegationIssued
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := p.store.ApplyEdgeDelegationIssuedTx(ctx, tx, store.EdgeDelegation{
			TenantID: e.TenantID, ID: pl.ID, SegmentID: pl.SegmentID, CAID: pl.CAID,
			Host: pl.Host, CommonName: pl.CommonName, Serial: pl.Serial,
			CertificatePEM:      pl.CertificatePEM,
			PermittedDNSDomains: pl.PermittedDNSDomains,
			ExcludedDNSDomains:  pl.ExcludedDNSDomains,
			AttestedKeySHA256:   pl.AttestedKeySHA256, AttestationCertSHA256: pl.AttestationCertSHA256,
			CSRKeySHA256: pl.CSRKeySHA256, KeyProvider: pl.KeyProvider, KeyStorage: pl.KeyStorage,
			KeyExportable: pl.KeyExportable, CustodyAssurance: pl.CustodyAssurance,
			NotBefore: pl.NotBefore, NotAfter: pl.NotAfter, RenewedFrom: pl.RenewedFrom, CreatedAt: e.Time,
			TokenAttestationRootSHA256:  tokenAttestationField(pl.TokenAttestation, func(t *EdgeTokenAttestation) string { return t.RootSHA256 }),
			TokenAttestationSerial:      tokenAttestationField(pl.TokenAttestation, func(t *EdgeTokenAttestation) string { return t.Serial }),
			TokenAttestationPINPolicy:   tokenAttestationField(pl.TokenAttestation, func(t *EdgeTokenAttestation) string { return t.PINPolicy }),
			TokenAttestationTouchPolicy: tokenAttestationField(pl.TokenAttestation, func(t *EdgeTokenAttestation) string { return t.TouchPolicy }),
		}, e.Sequence); err != nil {
			return err
		}
		// The delegated CA's certificate is an issuance OF THE PARENT CA, so it
		// joins the parent's issued ledger: OCSP answers for it and revoking
		// the delegation from the brain rides the existing CRL machinery.
		if err := p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, e.Time); err != nil {
			return err
		}
		// The initial signed CRL and OCSP responder must be usable as soon as
		// the parent CA's new delegated serial is visible. The intent is in
		// this event transaction, and replay preserves a delivered intent.
		return p.store.EnsureCertificateCRLPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID)
	case EventEdgeDelegationRevoked:
		var pl EdgeDelegationRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		revokedAt := pl.RevokedAt
		if revokedAt.IsZero() {
			revokedAt = e.Time
		}
		if err := p.store.ApplyEdgeDelegationRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.Reason, revokedAt, e.Sequence); err != nil {
			return err
		}
		if err := p.store.RevokeIssuedCertTx(ctx, tx, e.TenantID, pl.CAID, pl.Serial, 0, revokedAt); err != nil {
			return err
		}
		// The ledger alone does not update the signed CRL served to clients.
		// Publish that exact parent's new status from a durable outbox intent.
		return p.store.EnsureCertificateCRLPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID)
	case EventEdgeIssuanceReconciled:
		var pl EdgeIssuanceReconciled
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := p.store.ApplyEdgeIssuanceReconciledTx(ctx, tx, store.EdgeIssuance{
			TenantID: e.TenantID, DelegationID: pl.DelegationID, Serial: pl.Serial,
			Subject: pl.Subject, DNSNames: pl.DNSNames,
			NotBefore: pl.NotBefore, NotAfter: pl.NotAfter,
			IssuedAt: pl.IssuedAt, ReconciledAt: e.Time,
			WithinConstraints: pl.WithinConstraints, Violation: pl.Violation,
		}, e.Sequence); err != nil {
			return err
		}
		// The leaf exists in the world whether or not it honored the
		// constraints, so it enters the inventory either way; hiding a
		// violating certificate from the estate would compound the violation
		// with invisibility. The row id derives from (tenant, fingerprint) so
		// replaying the event converges on the same row.
		notBefore, notAfter := pl.NotBefore, pl.NotAfter
		return p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
			ID:       uuid.NewSHA1(edgeIssuanceCertNamespace, []byte(e.TenantID+"\x00"+pl.Fingerprint)).String(),
			TenantID: e.TenantID, Subject: pl.Subject, SANs: pl.DNSNames,
			Serial: pl.Serial, Fingerprint: pl.Fingerprint,
			NotBefore: &notBefore, NotAfter: &notAfter,
			Source:         "edge-delegation",
			CertificateDER: pl.CertificateDER, CertificatePEM: []byte(pl.CertificatePEM),
			CreatedAt:  e.Time,
			ObservedBy: pl.Host, ObservedKind: "edge-reconcile", LastSeenAt: &e.Time,
		})
	case EventMDMPollConfigured:
		var pl MDMPollConfigured
		if err := decode(e, &pl); err != nil {
			return err
		}
		schedule := store.MDMPollSchedule{
			MDM: pl.MDM, BaseURL: pl.BaseURL, TokenRef: pl.TokenRef, Filter: pl.Filter,
			RequiredAgentID: pl.RequiredAgentID,
			IntervalSeconds: pl.IntervalSeconds, Enabled: pl.Enabled,
			AllowPrivateEndpoint: pl.AllowPrivate, PrivateEgressCIDRs: pl.PrivateCIDRs,
			Execution: pl.Execution, RenewalWindowDays: pl.RenewalWindowDays,
		}
		if cc := pl.ClientCredentials; cc != nil {
			schedule.EntraAuthority, schedule.EntraDirectoryTenantID, schedule.EntraClientID = cc.Authority, cc.DirectoryTenantID, cc.ClientID
		}
		if jc := pl.JamfAPIClient; jc != nil {
			schedule.JamfClientID = jc.ClientID
		}
		schedule.JamfMobileDevices = pl.JamfMobileDevices && pl.MDM == "jamf"
		// C0376: the event's actor is whose read authority each redemption
		// of the token re-checks.
		if e.Actor != nil {
			schedule.ConfiguredBy = e.Actor.Subject
		}
		return p.store.ApplyMDMPollConfiguredTx(ctx, tx, e.TenantID, schedule)
	case EventMDMDeviceCorrelated:
		var pl MDMDeviceCorrelated
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyMDMDeviceCorrelatedTx(ctx, tx, store.MDMDeviceCorrelation{
			TenantID: e.TenantID, MDM: pl.MDM, MDMDeviceID: pl.MDMDeviceID,
			DeviceName: pl.DeviceName, SerialNumber: pl.SerialNumber,
			TransactionID: pl.TransactionID, IdentityID: pl.IdentityID,
			InstallState: pl.InstallState, InstallDetail: pl.InstallDetail,
			ObservedAt: pl.ObservedAt,
		})
	case EventIssuanceRequestOpened:
		var pl IssuanceRequestOpened
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{
			ID: pl.ID, TenantID: e.TenantID, Subject: pl.Subject, Profile: pl.Profile,
			IssuerSource: pl.IssuerSource, IssuerID: pl.IssuerID, IssuerName: pl.IssuerName,
			OwnerID: pl.OwnerID, CSRPEM: pl.CSRPEM, Requester: pl.Requester, Justification: pl.Justification,
			Origin: pl.Origin, TicketRef: pl.TicketRef, TicketSource: pl.TicketSource, ExpiresAt: pl.ExpiresAt, CreatedAt: e.Time,
		})
	case EventIssuanceRequestDecided:
		var pl IssuanceRequestDecided
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := p.store.ApplyIssuanceRequestDecisionTx(ctx, tx, e.TenantID, pl.ID, pl.Status,
			pl.DecidedBy, pl.Reason, pl.IdentityID, pl.SoleOperator, pl.DecidedAt, pl.CSRSHA256); err != nil {
			return err
		}
		// P13-L1: the decision goes back to a ServiceNow ticket as a work note.
		return p.queueTicketNoteTx(ctx, tx, e.TenantID, pl.ID, pl.Status)
	case EventIssuanceRequestPrepared:
		var pl IssuanceRequestPrepared
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyIssuanceRequestPreparedTx(ctx, tx, e.TenantID, pl.ID, pl.IdentityID)
	case EventFirstIssuanceRetryRequested:
		var pl store.FirstIssuanceRetryReceipt
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.EventID != e.ID {
			return store.ErrIdempotencyConflict
		}
		if _, ok := OutboxRowAt(e.TenantID, e.Type, e.SchemaVersion, pl.OutboxRef); !ok {
			return fmt.Errorf("projections: %s outbox field does not match its schema version", e.Type)
		}
		return p.store.ApplyFirstIssuanceRetryRequestedTx(ctx, tx, e.TenantID, pl)
	case EventIssuanceRequestIssued:
		var pl IssuanceRequestIssued
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := p.store.ApplyIssuanceRequestIssuedTx(ctx, tx, e.TenantID, pl.ID, pl.IdentityID, pl.IssuedBy, pl.IssuedAt); err != nil {
			return err
		}
		return p.queueTicketNoteTx(ctx, tx, e.TenantID, pl.ID, "issued")
	case EventOwnershipReconciled:
		var pl OwnershipReconciled
		if err := decode(e, &pl); err != nil {
			return err
		}
		fields := make(map[string]string, len(pl.Applied))
		for _, c := range pl.Applied {
			fields[c.Field] = c.Value
		}
		conflicts := make([]store.OwnershipConflict, 0, len(pl.Conflicts))
		for _, c := range pl.Conflicts {
			conflicts = append(conflicts, store.OwnershipConflict{
				OwnerID: pl.OwnerID, Field: c.Field,
				CurrentValue: c.CurrentValue, CurrentSource: c.CurrentSource,
				IncomingValue: c.IncomingValue, IncomingSource: c.IncomingSource,
				IncomingRef: c.IncomingRef, CurrentAttested: c.CurrentAttested,
			})
		}
		return p.store.ApplyOwnershipReconciledTx(ctx, tx, e.TenantID, e.ID, pl.OwnerID,
			fields, pl.Source, pl.SourceRef, pl.ObservedAt, conflicts)
	case EventCMDBScheduleConfigured:
		var pl CMDBScheduleConfigured
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyCMDBScheduleConfiguredTx(ctx, tx, e.TenantID, store.CMDBReconcileSchedule{
			InstanceURL: pl.InstanceURL, TokenRef: pl.TokenRef, CIQuery: pl.CIQuery,
			AllowPrivateEndpoint: pl.AllowPrivateEndpoint,
			IntervalSeconds:      pl.IntervalSeconds, Enabled: pl.Enabled,
			Execution: pl.Execution,
		})
	case EventCMDBSweepDispatched:
		var pl CMDBSweepDispatched
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyCMDBSweepDispatchedTx(ctx, tx, e.TenantID, pl.Intent, pl.DispatchedAt)
	case EventCMDBSweepPageObserved:
		var pl CMDBSweepPageObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		observations := make([]store.CMDBCIObservation, 0, len(pl.Observations))
		for _, observation := range pl.Observations {
			observations = append(observations, store.CMDBCIObservation{
				SourceRef: observation.SourceRef, OwnerID: observation.OwnerID,
				ApplicationID: observation.ApplicationID, Service: observation.Service,
				BusinessUnit: observation.BusinessUnit, Environment: observation.Environment,
			})
		}
		return p.store.ApplyCMDBSweepPageObservedTx(ctx, tx, e.TenantID, store.CMDBSweepPage{
			SweepID: pl.Intent.SweepID, AfterSysID: pl.Intent.AfterSysID,
			ReadBefore: pl.Intent.ReadCount, PageLimit: pl.Intent.PageLimit,
			ObservedAt: pl.ObservedAt, Observations: observations, ReadCount: pl.ReadCount,
			ExpectedCount: pl.ExpectedCount, Complete: pl.Complete,
		})
	case EventCMDBSweepFailed:
		var pl CMDBSweepFailed
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyCMDBSweepFailedTx(ctx, tx, e.TenantID, pl.SweepID, pl.AfterSysID, pl.FailedAt, pl.Detail)
	case EventOwnerDeleted:
		var pl OwnerDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.DeleteOwnerTx(ctx, tx, e.TenantID, pl.ID)
	case EventIssuerCreated:
		var pl IssuerCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyIssuerCreatedTx(ctx, tx, store.Issuer{
			ID: pl.ID, TenantID: e.TenantID, Kind: store.IssuerKind(pl.Kind), Name: pl.Name,
			Chain: pl.Chain, PublicKey: pl.PublicKey, Internal: pl.Internal, CreatedAt: e.Time,
		})
	case EventIdentityCreated:
		var pl IdentityCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyIdentityCreatedTx(ctx, tx, store.Identity{
			ID: pl.ID, TenantID: e.TenantID, Kind: store.IdentityKind(pl.Kind), Name: pl.Name,
			OwnerID: pl.OwnerID, IssuerID: pl.IssuerID, Status: initialIdentityStatus,
			Attributes: pl.Attributes, CreatedAt: e.Time,
		})
	case EventCertificateRecorded:
		var pl CertificateRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		// Source changes on later observations; the issuer does not.
		externalIssuerID := AuthenticatedExternalIssuer(e, pl)
		if (schemaVersionOf(e) == CertificateObservationEventSchemaVersion) != pl.ObservationOnly {
			return fmt.Errorf("projections: %s observation marker/schema mismatch", e.Type)
		}
		anchoredSchema := schemaVersionOf(e) == CertificateValidityEventSchemaVersion
		if (pl.ValidityAnchor != nil) != anchoredSchema && schemaVersionOf(e) != CertificateAgentCSRRefSchemaVersion {
			return fmt.Errorf("projections: %s validity anchor/schema mismatch", e.Type)
		}
		if err := validateCertificateAgentCSRKeySchema(e, pl); err != nil {
			return err
		}
		if len(pl.RetiresIDs) > 0 && (schemaVersionOf(e) == CertificateApprovalEventSchemaVersion ||
			schemaVersionOf(e) == CertificateObservationEventSchemaVersion) {
			return fmt.Errorf("projections: %s schema version %d cannot retire certificates", e.Type, schemaVersionOf(e))
		}
		approvedSchema := schemaVersionOf(e) == CertificateApprovalEventSchemaVersion
		if (pl.Approval != nil) != approvedSchema || (pl.ApprovalBinding != nil) != approvedSchema {
			return fmt.Errorf("projections: %s approval payload/schema mismatch", e.Type)
		}
		if approvedSchema {
			if err := p.resolveApprovedCertificateFenceUseTx(ctx, tx, e, &pl); err != nil {
				return err
			}
			if err := p.validateApprovedCertificateTx(ctx, tx, e, pl); err != nil {
				return err
			}
			if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *pl.Approval, e.ID, e.Time); err != nil {
				return err
			}
		}
		// Owner decision 2026-10-24: an event from before its path recorded
		// custody may still prove the origin by its shape; the row then says
		// which rule derived it and from which event.
		keyOrigin, derivation, proofEventID := pl.KeyOrigin, "", ""
		if rule, derived := DeriveKeyOrigin(e, pl); derived {
			keyOrigin, derivation, proofEventID = string(rule.Origin()), string(rule), e.ID
		}
		// Q4-L2: an agent broker issuance from before Q4 recorded no
		// requester in its payload. Its event's recorded actor is the
		// authenticated principal whose request issued it, so that names the
		// requester, and the issuance says it was derived. One whose event
		// recorded no actor keeps none.
		broker := pl.BrokerIssuance
		if broker != nil && broker.RequestedBy == "" && e.Actor != nil && strings.TrimSpace(e.Actor.Subject) != "" {
			derived := *broker
			derived.RequestedBy, derived.RequestedBySource = strings.TrimSpace(e.Actor.Subject), store.BrokerRequesterFromEventActor
			broker = &derived
		}
		if err := p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
			ID: pl.ID, TenantID: e.TenantID, CAID: pl.CAID, OwnerID: pl.OwnerID, Subject: pl.Subject, SANs: pl.SANs,
			Issuer: pl.Issuer, Serial: pl.Serial, Fingerprint: pl.Fingerprint, KeyAlgorithm: pl.KeyAlgorithm,
			KeyBits: pl.KeyBits, SignatureAlgorithm: pl.SignatureAlgorithm,
			NotBefore: pl.NotBefore, NotAfter: pl.NotAfter, DeploymentLocation: pl.DeploymentLocation,
			ValidityAnchor: pl.ValidityAnchor,
			Source:         pl.Source, ObservationOnly: pl.ObservationOnly || strings.HasPrefix(pl.Source, "discovery:"), IssuingExternalCAID: externalIssuerID,
			CertificateDER: pl.CertificateDER, CertificatePEM: pl.CertificatePEM,
			IssuanceResponse:       pl.IssuanceResponse,
			IssuanceIdempotencyKey: pl.IssuanceIdempotencyKey, IssuanceRequestBinding: pl.IssuanceRequestBinding,
			BrokerIssuance: broker,
			ReplacesID:     pl.ReplacesID, RetiresIDs: pl.RetiresIDs, CreatedAt: e.Time,
			// B5/B2: the custody claim is projected like any other field, so a
			// Rebuild() reproduces it. Without this the column stayed empty no
			// matter what the issuing path recorded.
			KeyOrigin:             keyOrigin,
			KeyStorage:            pl.KeyStorage,
			KeyExportable:         pl.KeyExportable,
			KeyGeneratedBy:        pl.KeyGeneratedBy,
			KeyOriginDerivation:   derivation,
			KeyOriginProofEventID: proofEventID,
			EnrollmentProtocol:    pl.EnrollmentProtocol,
			IssuanceProfile:       pl.IssuanceProfile,
			Imported:              importedByAPerson(pl),
		}); err != nil {
			return err
		}
		if pl.CAID != "" && pl.Serial != "" {
			if err := p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, e.Time); err != nil {
				return err
			}
		}
		if approvedSchema {
			semanticDigest, err := ApprovedCertificateSemanticDigest(e, pl)
			if err != nil {
				return err
			}
			return p.store.CompleteApprovedTargetFenceTx(ctx, tx, e.TenantID,
				store.ApprovedTargetEphemeralCertificate, pl.ApprovalBinding.ClientRequestIDSHA256,
				e.ID, e.Type, schemaVersionOf(e), e.Time, []byte(semanticDigest))
		}
		return nil
	case EventCertificateCustodyAttested:
		var pl CertificateCustodyAttested
		if err := decode(e, &pl); err != nil {
			return err
		}
		record := custody.Record{
			Origin: custody.KeyOrigin(pl.KeyOrigin), Storage: custody.StorageClass(pl.KeyStorage),
			Exportable: custody.Exportability(pl.KeyExportable), GeneratedBy: pl.KeyGeneratedBy,
		}
		if _, jobOK := pl.Job(e.TenantID, schemaVersionOf(e)); !jobOK {
			return errors.New("projections: certificate custody job is not an outbox row of this tenant")
		}
		if strings.TrimSpace(pl.Fingerprint) == "" || strings.TrimSpace(pl.Agent) == "" ||
			pl.JobRef <= 0 || pl.Attempt <= 0 || !record.Complete() ||
			(record.Origin != custody.OriginHostAgent && record.Origin != custody.OriginAppliance && !deviceHeldHostKeyReceipt(record)) ||
			record.GeneratedBy != pl.Agent ||
			!custody.ValidOrigin(record.Origin) || !custody.ValidStorage(record.Storage) ||
			!custody.ValidExportability(record.Exportable) ||
			strings.TrimSpace(pl.ReceiptStatement) == "" || strings.TrimSpace(pl.ReceiptSignature) == "" ||
			strings.TrimSpace(pl.ReceiptSignerFingerprint) == "" {
			return errors.New("projections: certificate custody attestation is incomplete")
		}
		return p.store.ApplyCertificateCustodyAttestedTx(ctx, tx, e.TenantID, pl.Fingerprint, record)
	case EventCertificateCustodyDeviceAttested:
		var pl CertificateCustodyDeviceAttested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if strings.TrimSpace(pl.Fingerprint) == "" ||
			(pl.Source != CertificateDeviceAttestationSourceACME && pl.Source != CertificateDeviceAttestationSourceHostAgentTPM) ||
			pl.Format != "tpm-webauthn" || strings.TrimSpace(pl.KeyGeneratedBy) == "" ||
			len(pl.Credential) == 0 || len(pl.Binding) == 0 || len(pl.PublicKeySHA256) != 32 ||
			len(pl.AttestationCertificateSHA256) != 32 || len(pl.TrustedRootsSHA256) != 32 || pl.VerifiedAt.IsZero() {
			return errors.New("projections: certificate device attestation is incomplete")
		}
		return p.store.ApplyCertificateDeviceCustodyTx(ctx, tx, e.TenantID, pl.Fingerprint, pl.KeyGeneratedBy,
			store.CertificateKeyAttestation{
				EventID: e.ID, Source: pl.Source, Format: pl.Format,
				Credential: pl.Credential, Binding: pl.Binding, PublicKeySHA256: pl.PublicKeySHA256,
				AttestationCertificateSHA256: pl.AttestationCertificateSHA256,
				TrustedRootsSHA256:           pl.TrustedRootsSHA256, VerifiedAt: pl.VerifiedAt,
			})
	case EventCertificateRevoked:
		var pl CertificateRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		revokedAt := pl.RevokedAt
		if revokedAt.IsZero() {
			revokedAt = e.Time
		}
		if err := p.store.SetCertificateRevokedTx(ctx, tx, e.TenantID, pl.Fingerprint, pl.Reason, revokedAt); err != nil {
			return err
		}
		if pl.CAID == "" || pl.Serial == "" {
			return nil
		}
		if err := p.store.RevokeIssuedCertTx(ctx, tx, e.TenantID, pl.CAID, pl.Serial, pl.ReasonCode, revokedAt); err != nil {
			return err
		}
		if err := p.store.EnsureManagedRevocationPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID); err != nil {
			return err
		}
		return p.store.CompleteCertificateRevocationAuthorityTx(ctx, tx, e, nil)
	case EventCertificateRevocationBatchApplied:
		return p.applyCertificateRevocationBatchTx(ctx, tx, e)
	case EventIdentityHandOverBatchAuthorized:
		return p.applyIdentityHandOverBatchAuthorizedTx(ctx, tx, e)
	case EventIdentityRevocationBatchAuthorized:
		return p.applyIdentityRevocationBatchAuthorizedTx(ctx, tx, e)
	case EventCertificateSubjectKeyCompromised:
		return p.applyCertificateSubjectKeyCompromisedTx(ctx, tx, e)
	case EventCertificateExpiring:
		var pl struct {
			CertificateID string    `json:"certificate_id"`
			Serial        string    `json:"serial"`
			NotAfter      time.Time `json:"not_after"`
		}
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.RestoreCertificateAlertTx(ctx, tx, e.TenantID, pl.CertificateID, pl.Serial, pl.NotAfter, e.Time)
	case EventCertificateSuperseded:
		var pl CertificateSuperseded
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.SetCertificateSupersededTx(ctx, tx, e.TenantID, pl.Fingerprint, pl.RenewedAt)
	case EventCertificateReprotectionCutover:
		var pl CertificateReprotectionCutover
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := validateCertificateReprotectionCutoverEvent(e, pl); err != nil {
			return err
		}
		return p.store.ApplyCertificateReprotectionCutoverTx(ctx, tx, e.TenantID, pl, e.Time)
	case EventCAIssuedCertificate:
		if schemaVersionOf(e) == CASecretInventorySchemaVersion {
			var pl CASecretCertificateInventoried
			if err := decode(e, &pl); err != nil {
				return err
			}
			info, err := certinfo.Inspect(pl.CertificateDER)
			if err != nil {
				return fmt.Errorf("projections: PKI secret public leaf: %w", err)
			}
			if e.ID == "" || pl.CAID == "" || pl.Source != "pkisecret" || info.IsCA ||
				pl.Serial != info.SerialNumber || pl.Fingerprint != info.SHA256Fingerprint ||
				(pl.KeyOrigin != string(custody.OriginRequester) && pl.KeyOrigin != string(custody.OriginControlPlane)) ||
				cryptoboundary.VerifyLeafSignedByCA(pl.CertificateDER, pl.IssuerCertificateDER) != nil {
				return errors.New("projections: PKI secret inventory differs from exact issuer and custody evidence")
			}
			notBefore, notAfter := info.NotBefore, info.NotAfter
			if err := p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
				ID: SecretPKIInventoryID(e), TenantID: e.TenantID, CAID: pl.CAID,
				Subject: info.Subject, SANs: certificateInfoSANs(info), Issuer: info.Issuer,
				Serial: pl.Serial, Fingerprint: pl.Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
				NotBefore: &notBefore, NotAfter: &notAfter, Source: "issued",
				CertificateDER: pl.CertificateDER,
				CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pl.CertificateDER}),
				KeyOrigin:      pl.KeyOrigin, CreatedAt: e.Time,
			}); err != nil {
				return err
			}
			issuedAt := pl.IssuedAt
			if issuedAt.IsZero() {
				issuedAt = e.Time
			}
			if err := p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, issuedAt); err != nil {
				return err
			}
			return p.store.EnsureCertificateCRLPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID)
		}
		var pl CAIssuedCertificate
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CAID == "" || pl.Serial == "" {
			return fmt.Errorf("projections: %s requires ca_id and serial", e.Type)
		}
		issuedAt := pl.IssuedAt
		if issuedAt.IsZero() {
			issuedAt = e.Time
		}
		return p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, issuedAt)
	case EventCACertificateInventoryRecovered:
		var pl CACertificateInventoryRecovered
		if err := decode(e, &pl); err != nil {
			return err
		}
		info, err := certinfo.Inspect(pl.CertificateDER)
		if err != nil {
			return fmt.Errorf("projections: recovered PKI secret leaf: %w", err)
		}
		if pl.OriginalEventID == "" || len(pl.OriginalEventID) > 128 || e.ID == "" || pl.CAID == "" || info.IsCA ||
			pl.Serial != info.SerialNumber || pl.Fingerprint != info.SHA256Fingerprint ||
			(pl.Evidence != RecoveredFromRetainedLeaf && pl.Evidence != RecoveredFromOperatorLeaf &&
				pl.Evidence != RecoveredFromRetainedResponderLeaf && pl.Evidence != RecoveredFromOperatorManagedLeaf) ||
			cryptoboundary.VerifyLeafSignedByCA(pl.CertificateDER, pl.IssuerCertificateDER) != nil {
			return errors.New("projections: recovered PKI secret leaf differs from its exact issuer evidence")
		}
		if pl.Evidence == RecoveredFromOperatorManagedLeaf {
			// A209: an operator-supplied managed CA leaf must be signed by that
			// CA's stored certificate, not only by the issuer the event names.
			caPEM, err := p.store.CAAuthorityCertificateTx(ctx, tx, e.TenantID, pl.CAID)
			if err != nil {
				return fmt.Errorf("projections: recovered managed CA leaf issuer: %w", err)
			}
			caDER, err := certinfo.LeafDER(caPEM)
			if err != nil || !bytes.Equal(caDER, pl.IssuerCertificateDER) {
				return errors.New("projections: recovered managed CA leaf names an issuer other than the CA's stored certificate")
			}
		}
		// The original mint put this serial in the CA ledger; recovery adds
		// no serial, and binds to that mint when the ledger recorded it.
		mint, found, err := p.store.IssuedCertEventTx(ctx, tx, e.TenantID, pl.CAID, pl.Serial)
		if err != nil {
			return err
		}
		if !found || (mint.EventID != "" && mint.EventID != pl.OriginalEventID) {
			return errors.New("projections: recovered PKI secret leaf has no matching mint in the CA ledger")
		}
		notBefore, notAfter := info.NotBefore, info.NotAfter
		return p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
			ID: RecoveredInventoryID(e.TenantID, pl), TenantID: e.TenantID, CAID: pl.CAID,
			Subject: info.Subject, SANs: certificateInfoSANs(info), Issuer: info.Issuer,
			Serial: pl.Serial, Fingerprint: pl.Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
			NotBefore: &notBefore, NotAfter: &notAfter, Source: "issued",
			CertificateDER: pl.CertificateDER,
			CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pl.CertificateDER}),
			CreatedAt:      e.Time,
		})
	case EventCACertificateTakenBack:
		return p.applyCertificateTakenBackTx(ctx, tx, e)
	case EventCAEndEntityIssued:
		legacyManagedLeaf, err := LegacyManagedCALeafEvidence(e)
		if err != nil {
			return err
		}
		if legacyManagedLeaf {
			// Historical v2 managed-CA events already retained the public leaf.
			// Recover its inventory row from that same mint event rather than
			// appending a second issuance or guessing custody from a serial.
			var pl struct {
				CAIssuedCertificate
				Subject string `json:"subject"`
			}
			if err := decode(e, &pl); err != nil {
				return err
			}
			info, err := certinfo.Inspect(pl.CertificateDER)
			if err != nil {
				return fmt.Errorf("projections: historical managed CA leaf proof: %w", err)
			}
			if e.ID == "" || pl.CAID == "" || pl.Serial != info.SerialNumber ||
				pl.Fingerprint != info.SHA256Fingerprint || info.IsCA ||
				(pl.Subject != "" && pl.Subject != info.Subject) {
				return errors.New("projections: historical managed CA leaf differs from retained public evidence")
			}
			caPEM, err := p.store.CAAuthorityCertificateTx(ctx, tx, e.TenantID, pl.CAID)
			if err != nil {
				return fmt.Errorf("projections: historical managed CA issuer: %w", err)
			}
			caDER, err := certinfo.LeafDER(caPEM)
			if err != nil || cryptoboundary.VerifyLeafSignedByCA(pl.CertificateDER, caDER) != nil {
				return errors.New("projections: historical managed CA leaf has no exact issuer signature")
			}
			notBefore, notAfter := info.NotBefore, info.NotAfter
			if err := p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
				ID: LegacyManagedCAInventoryID(e), TenantID: e.TenantID, CAID: pl.CAID,
				Subject: info.Subject, SANs: certificateInfoSANs(info), Issuer: info.Issuer,
				Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
				KeyAlgorithm: info.KeyAlgorithm, NotBefore: &notBefore, NotAfter: &notAfter,
				Source: "issued", CertificateDER: pl.CertificateDER,
				CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pl.CertificateDER}),
				CreatedAt:      e.Time,
			}); err != nil {
				return err
			}
			issuedAt := pl.IssuedAt
			if issuedAt.IsZero() {
				issuedAt = e.Time
			}
			if err := p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, issuedAt); err != nil {
				return err
			}
			return p.store.EnsureCertificateCRLPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID)
		}
		if caevent.ManagedLeafInventoryVersion(schemaVersionOf(e)) {
			var pl CAEndEntityInventoried
			if err := decode(e, &pl); err != nil {
				return err
			}
			if err := ValidateManagedLeafApprovalBinding(pl, schemaVersionOf(e)); err != nil {
				return err
			}
			info, err := certinfo.Inspect(pl.CertificateDER)
			if err != nil {
				return fmt.Errorf("projections: managed CA leaf proof: %w", err)
			}
			publicDER, err := certinfo.LeafDER(pl.CertificatePEM)
			if err != nil {
				return fmt.Errorf("projections: managed CA public PEM: %w", err)
			}
			expectedSANs := append([]string{}, info.DNSNames...)
			expectedSANs = append(expectedSANs, info.IPAddresses...)
			expectedSANs = append(expectedSANs, info.EmailAddresses...)
			expectedSANs = append(expectedSANs, info.URIs...)
			if _, err := uuid.Parse(pl.ID); err != nil {
				return fmt.Errorf("projections: managed CA inventory ID: %w", err)
			}
			if pl.ID == "" || pl.CAID == "" || pl.Subject != info.Subject ||
				!reflect.DeepEqual(pl.SANs, expectedSANs) ||
				pl.Issuer != info.Issuer || pl.Serial != info.SerialNumber ||
				pl.Fingerprint != info.SHA256Fingerprint || pl.KeyAlgorithm != info.KeyAlgorithm ||
				pl.NotBefore == nil || !pl.NotBefore.Equal(info.NotBefore) ||
				pl.NotAfter == nil || !pl.NotAfter.Equal(info.NotAfter) ||
				!bytes.Equal(publicDER, pl.CertificateDER) || info.IsCA ||
				(!pl.MigrationExactAuthority && pl.KeyOrigin != string(custody.OriginRequester)) ||
				(pl.MigrationExactAuthority && pl.KeyOrigin != string(custody.OriginRequester) &&
					pl.KeyOrigin != string(custody.OriginHostAgent) && pl.KeyOrigin != string(custody.OriginAppliance) &&
					pl.KeyOrigin != string(custody.OriginControlPlane)) ||
				(pl.RotationRouted != (pl.RequestedCAID != "" && pl.RequestedCAID != pl.CAID)) ||
				(pl.MigrationExactAuthority && pl.RotationRouted) {
				return fmt.Errorf("projections: managed CA leaf inventory differs from signed public evidence")
			}
			caPEM, err := p.store.CAAuthorityCertificateTx(ctx, tx, e.TenantID, pl.CAID)
			if err != nil {
				return fmt.Errorf("projections: managed CA issuer: %w", err)
			}
			caDER, err := certinfo.LeafDER(caPEM)
			if err != nil {
				return fmt.Errorf("projections: managed CA issuer certificate: %w", err)
			}
			if err := cryptoboundary.VerifyLeafSignedByCA(pl.CertificateDER, caDER); err != nil {
				return fmt.Errorf("projections: managed CA leaf signature disagrees with issuer: %w", err)
			}
			if pl.Approval != nil {
				if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *pl.Approval, e.ID, e.Time); err != nil {
					return err
				}
			}
			if err := p.store.ApplyCertificateRecordedTx(ctx, tx, store.Certificate{
				ID: pl.ID, TenantID: e.TenantID, CAID: pl.CAID,
				Subject: pl.Subject, SANs: pl.SANs, Issuer: pl.Issuer, Serial: pl.Serial,
				Fingerprint: pl.Fingerprint, KeyAlgorithm: pl.KeyAlgorithm,
				NotBefore: pl.NotBefore, NotAfter: pl.NotAfter, Source: "issued",
				CertificateDER: pl.CertificateDER, CertificatePEM: pl.CertificatePEM,
				KeyOrigin: pl.KeyOrigin, CreatedAt: e.Time,
			}); err != nil {
				return err
			}
			if err := p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, e.Time); err != nil {
				return err
			}
			// The same event transaction makes first CRL publication durable.
			// A relying party can then read status before any revocation occurs;
			// retries and rebuilds retain one intent for this immutable event.
			return p.store.EnsureCertificateCRLPublicationTx(ctx, tx, e.TenantID, e.ID, pl.CAID)
		}
		var pl CAIssuedCertificate
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CAID == "" || pl.Serial == "" {
			return fmt.Errorf("projections: %s requires ca_id and serial", e.Type)
		}
		issuedAt := pl.IssuedAt
		if issuedAt.IsZero() {
			issuedAt = e.Time
		}
		return p.store.RecordIssuedCertEventTx(ctx, tx, e, pl.CAID, pl.Serial, issuedAt)
	case EventCAIntermediateCSRIssued:
		return p.applyCAIntermediateCSRIssuedTx(ctx, tx, e)
	case EventCACertificateRevoked:
		var pl CACertificateRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CAID == "" || pl.Serial == "" {
			return fmt.Errorf("projections: %s requires ca_id and serial", e.Type)
		}
		revokedAt := pl.RevokedAt
		if revokedAt.IsZero() {
			revokedAt = e.Time
		}
		return p.store.RevokeIssuedCertTx(ctx, tx, e.TenantID, pl.CAID, pl.Serial, pl.code(), revokedAt)
	case EventCACeremonyStarted:
		var pl CACeremonyStarted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CeremonyID == "" || pl.Purpose == "" || pl.Threshold < 1 {
			return fmt.Errorf("projections: %s requires ceremony_id, purpose, and positive threshold", e.Type)
		}
		return p.store.ApplyKeyCeremonyStartedTx(ctx, tx, store.KeyCeremony{
			ID: pl.CeremonyID, TenantID: e.TenantID, Purpose: pl.Purpose, Threshold: pl.Threshold,
			Status: "pending", Opener: pl.Opener, CreatedAt: e.Time, Reviewed: pl.Reviewed,
		})
	case EventCACeremonyApproved:
		var pl CACeremonyApproved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CeremonyID == "" || pl.Custodian == "" {
			return fmt.Errorf("projections: %s requires ceremony_id and custodian", e.Type)
		}
		return p.store.ApplyKeyCeremonyApprovalTx(ctx, tx, e.TenantID, pl.CeremonyID, pl.Custodian, e.ID, e.Sequence, e.Time, pl.SoleOperator)
	case EventCACeremonyCancelled:
		var pl CACeremonyCancelled
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyKeyCeremonyCancelledTx(ctx, tx, e.TenantID, pl.CeremonyID, pl.Actor, pl.Reason, e)
	case EventCARootCreated, EventCAAuthorityImported, EventCAIntermediateCreated:
		if schemaVersionOf(e) == 1 {
			// Legacy v1 create/import events were audit-only breadcrumbs emitted
			// after the SQL commit. They do not carry certificate row material, so
			// they cannot safely rebuild ca_authorities.
			return nil
		}
		var pl CAAuthorityCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		kind := pl.Kind
		switch e.Type {
		case EventCARootCreated:
			if kind == "" {
				kind = "root"
			}
			if kind != "root" {
				return fmt.Errorf("projections: %s requires root kind", e.Type)
			}
		case EventCAIntermediateCreated:
			if kind == "" {
				kind = "intermediate"
			}
			if kind != "intermediate" {
				return fmt.Errorf("projections: %s requires intermediate kind", e.Type)
			}
			if pl.ParentID == nil || *pl.ParentID == "" {
				return fmt.Errorf("projections: %s requires parent_id", e.Type)
			}
		case EventCAAuthorityImported:
			if kind != "root" && kind != "intermediate" {
				return fmt.Errorf("projections: %s requires root or intermediate kind", e.Type)
			}
		}
		if pl.CAID == "" || strings.TrimSpace(pl.CommonName) == "" || pl.CertificatePEM == "" ||
			pl.Serial == "" || pl.NotAfter.IsZero() || pl.CeremonyID == "" {
			return fmt.Errorf("projections: %s requires ca_id, common_name, certificate_pem, serial, not_after, and ceremony_id", e.Type)
		}
		if pl.SignerHandle == "" && (e.Type != EventCARootCreated || !pl.OfflineRoot) {
			return fmt.Errorf("projections: %s requires signer_handle unless offline_root is true", e.Type)
		}
		notAfter := pl.NotAfter
		return p.store.ApplyCAAuthorityCreatedTx(ctx, tx, store.CAAuthority{
			ID: pl.CAID, TenantID: e.TenantID, ParentID: pl.ParentID, CommonName: pl.CommonName,
			Kind: kind, Status: "active", CertificatePEM: pl.CertificatePEM, SignerHandle: pl.SignerHandle,
			Serial: pl.Serial, NotAfter: &notAfter, MaxPathLen: pl.MaxPathLen,
			PermittedDNSNames: pl.PermittedDNSNames, EKUs: pl.EKUs, CreatedAt: e.Time,
		}, pl.CeremonyID, e.Time)
	case EventCAAuthorityRotated:
		var pl CAAuthorityRotated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.PredecessorCAID == "" || pl.SuccessorCAID == "" {
			return fmt.Errorf("projections: %s requires predecessor_ca_id and successor_ca_id", e.Type)
		}
		return p.store.ApplyCAAuthorityRotatedTx(ctx, tx, e.TenantID, pl.PredecessorCAID, pl.SuccessorCAID)
	case EventCAAuthorityLastCRLPublished:
		var pl CAAuthorityLastCRLPublished
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.CeremonyID == "" || pl.NextUpdate.IsZero() {
			return fmt.Errorf("projections: %s requires the authority, ceremony and next update", e.Type)
		}
		return p.store.ApplyKeyCeremonyCompletedTx(ctx, tx, e.TenantID, pl.CeremonyID, e.Time)
	case EventCAAuthorityRevoked:
		var pl CAAuthorityRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.SignerHandle == "" || pl.Reason == "" || pl.CeremonyID == "" || pl.RevokedAt.IsZero() ||
			!cryptoboundary.ValidCRLReasonCode(pl.ReasonCode) || (pl.RevokedOnParentCRL && (pl.ParentID == "" || pl.Serial == "")) {
			return fmt.Errorf("projections: %s requires the authority, signer handle, reason, ceremony and revocation time", e.Type)
		}
		if err := p.store.ApplyCAAuthorityRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.Reason, pl.RevokedAt); err != nil {
			return err
		}
		if err := p.store.ApplyKeyCeremonyCompletedTx(ctx, tx, e.TenantID, pl.CeremonyID, e.Time); err != nil {
			return err
		}
		if pl.RevokedOnParentCRL {
			return p.store.RevokeIssuedCertTx(ctx, tx, e.TenantID, pl.ParentID, pl.Serial, pl.ReasonCode, pl.RevokedAt)
		}
		return nil
	case EventCAAuthorityRekeyed:
		var pl CAAuthorityRekeyed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.PredecessorCAID == "" || strings.TrimSpace(pl.CommonName) == "" || pl.Kind == "" ||
			pl.CertificatePEM == "" || (!pl.OfflineRoot && pl.SignerHandle == "") || pl.Serial == "" || pl.NotAfter.IsZero() {
			return fmt.Errorf("projections: %s requires a complete signer-backed or explicit offline-root successor authority", e.Type)
		}
		if pl.OfflineRoot && (pl.SignerHandle != "" || len(pl.NewSignedByPreviousDER) == 0 || len(pl.PreviousSignedByNewDER) == 0) {
			return fmt.Errorf("projections: %s offline-root successor requires no signer handle and both public cross-certificates", e.Type)
		}
		if err := p.store.ApplyCAAuthorityRekeyedTx(ctx, tx, store.CAAuthority{
			ID: pl.ID, TenantID: e.TenantID, ParentID: pl.ParentID, CommonName: pl.CommonName,
			Kind: pl.Kind, Status: "active", CertificatePEM: pl.CertificatePEM, SignerHandle: pl.SignerHandle,
			Serial: pl.Serial, NotAfter: &pl.NotAfter, MaxPathLen: pl.MaxPathLen,
			PermittedDNSNames: pl.PermittedDNSNames, EKUs: pl.EKUs, CreatedAt: e.Time,
		}, pl.PredecessorCAID, pl.CeremonyID); err != nil {
			return err
		}
		if pl.OfflineRoot {
			return p.store.ApplyCAOfflineRekeyReceiptTx(ctx, tx, store.CAOfflineRekeyReceipt{
				TenantID: e.TenantID, CeremonyID: pl.CeremonyID,
				PredecessorAuthorityID: pl.PredecessorCAID, SuccessorAuthorityID: pl.ID,
				NewSignedByPreviousDER: pl.NewSignedByPreviousDER,
				PreviousSignedByNewDER: pl.PreviousSignedByNewDER, CompletedAt: e.Time,
			})
		}
		return nil
	case EventCAAuthorityHorizonAlerted:
		if schemaVersionOf(e) == 1 {
			// Historical events were audit-only; their SQL stamp and outbox row
			// were already committed before the event append.
			return nil
		}
		var pl CAAuthorityHorizonAlerted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := ValidateCAAuthorityHorizonAlerted(pl); err != nil {
			return err
		}
		// A22: a decision derived from the authority's own certificate also
		// records the expiry the row never carried.
		var derivedNotAfter *time.Time
		if !pl.ExpiryUnknown && !pl.NotAfter.IsZero() {
			notAfter := pl.NotAfter
			derivedNotAfter = &notAfter
		}
		return p.store.MarkCAAuthorityHorizonAlertedTx(ctx, tx, e.TenantID,
			pl.CAAuthorityID, pl.HorizonMonths, e.Time, derivedNotAfter)
	case EventCACrossSigned:
		var pl privacyCACrossSignedV1
		if err := decode(e, &pl); err != nil {
			return err
		}
		// The older in-process hierarchy emitted only ca_id and ceremony_id.
		// It contains no recoverable public certificate; preserve its ceremony
		// projection without inventing a receipt. Served result IDs must carry
		// the complete DER payload and never take this compatibility path.
		if len(pl.TargetCertificateDER) == 0 && len(pl.CrossCertificateDER) == 0 && pl.TargetSHA256 == "" &&
			!strings.HasPrefix(e.ID, "ca-cross-sign-") && !strings.HasPrefix(e.ID, "ca-offline-cross-sign-") {
			if pl.CAID == "" || pl.CeremonyID == "" {
				return fmt.Errorf("projections: legacy CA cross-sign identity is incomplete")
			}
			return p.store.ApplyKeyCeremonyCompletedTx(ctx, tx, e.TenantID, pl.CeremonyID, e.Time)
		}
		if pl.CAID == "" || pl.CeremonyID == "" ||
			len(pl.TargetCertificateDER) == 0 || len(pl.CrossCertificateDER) == 0 ||
			pl.TargetSHA256 != cryptoboundary.SHA256Hex(pl.TargetCertificateDER) {
			return fmt.Errorf("projections: invalid CA cross-sign receipt")
		}
		issuerPEM, err := p.store.CAAuthorityCertificateTx(ctx, tx, e.TenantID, pl.CAID)
		if err != nil {
			return fmt.Errorf("projections: cross-sign issuer: %w", err)
		}
		issuerBlock, _ := pem.Decode(issuerPEM)
		if issuerBlock == nil || issuerBlock.Type != "CERTIFICATE" {
			return fmt.Errorf("projections: cross-sign issuer certificate is invalid")
		}
		if err := cryptoboundary.VerifyCrossSignedCA(issuerBlock.Bytes, pl.TargetCertificateDER, pl.CrossCertificateDER); err != nil {
			return fmt.Errorf("projections: cross-sign certificate: %w", err)
		}
		if err := p.store.ApplyCACrossSignReceiptTx(ctx, tx, store.CACrossSignReceipt{
			TenantID: e.TenantID, CeremonyID: pl.CeremonyID,
			IssuerAuthorityID: pl.CAID, TargetSHA256: pl.TargetSHA256,
			TargetCertificateDER: pl.TargetCertificateDER,
			CrossCertificateDER:  pl.CrossCertificateDER,
			Imported:             pl.OfflineRoot, CompletedAt: e.Time,
		}); err != nil {
			return err
		}
		return p.store.ApplyKeyCeremonyCompletedTx(ctx, tx, e.TenantID, pl.CeremonyID, e.Time)
	case EventBreakglassIssued:
		rec, online, err := breakglassIssueReceiptFromEvent(e)
		if err != nil {
			return err
		}
		if !online {
			return nil
		}
		if err := p.store.ApplyBreakglassIssueReceiptTx(ctx, tx, rec); err != nil {
			return err
		}
		return p.store.ApplyKeyCeremonyCompletedTx(ctx, tx, e.TenantID, rec.CeremonyID, e.Time)
	case EventBreakglassCARotated, EventBreakglassCACrossSigned:
		rec, err := breakglassAuthorityReceiptFromEvent(e)
		if err != nil {
			return err
		}
		if err := p.store.ApplyBreakglassAuthorityReceiptTx(ctx, tx, rec); err != nil {
			return err
		}
		return p.store.ApplyKeyCeremonyCompletedTx(ctx, tx, e.TenantID, rec.CeremonyID, e.Time)
	case EventCRLPublished:
		var pl CRLPublished
		if err := decode(e, &pl); err != nil {
			return err
		}
		if schemaVersionOf(e) == 1 && len(pl.DER) == 0 {
			// Legacy audit-only CRL metadata cannot rebuild ca_crls.
			return nil
		}
		if pl.CAID == "" || pl.Number == 0 || len(pl.DER) == 0 {
			return fmt.Errorf("projections: %s v%d requires ca_id, crl_number, and crl_der", e.Type, schemaVersionOf(e))
		}
		thisUpdate := pl.ThisUpdate
		if thisUpdate.IsZero() {
			thisUpdate = e.Time
		}
		nextUpdate := pl.NextUpdate
		if nextUpdate.IsZero() {
			return fmt.Errorf("projections: %s v%d requires next_update", e.Type, schemaVersionOf(e))
		}
		multipart, err := crlPartPosition(pl)
		if err != nil {
			return err
		}
		if multipart {
			if pl.PartIndex < pl.PartCount {
				return p.store.StageCRLPartTx(ctx, tx, e.TenantID, pl.CAID, pl.Number,
					pl.DERSHA256, pl.PartIndex, pl.PartCount, pl.DER)
			}
			head, complete, err := p.store.TakeCRLPartsTx(ctx, tx, e.TenantID, pl.CAID, pl.Number,
				pl.DERSHA256, pl.PartCount)
			if err != nil {
				return err
			}
			whole := append(head, pl.DER...)
			if !complete || cryptoboundary.SHA256Hex(whole) != pl.DERSHA256 {
				// A publication whose earlier parts never landed is not a CRL;
				// the publisher appends a whole new set on its next attempt.
				return nil
			}
			pl.DER = whole
		}
		return p.store.InsertCRLTx(ctx, tx, store.CRL{
			TenantID: e.TenantID, CAID: pl.CAID, Number: pl.Number, DER: pl.DER,
			ThisUpdate: thisUpdate, NextUpdate: nextUpdate, CreatedAt: e.Time,
			Kind: pl.Kind, ShardIndex: pl.ShardIndex, ShardCount: pl.ShardCount,
			DeltaBaseNumber: pl.DeltaBaseNumber, ParentNumber: pl.ParentNumber,
			RevokedCount: pl.RevokedCount,
		})
	case EventOCSPResponderRotated:
		var pl OCSPResponderRotated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CAID == "" || pl.Serial == "" || len(pl.CertDER) == 0 || pl.NotAfter.IsZero() {
			return fmt.Errorf("projections: %s requires ca_id, serial, cert_der, and not_after", e.Type)
		}
		notBefore := pl.NotBefore
		if notBefore.IsZero() {
			notBefore = e.Time
		}
		return p.store.UpsertOCSPResponderTx(ctx, tx, store.OCSPResponder{
			TenantID: e.TenantID, CAID: pl.CAID, Serial: pl.Serial, CertDER: pl.CertDER,
			NotBefore: notBefore, NotAfter: pl.NotAfter, RotatedFromSerial: pl.RotatedFromSerial,
			CreatedAt: e.Time,
		})
	case EventAgentHeartbeat:
		var pl AgentHeartbeat
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := ValidateAgentHeartbeat(schemaVersionOf(e), e.TenantID, pl); err != nil {
			return err
		}
		row, err := AgentHeartbeatRow(e.TenantID, pl, e.Time)
		if err != nil {
			return err
		}
		if row.HeartbeatDigest, err = AgentHeartbeatDigest(e.Data); err != nil {
			return err
		}
		row.HeartbeatRecordedAt = &e.Time
		if err := p.store.ApplyAgentHeartbeatTx(ctx, tx, row); err != nil {
			return err
		}
		return p.store.MarkAgentCertificateUsedTx(ctx, tx, e.TenantID, pl.ID, pl.CertSerial)
	case EventAgentCertEnrolled, EventAgentCertLegacyBound:
		var pl AgentCertEnrolled
		if err := decode(e, &pl); err != nil {
			return err
		}
		if e.Type == EventAgentCertEnrolled && e.SchemaVersion >= AgentCertEnrolledPublicIDsSchemaVersion {
			if err := canonicalAgentCertEnrolledV2(&pl); err != nil {
				return err
			}
		}
		if err := p.store.ApplyAgentCertificateBindingTx(ctx, tx, store.AgentCertificateBinding{
			TenantID: e.TenantID, AgentID: pl.ID, Serial: pl.Serial,
			Fingerprint: pl.Fingerprint, NotAfter: pl.NotAfter, EventSeq: e.Sequence,
		}); err != nil {
			return err
		}
		if e.Type != EventAgentCertEnrolled {
			return nil
		}
		return p.store.ApplyAgentEnrolledTx(ctx, tx, store.Agent{ID: pl.ID, TenantID: e.TenantID, Name: pl.Agent, CreatedAt: e.Time})
	case EventAgentCertRenewed:
		var pl AgentCertRenewed
		if err := decode(e, &pl); err != nil {
			return err
		}
		lastSeen := e.Time
		if err := p.store.ApplyAgentCertRenewedTx(ctx, tx, store.Agent{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Agent, Status: "active",
			LastSeenAt: &lastSeen, CreatedAt: e.Time,
		}); err != nil {
			return err
		}
		if e.SchemaVersion >= AgentCertRenewedBindingSchemaVersion {
			if pl.NotAfter == nil || pl.NotAfter.IsZero() {
				return errors.New("agent renewal binding requires certificate expiry")
			}
			if pl.OldFingerprint != "" {
				if pl.OldNotAfter == nil || pl.OldNotAfter.IsZero() {
					return errors.New("agent renewal binding requires prior certificate expiry")
				}
				if err := p.store.ApplyAgentCertificateBindingTx(ctx, tx, store.AgentCertificateBinding{
					TenantID: e.TenantID, AgentID: pl.ID, Serial: pl.OldSerial,
					Fingerprint: pl.OldFingerprint, NotAfter: *pl.OldNotAfter, EventSeq: e.Sequence,
				}); err != nil {
					return err
				}
			}
			if err := p.store.ApplyAgentCertificateBindingTx(ctx, tx, store.AgentCertificateBinding{
				TenantID: e.TenantID, AgentID: pl.ID, Serial: pl.NewSerial,
				Fingerprint: pl.NewFingerprint, NotAfter: *pl.NotAfter, EventSeq: e.Sequence,
				ParentSerial: pl.OldSerial,
			}); err != nil {
				return err
			}
		}
		if e.SchemaVersion < AgentCertRenewedRolesSchemaVersion {
			return nil
		}
		return p.store.ApplyAgentRoleGrantAppliedTx(ctx, tx, e.TenantID, pl.ID, pl.RoleGrantEventID, pl.NewSerial, e.Time)
	case EventKMIPClientRegistered, EventKMIPClientEnrollmentIssued, EventKMIPClientEnrolled, EventKMIPClientRemoved:
		return p.applyKMIPClientEventTx(ctx, tx, e)
	case EventAgentRolesGranted:
		var pl AgentRolesGranted
		if err := decode(e, &pl); err != nil {
			return err
		}
		roles := mtls.NormalizeAgentRoles(pl.Roles)
		if pl.ID == "" || len(roles) == 0 || len(roles) != len(pl.Roles) {
			return fmt.Errorf("projections: %s requires an agent id and known roles", e.Type)
		}
		return p.store.ApplyAgentRolesGrantedTx(ctx, tx, store.AgentRoleGrant{
			TenantID: e.TenantID, AgentID: pl.ID, Roles: roles,
			GrantedAt: e.Time, EventID: e.ID, EventSeq: e.Sequence,
		})
	case EventAgentCertRevoked:
		if err := p.store.LockAgentRemovalEventTx(ctx, tx, e); err != nil {
			return err
		}
		var pl AgentCertRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || (pl.Serial == "" && pl.Fingerprint == "") {
			return fmt.Errorf("projections: %s requires id and serial or fingerprint", e.Type)
		}
		revokedAt := pl.RevokedAt
		if revokedAt.IsZero() {
			revokedAt = e.Time
		}
		if pl.Serial != "" {
			if err := p.store.ApplyAgentCertRevokedTx(ctx, tx, store.AgentCertRevocation{
				TenantID: e.TenantID, AgentID: pl.ID, AgentName: pl.Agent,
				SelectorType: store.AgentCertSelectorSerial, Selector: pl.Serial,
				Reason: pl.Reason, RevokedAt: revokedAt,
			}); err != nil {
				return err
			}
		}
		if pl.Fingerprint != "" {
			if err := p.store.ApplyAgentCertRevokedTx(ctx, tx, store.AgentCertRevocation{
				TenantID: e.TenantID, AgentID: pl.ID, AgentName: pl.Agent,
				SelectorType: store.AgentCertSelectorFingerprint, Selector: pl.Fingerprint,
				Reason: pl.Reason, RevokedAt: revokedAt,
			}); err != nil {
				return err
			}
		}
		return p.store.CompleteAgentRemovalCommandTx(ctx, tx, e)
	case EventAgentOffboarded:
		if err := p.store.LockAgentRemovalEventTx(ctx, tx, e); err != nil {
			return err
		}
		var pl AgentOffboarded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		offboardedAt := e.Time
		if err := p.store.ApplyAgentOffboardedTx(ctx, tx, store.Agent{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Agent, Status: "offboarded",
			CreatedAt: e.Time, OffboardedAt: &offboardedAt, OffboardedBy: pl.OffboardedBy, OffboardReason: pl.Reason,
		}); err != nil {
			return err
		}
		return p.store.CompleteAgentRemovalCommandTx(ctx, tx, e)
	case EventProfileCreated, EventProfileUpdated:
		if schemaVersionOf(e) == 1 {
			// Legacy profile audit events did not carry the spec or id. They are kept
			// readable for audit replay, but only v2 events can project profile state.
			return nil
		}
		var pl ProfileVersioned
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := p.store.ApplyProfileVersionTx(ctx, tx, store.ProfileRecord{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Version: pl.Version,
			Spec: pl.Spec, Active: pl.Active, CreatedBy: pl.CreatedBy, CreatedAt: e.Time,
		}); err != nil {
			return err
		}
		if pl.ApprovalRequestID != "" {
			return p.store.ApplyProfileEditApprovalIssuedTx(ctx, tx, e.TenantID, pl.ApprovalRequestID, pl.ID, e.Time)
		}
		return nil
	case EventProfileEditApprovalRequested:
		var pl ProfileEditApprovalRequested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Request.ID == "" || pl.Name == "" || pl.Request.Requester == "" {
			return nil // a malformed legacy payload cannot become a parked request
		}
		required := pl.Request.RequiredApprovals
		if required <= 0 {
			required = 1
		}
		created, expires := pl.Request.CreatedAt, pl.Request.ExpiresAt
		if created.IsZero() {
			created = e.Time
		}
		if !expires.After(created) {
			expires = created.Add(24 * time.Hour)
		}
		return p.store.ApplyProfileEditApprovalRequestedTx(ctx, tx, store.ProfileEditApproval{
			TenantID: e.TenantID, ID: pl.Request.ID, Name: pl.Name, Spec: pl.Spec, Requester: pl.Request.Requester,
			RequiredApprovals: required, RestoredFromVersion: pl.RestoredFromVersion, RestoreReason: pl.RestoreReason,
			ExpectedActiveVersion: pl.ExpectedActiveVersion, CreatedAt: created, ExpiresAt: expires,
		})
	case EventProfileEditApprovalApproved:
		var pl ProfileEditApprovalApproved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Approver == "" {
			return nil
		}
		return p.store.ApplyProfileEditApprovalDecisionTx(ctx, tx, e.TenantID, pl.ID, pl.Approver, pl.SoleOperator, e.Time)
	case EventProfileEditApprovalRefused:
		return nil // audit only: a refused self-approval changes no parked state
	case EventProfileEditApprovalDenied:
		var pl ProfileEditApprovalDenied
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Approver == "" {
			return nil
		}
		decision := "deny"
		if pl.Withdrawn {
			decision = "withdraw"
		}
		return p.store.ApplyProfileEditApprovalDeniedTx(ctx, tx, e.TenantID, pl.ID, store.ProfileEditApprovalDecision{
			Approver: pl.Approver, Decision: decision, Reason: pl.Reason, At: e.Time.UTC(),
		})
	case EventDiscoverySegmentUpserted:
		var pl DiscoverySegmentUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		_, err := p.store.ApplyDiscoverySegmentUpsertedTx(ctx, tx, e.TenantID, store.DiscoverySegment{
			ID: pl.ID, Name: pl.Name, Ranges: pl.Ranges, StalenessHours: pl.StalenessHours,
			Excluded: pl.Excluded, ExclusionReason: pl.ExclusionReason, CreatedAt: e.Time,
			ProjectionEventID: e.ID, ProjectionEventSequence: e.Sequence,
		})
		return err
	case EventDiscoverySourceDeleted:
		return p.applyDiscoverySourceDeletedTx(ctx, tx, e)
	case EventDiscoverySourceUpserted:
		var pl DiscoverySourceUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		// C0376: the event's actor is whose read authority a relay's
		// redemption of the source's credentials re-checks.
		sourceConfiguredBy := ""
		if e.Actor != nil {
			sourceConfiguredBy = e.Actor.Subject
		}
		if err := p.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{
			ID: pl.ID, TenantID: e.TenantID, Kind: pl.Kind, Name: pl.Name,
			Config: pl.Config, PreparationAuthorized: pl.PreparationAuthorized,
			ConfiguredBy: sourceConfiguredBy,
			CreatedAt:    e.Time, UpdatedAt: e.Time,
			ProjectionEventID: e.ID, ProjectionEventSequence: e.Sequence,
		}); err != nil {
			return err
		}
		// The coverage rollup projects from the same event (AN-2): one row per
		// source carrying the kind the envelope registry classifies at read time.
		return p.store.ApplyDiscoveryCoverageSourceTx(ctx, tx, store.DiscoveryCoverage{
			TenantID: e.TenantID, SourceID: pl.ID, SourceKind: pl.Kind,
			SourceName: pl.Name, EventSequence: e.Sequence,
		})
	case EventDiscoveryScheduleUpserted:
		var pl DiscoveryScheduleUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if e.Sequence > math.MaxInt64 {
			return errors.New("projections: discovery schedule sequence exceeds SQL range")
		}
		return p.store.ApplyDiscoveryScheduleUpsertedTx(ctx, tx, store.DiscoverySchedule{
			ID: pl.ID, TenantID: e.TenantID, SourceID: pl.SourceID, Name: pl.Name,
			IntervalSeconds: pl.IntervalSeconds, Enabled: pl.Enabled,
			ConfigEventSequence: int64(e.Sequence), // #nosec G115 -- checked against MaxInt64 above.
			CreatedAt:           e.Time, UpdatedAt: e.Time,
		})
	case EventDiscoverySchedulePaused, EventDiscoveryScheduleResumed, EventDiscoveryScheduleRetired:
		if e.SchemaVersion == 2 {
			var pl DiscoveryScheduleControlledV2
			if err := decode(e, &pl); err != nil {
				return err
			}
			action := map[string]string{
				EventDiscoverySchedulePaused: "pause", EventDiscoveryScheduleResumed: "resume", EventDiscoveryScheduleRetired: "retire",
			}[e.Type]
			if pl.Action != action || pl.ReasonCode != "operator_request" || pl.Binding == "" ||
				pl.Result.ID != pl.ID || pl.Result.TenantID != e.TenantID || e.Sequence > math.MaxInt64 {
				return errors.New("projections: invalid discovery schedule control receipt")
			}
			return p.store.ApplyDiscoveryScheduleControlV2Tx(ctx, tx, e.TenantID, pl.ID,
				action, pl.Applied, int64(e.Sequence), e.Time) // #nosec G115 -- sequence was checked against MaxInt64 before conversion.
		}
		var pl DiscoveryScheduleControlled
		if err := decode(e, &pl); err != nil {
			return err
		}
		action := map[string]string{
			EventDiscoverySchedulePaused: "pause", EventDiscoveryScheduleResumed: "resume", EventDiscoveryScheduleRetired: "retire",
		}[e.Type]
		if pl.Action != action || pl.ReasonCode != "operator_request" || e.Sequence > math.MaxInt64 {
			return errors.New("projections: invalid discovery schedule control authority")
		}
		return p.store.ApplyDiscoveryScheduleControlTx(ctx, tx, e.TenantID, pl.ID,
			action, int64(e.Sequence), e.Time) // #nosec G115 -- checked against MaxInt64 above.
	case EventInspectionDiscoveryQueued:
		pl, err := inspectiondiscovery.DecodeCommand(e.Data)
		if err != nil {
			return err
		}
		return p.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: pl.ID, TenantID: e.TenantID, SourceID: pl.SourceID, ScheduleID: pl.ScheduleID, RetryOfRunID: pl.RetryOfRunID, Status: "queued", RequestedBy: pl.RequestedBy, Execution: pl.Execution, RequiredAgentRole: pl.RequiredAgentRole, RequiredAgentID: pl.RequiredAgentID, CreatedAt: e.Time})
	case EventSSHTrustCollectionQueued:
		pl, err := sshcollection.DecodeCommand(e.Data)
		if err != nil {
			return err
		}
		return p.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: pl.ID, TenantID: e.TenantID, SourceID: pl.SourceID, ScheduleID: pl.ScheduleID, RetryOfRunID: pl.RetryOfRunID, Status: "queued", RequestedBy: pl.RequestedBy, Execution: pl.Execution, Segment: pl.Segment, RequiredAgentRole: pl.RequiredAgentRole, RequiredAgentID: pl.RequiredAgentID, CreatedAt: e.Time})
	case EventDiscoveryRunQueued:
		var pl DiscoveryRunQueued
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{
			ID: pl.ID, TenantID: e.TenantID, SourceID: pl.SourceID, ScheduleID: pl.ScheduleID,
			RetryOfRunID: pl.RetryOfRunID,
			Status:       "queued", DryRun: pl.DryRun, RequestedBy: pl.RequestedBy,
			Execution: pl.Execution, Segment: pl.Segment, RequiredAgentRole: pl.RequiredAgentRole,
			RequiredAgentID: pl.RequiredAgentID, CreatedAt: e.Time,
		})
	case EventDiscoveryRunStarted:
		var pl DiscoveryRunStarted
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyDiscoveryRunStartedTx(ctx, tx, e.TenantID, pl.ID, e.Time)
	case EventDiscoveryFindingRecorded:
		var receipt DiscoveryAttackPathFindingRecorded
		if err := decode(e, &receipt); err != nil {
			return err
		}
		pl := receipt.DiscoveryFindingRecorded
		finding := store.DiscoveryFinding{
			ID: pl.ID, TenantID: e.TenantID, RunID: pl.RunID, SourceID: pl.SourceID,
			Kind: pl.Kind, Ref: pl.Ref, Provenance: pl.Provenance, Fingerprint: pl.Fingerprint,
			RiskScore: pl.RiskScore, Metadata: pl.Metadata, DiscoveredAt: e.Time,
			ProjectionEventSequence: int64(e.Sequence), // #nosec G115 -- event log sequences are stored as PostgreSQL bigint throughout the projection spine (CWE-190)
		}
		if schemaVersionOf(e) == DiscoveryAttackPathFindingSchemaVersion {
			if pl.Kind != "nhi-attack-path" {
				return fmt.Errorf("projections: discovery attack-path receipt has finding kind %q", pl.Kind)
			}
			finding.AttackPathRefusedOrigin = receipt.RefusedOrigin
		}
		if err := p.store.ApplyDiscoveryFindingProjectedTx(ctx, tx, finding); err != nil {
			return err
		}
		if pl.Kind != "ssh_key" || pl.Fingerprint == "" {
			return nil
		}
		accepted, err := p.store.DiscoveryFindingMatchesRecordedTx(ctx, tx, finding)
		if err != nil || !accepted {
			return err
		}
		var meta struct {
			Source         string          `json:"source"`
			Location       string          `json:"location"`
			KeyType        string          `json:"key_type"`
			Comment        string          `json:"comment"`
			StandingAccess json.RawMessage `json:"standing_access"`
			Orphaned       json.RawMessage `json:"orphaned"`
		}
		if err := json.Unmarshal(pl.Metadata, &meta); err != nil {
			return fmt.Errorf("projections: decode SSH discovery metadata: %w", err)
		}
		if meta.Location == "" {
			meta.Location = pl.Ref
		}
		return p.store.ApplySSHKeyDiscoveredTx(ctx, tx, store.SSHKey{
			ID: pl.ID, TenantID: e.TenantID, Fingerprint: pl.Fingerprint,
			KeyType: meta.KeyType, Comment: meta.Comment, Source: meta.Source,
			Location: meta.Location, StandingAccess: discoveryMetadataBool(meta.StandingAccess),
			Orphaned:  discoveryMetadataBool(meta.Orphaned),
			CreatedAt: e.Time,
		})
	case EventDiscoveryFindingProviderAction:
		var pl DiscoveryFindingProviderAction
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyDiscoveryFindingProviderActionTx(ctx, tx, store.DiscoveryFindingProviderAction{
			TenantID: e.TenantID, FindingID: pl.FindingID, Action: pl.Action, Status: pl.Status,
			Provider: pl.Provider, Detail: pl.Detail, RequestID: pl.RequestID, ProviderRef: pl.ProviderRef, At: e.Time,
		})
	case EventDiscoveryFindingTriageChanged:
		var pl DiscoveryFindingTriageChanged
		if err := decode(e, &pl); err != nil {
			return err
		}
		// An older log may contain a non-UUID managed identity reference.
		// Preserve the triage decision, but omit the link PostgreSQL cannot
		// represent, so catch-up can advance past that historical event.
		if pl.ManagedIdentityID != nil {
			if _, err := uuid.Parse(*pl.ManagedIdentityID); err != nil {
				pl.ManagedIdentityID = nil
			}
		}
		if err := p.store.ApplyDiscoveryFindingTriageChangedTx(ctx, tx, store.DiscoveryFindingTriageChange{
			TenantID: e.TenantID, FindingID: pl.ID, Status: pl.Status,
			ManagedIdentityID: pl.ManagedIdentityID, Actor: pl.Actor, Reason: pl.Reason,
			ChangedAt: e.Time, MetadataPatch: pl.MetadataPatch,
			Assignee: pl.Assignee, DueAt: pl.DueAt, EvidenceRef: pl.EvidenceRef, RiskAcceptedUntil: pl.RiskAcceptedUntil,
		}); err != nil {
			return err
		}
		// A174-L1: a resolved finding's provider annotation is settled.
		return p.store.QueueResolvedFindingAnnotationTx(ctx, tx, e.TenantID, pl.ID, pl.Status, e.Time)
	case EventDiscoveryRunCompleted:
		var pl DiscoveryRunCompleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		completedAt := e.Time
		targetResults := make([]store.DiscoveryTargetResult, 0, len(pl.TargetResults))
		for _, result := range pl.TargetResults {
			targetResults = append(targetResults, store.DiscoveryTargetResult{
				Kind: result.Kind, Target: result.Target, Status: result.Status,
				Cursor: result.Cursor, Error: result.Error,
			})
		}
		if err := p.store.ApplyDiscoveryRunCompletedTx(ctx, tx, store.DiscoveryRun{
			ID: pl.ID, TenantID: e.TenantID, Status: pl.Status, Targets: pl.Targets,
			Discovered: pl.Discovered, Failed: pl.Failed, Rejected: pl.Rejected,
			Blocked: pl.Blocked, Error: pl.Error, ExecutedByAgentID: pl.ExecutedByAgentID,
			CompletedAt: &completedAt, TargetResults: targetResults,
			ErrorClassified: schemaVersionOf(e) >= DiscoveryDiagnosticsSchemaVersion,
		}); err != nil {
			return err
		}
		for _, result := range pl.TargetResults {
			if result.Kind != "ct_log" {
				continue
			}
			if err := p.store.ApplyCTLogPollResultFromEventTx(
				ctx, tx, e.TenantID, pl.ID, result.Target, result.Cursor,
				result.Status, result.Error, completedAt,
			); err != nil {
				return err
			}
		}
		if pl.Segment != "" {
			if err := p.store.ApplyDiscoverySegmentSweepTx(ctx, tx, e.TenantID, pl.Segment,
				pl.ExecutedByAgentID, pl.Discovered, completedAt); err != nil {
				return err
			}
		}
		// Fold the completed run into its source's coverage rollup in the
		// same transaction; the run row just applied supplies the source
		// identity (AN-2, idempotent by event sequence).
		if err := p.store.ApplyDiscoveryCoverageRunTx(ctx, tx, e.TenantID, pl.ID, pl.Status, completedAt, e.Sequence); err != nil {
			return err
		}
		return p.applyDiscoveryRunDigest(ctx, tx, e.TenantID, pl.ID, completedAt)
	case EventADCSInventoryObserved:
		pl, err := adcsdiscovery.DecodeInventoryObservation(schemaVersionOf(e), e.Data)
		if err != nil {
			return err
		}
		if pl.RunID == "" || pl.SourceID == "" || strings.TrimSpace(pl.Domain) == "" ||
			pl.AgentID == "" || strings.TrimSpace(pl.AgentName) == "" {
			return errors.New("projections: AD CS inventory observation is missing run/source/domain/agent authority")
		}
		if schemaVersionOf(e) >= 2 {
			if err := pl.Validate(); err != nil {
				return fmt.Errorf("projections: validate AD CS inventory observation: %w", err)
			}

		} else if len(pl.Templates) == 0 || len(pl.Templates) > adcsdiscovery.MaxTemplates {
			return errors.New("projections: legacy AD CS inventory has an invalid template bound")
		}
		byTemplate := make(map[string][]adcsdiscovery.Finding, len(pl.Templates))
		for _, finding := range pl.Findings {
			byTemplate[finding.Template] = append(byTemplate[finding.Template], finding)
		}
		rows := make([]store.ADCSTemplatePosture, 0, len(pl.Templates))
		for _, template := range pl.Templates {
			findings := byTemplate[template.Name]
			encodedFindings, err := json.Marshal(findings)
			if err != nil {
				return err
			}
			if findings == nil {
				encodedFindings = []byte("[]")
			}
			observedTemplate, err := json.Marshal(struct {
				adcsdiscovery.Template
				ObservationEventID string `json:"observation_event_id,omitempty"`
			}{Template: template, ObservationEventID: adcsProjectionObservationID(template, e.ID)})
			if err != nil {
				return err
			}
			rows = append(rows, store.ADCSTemplatePosture{
				TenantID: e.TenantID, Domain: pl.Domain, Template: template.Name,
				DisplayName: template.DisplayName, SchemaVersion: template.SchemaVersion,
				PublishedBy: template.PublishedBy, WorstSeverity: projectionADCSWorstSeverity(findings),
				FindingCount: len(findings), Findings: encodedFindings, ObservedTemplate: observedTemplate,
			})
		}
		byService := make(map[string][]adcsdiscovery.Finding, len(pl.EnrollmentServices))
		for _, finding := range pl.Findings {
			if finding.ResourceKind == "enrollment_service" {
				byService[finding.Resource] = append(byService[finding.Resource], finding)
			}
		}
		serviceRows := make([]store.ADCSEnrollmentServicePosture, 0, len(pl.EnrollmentServices))
		for _, service := range pl.EnrollmentServices {
			findings := byService[service.Name]
			encodedFindings, err := json.Marshal(findings)
			if err != nil {
				return err
			}
			if findings == nil {
				encodedFindings = []byte("[]")
			}
			observedService, err := json.Marshal(struct {
				adcsdiscovery.EnrollmentService
				ObservationEventID string `json:"observation_event_id,omitempty"`
			}{EnrollmentService: service, ObservationEventID: adcsServiceObservationID(schemaVersionOf(e), e.ID)})
			if err != nil {
				return err
			}
			serviceRows = append(serviceRows, store.ADCSEnrollmentServicePosture{
				TenantID: e.TenantID, Domain: pl.Domain, Service: service.Name, DNSName: service.DNSName,
				EnrollmentWebServices: service.EnrollmentWebServices,
				AgentRestrictionState: string(service.AgentRestrictions.State), AgentRestrictionSource: service.AgentRestrictions.Source,
				WorstSeverity: projectionADCSWorstSeverity(findings), FindingCount: len(findings),
				Findings: encodedFindings, ObservedService: observedService,
			})
		}
		// C0482: the sweep replaces only its own source's posture.
		return p.store.ApplyADCSPostureObservedForSourceTx(ctx, tx, e.TenantID, pl.SourceID, pl.Domain, pl.AgentName, rows, serviceRows, e.Time)
	case EventADCSTemplateDriftObserved, EventADCSTemplateDriftWorsened:
		// V1 was emitted before this read model existed and omitted run/source
		// authority. Ignoring it is the only honest replay: attaching it to a
		// guessed run would turn an append-only audit note into fabricated state.
		if schemaVersionOf(e) == 1 {
			return nil
		}
		var pl ADCSTemplateDriftObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if e.ID == "" || pl.RunID == "" || pl.SourceID == "" ||
			strings.TrimSpace(pl.Domain) == "" || pl.AgentID == "" ||
			strings.TrimSpace(pl.ObservedBy) == "" ||
			(len(pl.Changes) == 0 && len(pl.Lifecycle) == 0) {
			return errors.New("projections: AD CS drift is missing event/run/source/domain/relay/change authority")
		}
		drift := adcsdiscovery.Drift{Changes: pl.Changes, Lifecycle: pl.Lifecycle}
		worsened := drift.Worsened()
		if pl.Direction != drift.Direction() || pl.Worsened != worsened ||
			(e.Type == EventADCSTemplateDriftWorsened) != worsened {
			return errors.New("projections: AD CS drift direction disagrees with its semantic changes or event type")
		}
		metadata, err := json.Marshal(pl)
		if err != nil {
			return fmt.Errorf("projections: encode AD CS drift metadata: %w", err)
		}
		var alertDestination, alertKey string
		var alertPayload []byte
		if worsened {
			alert := adcsTemplateDriftAlert{
				Kind: "adcs.template_drift", TenantID: e.TenantID,
				OperationID: "adcs-drift:" + e.ID,
				Subject:     "AD CS template drift worsened: " + strings.Join(adcsDriftTemplateNames(pl), ", "),
				Detail:      adcsDriftAlertDetail(pl), Severity: "critical",
			}
			alertPayload, err = json.Marshal(alert)
			if err != nil {
				return fmt.Errorf("projections: encode AD CS drift alert: %w", err)
			}
			alertDestination = "notification.drift"
			alertKey = "adcs-drift-alert:" + e.ID
		}
		riskScore := 0
		if worsened {
			riskScore = 100
		}
		return p.store.ApplyADCSTemplateDriftObservedTx(ctx, tx, store.DiscoveryFinding{
			ID: e.ID, RecordedID: e.ID, TenantID: e.TenantID,
			RunID: pl.RunID, SourceID: pl.SourceID, Kind: store.ADCSDriftFindingKind,
			Ref: pl.Domain, Provenance: "adcs-relay:" + pl.AgentID,
			Fingerprint: cryptoboundary.SHA256Hex(e.Data), RiskScore: riskScore,
			Metadata: metadata, DiscoveredAt: e.Time,
		}, alertDestination, alertPayload, alertKey)
	case EventRevocationProbeQueued:
		var pl RevocationProbeQueued
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := revocationhealth.ValidateIntent(pl); err != nil {
			return fmt.Errorf("projections: validate revocation probe command: %w", err)
		}
		return nil
	case EventRevocationHealthObserved:
		var pl RevocationHealthObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := revocationhealth.ValidateObserved(pl); err != nil {
			return fmt.Errorf("projections: validate revocation health observation: %w", err)
		}
		byTarget := make(map[string]revocationhealth.Target, len(pl.Targets))
		for _, target := range pl.Targets {
			byTarget[target.Key] = target
		}
		rows := make([]store.RevocationEndpointHealth, 0, len(pl.Findings))
		for _, finding := range pl.Findings {
			target := byTarget[finding.TargetKey]
			rows = append(rows, store.RevocationEndpointHealth{
				TenantID: e.TenantID, TargetKey: target.Key, Protocol: target.Protocol,
				Endpoint: target.Endpoint, IssuerSubject: target.IssuerSubject,
				IssuerFingerprint: target.IssuerFingerprint, CertificateID: target.CertificateID,
				CertificateSubject: target.CertificateSubject, CertificateFingerprint: target.CertificateFingerprint,
				CertificateSerial: target.CertificateSerial, Status: string(finding.Status),
				DetailCode: finding.DetailCode, LatencyMS: finding.LatencyMS,
				ThisUpdate: finding.ThisUpdate, NextUpdate: finding.NextUpdate,
				SignatureVerified: finding.SignatureVerified, RevokedCount: finding.RevokedCount,
				ResponseStatus: finding.ResponseStatus, ResponderSubject: finding.ResponderSubject,
				Scope: target.Scope, CertificateListed: finding.CertificateListed,
				ProbeID: pl.ProbeID, Bucket: pl.Bucket, BatchIndex: pl.BatchIndex,
				BatchCount: pl.BatchCount, ObservedByAgentID: pl.AgentID,
				ObservedByAgentName: pl.AgentName, EvidenceDigest: pl.EvidenceDigest, ObservedAt: e.Time,
			})
		}
		return p.store.ApplyRevocationEndpointHealthObservedTx(ctx, tx, rows)
	case EventMigrationRunRecorded, EventMigrationLedRunStarted, EventMigrationLedRunAdvanced:
		var pl MigrationRunRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := migration.ValidateExecutableRun(pl.Run); err != nil {
			return fmt.Errorf("projections: validate migration run: %w", err)
		}
		if err := migration.ValidateActions(pl.Run, pl.Actions); err != nil {
			return fmt.Errorf("projections: validate migration actions: %w", err)
		}
		if err := p.store.ValidateMigrationRestoreTx(ctx, tx, e.TenantID, pl.Run); err != nil {
			if errors.Is(err, store.ErrMigrationRestoreInconsistent) {
				return p.store.RecordProjectionTenantQuarantineTx(ctx, tx, e.TenantID,
					e.Sequence, "migration_restore_inconsistent")
			}
			return err
		}
		if pl.Run.Approval != nil && e.ID == MigrationEventID(e.TenantID, pl.Run.ID, "start") {
			// A40: the exact start approval is consumed with the run's START
			// record, so it can never authorize a second start. Every later
			// record of the same run carries the approval as evidence and must
			// not consume it again: the authority is already spent by the start
			// event, and a second consumption would wedge the projector on the
			// first pause, trust verdict or successor update.
			use := MigrationApprovalUse(*pl.Run.Approval)
			if _, err := p.store.ValidateOperationApprovalUseTx(ctx, tx, e.TenantID, use, e.Time); err != nil {
				if errors.Is(err, store.ErrApprovalConsumed) {
					approved, lookupErr := p.store.GetOperationApprovalTx(ctx, tx, e.TenantID, use.RequestID)
					if lookupErr != nil {
						return lookupErr
					}
					if approved.Status == store.ApprovalStatusConsumed && approved.ConsumedEventID != "" &&
						approved.ConsumedEventID != e.ID {
						// An older producer may have appended a second start before
						// checking this single-use grant. The losing event cannot
						// authorize a run or actions. Quarantine the tenant because
						// historical commit order may differ from event order.
						return p.store.RecordProjectionTenantQuarantineTx(ctx, tx, e.TenantID,
							e.Sequence, "migration_approval_duplicate_start")
					}
				}
				return fmt.Errorf("projections: migration start approval: %w", err)
			}
			if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, use, e.ID, e.Time); err != nil {
				return err
			}
		}
		return p.store.ApplyMigrationRunRecordedTx(ctx, tx, e.TenantID, pl.Run, e.Sequence, e.Time)
	case EventACMEDNS01ProviderConfigUpserted:
		var pl ACMEDNS01ProviderConfigUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.Provider == "" {
			return fmt.Errorf("projections: %s requires id, name, and provider", e.Type)
		}
		return p.store.ApplyACMEDNS01ProviderConfigUpsertedTx(ctx, tx, store.ACMEDNS01ProviderConfig{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Provider: pl.Provider,
			Zone: pl.Zone, ChallengeDomain: pl.ChallengeDomain, DelegationTarget: pl.DelegationTarget,
			CredentialRefs: pl.CredentialRefs, Config: pl.Config, CAAIssuerDomain: pl.CAAIssuerDomain,
			AllowedMethods: pl.AllowedMethods, AllowWildcards: pl.AllowWildcards,
			AllowUpstreamDV:               pl.AllowUpstreamDV,
			AllowPrivateEndpoint:          pl.AllowPrivateEndpoint,
			PrivateEgressCIDRs:            pl.PrivateEgressCIDRs,
			PrivateEgressAdmissionVersion: pl.PrivateEgressAdmissionVersion,
			CreatedAt:                     e.Time, UpdatedAt: e.Time,
			PersistDelegationTarget: pl.PersistDelegationTarget,
		})
	case EventACMEDNS01ProviderConfigDeleted:
		var pl ACMEDNS01ProviderConfigDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		return p.store.ApplyACMEDNS01ProviderConfigDeletedTx(ctx, tx, e.TenantID, pl.ID)
	case EventEndpointVerified:
		pl, superseded, err := decodeEndpointVerificationObservedWithDecision(e)
		if err != nil {
			return err
		}
		if pl.EndpointID == "" || pl.Address == "" || pl.Vantage == "" {
			return fmt.Errorf("projections: %s requires endpoint_id, address and vantage", e.Type)
		}
		// The honesty rule, restated where a malformed producer cannot bypass
		// it: a probe that never reached the listener cannot have compared
		// anything, so a payload claiming otherwise is refused rather than
		// stored. The database CHECK constraint says the same thing; this says
		// it earlier, with the event type in the error.
		if !pl.Reached && (pl.Mismatch != "" || pl.CheckedSANs || pl.CheckedChain || pl.ObservedFingerprint != "") {
			return fmt.Errorf("projections: %s reports an unreached probe that claims an observation", e.Type)
		}
		// The signed transcript remains in the event log and job receipt. It
		// cannot overwrite today's endpoint state or raise a historical alert
		// when a later deployment changed the comparison identity.
		if superseded {
			return nil
		}
		observedAt := pl.ObservedAt
		if observedAt.IsZero() {
			observedAt = e.Time
		}
		if err := p.store.ApplyEndpointVerificationTx(ctx, tx, store.EndpointVerification{
			TenantID: e.TenantID, EndpointID: pl.EndpointID, Address: pl.Address,
			Vantage: pl.Vantage, Reached: pl.Reached, Mismatch: pl.Mismatch,
			ExpectedFingerprint: pl.ExpectedFingerprint, ObservedFingerprint: pl.ObservedFingerprint,
			CheckedSANs: pl.CheckedSANs, CheckedChain: pl.CheckedChain,
			NotBefore: pl.NotBefore, NotAfter: pl.NotAfter,
			Detail: pl.Detail, EvidenceDigest: pl.EvidenceDigest,
			AgentCommonName: pl.AgentCommonName,
			LastCheckedAt:   observedAt,
			EventSequence:   e.Sequence,
		}); err != nil {
			return err
		}
		// A listener that now demonstrably serves its managed certificate has
		// replaced whatever discovery observed there before. Retire those baseline
		// rows so the inventory stops reporting an owner gap and an imminent expiry
		// for a certificate that is no longer live (DP2-030). Derived from this
		// event alone, so a replay converges to the same rows.
		if pl.Reached && pl.Mismatch == "" && pl.ObservedFingerprint != "" {
			if _, err := p.store.SupersedeObservedCertificatesAtTx(ctx, tx, e.TenantID, pl.Address, pl.ObservedFingerprint); err != nil {
				return err
			}
		}
		return nil
	case EventEndpointTrafficObserved:
		var pl EndpointTrafficObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.EndpointID == "" || pl.Vantage == "" || pl.Fingerprint == "" || pl.FindingID == "" || pl.ObservedAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyEndpointTrafficObservedTx(ctx, tx, e.TenantID, pl.EndpointID, pl.Vantage, pl.Fingerprint, pl.FindingID, pl.ObservedAt)
	case EventEndpointTrafficUnobserved:
		var pl EndpointTrafficUnobserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.EndpointID == "" || pl.Vantage == "" || pl.Fingerprint == "" || pl.Since.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyEndpointTrafficUnobservedTx(ctx, tx, e.TenantID, pl.EndpointID, pl.Vantage, pl.Fingerprint, pl.Since)
	case EventACMEUpstreamAuthorizationObserved:
		var pl ACMEUpstreamAuthorizationObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Identifier == "" || pl.Issuer == "" {
			return fmt.Errorf("projections: %s requires identifier and issuer", e.Type)
		}
		// A reuse and a validation update different columns on purpose: the
		// gap between "last issued" and "last actually validated" is the number
		// an operator needs, and folding them into one timestamp erases it.
		return p.store.ApplyACMEUpstreamAuthorizationObservedTx(ctx, tx, store.ACMEUpstreamAuthorization{
			TenantID: e.TenantID, Identifier: pl.Identifier, Issuer: pl.Issuer,
			ChallengeType: pl.ChallengeType, Reused: pl.Reused,
			ExpiresAt: pl.ExpiresAt, EventSequence: e.Sequence, ObservedAt: e.Time,
		})
	case EventACMEUpstreamARIRequested:
		var pl ACMEUpstreamARIRequested
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyACMEUpstreamARIRequestedTx(ctx, tx, store.ACMEUpstreamARI{
			TenantID: e.TenantID, CertificateID: pl.CertificateID,
			AuthorityID: pl.AuthorityID, ARICertificateID: pl.ARICertificateID,
			Fingerprint: pl.Fingerprint, UpdatedAt: e.Time, NextPollAt: e.Time,
			EventID: e.ID, EventSequence: e.Sequence, Provenance: pl.Provenance,
		})
	case EventACMEUpstreamARIObserved:
		var pl ACMEUpstreamARIObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		var fetchedAt *time.Time
		if pl.Status == "ready" {
			fetchedAt = &e.Time
		}
		return p.store.ApplyACMEUpstreamARIObservedTx(ctx, tx, store.ACMEUpstreamARI{
			TenantID: e.TenantID, CertificateID: pl.CertificateID,
			AuthorityID: pl.AuthorityID, ARICertificateID: pl.ARICertificateID,
			Fingerprint: pl.Fingerprint, Status: pl.Status,
			WindowStart: pl.WindowStart, WindowEnd: pl.WindowEnd,
			UpdatedAt: e.Time, FetchedAt: fetchedAt, NextPollAt: pl.NextPollAt,
			FailureCount: pl.FailureCount, ExplanationURL: pl.ExplanationURL, ErrorClass: pl.ErrorClass, Provenance: pl.Provenance,
			EventID: e.ID, EventSequence: e.Sequence,
		})
	case EventACMEDNS01Preflighted:
		var pl ACMEDNS01Preflighted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Domain == "" || pl.RecordName == "" {
			return fmt.Errorf("projections: %s requires domain and record_name", e.Type)
		}
		return nil
	case EventACMEDNS01RecordPresented, EventACMEDNS01RecordCleaned:
		var pl ACMEDNS01RecordChanged
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ConfigID == "" || pl.Provider == "" || pl.Domain == "" || pl.RecordName == "" || pl.OutboxID == 0 {
			return fmt.Errorf("projections: %s requires config_id, provider, domain, record_name, and outbox_id", e.Type)
		}
		return nil
	case EventMDMSCEPPolicyUpserted:
		var pl MDMSCEPPolicyUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.Provider == "" || pl.SCEPProfile == "" || pl.SCEPEndpoint == "" {
			return fmt.Errorf("projections: %s requires id, name, provider, scep_profile, and scep_endpoint", e.Type)
		}
		return p.store.ApplyMDMSCEPPolicyUpsertedTx(ctx, tx, store.MDMSCEPPolicy{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Provider: pl.Provider,
			SCEPProfile: pl.SCEPProfile, SCEPEndpoint: pl.SCEPEndpoint, ExpectedAudience: pl.ExpectedAudience,
			ChallengeMode: pl.ChallengeMode, TrustAnchorRefs: pl.TrustAnchorRefs,
			ProfileGuidance: pl.ProfileGuidance, Enabled: pl.Enabled, RotationVersion: pl.RotationVersion,
			ChallengeCredentialRef: pl.ChallengeCredentialRef, CreatedAt: e.Time, UpdatedAt: e.Time,
		})
	case EventMDMSCEPPolicyDeleted:
		var pl MDMSCEPPolicyDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		return p.store.ApplyMDMSCEPPolicyDeletedTx(ctx, tx, e.TenantID, pl.ID)
	case EventMDMSCEPChallengeRotated:
		var pl MDMSCEPChallengeRotated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RotationVersion <= 0 {
			return fmt.Errorf("projections: %s requires id and positive rotation_version", e.Type)
		}
		return p.store.ApplyMDMSCEPChallengeRotatedTx(ctx, tx, e.TenantID, pl.ID, pl.RotationVersion, e.Time)
	case EventWorkloadAttesterTrustSourceUpserted:
		var pl WorkloadAttesterTrustSourceUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.Method == "" {
			return store.Contradiction(fmt.Errorf("projections: %s requires id, name, and method", e.Type))
		}
		// M0066: an older event replayed after a newer one changes nothing.
		if stale, err := p.store.WorkloadAttesterTrustEventStaleTx(ctx, tx, e.TenantID, pl.ID, e.Sequence); err != nil || stale {
			return err
		}
		if err := p.store.ApplyWorkloadAttesterTrustSourceUpsertedTx(ctx, tx, store.WorkloadAttesterTrustSource{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Method: pl.Method,
			Issuer: pl.Issuer, Audience: pl.Audience, JWKS: pl.JWKS,
			RootCertsPEM: pl.RootCertsPEM, ExpectedNonceBase64: pl.ExpectedNonceBase64,
			Enabled: pl.Enabled, AdminReviewRequired: e.SchemaVersion < 2 || !pl.IssuerAdminApproved,
			RotationVersion: pl.RotationVersion, CreatedAt: e.Time, UpdatedAt: e.Time,
			SelfAuthenticating: pl.SelfAuthenticating, AllowedOwners: pl.AllowedOwners,
			AllowedOwnerIDs: pl.AllowedOwnerIDs, AllowedRepositoryIDs: pl.AllowedRepositoryIDs,
			AllowedAccounts: pl.AllowedAccounts, AllowedNamespaces: pl.AllowedNamespaces, AllowedServiceAccounts: pl.AllowedServiceAccounts,
			MaxAgeSeconds: pl.MaxAgeSeconds,
		}); err != nil {
			return err
		}
		if err := p.store.MarkWorkloadAttesterTrustSourceSequenceTx(ctx, tx, e.TenantID, pl.ID, e.Sequence); err != nil {
			return err
		}
		return p.store.CompleteWorkloadAttesterTrustCommandTx(ctx, tx, pl.ID, e)
	case EventWorkloadAttesterTrustSourceRotated:
		var pl WorkloadAttesterTrustSourceRotated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RotationVersion <= 0 {
			return fmt.Errorf("projections: %s requires id and positive rotation_version", e.Type)
		}
		// M0066: an older event replayed after a newer one changes nothing.
		if stale, err := p.store.WorkloadAttesterTrustEventStaleTx(ctx, tx, e.TenantID, pl.ID, e.Sequence); err != nil || stale {
			return err
		}
		if err := p.store.ApplyWorkloadAttesterTrustSourceRotatedTx(ctx, tx, store.WorkloadAttesterTrustSource{
			ID: pl.ID, TenantID: e.TenantID, Issuer: pl.Issuer, Audience: pl.Audience,
			JWKS: pl.JWKS, RootCertsPEM: pl.RootCertsPEM, ExpectedNonceBase64: pl.ExpectedNonceBase64,
			RotationVersion: pl.RotationVersion,
		}, e.Time); err != nil {
			return err
		}
		if err := p.store.MarkWorkloadAttesterTrustSourceSequenceTx(ctx, tx, e.TenantID, pl.ID, e.Sequence); err != nil {
			return err
		}
		return p.store.CompleteWorkloadAttesterTrustCommandTx(ctx, tx, pl.ID, e)
	case EventWorkloadAttesterTrustSourceRevoked:
		var pl WorkloadAttesterTrustSourceRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		// M0066: an older event replayed after a newer one changes nothing.
		if stale, err := p.store.WorkloadAttesterTrustEventStaleTx(ctx, tx, e.TenantID, pl.ID, e.Sequence); err != nil || stale {
			return err
		}
		if err := p.store.ApplyWorkloadAttesterTrustSourceRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.Reason, e.Time); err != nil {
			return err
		}
		if err := p.store.MarkWorkloadAttesterTrustSourceSequenceTx(ctx, tx, e.TenantID, pl.ID, e.Sequence); err != nil {
			return err
		}
		return p.store.CompleteWorkloadAttesterTrustCommandTx(ctx, tx, pl.ID, e)
	case EventWorkloadAttesterTrustSourceDeleted:
		var pl WorkloadAttesterTrustSourceDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		// M0066: an older event replayed after a newer one changes nothing.
		if stale, err := p.store.WorkloadAttesterTrustEventStaleTx(ctx, tx, e.TenantID, pl.ID, e.Sequence); err != nil || stale {
			return err
		}
		dependent, err := p.store.WorkloadAttesterTrustSourceHasSecretSyncDependentsTx(ctx, tx, e.TenantID, pl.ID)
		if err != nil {
			return err
		}
		if dependent {
			// A legacy producer may have appended the deletion before checking
			// the FK. Keep the source and its dependent intact for review while
			// allowing later tenants to replay.
			return p.store.RecordProjectionTenantQuarantineTx(ctx, tx, e.TenantID,
				e.Sequence, "attester_trust_source_referenced")
		}
		if err := p.store.ApplyWorkloadAttesterTrustSourceDeletedTx(ctx, tx, e.TenantID, pl.ID); err != nil {
			return err
		}
		if err := p.store.CompleteWorkloadAttesterTrustCommandTx(ctx, tx, pl.ID, e); err != nil {
			return err
		}
		// M0066: keep the delete as a tombstone so an older replayed upsert
		// cannot re-insert the source.
		return p.store.MarkWorkloadAttesterTrustSourceDeletedTx(ctx, tx, pl.ID, e)
	case EventComplianceReportScheduleUpserted:
		var pl ComplianceReportScheduleUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Framework == "" || pl.Name == "" || pl.ReportType == "" || pl.IntervalSeconds <= 0 {
			return fmt.Errorf("projections: %s requires id, framework, name, report_type, and positive interval_seconds", e.Type)
		}
		delivery := pl.Delivery
		if delivery == "" {
			delivery = "audit_export"
		}
		nextRunAt := e.Time.Add(time.Duration(pl.IntervalSeconds) * time.Second)
		if pl.RunNow {
			nextRunAt = e.Time
		}
		return p.store.ApplyComplianceReportScheduleUpsertedTx(ctx, tx, store.ComplianceReportSchedule{
			ID: pl.ID, TenantID: e.TenantID, Framework: pl.Framework, Name: pl.Name,
			ReportType: pl.ReportType, IntervalSeconds: pl.IntervalSeconds, Enabled: pl.Enabled,
			Delivery: delivery, RecipientRef: pl.RecipientRef, Dispatch: pl.Dispatch,
			NextRunAt: nextRunAt,
			CreatedAt: e.Time, UpdatedAt: e.Time,
		})
	case EventComplianceReportRunRecorded:
		var pl ComplianceReportRunRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyComplianceReportRunTx(ctx, tx, store.ComplianceReportRun{
			ID: pl.ID, TenantID: e.TenantID, ScheduleID: pl.ScheduleID,
			DueAt: pl.DueAt, Framework: pl.Framework, ReportType: pl.ReportType,
			Status: pl.Status, RetryGeneration: pl.RetryGeneration,
			Attempt: pl.Attempt, NextAttemptAt: pl.NextAttemptAt,
			ErrorCode: pl.ErrorCode, ArtifactRef: pl.ArtifactRef, ArtifactDigest: pl.ArtifactDigest,
			CompletedAt: pl.CompletedAt, Dispatch: pl.Dispatch, EventSequence: e.Sequence,
			CreatedAt: pl.CreatedAt, UpdatedAt: e.Time,
		})
	case EventSecretStaticRotationQueued:
		pl, _, err := DecodeSecretStaticRotationQueueSource(e)
		if err != nil {
			return err
		}
		return p.applySecretStaticRotationQueuedTx(ctx, tx, e, pl)
	case EventSecretStaticRotationAdvanced:
		var pl SecretStaticRotationAdvanced
		if schemaVersionOf(e) == SecretStaticRotationHostedStageSchemaVersion {
			stage, err := DecodeSecretStaticRotationHostedStage(e)
			if err != nil {
				return err
			}
			pl = SecretStaticRotationAdvanced{
				ID: stage.ID, TenantEpoch: stage.TenantEpoch, FromPhase: stage.FromPhase, Phase: stage.Phase,
				ProviderType: stage.ProviderType, NewRef: stage.NewRef, SealedNew: stage.SealedNew,
			}
		} else if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.FromPhase == "" || pl.Phase == "" {
			return fmt.Errorf("projections: %s requires id, from_phase and phase", e.Type)
		}
		if pl.FromPhase == store.SecretStaticRotationRetirePending {
			if pl.Phase != store.SecretStaticRotationVerified {
				return fmt.Errorf("projections: %s from retire_pending can only verify again", e.Type)
			}
			return p.store.ApplySecretStaticRotationRetirementRetriedTx(ctx, tx, store.SecretStaticRotationAdvance{
				TenantID: e.TenantID, ID: pl.ID, TenantEpoch: pl.TenantEpoch, RetireAttempt: pl.RetireAttempt, At: e.Time,
			})
		}
		err := p.store.ApplySecretStaticRotationAdvancedTx(ctx, tx, store.SecretStaticRotationAdvance{
			RetireAttempt: pl.RetireAttempt,
			TenantID:      e.TenantID, ID: pl.ID, TenantEpoch: pl.TenantEpoch, FromPhase: pl.FromPhase, Phase: pl.Phase,
			ProviderType: pl.ProviderType, NewRef: pl.NewRef, SealedNew: pl.SealedNew, SealedOld: pl.SealedOld, SealedPreparation: pl.SealedPreparation,
			ResultVersion: pl.ResultVersion, RestoredVersion: pl.RestoredVersion, VerifyMode: pl.VerifyMode,
			Error: pl.Error, NewExpiresAt: pl.NewExpiresAt, RetireNotBefore: pl.RetireNotBefore, At: e.Time,
		})
		if err != nil {
			return err
		}
		if pl.WindowsLocalIntent != nil {
			if e.SchemaVersion != 2 {
				return errors.New("projections: native local authority requires schema two")
			}
			if pl.Phase != store.SecretStaticRotationPrepared || pl.ID != pl.WindowsLocalIntent.RotationID {
				return errors.New("projections: native local intent requires its prepared phase")
			}
			return p.store.ApplyWindowsLocalRotationPreparedTx(ctx, tx, e.TenantID, e.ID, *pl.WindowsLocalIntent, e.Time)
		}
		return nil
	case EventSecretRotationScheduleUpserted:
		pl, referenceProviderType, err := decodeSecretRotationScheduleReference(e)
		if err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.Provider == "" || pl.Key == "" || pl.OldRef == "" || pl.IntervalSeconds <= 0 {
			return fmt.Errorf("projections: %s requires id, name, provider, key, old_ref, and positive interval_seconds", e.Type)
		}
		nextRunAt := pl.NextRunAt
		if nextRunAt.IsZero() {
			nextRunAt = e.Time.Add(time.Duration(pl.IntervalSeconds) * time.Second)
		}
		return p.store.ApplySecretRotationScheduleUpsertedTx(ctx, tx, store.SecretRotationSchedule{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Provider: pl.Provider,
			Key: pl.Key, OldRef: pl.OldRef, ReferenceProviderType: referenceProviderType, IntervalSeconds: pl.IntervalSeconds,
			ConfigEventSequence: e.Sequence, Enabled: pl.Enabled, NextRunAt: nextRunAt,
			CreatedAt: e.Time, UpdatedAt: e.Time, Consumers: pl.Consumers, RetireAfterSeconds: pl.RetireAfterSeconds,
			SinglePhaseAcknowledged: pl.SinglePhaseAcknowledged, ValueFormAccepted: pl.ValueFormAccepted, TTLSeconds: pl.TTLSeconds,
			DefinedByRef: eventActorRef(e),
		})
	case EventSecretRotationSchedulePaused, EventSecretRotationScheduleResumed, EventSecretRotationScheduleRetired:
		expectedAction := map[string]string{
			EventSecretRotationSchedulePaused:  "pause",
			EventSecretRotationScheduleResumed: "resume",
			EventSecretRotationScheduleRetired: "retire",
		}[e.Type]
		if schemaVersionOf(e) >= 2 {
			var pl SecretRotationScheduleControlledV2
			if err := decode(e, &pl); err != nil {
				return err
			}
			if pl.ID == "" || pl.Action != expectedAction || pl.ReasonCode != "operator_request" ||
				pl.Binding == "" || pl.Result.ID != pl.ID || pl.Result.TenantID != e.TenantID ||
				pl.Result.CreatedAt.IsZero() || pl.Result.UpdatedAt.IsZero() || pl.Result.NextRunAt.IsZero() ||
				pl.Result.Enabled != (pl.Action == "resume") ||
				(pl.Action == "retire") != (pl.Result.RetiredAt != nil) {
				return fmt.Errorf("projections: %s v2 requires a bound exact control receipt", e.Type)
			}
			return p.store.ApplySecretRotationScheduleControlV2Tx(ctx, tx, e.TenantID,
				pl.ID, pl.Action, pl.Result.Enabled, pl.Result.RetiredAt, pl.Result.UpdatedAt, e.Sequence)
		}
		var pl SecretRotationScheduleControlled
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Action != expectedAction || pl.ReasonCode != "operator_request" {
			return fmt.Errorf("projections: %s requires id, matching action, and operator-request reason", e.Type)
		}
		return p.store.ApplySecretRotationScheduleControlTx(ctx, tx, e.TenantID,
			pl.ID, pl.Action, e.Sequence, e.Time)
	case EventSecretRotationScheduleRan:
		var pl SecretRotationScheduleRan
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ScheduleID == "" || pl.RunID == "" || pl.Status == "" {
			return fmt.Errorf("projections: %s requires schedule_id, run_id, and status", e.Type)
		}
		// The payload names stream positions by reference from version 4 on; the
		// store keeps and compares the raw positions (C0543).
		registrationSequence, configSequence, resolved := pl.Resolve(e.TenantID, schemaVersionOf(e))
		if !resolved {
			return fmt.Errorf("projections: %s names a stream position this deployment did not reference for the tenant", e.Type)
		}
		switch schemaVersionOf(e) {
		case rotationcommand.LegacyBoundEventSchemaVersion:
			if pl.Provider == "" || pl.Key == "" || pl.OldRef == "" || pl.IntervalSeconds <= 0 ||
				configSequence == 0 || pl.RequestBinding == "" ||
				e.Actor == nil || e.Actor.Subject != store.SecretRotationScheduleAuthority+pl.ScheduleID ||
				!rotationcommand.LegacyMatches(e.TenantID, pl.ScheduleID, pl.RunID,
					pl.DueAt, pl.CommandKey, e.ID) {
				return fmt.Errorf("projections: %s v%d requires one exact deterministic due-edge tuple", e.Type, schemaVersionOf(e))
			}
		case SecretRotationScheduleRanEventSchemaVersion, SecretRotationScheduleRanRefSchemaVersion:
			if pl.Provider == "" || pl.Key == "" || pl.OldRef == "" || pl.IntervalSeconds <= 0 ||
				configSequence == 0 || pl.RequestBinding == "" ||
				pl.TenantRegistrationEventID == "" || registrationSequence == 0 ||
				e.Actor == nil || e.Actor.Subject != store.SecretRotationScheduleAuthority+pl.ScheduleID ||
				!rotationcommand.MatchesVersion(schemaVersionOf(e), e.TenantID, registrationSequence,
					pl.ScheduleID, pl.RunID, pl.DueAt, pl.CommandKey, e.ID) {
				return fmt.Errorf("projections: %s v%d requires one exact deterministic due-edge tuple", e.Type, schemaVersionOf(e))
			}
		}
		return p.store.ApplySecretRotationScheduleRunTx(ctx, tx, store.SecretRotationScheduleRun{
			TenantID: e.TenantID, IdentityVersion: rotationcommand.IdentityVersionOfEventSchema(schemaVersionOf(e)),
			TenantRegistrationEventID:       pl.TenantRegistrationEventID,
			TenantRegistrationEventSequence: registrationSequence,
			ScheduleID:                      pl.ScheduleID, RunID: pl.RunID,
			SchemaVersion: schemaVersionOf(e), DueAt: pl.DueAt, Provider: pl.Provider,
			Key: pl.Key, OldRef: pl.OldRef, IntervalSeconds: pl.IntervalSeconds,
			ConfigEventSequence: configSequence, CommandKey: pl.CommandKey,
			RequestBinding: pl.RequestBinding, Status: pl.Status,
			NewRef: pl.NewRef, Error: pl.Error, RanAt: e.Time, MissedEdges: pl.MissedEdges,
			EventID: e.ID, EventType: e.Type, EventSequence: e.Sequence,
			EventDigest: cryptoboundary.SHA256Hex(e.Data),
		})
	case EventNotificationTestQueued:
		var pl NotificationTestQueued
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RequestBinding == "" || pl.ChannelID == "" ||
			pl.Destination == "" || pl.EffectLane == "" || len(pl.Payload) == 0 {
			return fmt.Errorf("projections: %s requires id, request binding, channel, destination, effect lane, and payload", e.Type)
		}
		return p.store.ApplyNotificationTestQueuedTx(ctx, tx, store.NotificationTestOperation{
			TenantID: e.TenantID, ID: pl.ID, RequestBinding: pl.RequestBinding,
			ChannelID: pl.ChannelID, Destination: pl.Destination,
			CredentialConfigured: pl.CredentialConfigured, QueuedAt: e.Time,
		}, pl.EffectLane, pl.Payload)
	case EventNotificationDeliveryRecorded:
		var pl NotificationDeliveryRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		// Version 2 requires routing evidence, version 1 forbids it, and version 3
		// (the outbox reference) allows either.
		if e.SchemaVersion == NotificationDeliveryRoutingSchemaVersion && pl.RoutingSource == "" {
			return fmt.Errorf("projections: notification delivery schema 2 requires routing source")
		}
		if e.SchemaVersion < NotificationDeliveryRoutingSchemaVersion && (pl.RoutingSource != "" || pl.RoutingPolicyID != "" || pl.RoutingPolicyScope != "" || pl.RoutingPolicyDigest != "") {
			return fmt.Errorf("projections: notification delivery schema 1 cannot carry routing evidence")
		}
		if pl.RefinedRoutingSource != "" {
			pl.RoutingSource = pl.RefinedRoutingSource
		}
		deliveredAt := pl.DeliveredAt
		if deliveredAt.IsZero() {
			deliveredAt = e.Time
		}
		deliveryRow, err := OutboxRowAtPtr(e.TenantID, e.Type, e.SchemaVersion, pl.OutboxRef)
		if err != nil {
			return fmt.Errorf("projections: %s: %w", e.Type, err)
		}
		return p.store.ApplyNotificationDeliveryRecordedTx(ctx, tx, store.NotificationDeliveryReceipt{
			TenantID: e.TenantID, ID: pl.ID, Destination: pl.Destination,
			NotificationKeyDigest: pl.NotificationKeyDigest, PayloadDigest: pl.PayloadDigest,
			Channel: pl.Channel, OutboxID: deliveryRow, Attempts: pl.Attempts,
			DeliveredAt: deliveredAt, RoutingSource: pl.RoutingSource,
			RoutingPolicyID: pl.RoutingPolicyID, RoutingPolicyScope: pl.RoutingPolicyScope,
			RoutingPolicyDigest: pl.RoutingPolicyDigest,
		})
	case EventNotificationThresholdDelivered:
		var pl NotificationThresholdDelivered
		if err := decode(e, &pl); err != nil {
			return err
		}
		sentAt := pl.SentAt
		if sentAt.IsZero() {
			sentAt = e.Time
		}
		return p.store.ApplyNotificationThresholdDeliveredTx(ctx, tx, store.NotificationThresholdDelivery{
			TenantID: e.TenantID, Subject: pl.Subject, ThresholdDays: pl.ThresholdDays,
			Channel: pl.Channel, SentAt: sentAt,
		})
	case EventNotificationChannelUpserted:
		var pl NotificationChannelUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		configuredBy := ""
		if e.Actor != nil {
			configuredBy = e.Actor.Subject
		}
		configuredByRef := ""
		if configuredBy != "" {
			configuredByRef = privacyref.SubjectRef(e.TenantID, configuredBy)
		}
		return p.store.ApplyNotificationChannelUpsertedTx(ctx, tx, store.NotificationChannel{
			TenantID:          e.TenantID,
			ID:                pl.ID,
			ChannelType:       pl.ChannelType,
			Label:             pl.Label,
			EndpointURL:       pl.EndpointURL,
			EndpointURLSealed: pl.EndpointURLSealed,
			CredentialRef:     pl.CredentialRef,
			ConfiguredBy:      configuredBy,
			ConfiguredByRef:   configuredByRef,
			Enabled:           pl.Enabled,
			CreatedAt:         e.Time,
			UpdatedAt:         e.Time,
		})
	case EventNotificationChannelDeleted:
		var pl NotificationChannelDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.DeleteNotificationChannelTx(ctx, tx, e.TenantID, pl.ID)
	case EventNotificationRoutingPolicyUpserted:
		var pl NotificationRoutingPolicyUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyNotificationRoutingPolicyUpsertedTx(ctx, tx, store.NotificationRoutingPolicy{
			ID:                 pl.ID,
			TenantID:           e.TenantID,
			Name:               pl.Name,
			ScopeKind:          pl.ScopeKind,
			ScopeRef:           pl.ScopeRef,
			ChannelsBySeverity: pl.ChannelsBySeverity,
			DefaultChannels:    pl.DefaultChannels,
			OwnerRef:           pl.OwnerRef,
			OwnerEmail:         pl.OwnerEmail,
			DigestInterval:     pl.DigestInterval,
			DigestTimezone:     pl.DigestTimezone,
			CreatedAt:          e.Time,
			UpdatedAt:          e.Time,
		})
	case EventNotificationRoutingPolicyDeleted:
		var pl NotificationRoutingPolicyDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.DeleteNotificationRoutingPolicyTx(ctx, tx, e.TenantID, pl.ID)
	case EventNotificationRetryRequested:
		return p.applyNotificationRetryTx(ctx, tx, e)
	case EventNotificationRead:
		var pl NotificationRead
		if err := decode(e, &pl); err != nil {
			return err
		}
		readAt := pl.ReadAt
		if readAt.IsZero() {
			readAt = e.Time
		}
		readRow, ok := OutboxRowAt(e.TenantID, e.Type, e.SchemaVersion, pl.OutboxRef)
		if !ok {
			return fmt.Errorf("projections: %s names no outbox row for this tenant", e.Type)
		}
		return p.store.ApplyNotificationReadTx(ctx, tx, store.NotificationReadReceipt{
			TenantID: e.TenantID, OutboxID: readRow, ReadAt: readAt,
		})
	case EventCBOMAssetObserved:
		var pl CBOMAssetObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.applyCBOMAssetObserved(ctx, tx, e, pl)
	case EventCBOMAssetsObserved:
		var pl CBOMAssetsObserved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if len(pl.Assets) == 0 || len(pl.Assets) > MaxCBOMAssetsPerEvent {
			return fmt.Errorf("projections: %s carries %d assets; want 1 to %d", e.Type, len(pl.Assets), MaxCBOMAssetsPerEvent)
		}
		for _, asset := range pl.Assets {
			if err := p.applyCBOMAssetObserved(ctx, tx, e, asset); err != nil {
				return err
			}
		}
		return nil
	case EventCBOMImportReconciled:
		var pl CBOMImportReconciled
		if err := decode(e, &pl); err != nil {
			return err
		}
		observedFrom, ok := SequenceAt(e.TenantID, e.Type, schemaVersionOf(e), pl.ObservedFromRef)
		if !ok {
			return fmt.Errorf("projections: %s names an observation this deployment did not reference for the tenant", e.Type)
		}
		return p.store.ApplyCryptoImportReconciledTx(ctx, tx, e.TenantID, pl.Source, observedFrom, e.Sequence)
	case EventCBOMTLSAssessed:
		var pl store.CBOMTLSAssessment
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyCBOMTLSAssessmentTx(ctx, tx, e.TenantID, e.ID, e.Time, e.Sequence, pl)
	case EventCBOMSourceReconciled:
		var pl CBOMSourceReconciled
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyCryptoSourceReconciledTx(ctx, tx, e.TenantID, pl.SourceKind, pl.Location, pl.ObservedAssetIDs, e.Sequence)
	case EventLicensedCryptoMigrationStarted:
		var pl LicensedCryptoMigrationStarted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RunID == "" || len(pl.AssetIDs) == 0 || pl.TargetAlgorithm == "" || pl.Protocol == "" {
			return fmt.Errorf("projections: %s requires run_id, asset_ids, target_algorithm, and protocol", e.Type)
		}
		if pl.Approval != nil {
			if _, err := p.store.ValidateOperationApprovalUseTx(ctx, tx, e.TenantID, *pl.Approval, e.Time); err != nil {
				return fmt.Errorf("projections: PQC migration start approval: %w", err)
			}
			if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *pl.Approval, e.ID, e.Time); err != nil {
				return err
			}
		}
		return nil
	case EventLicensedCryptoMigrationAssetCompleted:
		var pl LicensedCryptoMigrationAssetCompleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RunID == "" || pl.AssetID == "" || pl.Kind == "" || pl.Location == "" || pl.EffectiveAlgorithm == "" {
			return fmt.Errorf("projections: %s requires run_id, asset_id, kind, location, and effective_algorithm", e.Type)
		}
		// This historical event proves issuance only. It carries neither a
		// bound deployment target nor an authenticated listener observation.
		// The progress projection retains the issued certificate; changing the
		// observed CBOM here would invent a cutover that may never happen.
		return nil
	case EventLicensedCryptoMigrationRollbackCompleted:
		var pl LicensedCryptoMigrationRollbackCompleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RunID == "" || pl.AssetID == "" || pl.Kind == "" || pl.Location == "" || pl.Strength == "" {
			return fmt.Errorf("projections: %s requires run_id, asset_id, kind, location, and strength", e.Type)
		}
		// Historical certificate rollback has no receiver evidence either.
		// Keep its audit/progress fact without restoring invented inventory or
		// overwriting a later independent observation of the endpoint.
		return nil
	case EventConnectorDeliveryRecorded:
		var pl ConnectorDeliveryAtTarget
		if err := decode(e, &pl); err != nil {
			return err
		}
		if e.SchemaVersion == ConnectorDeliveryTargetSchemaVersion {
			id, err := uuid.Parse(pl.BoundTargetID)
			if err != nil || id == uuid.Nil || id.String() != pl.BoundTargetID || pl.CommandQueuedAt.IsZero() {
				return fmt.Errorf("projections: %s requires a registered target ID and command queue time", e.Type)
			}
		} else if pl.BoundTargetID != "" || !pl.CommandQueuedAt.IsZero() {
			return fmt.Errorf("projections: %s target binding requires version %d", e.Type, ConnectorDeliveryTargetSchemaVersion)
		}
		// Version 2 is the receiver-completion shape (attempt ID required);
		// version 3 adds the outbox reference and allows either.
		if (e.SchemaVersion < ConnectorDeliveryRefSchemaVersion &&
			(e.SchemaVersion == ConnectorReceiverCompletionSchemaVersion) != (pl.ReceiverAttemptID != "")) ||
			(pl.ReceiverAttemptID != "" && pl.Status != "delivered") {
			return fmt.Errorf("projections: %s receiver completion payload/schema mismatch", e.Type)
		}
		if pl.ID == "" || pl.Status == "" {
			return fmt.Errorf("projections: %s requires id and status", e.Type)
		}
		// C0543: the payload names its outbox row by the tenant's reference
		// (or, in events written earlier, the raw row ID); the read model
		// keeps the row ID.
		outboxRow, err := OutboxRowAtPtr(e.TenantID, e.Type, e.SchemaVersion, pl.OutboxRef)
		if err != nil {
			return fmt.Errorf("projections: %s: %w", e.Type, err)
		}
		receipt := store.ConnectorDeliveryReceipt{
			ID: pl.ID, TenantID: e.TenantID, OutboxID: outboxRow, IdentityID: pl.IdentityID,
			EventSequence: e.Sequence,
			Destination:   pl.Destination, Connector: pl.Connector, Target: pl.Target,
			BoundTargetID: pl.BoundTargetID, CommandQueuedAt: pl.CommandQueuedAt,
			Fingerprint: pl.Fingerprint, Status: pl.Status, Attempts: pl.Attempts,
			Reason: pl.Reason, Detail: pl.Detail, RollbackRef: pl.RollbackRef,
			IdempotencyKey: pl.IdempotencyKey, CreatedAt: e.Time, UpdatedAt: e.Time,
			AdoptedPredecessor: pl.AdoptedPredecessorFingerprint,
		}
		if err := p.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, receipt); err != nil {
			return err
		}
		if err := p.store.ApplyConnectorReceiverCompletedTx(ctx, tx, receipt, pl.ReceiverAttemptID); err != nil {
			return err
		}
		if pl.Destination == "connector.rollback" && pl.Status == "rolled_back" && pl.Fingerprint != "" {
			identityID := ""
			if pl.IdentityID != nil {
				identityID = *pl.IdentityID
			}
			// A180: and about a rollback, which changes what the endpoint serves.
			if err := p.store.QueueObserverEventTx(ctx, tx, store.ObserverEvent{
				ID: "rollback:" + pl.ID, Type: store.ObserverEventRollbackCompleted, TenantID: e.TenantID,
				OccurredAt: e.Time, IdentityID: identityID, CurrentFingerprint: pl.Fingerprint, RollbackReceiptID: pl.ID,
			}, time.Now().UTC()); err != nil {
				return err
			}
		}
		if pl.RemediationRunID == "" {
			return nil
		}
		if pl.Destination != "connector.right_size" || outboxRow == nil || pl.Reason == "" {
			return fmt.Errorf("projections: %s right-size terminal event is incomplete", e.Type)
		}
		status, phase := "", ""
		switch pl.Status {
		case "delivered":
			status, phase = "succeeded", "right_size_entitlements_mutated"
		case "failed":
			status, phase = "failed", "right_size_connector_failed"
		default:
			return fmt.Errorf("projections: %s right-size terminal status %q is invalid", e.Type, pl.Status)
		}
		return p.store.ApplyConnectorRightSizeTerminalTx(ctx, tx, e.TenantID,
			pl.RemediationRunID, pl.ID, *outboxRow, status, phase, pl.Reason, e.Time)
	case EventDeploymentTargetUpserted:
		var pl DeploymentTargetUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.Connector == "" {
			return fmt.Errorf("projections: %s requires id, name, and connector", e.Type)
		}
		enabled := true
		if pl.Enabled != nil {
			enabled = *pl.Enabled
		}
		configuredBy := ""
		if e.Actor != nil {
			configuredBy = e.Actor.Subject
		}
		configuredByRef := ""
		if configuredBy != "" {
			configuredByRef = privacyref.SubjectRef(e.TenantID, configuredBy)
		}
		return p.store.ApplyDeploymentTargetUpsertedTx(ctx, tx, store.DeploymentTarget{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Type: pl.Connector, Config: pl.Config,
			Enabled: enabled, EnabledSet: true, ConfiguredBy: configuredBy, ConfiguredByRef: configuredByRef,
		}, e.ID, e.Time)
	case EventDeploymentTargetDeleted:
		var pl DeploymentTargetDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		return p.store.ApplyDeploymentTargetDeletedTx(ctx, tx, e.TenantID, pl.ID)
	case EventApplicationCatalogReviewed:
		return p.applyApplicationCatalogReview(ctx, tx, e)
	case EventApplicationRecheckRequested:
		var pl store.ApplicationRecheck
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyApplicationRecheckTx(ctx, tx, e.TenantID, e.ID, e.Time, pl)
	case EventApplicationBackendsReviewed:
		var pl ApplicationBackendsReviewed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.IdentityID == "" {
			return fmt.Errorf("projections: %s requires identity_id", e.Type)
		}
		return p.store.ApplyApplicationBackendReviewTx(ctx, tx, e.TenantID, pl.IdentityID, store.ApplicationBackendReview{
			ReviewID: e.ID, ReviewedAt: e.Time, Backends: pl.Backends,
		}, e.Sequence)
	case EventIdentityConnectorTargetBound:
		var pl IdentityConnectorTargetBound
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.IdentityID == "" || pl.TargetID == "" || pl.Connector == "" || pl.Target == "" {
			return fmt.Errorf("projections: %s requires identity_id, target_id, connector, and target", e.Type)
		}
		if (e.SchemaVersion == 2) != (pl.Issuer != nil) {
			return fmt.Errorf("projections: %s issuer payload/schema mismatch", e.Type)
		}
		if pl.Issuer != nil {
			if len(pl.Issuer.PreviewFingerprint) != 64 {
				return fmt.Errorf("projections: %s requires a reviewed issuer fingerprint", e.Type)
			}
			if err := p.store.BindIdentityEndpointIssuerTx(ctx, tx, e.TenantID, pl.IdentityID, *pl.Issuer); err != nil {
				return err
			}
		}
		return p.store.BindIdentityDeploymentTargetTx(ctx, tx, e.TenantID, pl.IdentityID, pl.TargetID, pl.Connector, pl.Target, pl.Route)
	case EventLifecycleRotationRecorded:
		var pl LifecycleRotationRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.IdentityID == "" || pl.Status == "" {
			return fmt.Errorf("projections: %s requires id, identity_id, and status", e.Type)
		}
		rotationRow, err := OutboxRowAtPtr(e.TenantID, e.Type, e.SchemaVersion, pl.OutboxRef)
		if err != nil {
			return fmt.Errorf("projections: %s: %w", e.Type, err)
		}
		if err := p.store.ApplyRotationRunRecordedTx(ctx, tx, store.RotationRun{
			ID: pl.ID, TenantID: e.TenantID, IdentityID: pl.IdentityID, OutboxID: rotationRow,
			Status: pl.Status, Trigger: pl.Trigger, Reason: pl.Reason,
			PredecessorFingerprint: pl.PredecessorFingerprint, SuccessorFingerprint: pl.SuccessorFingerprint,
			RollbackRef: pl.RollbackRef, Error: pl.Error, IdempotencyKey: pl.IdempotencyKey,
			CreatedAt: e.Time, UpdatedAt: e.Time, CompletedAt: pl.CompletedAt,
			FirstEventSequence: e.Sequence, LatestEventSequence: e.Sequence,
		}); err != nil {
			return err
		}
		if pl.Status != "succeeded" || pl.SuccessorFingerprint == "" {
			return nil
		}
		// A180: external observers hear about the rotation from the
		// transaction that records it.
		return p.store.QueueObserverEventTx(ctx, tx, store.ObserverEvent{
			ID: "rotation:" + pl.ID, Type: store.ObserverEventRotationCompleted, TenantID: e.TenantID,
			OccurredAt: e.Time, IdentityID: pl.IdentityID, PreviousFingerprint: pl.PredecessorFingerprint,
			CurrentFingerprint: pl.SuccessorFingerprint, RotationRunID: pl.ID,
		}, time.Now().UTC())
	case EventOutboxReconciliationConflictRecorded:
		var pl OutboxReconciliationConflictRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		existingRow, existingRowOK := OutboxRowAt(e.TenantID, e.Type, e.SchemaVersion, pl.ExistingOutboxRef)
		sourceSequence, sourceSequenceOK := SequenceAt(e.TenantID, e.Type, schemaVersionOf(e), pl.SourceEventRef)
		if pl.SourceEventID == "" || !sourceSequenceOK || pl.SourceEventType == "" ||
			pl.IdempotencyKey == "" || !existingRowOK || pl.ExistingDestination == "" ||
			pl.ExistingEffectLane == "" || len(pl.ExistingPayloadSHA256) != 64 ||
			pl.CandidateDestination == "" || pl.CandidateEffectLane == "" ||
			len(pl.CandidatePayloadSHA256) != 64 || pl.Reason == "" || pl.Status != "quarantined" {
			return fmt.Errorf("projections: %s requires complete immutable old/new command evidence", e.Type)
		}
		return p.store.ApplyOutboxReconciliationConflictRecordedTx(ctx, tx, store.OutboxReconciliationConflict{
			ID: e.ID, TenantID: e.TenantID, SourceEventID: pl.SourceEventID,
			SourceEventSequence: sourceSequence, SourceEventType: pl.SourceEventType,
			IdempotencyKey: pl.IdempotencyKey, ExistingOutboxID: existingRow,
			ExistingDestination: pl.ExistingDestination, ExistingEffectLane: pl.ExistingEffectLane,
			ExistingPayloadSHA256:     pl.ExistingPayloadSHA256,
			ExistingRequiredAgentRole: pl.ExistingRequiredAgentRole,
			ExistingRequiredAgentID:   pl.ExistingRequiredAgentID,
			CandidateDestination:      pl.CandidateDestination, CandidateEffectLane: pl.CandidateEffectLane,
			CandidatePayloadSHA256:     pl.CandidatePayloadSHA256,
			CandidateRequiredAgentRole: pl.CandidateRequiredAgentRole,
			CandidateRequiredAgentID:   pl.CandidateRequiredAgentID,
			Reason:                     pl.Reason, Status: pl.Status, DetectedAt: e.Time,
		})
	case EventIncidentExecutionRecorded:
		var pl IncidentExecutionRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.CompromisedIdentityID == "" || pl.Status == "" {
			return fmt.Errorf("projections: %s requires id, compromised_identity_id, and status", e.Type)
		}
		return p.store.ApplyIncidentExecutionRecordedTx(ctx, tx, store.IncidentExecution{
			ID: pl.ID, TenantID: e.TenantID, CompromisedIdentityID: pl.CompromisedIdentityID,
			ReplacementIdentityID: pl.ReplacementIdentityID, ConnectorDeliveryID: pl.ConnectorDeliveryID,
			Status: pl.Status, Phase: pl.Phase, Reason: pl.Reason, BlastRadius: pl.BlastRadius,
			RevocationStatus: pl.RevocationStatus, EvidenceBundleFormat: pl.EvidenceBundleFormat,
			EvidenceBundle: pl.EvidenceBundle, FailedTargets: pl.FailedTargets, RollbackRefs: pl.RollbackRefs,
			IdempotencyKey: pl.IdempotencyKey, CreatedBy: pl.CreatedBy, CreatedAt: e.Time, UpdatedAt: e.Time,
		})
	case EventIncidentFleetReissuanceRecorded:
		var pl IncidentFleetReissuanceRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.IssuerID == "" || pl.Status == "" {
			return fmt.Errorf("projections: %s requires id, issuer_id, and status", e.Type)
		}
		batches := make([]store.FleetReissuanceBatch, 0, len(pl.Batches))
		for _, b := range pl.Batches {
			batches = append(batches, store.FleetReissuanceBatch{
				Index: b.Index, Status: b.Status, IdentityIDs: b.IdentityIDs,
				ReplacementIdentityIDs: b.ReplacementIdentityIDs, HealthGate: b.HealthGate,
			})
		}
		healthGates := make([]store.FleetReissuanceHealthGate, 0, len(pl.HealthGates))
		for _, g := range pl.HealthGates {
			healthGates = append(healthGates, store.FleetReissuanceHealthGate{Name: g.Name, Status: g.Status})
		}
		return p.store.ApplyIncidentFleetReissuanceRecordedTx(ctx, tx, store.IncidentFleetReissuanceRun{
			ID: pl.ID, TenantID: e.TenantID, IssuerID: pl.IssuerID,
			MigrationRunID: pl.MigrationRunID, ReplacementAuthorityID: pl.ReplacementAuthorityID,
			Mode: pl.Mode, PlanDigest: pl.PlanDigest, ExactTrustStoreIDs: pl.ExactTrustStoreIDs,
			ExactTrustHosts: pl.ExactTrustHosts, CandidateTrustStoreIDs: pl.CandidateTrustStoreIDs,
			CandidateTrustHosts: pl.CandidateTrustHosts,
			Status:              pl.Status, Phase: pl.Phase, Reason: pl.Reason, BatchSize: pl.BatchSize,
			NextBatchIndex: pl.NextBatchIndex, HaltedReason: pl.HaltedReason,
			Connector: pl.Connector, Target: pl.Target, GraphImpact: pl.GraphImpact,
			AffectedIdentityIDs: pl.AffectedIdentityIDs, ReplacementIdentityIDs: pl.ReplacementIdentityIDs,
			RevokedIdentityIDs: pl.RevokedIdentityIDs, ConnectorDeliveryIDs: pl.ConnectorDeliveryIDs,
			Batches: batches, HealthGates: healthGates, FailedTargets: pl.FailedTargets,
			RollbackRefs: pl.RollbackRefs, EvidenceBundleFormat: pl.EvidenceBundleFormat,
			EvidenceBundle: pl.EvidenceBundle, IdempotencyKey: pl.IdempotencyKey,
			CreatedBy: pl.CreatedBy, CreatedAt: e.Time, UpdatedAt: e.Time,
		})
	case EventRemediationPlaybookRunRecorded:
		var pl RemediationPlaybookRunRecorded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.PlaybookID == "" || pl.Status == "" || pl.Action == "" {
			return fmt.Errorf("projections: %s requires id, playbook_id, status, and action", e.Type)
		}
		remediationRow, err := OutboxRowAtPtr(e.TenantID, e.Type, e.SchemaVersion, pl.OutboxRef)
		if err != nil {
			return fmt.Errorf("projections: %s: %w", e.Type, err)
		}
		run := store.RemediationPlaybookRun{
			ID: pl.ID, TenantID: e.TenantID, PlaybookID: pl.PlaybookID,
			TargetIdentityID: pl.TargetIdentityID, InventoryID: pl.InventoryID,
			Status: pl.Status, Phase: pl.Phase, Action: pl.Action, Reason: pl.Reason,
			Connector: pl.Connector, Target: pl.Target, OutboxID: remediationRow,
			ConnectorDeliveryID: pl.ConnectorDeliveryID, ScopeDelta: pl.ScopeDelta,
			EvidenceRefs: pl.EvidenceRefs, RollbackRefs: pl.RollbackRefs,
			IdempotencyKey: pl.IdempotencyKey, RequestBinding: pl.RequestBinding,
			InitialHTTPStatus: pl.InitialHTTPStatus, InitialResponse: pl.InitialResponse,
			TerminalReason: pl.TerminalReason, CreatedBy: pl.CreatedBy,
			CreatedAt: e.Time, UpdatedAt: e.Time,
		}
		if pl.Action != "right_size" || pl.RequestBinding == "" {
			return p.store.ApplyRemediationPlaybookRunRecordedTx(ctx, tx, run)
		}
		if pl.ConnectorDeliveryID == nil || *pl.ConnectorDeliveryID == "" ||
			pl.OutboxIdempotencyKey == "" || pl.InitialHTTPStatus == 0 || len(pl.InitialResponse) == 0 {
			return fmt.Errorf("projections: %s durable right-size operation is incomplete", e.Type)
		}
		var identityID *string
		if pl.TargetIdentityID != "" {
			value := pl.TargetIdentityID
			identityID = &value
		}
		rollbackRef := ""
		if len(pl.RollbackRefs) > 0 {
			rollbackRef = pl.RollbackRefs[0]
		}
		return p.store.ApplyConnectorRightSizeRequestedTx(ctx, tx, run, store.ConnectorDeliveryReceipt{
			ID: *pl.ConnectorDeliveryID, TenantID: e.TenantID, IdentityID: identityID,
			Destination: "connector.right_size", Connector: pl.Connector, Target: pl.Target,
			Status: "queued", Attempts: 0, Reason: "least_privilege_right_size_queued",
			Detail: "usage-backed right-size connector intent queued", RollbackRef: rollbackRef,
			IdempotencyKey: pl.OutboxIdempotencyKey, CreatedAt: e.Time, UpdatedAt: e.Time,
		}, "connector.right_size", pl.OutboxIdempotencyKey, e.Data)
	case EventResponseIntegrationDispatched:
		var pl ResponseIntegrationDispatched
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Title == "" || len(pl.Destinations) == 0 {
			return fmt.Errorf("projections: %s requires id, title, and destinations", e.Type)
		}
		for _, dst := range pl.Destinations {
			if dst.Provider == "" {
				return fmt.Errorf("projections: %s destination requires provider", e.Type)
			}
		}
		return nil
	case EventAuditFeedDestinationConfigured:
		var pl AuditFeedDestinationConfigured
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.EndpointURL == "" || (pl.TokenRef == "" && pl.Provider != "syslog") ||
			(pl.Provider != "splunk-hec" && pl.Provider != "sentinel" && pl.Provider != "syslog" && pl.Provider != "elastic") ||
			pl.IntervalSeconds < 60 || pl.BatchSize < 1 || pl.BatchSize > 500 ||
			!validAuditFeedAuthScheme(pl.Provider, pl.AuthScheme) ||
			(pl.ClientCertRef != "" && pl.Provider != "syslog") {
			return fmt.Errorf("projections: %s has invalid destination configuration", e.Type)
		}
		return p.store.ApplyAuditFeedConfiguredTx(ctx, tx, store.AuditFeed{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Provider: pl.Provider,
			EndpointURL: pl.EndpointURL, TokenRef: pl.TokenRef, AuthScheme: pl.AuthScheme, ClientCertRef: pl.ClientCertRef,
			IntervalSeconds: pl.IntervalSeconds, BatchSize: pl.BatchSize, Enabled: pl.Enabled,
			AllowPrivateEndpoint: pl.AllowPrivateEndpoint, PrivateEgressCIDRs: pl.PrivateEgressCIDRs,
			ConfigEventSequence: e.Sequence, NextRunAt: e.Time, CreatedAt: e.Time, UpdatedAt: e.Time,
		})
	case EventAuditFeedScheduleChecked:
		var pl AuditFeedScheduleChecked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.DestinationID == "" || pl.ConfigRef == 0 ||
			pl.IntervalSeconds < 60 || pl.ScheduledFor == "" {
			return fmt.Errorf("projections: %s has invalid empty-schedule authority", e.Type)
		}
		// The stored configuration authority is the raw stream sequence of the
		// configuration event; the payload names it by reference (C0543).
		configSequence, ok := SequenceAt(e.TenantID, e.Type, schemaVersionOf(e), pl.ConfigRef)
		if !ok {
			return fmt.Errorf("projections: %s names a configuration event this deployment did not reference for the tenant", e.Type)
		}
		return p.store.ApplyAuditFeedScheduleCheckedTx(ctx, tx, e.TenantID, pl.DestinationID,
			configSequence, pl.Cursor, pl.IntervalSeconds, e.Time)
	case EventAuditFeedBatchQueued:
		var pl AuditFeedBatchQueued
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.BatchID == "" || pl.DestinationID == "" || pl.RecordCount < 1 ||
			len(pl.RecordIDs) != pl.RecordCount || pl.StartSequence == 0 ||
			pl.EndSequence < pl.StartSequence || pl.ChainHead == "" ||
			pl.OutboxIdempotencyKey == "" || pl.IntervalSeconds < 60 {
			return fmt.Errorf("projections: %s has incomplete exact batch authority", e.Type)
		}
		return p.store.ApplyAuditFeedBatchQueuedTx(ctx, tx, store.AuditFeedBatch{
			BatchID: pl.BatchID, TenantID: e.TenantID, DestinationID: pl.DestinationID,
			Provider: pl.Provider, StartSequence: pl.StartSequence, EndSequence: pl.EndSequence,
			RecordCount: pl.RecordCount, ChainHead: pl.ChainHead,
			OutboxIdempotencyKey: pl.OutboxIdempotencyKey, Status: "queued", QueuedAt: e.Time,
		}, pl.IntervalSeconds)
	case EventAuditFeedBatchDelivered:
		var pl AuditFeedBatchDelivered
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.BatchID == "" || pl.DestinationID == "" || pl.StartSequence == 0 ||
			pl.EndSequence < pl.StartSequence || pl.RecordCount < 1 || pl.ChainHead == "" ||
			pl.OutboxIdempotencyKey == "" {
			return fmt.Errorf("projections: %s has incomplete receipt authority", e.Type)
		}
		acceptedAt := e.Time
		return p.store.ApplyAuditFeedBatchDeliveredTx(ctx, tx, store.AuditFeedBatch{
			BatchID: pl.BatchID, TenantID: e.TenantID, DestinationID: pl.DestinationID,
			Provider: pl.Provider, StartSequence: pl.StartSequence, EndSequence: pl.EndSequence,
			RecordCount: pl.RecordCount, ChainHead: pl.ChainHead,
			OutboxIdempotencyKey: pl.OutboxIdempotencyKey, Status: "delivered",
			AcceptedAt: &acceptedAt, CollectorRequestID: pl.CollectorRequestID,
		})
	case EventAuditFeedBatchFailed:
		var pl AuditFeedBatchFailed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.BatchID == "" || pl.DestinationID == "" || pl.OutboxIdempotencyKey == "" || pl.ErrorCode == "" {
			return fmt.Errorf("projections: %s has incomplete terminal failure authority", e.Type)
		}
		failedAt := e.Time
		return p.store.ApplyAuditFeedBatchFailedTx(ctx, tx, store.AuditFeedBatch{
			BatchID: pl.BatchID, TenantID: e.TenantID, DestinationID: pl.DestinationID,
			OutboxIdempotencyKey: pl.OutboxIdempotencyKey, Status: "failed",
			AcceptedAt: &failedAt, ErrorCode: pl.ErrorCode,
		})
	case EventPrivacySubjectErased:
		var pl PrivacySubjectErased
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := ValidatePrivacySubjectErasedPayload(e, pl); err != nil {
			return err
		}
		erasure := store.PrivacySubjectErasure{
			TenantID:       e.TenantID,
			SubjectRef:     pl.SubjectRef,
			SourceSequence: e.Sequence,
			RequestedByRef: pl.RequestedByRef,
			Reason:         pl.Reason,
			Selectors:      pl.Selectors,
			Counts:         pl.AllCounts(),
			ErasedAt:       e.Time,
		}
		if schemaVersionOf(e) >= PrivacySubjectErasedOperationEventSchemaVersion {
			return p.store.ApplyPrivacySubjectErasureOperationTx(ctx, tx, store.PrivacySubjectErasureOperation{
				PrivacySubjectErasure: erasure,
				OperationID:           pl.OperationID,
				RequestBinding:        pl.RequestBinding,
				EventID:               e.ID,
				EventSequence:         e.Sequence,
			})
		}
		return p.store.ApplyPrivacySubjectErasedTx(ctx, tx, erasure)
	case EventPrivacyRetentionEnforced:
		var pl PrivacyRetentionEnforced
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RunID == "" {
			return fmt.Errorf("projections: %s requires run_id", e.Type)
		}
		return p.store.ApplyPrivacyRetentionEnforcedTx(ctx, tx, store.PrivacyRetentionRun{
			TenantID:       e.TenantID,
			RunID:          pl.RunID,
			RequestedByRef: pl.RequestedByRef,
			Cutoffs:        pl.Cutoffs,
			Counts:         pl.Counts,
			EnforcedAt:     e.Time,
		})
	case EventPrivacyArchiveErasureAttested:
		var pl PrivacyArchiveErasureAttested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.AttestationID == "" || pl.SubjectRef == "" || pl.ArtifactType == "" || pl.Action == "" {
			return fmt.Errorf("projections: %s requires attestation_id, subject_ref, artifact_type, and action", e.Type)
		}
		return p.store.ApplyPrivacyArchiveErasureAttestedTx(ctx, tx, store.PrivacyArchiveErasureAttestation{
			TenantID:       e.TenantID,
			AttestationID:  pl.AttestationID,
			SubjectRef:     pl.SubjectRef,
			RequestedByRef: pl.RequestedByRef,
			ArtifactType:   pl.ArtifactType,
			ArtifactURI:    pl.ArtifactURI,
			Action:         pl.Action,
			Reason:         pl.Reason,
			EvidenceRefs:   pl.EvidenceRefs,
			HeldUntil:      pl.HeldUntil,
			AttestedAt:     e.Time,
		})
	case EventTenantMemberUpserted:
		var pl TenantMemberUpserted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.SCIM != nil && e.SchemaVersion != TenantMemberSCIMSchemaVersion {
			return fmt.Errorf("projections: SCIM member metadata requires schema %d", TenantMemberSCIMSchemaVersion)
		}
		if pl.Subject == "" {
			return store.Contradiction(fmt.Errorf("projections: %s requires subject", e.Type))
		}
		if err := p.store.CompleteTenantMemberUpsertCommandTx(ctx, tx, e.TenantID, pl.Subject, e); err != nil {
			return err
		}
		apply, err := p.store.ShouldApplyTenantMemberEventTx(ctx, tx, e.TenantID, pl.Subject, e.Sequence)
		if err != nil {
			return err
		}
		if !apply {
			return nil
		}
		source := pl.Source
		if source == "" {
			source = "manual"
		}
		if err := p.store.NoteRemovedRolesTx(ctx, tx, e.TenantID, pl.Subject, pl.Roles, actorSubject(e), e.Time, e.Sequence); err != nil {
			return err
		}
		return p.store.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{
			TenantID: e.TenantID, Subject: pl.Subject, DisplayName: pl.DisplayName, SCIM: normalizedSCIMIdentity(pl.SCIM),
			Email: pl.Email, Roles: pl.Roles, Source: source, Status: "active",
			// The record of the change says who made it: a member who made it wrote their own name.
			NameBySelf: actorSubject(e) == pl.Subject,
			CreatedAt:  e.Time, UpdatedAt: e.Time, EventSequence: e.Sequence,
		})
	case EventTenantMemberLoginSourceBound:
		var pl TenantMemberLoginSourceBound
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Subject == "" {
			return fmt.Errorf("projections: %s requires subject", e.Type)
		}
		return p.store.BindTenantMemberLoginSourceTx(ctx, tx, e.TenantID, pl.Subject, pl.Source, pl.Previous)
	case EventTenantMemberOffboarded:
		var pl TenantMemberOffboarded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.SCIM != nil && e.SchemaVersion != TenantMemberSCIMSchemaVersion {
			return fmt.Errorf("projections: SCIM member metadata requires schema %d", TenantMemberSCIMSchemaVersion)
		}
		if pl.Subject == "" {
			return store.Contradiction(fmt.Errorf("projections: %s requires subject", e.Type))
		}
		if err := p.store.CompleteTenantMemberOffboardCommandTx(ctx, tx, e.TenantID, pl.Subject, e); err != nil {
			return err
		}
		apply, err := p.store.ShouldApplyTenantMemberEventTx(ctx, tx, e.TenantID, pl.Subject, e.Sequence)
		if err != nil {
			return err
		}
		if !apply {
			// Later membership wins, but the departure still retires every
			// authenticator registered through its own source sequence.
			if e.Sequence > 0 {
				return p.store.RevokeLocalPasskeysTx(ctx, tx, e.TenantID, privacyref.SubjectRef(e.TenantID, pl.Subject), e.Sequence)
			}
			return nil
		}
		if err := p.store.NoteRemovedRolesTx(ctx, tx, e.TenantID, pl.Subject, nil, actorSubject(e), e.Time, e.Sequence); err != nil {
			return err
		}
		if err := p.store.ApplyTenantMemberOffboardedTx(ctx, tx, store.TenantMember{
			TenantID: e.TenantID, Subject: pl.Subject, Status: "offboarded", SCIM: normalizedSCIMIdentity(pl.SCIM),
			UpdatedAt: e.Time, OffboardedBy: pl.OffboardedBy, OffboardReason: pl.Reason, EventSequence: e.Sequence,
		}); err != nil {
			return err
		}
		if err := p.store.ApplyAPITokensRevokedForSubjectTx(ctx, tx, e.TenantID, pl.Subject, pl.OffboardedBy, "member offboarded: "+pl.Reason, e.Time); err != nil {
			return err
		}
		if err := p.store.RevokeBrowserSessionsBySubjectTx(ctx, tx, e.TenantID, privacyref.SubjectRef(e.TenantID, pl.Subject), e.Time); err != nil {
			return err
		}
		return p.store.ApplyMachineSessionsRevokedForSubjectTx(ctx, tx, e.TenantID, pl.Subject, pl.OffboardedBy, e.Time)
	case EventAPITokenCreated:
		var pl APITokenCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.TokenHash == "" || pl.Subject == "" {
			return fmt.Errorf("projections: %s requires id, token_hash, and subject", e.Type)
		}
		return p.store.ApplyAPITokenCreatedTx(ctx, tx, store.APITokenRecord{
			ID: pl.ID, TenantID: e.TenantID, TokenHash: pl.TokenHash, Subject: pl.Subject,
			Scopes: pl.Scopes, ExpiresAt: pl.ExpiresAt, CreatedAt: e.Time,
			Delegated: apiTokenMintedForAnother(e.Actor, pl.Subject), MintedBy: apiTokenMinter(e.Actor), MintedVia: pl.MintedVia, Origin: apiTokenOrigin(e.Actor, pl.Origin), EventSequence: e.Sequence,
			MadeOnHostBy: pl.MadeOnHostBy, MadeOnHost: pl.MadeOnHost,
			LimitAuthorityID: pl.AuthorityID, LimitProfileName: pl.ProfileName, OwnerID: pl.OwnerID,
		})
	case EventAPITokenRevoked:
		var pl APITokenRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return store.Contradiction(fmt.Errorf("projections: %s requires id", e.Type))
		}
		// Recovery already owns this command row before it projects the event.
		// Catch-up replay must take the same lock first; touching api_tokens
		// first makes the two transactions deadlock on an ordinary revoke.
		if err := p.store.CompleteAPITokenRevocationCommandTx(ctx, tx, e.TenantID, pl.ID, e); err != nil {
			return err
		}
		if err := p.store.ApplyAPITokenRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.RevokedBy, pl.Reason, e.Time); err != nil {
			return err
		}
		// Machine-session bearers reuse the session UUID as their API-token ID.
		// For ordinary API tokens this tenant-scoped update is simply a no-op.
		if err := p.store.ApplyMachineSessionRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.RevokedBy, e.Time); err != nil {
			return err
		}
		// M0021: when the revoked token is a machine session's bearer, the
		// tokens minted with it are revoked too.
		return p.store.ApplyMachineSessionMintedTokensRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.RevokedBy, "minting machine session revoked", e.Time)
	case EventHoneyTokenCreated:
		var pl HoneyTokenCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.Placement == "" || pl.TokenHash == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyHoneyTokenCreatedTx(ctx, tx, store.HoneyToken{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Placement: pl.Placement,
			TokenHash: pl.TokenHash, CreatedAt: e.Time, SecretName: pl.SecretName,
			DBProviderID: pl.DBProviderID, DBLeaseID: pl.DBLeaseID, DBRole: pl.DBRole,
			FileHost: pl.FileHost, FilePath: pl.FilePath, FileKeyFingerprint: pl.FileKeyFingerprint,
			K8sCluster: pl.K8sCluster, K8sNamespace: pl.K8sNamespace, K8sServiceAccount: pl.K8sServiceAccount, K8sSecret: pl.K8sSecret,
		})
	case EventHoneyTokenTriggered:
		var pl HoneyTokenTriggered
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if pl.Reader != "" {
			return p.store.ApplyDecoySecretReadTx(ctx, tx, e.TenantID, pl.ID, pl.Reader, pl.Method, pl.Path, e.Time)
		}
		return p.store.ApplyHoneyTokenTriggeredTx(ctx, tx, e.TenantID, pl.ID, pl.Method, pl.Path, e.Time)
	case EventHoneyTokenRevoked:
		var pl HoneyTokenRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyHoneyTokenRevokedTx(ctx, tx, e.TenantID, pl.ID, e.Time)
	case EventHoneyTokenWatchGapOpened:
		var pl HoneyTokenWatchGapOpened
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Reason == "" || len(pl.Reason) > maxHoneyTokenWatchGapReason || pl.Since.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyHoneyTokenWatchGapOpenedTx(ctx, tx, e.TenantID, pl.ID, pl.Reason, pl.Since, pl.StatsResetAt)
	case EventHoneyTokenWatchGapClosed:
		var pl HoneyTokenWatchGapClosed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyHoneyTokenWatchGapClosedTx(ctx, tx, e.TenantID, pl.ID)
	case EventAWSHoneyTokenCreated:
		var pl AWSHoneyTokenCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyAWSHoneyTokenCreatedTx(ctx, tx, store.HoneyToken{
			ID: pl.ID, TenantID: e.TenantID, Kind: "aws", Name: pl.Name,
			Placement: pl.Placement, AWSAccountConfigID: pl.AccountConfigID,
			AWSAccountID: pl.AccountID, AWSAccessKeyID: pl.AccessKeyID,
			AWSLeaseID: pl.LeaseID, AWSRegions: pl.Regions,
			AWSPollIntervalSeconds: pl.PollIntervalSeconds, CreatedAt: e.Time,
		})
	case EventAWSHoneyScanPage:
		var pl store.AWSHoneyScanPage
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyAWSHoneyScanPageTx(ctx, tx, e.TenantID, pl, e.Time)
	case EventAWSHoneyTrailObjectScanned:
		var pl store.AWSHoneyTrailObjectScan
		if err := decode(e, &pl); err != nil {
			return err
		}
		return p.store.ApplyAWSHoneyTrailObjectScannedTx(ctx, tx, e.TenantID, pl, e.Time, e.Sequence)
	case EventAWSHoneyTokenRearmed:
		var pl AWSHoneyTokenRearmed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.ExpectedGeneration < 0 {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyAWSHoneyTokenRearmedTx(ctx, tx, e.TenantID, pl.ID, pl.ExpectedGeneration)
	case EventPAMSessionActivationRequested, EventPAMSessionActivationRepeated:
		var pl PAMSessionActivationRequested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RequestID == "" || pl.CommandDigest == "" || pl.IdempotencyKey == "" ||
			pl.TTLSeconds <= 0 || pl.Approval.ResourceKind != "pam" ||
			pl.Approval.ResourceID != "pam:"+pl.RequestID || pl.Approval.Action != "activate" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, pl.Approval, e.ID, e.Time); err != nil {
			return err
		}
		// G1-L6: the approval this activation consumed, for a started event
		// from before the session's own link to read.
		if err := p.store.ApplyPAMSessionApprovalLinkTx(ctx, tx, e.TenantID, pl.ID, pl.Approval.RequestID, e.Time); err != nil {
			return err
		}
		if pl.TargetType == "ssh" {
			return p.store.ApplyPAMSSHActivationRequestedTx(ctx, tx, e.TenantID, pl.ID, pl.RequestID, e.Time)
		}
		if pl.TargetType != "" && !PAMDatabaseTargetType(pl.TargetType) {
			return fmt.Errorf("projections: invalid PAM activation target type %q", pl.TargetType)
		}
		return nil
	case EventPAMSessionActivationReleased:
		var pl PAMSessionActivationReleased
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RequestID == "" || pl.ActivationEventID == "" || pl.ApprovalRequestID == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ReleaseOperationApprovalTx(ctx, tx, e.TenantID, pl.ApprovalRequestID, pl.ActivationEventID, e.Time)
	case EventPAMSessionTargetCleanup:
		var pl PAMSessionTargetCleanup
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.LeaseID == "" || (pl.Status != PAMTargetCleanupWaiting && pl.Status != PAMTargetCleanupRemoved) {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return nil
	case EventPAMSSHSigningRecoveryRequested:
		var pl PAMSSHSigningRecoveryRequested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.KeyID != "pam:"+pl.ID || pl.Reason == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMSSHActivationRecoveryRequestedTx(ctx, tx, e.TenantID, pl.ID, pl.KeyID, e.Time)
	case EventPAMSSHSigningRecovered:
		var pl PAMSSHSigningRecovered
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.KeyID != "pam:"+pl.ID || pl.Reason == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMSSHActivationRecoveredTx(ctx, tx, e.TenantID, pl.ID, pl.KeyID, e.Time)
	case EventPAMTargetRegistered:
		var pl PAMTargetRegistered
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RegisteredBy == "" || (!PAMDatabaseTargetType(pl.TargetType) && pl.TargetType != "ssh" && pl.TargetType != "windows_local" && pl.TargetType != "account" && pl.TargetType != "breakglass") {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMTargetRegisteredTx(ctx, tx, store.PAMTarget{
			AllowPersonalSessions: pl.AllowPersonalSessions,
			TenantID:              e.TenantID, TargetType: pl.TargetType, ID: pl.ID,
			ProviderID: pl.ProviderID, AllowedRoles: pl.AllowedRoles, Host: pl.Host,
			Port: pl.Port, Principals: pl.Principals, RegisteredBy: pl.RegisteredBy,
			RegisteredAt: e.Time, GatewayAgentID: pl.GatewayAgentID, GatewayAddress: pl.GatewayAddress,
			HostKeyFingerprints: pl.HostKeyFingerprints, AccountSecret: pl.AccountSecret, Folder: pl.Folder, Web: pl.Web,
		})
	case EventPAMTargetUpdated:
		var pl PAMTargetUpdated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.TargetType == "" || pl.UpdatedBy == "" || pl.Revision < 2 {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		changed := e.Time
		return p.store.ApplyPAMTargetUpdatedTx(ctx, tx, store.PAMTarget{
			AllowPersonalSessions: pl.AllowPersonalSessions,
			TenantID:              e.TenantID, TargetType: pl.TargetType, ID: pl.ID,
			ProviderID: pl.ProviderID, AllowedRoles: pl.AllowedRoles, Host: pl.Host,
			Port: pl.Port, Principals: pl.Principals, GatewayAgentID: pl.GatewayAgentID, GatewayAddress: pl.GatewayAddress,
			HostKeyFingerprints: pl.HostKeyFingerprints, AccountSecret: pl.AccountSecret, Folder: pl.Folder, Web: pl.Web,
			Revision: pl.Revision, UpdatedAt: &changed,
		})
	case EventPAMRecordingChunkStored:
		var pl PAMRecordingChunkStored
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.GatewayAgentID == "" || pl.Ord < 0 || pl.Attempt < 1 || pl.Seq < 0 || pl.ObjectRef == "" ||
			len(pl.SHA256) != 64 || len(pl.Chain) != 64 || pl.StoredAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMRecordingChunkStoredTx(ctx, tx, store.PAMRecordingChunk{
			TenantID: e.TenantID, SessionID: pl.ID, Ord: pl.Ord, Attempt: pl.Attempt, Seq: pl.Seq, ObjectRef: pl.ObjectRef,
			SHA256: pl.SHA256, SealedSHA256: pl.SealedSHA256, Chain: pl.Chain, Size: pl.Size, StoredAt: pl.StoredAt,
		}, pl.GatewayAgentID, pl.Final)
	case EventPAMRecordingChunkRewrapped:
		var pl PAMRecordingChunkRewrapped
		if err := decode(e, &pl); err != nil {
			return err
		}
		header, hexErr := hex.DecodeString(pl.HeaderHex)
		if _, err := uuid.Parse(pl.ID); err != nil || pl.Ord < 0 || len(pl.ObjectSHA256) != 64 ||
			hexErr != nil || len(header) == 0 || len(header) > 131326 {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if _, err := uuid.Parse(pl.OperationID); err != nil {
			return fmt.Errorf("projections: incomplete %s operation", e.Type)
		}
		return p.store.ApplyPAMRecordingChunkRewrappedTx(ctx, tx, e.TenantID, pl.ID, pl.Ord,
			pl.ObjectSHA256, header, e.Sequence)
	case EventPAMRecordingSealed:
		var pl PAMRecordingSealed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.ManifestRef == "" || len(pl.ManifestSHA256) != 64 || pl.ManifestSignature == "" || pl.SealedAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		sealedAt := pl.SealedAt
		if err := p.store.ApplyPAMRecordingSealedTx(ctx, tx, store.PAMRecording{TenantID: e.TenantID, SessionID: pl.ID,
			SealedAt: &sealedAt, ManifestRef: pl.ManifestRef, ManifestSHA256: pl.ManifestSHA256, ManifestSignature: pl.ManifestSignature}); err != nil {
			return err
		}
		if pl.FinalReceived != nil && !*pl.FinalReceived {
			alert, key, err := PAMRecordingIncompleteAlert(e.TenantID, pl.ID)
			if err != nil {
				return err
			}
			return p.store.QueuePAMRecordingIncompleteAlertTx(ctx, tx, e.TenantID, alert, key)
		}
		return nil
	case EventPAMSessionGatewayEnded:
		var pl PAMSessionGatewayEnded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || (pl.Ended != "deadline" && pl.Ended != "recalled") || pl.EndedAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMSessionGatewayEndedTx(ctx, tx, e.TenantID, pl.ID, pl.Ended, pl.EndedAt)
	case EventPAMSessionAccountRotationQueued:
		var pl PAMSessionAccountRotationQueued
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Provider == "" || pl.RotationCommandID == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMSessionAccountRotationQueuedTx(ctx, tx, e.TenantID, pl.ID, pl.RotationCommandID)
	case EventPAMSignInsCollected:
		var pl PAMSignInsCollected
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.SourceID == "" || pl.RunID == "" || pl.ProviderID == "" || pl.CollectedAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		records := make([]store.PAMSignInRecord, 0, len(pl.SignIns))
		for _, s := range pl.SignIns {
			if s.Fingerprint == "" || s.Account == "" || s.At.IsZero() {
				return fmt.Errorf("projections: incomplete %s", e.Type)
			}
			records = append(records, store.PAMSignInRecord{ProviderID: pl.ProviderID, Fingerprint: s.Fingerprint, Account: s.Account,
				At: s.At, Earliest: s.Earliest, Source: s.Source, Method: s.Method, KeyID: s.KeyID, Ref: s.Ref,
				ExplainedBy: s.ExplainedBy, ExplainedRef: s.ExplainedRef, Collector: pl.Collector, RunID: pl.RunID, SeenAt: pl.CollectedAt})
		}
		return p.store.ApplyPAMSignInsCollectedTx(ctx, tx, e.TenantID, records)
	case EventPAMSignInsPurged:
		var pl PAMSignInsPurged
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Before.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMSignInsPurgedTx(ctx, tx, e.TenantID, pl.Before)
	case EventPAMAccountHealthChecked:
		var pl PAMAccountHealthChecked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RefinedStatus != "" {
			pl.Status = pl.RefinedStatus
		}
		if !slices.Contains(PAMAccountHealthStatuses(), pl.Status) {
			return fmt.Errorf("projections: %s has an unknown status", e.Type)
		}
		if pl.TargetType == "" || pl.TargetID == "" || pl.ProviderID == "" || pl.Attempts < 0 || pl.CheckedAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMAccountHealthCheckedTx(ctx, tx, e.TenantID, store.PAMAccountHealth{TargetType: pl.TargetType,
			TargetID: pl.TargetID, ProviderID: pl.ProviderID, Status: pl.Status, Attempts: pl.Attempts, CheckedAt: pl.CheckedAt})
	case EventPAMCommandBlocked, EventPAMCommandReviewRequested:
		var pl PAMCommandBlocked
		if err := decodeClosedPAMCommand(e, &pl); err != nil {
			return err
		}
		if err := accessrules.ValidateDecision(pl); err != nil {
			return err
		}
		if (e.Type == EventPAMCommandBlocked && pl.Status != accessrules.StatusBlocked) || (e.Type == EventPAMCommandReviewRequested && pl.Status != accessrules.StatusPending) {
			return fmt.Errorf("projections: command event has an incompatible decision")
		}
		if !pl.DecidedAt.Equal(e.Time) {
			return fmt.Errorf("projections: command decision time differs from its envelope")
		}
		return p.store.ApplyPAMCommandBlockedTx(ctx, tx, e.TenantID, store.PAMCommandAction{Decision: pl, SourceEventID: e.ID})
	case EventPAMCommandAlerted:
		var pl PAMCommandAlerted
		if err := decodeClosedPAMCommand(e, &pl); err != nil {
			return err
		}
		if err := accessrules.ValidateDecision(pl.Decision); err != nil {
			return err
		}
		if pl.Status != accessrules.StatusAlerted || !pl.DecidedAt.Equal(e.Time) || pl.TargetType == "" || pl.TargetID == "" || pl.Subject == "" ||
			(pl.Severity != accessrules.SeverityWarning && pl.Severity != accessrules.SeverityCritical) {
			return fmt.Errorf("projections: invalid alerted command")
		}
		alert, key, err := PAMCommandRiskAlert(e.TenantID, pl)
		if err != nil {
			return err
		}
		return p.store.ApplyPAMCommandAlertedTx(ctx, tx, e.TenantID, store.PAMCommandAction{Decision: pl.Decision, SourceEventID: e.ID}, "notification.risk", alert, key)
	case EventPAMCommandReviewDecided:
		var pl PAMCommandReviewDecided
		if err := decodeClosedPAMCommand(e, &pl); err != nil {
			return err
		}
		if err := accessrules.ValidateDecision(pl.Decision); err != nil {
			return err
		}
		if pl.Status == accessrules.StatusBlocked || pl.Status == accessrules.StatusPending || !pl.DecidedAt.Equal(e.Time) {
			return fmt.Errorf("projections: invalid terminal command review")
		}
		if (pl.Status == accessrules.StatusAuthorized) != (pl.Approval != nil) {
			return fmt.Errorf("projections: authorized command must consume its exact human review")
		}
		if pl.Approval != nil {
			if _, err := p.store.GetPAMCommandActionForUpdateTx(ctx, tx, e.TenantID, pl.ID); err != nil {
				return err
			}
			use := *pl.Approval
			if use.ResourceKind != "pam_command" || use.ResourceID != "pam-command:"+pl.ID || use.Action != "execute" || use.FromState != "held" || use.ToState != "authorized" || use.TargetVersion != 0 || use.RequiredApprovals < 1 || use.RequiredApprovals > 3 || !slices.Contains(use.EvidenceRefs, "pam-action:"+pl.ID) || !slices.Contains(use.EvidenceRefs, "pam-session:"+pl.SessionID) || !slices.Contains(use.EvidenceRefs, "pam-policy-sha256:"+pl.PolicyDigest) || !slices.Contains(use.EvidenceRefs, "pam-message-sha256:"+pl.MessageDigest) {
				return fmt.Errorf("projections: command review binding differs")
			}
			if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, use, e.ID, e.Time); err != nil {
				return err
			}
		}
		return p.store.ApplyPAMCommandBlockedTx(ctx, tx, e.TenantID, store.PAMCommandAction{Decision: pl.Decision, SourceEventID: e.ID})
	case EventPAMTemplateSaved:
		var pl PAMTemplateSaved
		if err := decodePAMTemplateVersion(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.Reason == "" || pl.RequiredApprovals < 1 || pl.MaxTTLSeconds < 1 || pl.Revision < 1 || pl.At.IsZero() ||
			(pl.ReauthenticateWithinSeconds != 0 && (pl.ReauthenticateWithinSeconds < 60 || pl.ReauthenticateWithinSeconds > 3600)) {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMTemplateSavedTx(ctx, tx, e.TenantID, store.PAMAccessTemplate{ID: pl.ID, Name: pl.Name, Reason: pl.Reason,
			RequiredApprovals: pl.RequiredApprovals, MaxTTLSeconds: pl.MaxTTLSeconds, RequireRecording: pl.RequireRecording, DesktopClipboard: pl.DesktopClipboard, CommandRules: pl.CommandRules,
			WebSignIn: pl.WebSignIn, ReauthenticateWithinSeconds: pl.ReauthenticateWithinSeconds, Revision: pl.Revision, SavedBy: pl.Actor, SavedAt: pl.At})
	case EventCloudMachineChangeProposed:
		var pl CloudMachineChangeProposed
		if err := decode(e, &pl); err != nil {
			return err
		}
		r := pl.Record
		if r.ID == "" || r.TenantID != e.TenantID || r.State != change.AwaitingApproval || r.ApprovalRequestID == "" || r.IntentDigest == "" || r.RequestedBy == "" || r.CreatedAt.IsZero() || !r.ExpiresAt.After(r.CreatedAt) {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if _, err := change.Digest(r.Intent); err != nil {
			return err
		}
		return p.store.ApplyCloudMachineChangeProposedTx(ctx, tx, e.TenantID, r, e.Sequence)
	case EventCloudMachineChangeProgressed:
		var pl CloudMachineChangeProgressed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || !change.ValidState(pl.State) || pl.State == change.AwaitingApproval || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		current, err := p.store.GetCloudMachineChangeTx(ctx, tx, e.TenantID, pl.ID)
		if err != nil {
			return err
		}
		if e.Sequence <= current.EventSequence {
			return nil
		}
		if err := change.ValidateProgress(current, pl.State, pl.Result); err != nil {
			return err
		}
		if pl.State == change.Queued {
			if pl.Approval == nil || pl.Approval.ResourceKind != "cloud_machine" || pl.Approval.ResourceID != pl.ID || pl.Approval.Action != current.Intent.Action || pl.Approval.RequestID != current.ApprovalRequestID || pl.Approval.IntentDigest != current.IntentDigest {
				return fmt.Errorf("projections: cloud change has no exact approval")
			}
			if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *pl.Approval, e.ID, e.Time); err != nil {
				return err
			}
		} else if pl.Result == nil || (current.State != change.Queued && current.State != change.Preparing && current.State != change.WaitingAdoption) {
			return fmt.Errorf("projections: cloud change has no queued native result")
		}
		if err := p.store.ApplyCloudMachineChangeProgressedTx(ctx, tx, e.TenantID, pl.ID, pl.State, pl.Result, e.Sequence, pl.At); err != nil {
			return err
		}
		if current.Intent.Action == change.ReplaceKey {
			return p.store.EnsureCloudMachinePhaseOutboxTx(ctx, tx, e.TenantID, pl.ID, pl.State)
		}
		return nil
	case EventPAMAutoApprovalRuleSaved:
		var pl PAMAutoApprovalRuleSaved
		if err := decode(e, &pl); err != nil {
			return err
		}
		r := pl.Rule
		if r.ID == "" || r.Name == "" || len(r.AppliesTo) == 0 || len(r.TargetTypes)+len(r.TargetIDs)+len(r.Folders) == 0 || r.MaxTTLSeconds < 1 || r.Revision < 1 || r.SavedBy == "" || r.SavedAt.IsZero() || r.DeletedAt != nil {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMAutoApprovalRuleSavedTx(ctx, tx, e.TenantID, r)
	case EventPAMAutoApprovalRuleDeleted:
		var pl PAMAutoApprovalRuleDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Revision < 1 || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMAutoApprovalRuleDeletedTx(ctx, tx, e.TenantID, pl.ID, pl.Revision, pl.At)
	case EventPAMAutoApprovalEvaluated:
		var pl PAMAutoApprovalEvaluated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RequestID == "" || pl.Requester == "" || pl.BaseDigest == "" || (pl.Kind != "session" && pl.Kind != "checkout") || pl.At.IsZero() || !pl.ExpiresAt.After(pl.At) || (pl.Rule == nil) != (pl.Facts == nil) {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if s := pl.Standing; s != nil && (pl.Rule != nil || pl.Kind != "session" || s.ApprovalID == "" || s.BundleID == "" || s.RunID == "" || s.Role == "" || !s.ExpiresAt.After(pl.At)) {
			return fmt.Errorf("projections: incomplete %s standing approval", e.Type)
		}
		return nil // frozen authorization metadata, not a new read-model state
	case EventPAMAutoApprovalApplied:
		var pl PAMAutoApprovalApplied
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RuleID == "" || pl.RuleRevision < 1 || pl.ApprovalRequestID == "" || pl.IntentDigest == "" || pl.Requester == "" || pl.At.IsZero() || (pl.Kind != "session" && pl.Kind != "checkout") {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return nil // the approval decision is projected by approval.decision.recorded
	case EventPAMFolderSaved:
		var pl PAMFolderSaved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Name == "" || pl.TemplateID == "" || pl.Revision < 1 || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMFolderSavedTx(ctx, tx, e.TenantID, store.PAMFolder{Name: pl.Name, TemplateID: pl.TemplateID,
			Description: pl.Description, Revision: pl.Revision, SavedBy: pl.Actor, SavedAt: pl.At})
	case EventPAMFolderDeleted:
		var pl PAMFolderDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Name == "" || pl.Revision < 1 || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMFolderDeletedTx(ctx, tx, e.TenantID, pl.Name, pl.Revision, pl.At)
	case EventPAMGatewayPoolSaved:
		var pl PAMGatewayPoolSaved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Name == "" || len(pl.Members) == 0 || pl.Revision < 1 || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		members := make([]store.PAMGatewayMember, 0, len(pl.Members))
		for _, m := range pl.Members {
			if m.AgentID == "" || m.Address == "" {
				return fmt.Errorf("projections: incomplete %s", e.Type)
			}
			members = append(members, store.PAMGatewayMember{AgentID: m.AgentID, Address: m.Address, Draining: m.Draining})
		}
		return p.store.ApplyPAMGatewayPoolSavedTx(ctx, tx, e.TenantID, store.PAMGatewayPool{Name: pl.Name, Members: members,
			Revision: pl.Revision, SavedBy: pl.Actor, SavedAt: pl.At})
	case EventPAMGatewayPoolDeleted:
		var pl PAMGatewayPoolDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Name == "" || pl.Revision < 1 || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMGatewayPoolDeletedTx(ctx, tx, e.TenantID, pl.Name, pl.Revision, pl.At)
	case EventPAMTargetFolderSet:
		var pl PAMTargetFolderSet
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || (!PAMDatabaseTargetType(pl.TargetType) && pl.TargetType != "ssh" && pl.TargetType != "windows_local" && pl.TargetType != "account" && pl.TargetType != "breakglass") || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMTargetFolderSetTx(ctx, tx, e.TenantID, pl.TargetType, pl.ID, pl.Folder)
	case EventPAMTemplateDeleted:
		var pl PAMTemplateDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMTemplateDeletedTx(ctx, tx, e.TenantID, pl.ID, pl.At)
	case EventPAMEmergencyRespondersSet:
		var pl PAMEmergencyRespondersSet
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMEmergencyRespondersSetSoleTx(ctx, tx, e.TenantID, pl.Subjects, pl.Actor, pl.At, pl.SoleOperator)
	case EventPAMEmergencyResponderRemoved:
		var pl PAMEmergencyResponderRemoved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Subject == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMEmergencyResponderRemovedTx(ctx, tx, e.TenantID, pl.Subject)
	case EventPAMEmergencyOpened:
		var pl PAMEmergencyOpened
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.SessionID == "" || pl.Responder == "" || pl.TargetType == "" || pl.TargetID == "" || pl.OpenedAt.IsZero() || !pl.ExpiresAt.After(pl.OpenedAt) ||
			len(pl.NotifiedApprovers) > MaxPAMEmergencyNamedApprovers || slices.Contains(pl.NotifiedApprovers, "") {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if err := p.store.ApplyPAMEmergencyOpenedTx(ctx, tx, e.TenantID, store.PAMEmergencyGrant{SessionID: pl.SessionID, Responder: pl.Responder,
			Reason: pl.Reason, TargetType: pl.TargetType, TargetID: pl.TargetID, Role: pl.Role, OpenedAt: pl.OpenedAt, ExpiresAt: pl.ExpiresAt,
			NotifiedApprovers: pl.NotifiedApprovers}); err != nil {
			return err
		}
		if pl.TargetType == "ssh" {
			// The opening signs a certificate next. Recording the signing
			// before it starts lets the recovery worker revoke a certificate
			// whose session never became durable, as for an approved open.
			return p.store.ApplyPAMSSHActivationRequestedTx(ctx, tx, e.TenantID, pl.SessionID, pl.SessionID, e.Time)
		}
		return nil
	case EventPAMEmergencyFailed:
		var pl PAMEmergencyFailed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.SessionID == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMEmergencyFailedTx(ctx, tx, e.TenantID, pl.SessionID, pl.Failure)
	case EventPAMEmergencyReviewed:
		var pl PAMEmergencyReviewed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.SessionID == "" || pl.Reviewer == "" || pl.At.IsZero() || (pl.Outcome != "justified" && pl.Outcome != "unjustified") {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMEmergencyReviewedSoleTx(ctx, tx, e.TenantID, pl.SessionID, pl.Reviewer, pl.Outcome, pl.Notes, pl.At, pl.SoleOperator)
	case EventPAMDiscoverySourceSaved:
		var pl PAMDiscoverySourceSaved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ProviderID == "" || pl.ProviderType == "" || pl.Actor == "" || pl.At.IsZero() || pl.IntervalSeconds < 0 ||
			(pl.IntervalSeconds > 0 && pl.IntervalSeconds < 3600) {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMDiscoverySourceSavedTx(ctx, tx, e.TenantID, store.PAMDiscoverySource{ProviderID: pl.ProviderID,
			ProviderType: pl.ProviderType, IntervalSeconds: pl.IntervalSeconds, SavedBy: pl.Actor, SavedAt: pl.At})
	case EventPAMDiscoverySourceDeleted:
		var pl PAMDiscoverySourceDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ProviderID == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMDiscoverySourceDeletedTx(ctx, tx, e.TenantID, pl.ProviderID, pl.At)
	case EventPAMDiscoveryScanQueued:
		return p.applyPAMDiscoveryScanQueuedTx(ctx, tx, e)
	case EventPAMDiscoveryRunCompleted:
		var pl PAMDiscoveryRunCompleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RunID == "" || pl.ProviderID == "" || pl.RequestedBy == "" || pl.StartedAt.IsZero() || pl.FinishedAt.IsZero() ||
			(pl.Status != "completed" && pl.Status != "failed") || (pl.Status == "failed" && (pl.Failure == "" || len(pl.Accounts) > 0)) ||
			len(pl.Accounts) > pamdiscovery.MaxAccounts {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		for _, a := range pl.Accounts {
			if pamdiscovery.ValidateDiscoveredAccount(a) != nil {
				return fmt.Errorf("projections: incomplete %s", e.Type)
			}
		}
		return p.store.ApplyPAMDiscoveryRunTx(ctx, tx, e.TenantID, store.PAMDiscoveryRun{ID: pl.RunID, ProviderID: pl.ProviderID,
			Status: pl.Status, Failure: pl.Failure, StartedAt: pl.StartedAt, FinishedAt: pl.FinishedAt, RequestedBy: pl.RequestedBy},
			pamdiscovery.Normalize(pl.Accounts))
	case EventPAMDiscoveryImported:
		var pl PAMDiscoveryImported
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RequestID == "" || pl.Folder == "" || pl.Reason == "" || pl.Actor == "" || pl.At.IsZero() || len(pl.Accounts) == 0 ||
			len(pl.Accounts) > 100 || pl.Approval.ResourceKind != "pam_import" || pl.Approval.ResourceID != "pam-import:"+pl.RequestID ||
			pl.Approval.Action != "import" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, pl.Approval, e.ID, e.Time); err != nil {
			return err
		}
		imp := store.PAMDiscoveryImport{RequestID: pl.RequestID, ApprovalRequestID: pl.Approval.RequestID, Folder: pl.Folder,
			TemplateID: pl.TemplateID, Reason: pl.Reason, ImportedBy: pl.Actor, ImportedAt: pl.At}
		for _, a := range pl.Accounts {
			if a.ID == "" || a.ProviderID == "" || a.Key == "" || a.Name == "" || a.Kind == "" {
				return fmt.Errorf("projections: incomplete %s", e.Type)
			}
			imp.Accounts = append(imp.Accounts, store.PAMImportedAccountRef{ID: a.ID, ProviderID: a.ProviderID, Key: a.Key, Name: a.Name,
				Kind: a.Kind, Privileges: a.Privileges})
		}
		return p.store.ApplyPAMDiscoveryImportedTx(ctx, tx, e.TenantID, imp)
	case EventPAMCheckoutRevealed:
		var pl PAMCheckoutRevealed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RequestID == "" || pl.TargetType == "" || pl.TargetID == "" || pl.ProviderID == "" || pl.AccountSecret == "" || pl.SecretVersion < 1 || pl.Reason == "" ||
			pl.Actor == "" || pl.At.IsZero() || pl.ExpiresAt.IsZero() || pl.Approval.ResourceKind != "pam_checkout" ||
			pl.Approval.ResourceID != "pam-checkout:"+pl.RequestID || pl.Approval.Action != "reveal" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, pl.Approval, e.ID, e.Time); err != nil {
			return err
		}
		return p.store.ApplyPAMCheckoutRevealedTx(ctx, tx, e.TenantID, store.PAMCheckout{RequestID: pl.RequestID, TargetType: pl.TargetType,
			TargetID: pl.TargetID, ProviderID: pl.ProviderID, AccountSecret: pl.AccountSecret, SecretVersion: pl.SecretVersion, RequestedBy: pl.Actor, Reason: pl.Reason,
			ApprovalRequestID: pl.Approval.RequestID, RevealedAt: pl.At, ExpiresAt: pl.ExpiresAt})
	case EventPAMCheckoutEmergencyReleased:
		var pl PAMCheckoutEmergencyReleased
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RequestID == "" || pl.TargetType != "breakglass" || pl.TargetID == "" || pl.ProviderID == "" || pl.AccountSecret == "" || pl.SecretVersion < 1 ||
			pl.Reason == "" || pl.Responder == "" || pl.At.IsZero() || pl.ExpiresAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		// The emergency grant (its ID the request's) is recorded first.
		grant, err := p.store.GetPAMEmergencyGrantTx(ctx, tx, e.TenantID, pl.RequestID)
		if err != nil || grant.Responder != pl.Responder || grant.TargetType != pl.TargetType || grant.TargetID != pl.TargetID {
			return fmt.Errorf("projections: %s has no matching emergency grant", e.Type)
		}
		return p.store.ApplyPAMCheckoutRevealedTx(ctx, tx, e.TenantID, store.PAMCheckout{RequestID: pl.RequestID, TargetType: pl.TargetType,
			TargetID: pl.TargetID, ProviderID: pl.ProviderID, AccountSecret: pl.AccountSecret, SecretVersion: pl.SecretVersion, RequestedBy: pl.Responder,
			Reason: pl.Reason, ApprovalRequestID: pl.RequestID, RevealedAt: pl.At, ExpiresAt: pl.ExpiresAt})
	case EventPAMCheckoutEnded:
		var pl PAMCheckoutEnded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RequestID == "" || (pl.Status != "checked_in" && pl.Status != "expired") || pl.RotationCommandID == "" || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMCheckoutEndedTx(ctx, tx, e.TenantID, pl.RequestID, pl.Status, pl.Actor, pl.RotationCommandID, pl.At)
	case EventPAMDiscoveryDismissed:
		var pl PAMDiscoveryDismissed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.AccountID == "" || pl.ProviderID == "" || pl.Key == "" || pl.Reason == "" || pl.Actor == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMDiscoveryDismissedTx(ctx, tx, e.TenantID, pl.ProviderID, pl.Key, pl.Reason, pl.Actor)
	case EventPAMRecordingLegalHold:
		var pl PAMRecordingLegalHold
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Actor == "" || (pl.Hold && pl.Reason == "") {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMRecordingLegalHoldTx(ctx, tx, e.TenantID, pl.ID, pl.Hold, pl.Reason)
	case EventPAMRecordingHoldAdded:
		var pl PAMRecordingHoldAdded
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Reason == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMRecordingHoldAddedTx(ctx, tx, store.PAMRecordingHold{TenantID: e.TenantID, SessionID: pl.ID,
			CaseID: pl.CaseID, Subject: pl.Subject, Reason: pl.Reason, PlacedBy: pl.Actor, PlacedAt: pl.At})
	case EventPAMRecordingHoldRemoved:
		var pl PAMRecordingHoldRemoved
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Actor == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMRecordingHoldRemovedTx(ctx, tx, e.TenantID, pl.ID, pl.CaseID, pl.Subject)
	case EventPAMRecordingDeleted:
		var pl PAMRecordingDeleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.DeletedAt.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMRecordingDeletedTx(ctx, tx, e.TenantID, pl.ID, pl.DeletedAt)
	case EventPAMAccountFlagged:
		var pl PAMAccountFlagged
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.TargetType == "" || pl.TargetID == "" || len(pl.Reasons) == 0 || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMAccountFlaggedTx(ctx, tx, e.TenantID, store.PAMAccountFlag{TargetType: pl.TargetType, TargetID: pl.TargetID,
			Reasons: pl.Reasons, Detail: pl.Detail, OwnerID: pl.OwnerID, LastUsedAt: pl.LastUsedAt, FlaggedAt: pl.At})
	case EventPAMAccountFlagCleared:
		var pl PAMAccountFlagCleared
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.TargetType == "" || pl.TargetID == "" || pl.At.IsZero() {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMAccountFlagClearedTx(ctx, tx, e.TenantID, pl.TargetType, pl.TargetID, pl.At)
	case EventPAMAccountFlagActioned:
		var pl PAMAccountFlagActioned
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.TargetType == "" || pl.TargetID == "" || (pl.Action != "reassign" && pl.Action != "rotate_disable") || pl.Actor == "" || pl.At.IsZero() ||
			(pl.Action == "reassign") != (pl.OwnerID != "") {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		use := pl.Approval
		if use.ResourceKind != "pam_account" || use.ResourceID != "pam-account:"+pl.TargetType+"/"+pl.TargetID || use.Action != pl.Action {
			return fmt.Errorf("projections: %s consumes another resource's approval", e.Type)
		}
		if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, use, e.ID, e.Time); err != nil {
			return err
		}
		at := pl.At
		return p.store.ApplyPAMAccountFlagActionedTx(ctx, tx, e.TenantID, store.PAMAccountFlag{TargetType: pl.TargetType, TargetID: pl.TargetID,
			Action: pl.Action, ActionOwnerID: pl.OwnerID, ActionRotationID: pl.RotationID, ActionReason: pl.Reason,
			ApprovalRequestID: use.RequestID, ActionedBy: pl.Actor, ActionedAt: &at})
	case EventPAMRecordingRead, EventPAMRecordingSearched:
		// Audit facts only: who read which recording, how; who searched the
		// recordings for what.
		return nil
	case EventPAMTargetDisabled:
		var pl PAMTargetDisabled
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.DisabledBy == "" || pl.Reason == "" || (!PAMDatabaseTargetType(pl.TargetType) && pl.TargetType != "ssh" && pl.TargetType != "windows_local" && pl.TargetType != "account" && pl.TargetType != "breakglass") {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		return p.store.ApplyPAMTargetDisabledTx(ctx, tx, e.TenantID, pl.TargetType, pl.ID, pl.DisabledBy, pl.Reason, e.Time)
	case EventPAMSessionStarted:
		var pl PAMSessionStarted
		var gatewayStarted *PAMDatabaseGatewayStarted
		if schemaVersionOf(e) == PAMDatabaseGatewayStartSchemaVersion {
			gatewayStarted = new(PAMDatabaseGatewayStarted)
			if err := decodeClosedPAMCommand(e, gatewayStarted); err != nil {
				return err
			}
			pl = gatewayStarted.PAMSessionStarted
		} else if err := decodePAMSessionVersion(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.TargetType == "" || pl.TargetID == "" || pl.Status == "" || pl.Subject == "" || pl.ExpiresAt.IsZero() {
			return fmt.Errorf("projections: %s requires id, target, status, subject, and expires_at", e.Type)
		}
		var attestation json.RawMessage
		// Privacy erasure clears the entire PII-bearing proof snapshot to {}.
		// That is an unknown legacy-style readback, not a new verification.
		if pl.Attestation != nil && (pl.Attestation.ID != "" || pl.Attestation.Method != "" ||
			pl.Attestation.Subject != "" || len(pl.Attestation.Selectors) != 0 ||
			len(pl.Attestation.Claims) != 0 || !pl.Attestation.VerifiedAt.IsZero()) {
			if pl.Attestation.ID != pl.AttestationID || pl.Attestation.Subject != pl.Subject ||
				pl.Attestation.Method == "" || pl.Attestation.VerifiedAt.IsZero() {
				return fmt.Errorf("projections: %s attestation evidence disagrees with session", e.Type)
			}
			var err error
			attestation, err = json.Marshal(pl.Attestation)
			if err != nil {
				return fmt.Errorf("projections: marshal PAM attestation: %w", err)
			}
		}
		startedAt := pl.StartedAt
		if startedAt.IsZero() {
			startedAt = e.Time
		}
		if pl.TargetType == "ssh" {
			if err := p.store.ApplyPAMSSHActivationCompletedTx(ctx, tx, e.TenantID, pl.ID, e.Time); err != nil {
				return err
			}
		}
		// G1-L6: how the session's approval link is known. Every started
		// event at schema version 2 was written by code that records the link
		// (G1 came first), so one that names none consumed none. An older
		// event that names none takes the approval its activation named, if
		// that was recorded; otherwise the link stays unrecorded, never false.
		approvalID, approvalLink := pl.ApprovalRequestID, ""
		switch {
		case approvalID != "" || schemaVersionOf(e) >= PAMCommandRulesEventSchemaVersion:
			approvalLink = store.PAMApprovalLinkRecorded
		default:
			derived, found, err := p.store.PAMSessionApprovalLinkTx(ctx, tx, e.TenantID, pl.ID)
			if err != nil {
				return err
			}
			if found {
				approvalID, approvalLink = derived, store.PAMApprovalLinkDerived
			}
		}
		session := store.PAMSession{
			TenantID: e.TenantID, ID: pl.ID, TargetType: pl.TargetType, TargetID: pl.TargetID,
			Role: pl.Role, Status: pl.Status, Subject: pl.Subject, RequestedBy: pl.RequestedBy,
			Reason: pl.Reason, AttestationID: pl.AttestationID, Attestation: attestation, BackendRef: pl.BackendRef,
			SSHKeyID: pl.SSHKeyID, SSHSerial: pl.SSHSerial, IdempotencyKey: pl.IdempotencyKey,
			Audit: pl.Audit, StartedAt: startedAt, ExpiresAt: pl.ExpiresAt, ApprovalRequestID: approvalID, ApprovalLink: approvalLink,
			Delivery: pl.Delivery, GatewayAgentID: pl.GatewayAgentID, GatewayTicketDigest: pl.GatewayTicketDigest,
			SSHPrincipal: pl.SSHPrincipal, CommandPolicy: pl.CommandPolicy, WebSignIn: pl.WebSignIn, AccountRotationProvider: pl.AccountRotationProvider,
		}
		if gatewayStarted != nil {
			return p.applyPAMDatabaseGatewayStarted(ctx, tx, session, *gatewayStarted)
		}
		return p.store.ApplyPAMSessionStartedTx(ctx, tx, session)
	case EventPAMSessionExpired:
		var pl PAMSessionExpired
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		endedAt := pl.EndedAt
		if endedAt.IsZero() {
			endedAt = e.Time
		}
		return p.store.ApplyPAMSessionExpiredTx(ctx, tx, e.TenantID, pl.ID, endedAt)
	case EventPAMSessionRevocationRequested:
		var pl PAMSessionRevocationRequested
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RequestedBy == "" || pl.Reason == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		at := pl.RequestedAt
		if at.IsZero() {
			at = e.Time
		}
		return p.store.ApplyPAMSessionRevocationRequestedTx(ctx, tx, e.TenantID, pl.ID, pl.RequestedBy, pl.Reason, pl.IdempotencyKey, at)
	case EventPAMSessionRevocationFailed:
		var pl PAMSessionRevocationFailed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Failure == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		at := pl.FailedAt
		if at.IsZero() {
			at = e.Time
		}
		return p.store.ApplyPAMSessionRevocationFailedTx(ctx, tx, e.TenantID, pl.ID, pl.IdempotencyKey, pl.Failure, at)
	case EventPAMSessionRevoked:
		var pl PAMSessionRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: incomplete %s", e.Type)
		}
		at := pl.EndedAt
		if at.IsZero() {
			at = e.Time
		}
		return p.store.ApplyPAMSessionRevokedTx(ctx, tx, e.TenantID, pl.ID, at)
	case EventMachineSessionStarted:
		var pl MachineSessionStarted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Principal == "" || pl.Method == "" || pl.ExpiresAt.IsZero() {
			return fmt.Errorf("projections: %s requires id, principal, method, and expires_at", e.Type)
		}
		issuedAt := pl.IssuedAt
		if issuedAt.IsZero() {
			issuedAt = e.Time
		}
		if err := p.store.ApplyMachineSessionStartedTx(ctx, tx, store.MachineSession{
			TenantID: e.TenantID, ID: pl.ID, Principal: pl.Principal, Method: pl.Method,
			Scopes: pl.Scopes, Status: store.MachineSessionStatusActive,
			IssuedAt: issuedAt, ExpiresAt: pl.ExpiresAt,
		}, e.Sequence); err != nil {
			return err
		}
		// M1: a machine login is a use of its login method.
		if err := p.applyMachineLoginUseTx(ctx, tx, e, pl, issuedAt); err != nil {
			return err
		}
		// Legacy v1 events have no token_hash and remain replayable as ledger-only
		// history. Every newly served login includes it and gets a usable bearer.
		if pl.TokenHash == "" {
			return nil
		}
		expiresAt := pl.ExpiresAt
		return p.store.ApplyAPITokenCreatedTx(ctx, tx, store.APITokenRecord{
			ID: pl.ID, TenantID: e.TenantID, TokenHash: pl.TokenHash,
			Subject: pl.Principal, Scopes: pl.Scopes, ExpiresAt: &expiresAt,
			CreatedAt: issuedAt, EventSequence: e.Sequence,
		})
	case EventMachineSessionRevoked:
		var pl MachineSessionRevoked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" {
			return fmt.Errorf("projections: %s requires id", e.Type)
		}
		revokedAt := pl.RevokedAt
		if revokedAt.IsZero() {
			revokedAt = e.Time
		}
		if err := p.store.ApplyMachineSessionRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.RevokedBy, revokedAt); err != nil {
			return err
		}
		if err := p.store.ApplyAPITokenRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.RevokedBy, "machine session revoked", revokedAt); err != nil {
			return err
		}
		// M0021: tokens minted with the session die with it.
		return p.store.ApplyMachineSessionMintedTokensRevokedTx(ctx, tx, e.TenantID, pl.ID, pl.RevokedBy, "minting machine session revoked", revokedAt)
	case EventMachineAuthMethodDisabled, EventMachineAuthMethodEnabled:
		var pl MachineAuthMethodOverride
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.Name == "" {
			return fmt.Errorf("projections: %s requires name", e.Type)
		}
		if err := p.store.CompleteMachineAuthMethodCommandTx(ctx, tx, e.TenantID, pl.Name, e); err != nil {
			return err
		}
		return p.store.ApplyMachineAuthMethodOverrideTx(ctx, tx, e.TenantID, pl.Name, e.Type == EventMachineAuthMethodDisabled, pl.UpdatedBy, e.Time, e.Sequence)
	case EventPQCMigrationCampaignStarted:
		var pl PQCMigrationCampaignStarted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.OwnerRef == "" || pl.Deadline.IsZero() ||
			pl.Wave == "" || len(pl.ReadinessCriteria) == 0 || len(pl.Findings) == 0 {
			return fmt.Errorf("projections: %s requires id, name, owner_ref, deadline, wave, readiness_criteria, and findings", e.Type)
		}
		findings := make([]store.PQCMigrationCampaignFinding, 0, len(pl.Findings))
		for _, finding := range pl.Findings {
			if finding.FindingID == "" || finding.FindingDigest == "" ||
				finding.Kind == "" || finding.Location == "" {
				return fmt.Errorf("projections: %s finding requires finding_id, finding_digest, kind, and location", e.Type)
			}
			if finding.ReadinessDigest != "" && !validSHA256Reference(finding.ReadinessDigest) {
				return fmt.Errorf("projections: %s finding readiness_digest must use sha256:<64 lowercase hex>", e.Type)
			}
			findings = append(findings, store.PQCMigrationCampaignFinding{
				TenantID: e.TenantID, CampaignID: pl.ID, FindingID: finding.FindingID,
				FindingDigest: finding.FindingDigest, ReadinessDigest: finding.ReadinessDigest,
				Kind: finding.Kind, Location: finding.Location,
				Algorithm: finding.Algorithm, KeyBits: finding.KeyBits, Protocol: finding.Protocol,
				Cipher: finding.Cipher, Disposition: "pending", CreatedAt: e.Time, UpdatedAt: e.Time,
			})
		}
		return p.store.ApplyPQCMigrationCampaignStartedTx(ctx, tx, store.PQCMigrationCampaign{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, OwnerRef: pl.OwnerRef,
			Deadline: pl.Deadline, Wave: pl.Wave, ReadinessCriteria: pl.ReadinessCriteria,
			ReadinessStatus: "pending", Status: "open", FindingCount: len(findings),
			PendingCount: len(findings), CreatedAt: e.Time, UpdatedAt: e.Time,
		}, findings)
	case EventPQCMigrationCampaignUpdated:
		var pl PQCMigrationCampaignUpdated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CampaignID == "" || pl.OwnerRef == "" || pl.Deadline.IsZero() ||
			pl.Wave == "" || len(pl.ReadinessCriteria) == 0 || pl.ReadinessStatus == "" {
			return fmt.Errorf("projections: %s requires campaign_id, owner_ref, deadline, wave, readiness_criteria, and readiness_status", e.Type)
		}
		updatedAt := pl.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = e.Time
		}
		return p.store.ApplyPQCMigrationCampaignUpdatedTx(ctx, tx, e.TenantID, store.PQCMigrationCampaignUpdate{
			CampaignID: pl.CampaignID, OwnerRef: pl.OwnerRef, Deadline: pl.Deadline,
			Wave: pl.Wave, ReadinessCriteria: pl.ReadinessCriteria,
			ReadinessStatus: pl.ReadinessStatus, ReadinessEvidenceRefs: pl.ReadinessEvidenceRefs,
			UpdatedAt: updatedAt,
		})
	case EventPQCMigrationCampaignFindingDispositioned:
		var pl PQCMigrationCampaignFindingDispositioned
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CampaignID == "" || pl.FindingID == "" || pl.Disposition == "" ||
			pl.RemediationMethod == "" || pl.Reason == "" || len(pl.EvidenceDigests) == 0 {
			return fmt.Errorf("projections: %s requires campaign_id, finding_id, disposition, remediation_method, reason, and evidence_digests", e.Type)
		}
		dispositionedAt := pl.DispositionedAt
		if dispositionedAt.IsZero() {
			dispositionedAt = e.Time
		}
		return p.store.ApplyPQCMigrationFindingDispositionedTx(ctx, tx, e.TenantID, store.PQCMigrationFindingDisposition{
			CampaignID: pl.CampaignID, FindingID: pl.FindingID, Disposition: pl.Disposition,
			RemediationMethod: pl.RemediationMethod, Reason: pl.Reason,
			EvidenceRefs: pl.EvidenceRefs, EvidenceDigests: pl.EvidenceDigests,
			DispositionedAt: dispositionedAt,
		})
	case EventPQCPilotStarted:
		var pl PQCPilotStarted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || len(pl.Waves) == 0 {
			return fmt.Errorf("projections: %s requires id, name and waves", e.Type)
		}
		if pl.ObservedTrafficWindowSeconds < 0 || (pl.ObservedTrafficWindowSeconds > 0 && !pl.RequireObservedTraffic) {
			return fmt.Errorf("projections: %s observed_traffic_window_seconds needs require_observed_traffic", e.Type)
		}
		pilot := store.PQCPilot{ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, AuthorityID: pl.AuthorityID,
			RequestedBy: pl.RequestedBy, CreatedAt: e.Time, RequireObservedTraffic: pl.RequireObservedTraffic,
			ObservedTrafficWindowSeconds: pl.ObservedTrafficWindowSeconds}
		for i, wave := range pl.Waves {
			if wave.Name == "" || len(wave.Targets) == 0 {
				return fmt.Errorf("projections: %s wave %d requires a name and targets", e.Type, i+1)
			}
			targets := make([]store.PQCPilotTarget, 0, len(wave.Targets))
			for _, target := range wave.Targets {
				if target.TargetID == "" || target.Address == "" || target.Fingerprint == "" {
					return fmt.Errorf("projections: %s target requires target_id, address and fingerprint", e.Type)
				}
				targets = append(targets, store.PQCPilotTarget{TargetID: target.TargetID, Address: target.Address,
					ServerName: target.ServerName, Connector: target.Connector, Fingerprint: target.Fingerprint,
					ObservedAddresses: target.ObservedAddresses})
			}
			pilot.Waves = append(pilot.Waves, store.PQCPilotWave{PilotID: pl.ID, Index: i + 1, Name: wave.Name, Targets: targets})
		}
		return p.store.ApplyPQCPilotStartedTx(ctx, tx, pilot)
	case EventPQCPilotWaveDispatched:
		var pl PQCPilotWaveDispatched
		if err := decode(e, &pl); err != nil {
			return err
		}
		waveRow, waveRowOK := OutboxRowAt(e.TenantID, e.Type, e.SchemaVersion, pl.OutboxRef)
		if pl.PilotID == "" || pl.Wave <= 0 || !waveRowOK || pl.IdempotencyKey == "" {
			return fmt.Errorf("projections: %s requires pilot_id, wave, outbox_id and idempotency_key", e.Type)
		}
		at := pl.DispatchedAt
		if at.IsZero() {
			at = e.Time
		}
		return p.store.ApplyPQCPilotWaveDispatchedTx(ctx, tx, e.TenantID, pl.PilotID, pl.Wave, waveRow, pl.IdempotencyKey, at)
	case EventPQCPilotWaveAssessed:
		var pl PQCPilotWaveAssessed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.PilotID == "" || pl.Wave <= 0 || pl.Status == "" {
			return fmt.Errorf("projections: %s requires pilot_id, wave and status", e.Type)
		}
		switch pl.Status {
		case "running", "halted", "completed":
		default:
			return fmt.Errorf("projections: %s status %q is not a pilot status", e.Type, pl.Status)
		}
		at := pl.AssessedAt
		if at.IsZero() {
			at = e.Time
		}
		if pl.AwaitingTraffic && pl.Status != "running" {
			return fmt.Errorf("projections: %s holds a wave for traffic only while the pilot runs", e.Type)
		}
		return p.store.ApplyPQCPilotWaveAssessedTx(ctx, tx, e.TenantID, store.PQCPilotWaveAssessment{
			PilotID: pl.PilotID, Wave: pl.Wave, Results: storePQCPilotResults(pl.Results),
			Verdict: storePQCPilotVerdict(pl.Verdict), Status: pl.Status, HaltedAtWave: pl.HaltedAtWave, AssessedAt: at,
			AwaitingTraffic: pl.AwaitingTraffic,
		})
	case EventPQCPilotWaveTrafficChecked:
		var pl PQCPilotWaveTrafficChecked
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.PilotID == "" || pl.Wave <= 0 {
			return fmt.Errorf("projections: %s requires pilot_id and wave", e.Type)
		}
		switch pl.Status {
		case "running", "halted", "completed":
		default:
			return fmt.Errorf("projections: %s status %q is not a pilot status", e.Type, pl.Status)
		}
		for _, r := range pl.Results {
			if r.Traffic != nil && r.Traffic.Outcome != "observed" && r.Traffic.Outcome != "unobserved" {
				return fmt.Errorf("projections: %s traffic outcome %q is not observed or unobserved", e.Type, r.Traffic.Outcome)
			}
		}
		at := pl.CheckedAt
		if at.IsZero() {
			at = e.Time
		}
		return p.store.ApplyPQCPilotWaveTrafficCheckedTx(ctx, tx, e.TenantID, store.PQCPilotWaveAssessment{
			PilotID: pl.PilotID, Wave: pl.Wave, Results: storePQCPilotResults(pl.Results),
			Verdict: storePQCPilotVerdict(pl.Verdict), Status: pl.Status, HaltedAtWave: pl.HaltedAtWave, AssessedAt: at,
		})
	case EventPQCPilotReportSigned:
		var pl PQCPilotReportSigned
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.PilotID == "" || pl.SignedReportJSON == "" {
			return fmt.Errorf("projections: %s requires pilot_id and signed_report_json", e.Type)
		}
		at := pl.SignedAt
		if at.IsZero() {
			at = e.Time
		}
		return p.store.ApplyPQCPilotReportSignedTx(ctx, tx, e.TenantID, pl.PilotID, pl.SignedReportJSON, at)
	case EventPQCMigrationCampaignClosed:
		var pl PQCMigrationCampaignClosed
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CampaignID == "" || pl.SignedJWS == "" || len(pl.PublicJWKS) == 0 || pl.ClosedBy == "" {
			return fmt.Errorf("projections: %s requires campaign_id, signed_jws, public_jwks, and closed_by", e.Type)
		}
		closedAt := pl.ClosedAt
		if closedAt.IsZero() {
			closedAt = e.Time
		}
		return p.store.ApplyPQCMigrationCampaignClosedTx(ctx, tx, e.TenantID, store.PQCMigrationCampaignClosure{
			CampaignID: pl.CampaignID, SignedJWS: pl.SignedJWS, PublicJWKS: pl.PublicJWKS,
			ClosedBy: pl.ClosedBy, ClosedAt: closedAt,
		})
	case EventTransitKeyCreated, EventTransitKeyRotated, EventTransitKeyTrimmed, EventTransitKeyDeleted:
		return p.applyTransitKeyFactTx(ctx, tx, e)
	case EventDeploymentKEKRotationStarted, EventDeploymentKEKRotationProgressed,
		EventDeploymentKEKRotationCompleted, EventDeploymentKEKRotationFailed:
		return p.applyDeploymentKEKSnapshotTx(ctx, tx, e)
	case EventTenantKeyDomainMigrationStarted,
		EventTenantKeyDomainMigrationProgressed,
		EventTenantKeyDomainMigrationCompleted,
		EventTenantKeyDomainMigrationFailed,
		EventTenantKeyDomainSealRequested,
		EventTenantKeyDomainSealFailed,
		EventTenantKeyDomainSealed,
		EventTenantKeyDomainUnsealRequested,
		EventTenantKeyDomainUnsealed,
		EventTenantKeyDomainRotationStarted,
		EventTenantKeyDomainRotationProgressed,
		EventTenantKeyDomainRotationCompleted,
		EventTenantKeyDomainRotationFailed:
		var pl TenantKeyDomainSnapshot
		if err := decode(e, &pl); err != nil {
			return err
		}
		if e.ID == "" || e.Time.IsZero() || e.Sequence == 0 {
			return fmt.Errorf("projections: %s requires immutable event id, time, and positive stream-sequence evidence", e.Type)
		}
		if err := validateTenantKeyDomainSnapshot(e.Type, pl); err != nil {
			return err
		}
		if err := p.validateTenantKeyDomainExposureTransitionTx(ctx, tx, e, pl); err != nil {
			return err
		}
		if err := p.store.ApplyTenantKeyDomainSnapshotTx(ctx, tx, tenantKeyDomainFromSnapshot(e, pl)); err != nil {
			return err
		}
		if e.Type == EventTenantKeyDomainSealRequested {
			return p.store.EnsureTenantKeyDomainSealOutboxTx(
				ctx, tx, e.TenantID, *pl.OperationID,
				pl.SealIdempotencyKey, pl.SealRequestBinding,
			)
		}
		return nil
	case EventNHIAccessReviewCampaignStarted:
		var pl NHIAccessReviewCampaignStarted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.Name == "" || pl.ReviewerSubject == "" || pl.RequestedBy == "" || len(pl.Items) == 0 {
			return fmt.Errorf("projections: %s requires id, name, reviewer_subject, requested_by, and items", e.Type)
		}
		scope := pl.Scope
		if scope == "" {
			scope = "all_nhi"
		}
		items := make([]store.NHIReviewItem, 0, len(pl.Items))
		for _, item := range pl.Items {
			if item.ItemID == "" || item.NHIID == "" || item.NHIKind == "" || item.DisplayName == "" || item.Resource == "" || item.Entitlement == "" {
				return fmt.Errorf("projections: %s item requires item_id, nhi_id, nhi_kind, display_name, resource, and entitlement", e.Type)
			}
			risk := item.Risk
			if risk == "" {
				risk = "medium"
			}
			items = append(items, store.NHIReviewItem{
				TenantID: e.TenantID, CampaignID: pl.ID, ItemID: item.ItemID,
				NHIID: item.NHIID, NHIKind: item.NHIKind, DisplayName: item.DisplayName,
				OwnerRef: item.OwnerRef, Resource: item.Resource, Entitlement: item.Entitlement,
				Risk: risk, EvidenceRefs: item.EvidenceRefs, Status: "pending",
				CreatedAt: e.Time, UpdatedAt: e.Time,
			})
		}
		return p.store.ApplyNHIReviewCampaignStartedTx(ctx, tx, store.NHIReviewCampaign{
			ID: pl.ID, TenantID: e.TenantID, Name: pl.Name, Scope: scope,
			ReviewerSubject: pl.ReviewerSubject, RequestedBy: pl.RequestedBy,
			Status: "open", DueAt: pl.DueAt, ItemCount: len(items), PendingCount: len(items),
			CreatedAt: e.Time, UpdatedAt: e.Time,
		}, items)
	case EventNHIAccessReviewItemDecided:
		var pl NHIAccessReviewItemDecided
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.CampaignID == "" || pl.ItemID == "" || pl.Decision == "" || pl.ReviewerSubject == "" {
			return fmt.Errorf("projections: %s requires campaign_id, item_id, decision, and reviewer_subject", e.Type)
		}
		if e.Actor != nil && e.Actor.Subject != pl.ReviewerSubject {
			if !isGovernanceDecisionHistoryReplay(ctx) {
				return store.ErrNHIReviewReviewerUnauthorized
			}
			slog.Warn("historical NHI review actor mismatch excluded from decision state",
				"tenant_id", e.TenantID, "event_id", e.ID, "sequence", e.Sequence,
				"campaign_id", pl.CampaignID, "item_id", pl.ItemID,
				"authenticated_actor", e.Actor.Subject, "claimed_reviewer", pl.ReviewerSubject)
			return nil
		}
		decidedAt := pl.DecidedAt
		if decidedAt.IsZero() {
			decidedAt = e.Time
		}
		decision := store.NHIReviewDecision{
			CampaignID: pl.CampaignID, ItemID: pl.ItemID, Decision: pl.Decision,
			ReviewerSubject: pl.ReviewerSubject, Reason: pl.Reason,
			DecisionEvidenceRefs: pl.DecisionEvidenceRefs, DecidedAt: decidedAt,
			NextReviewAt: pl.NextReviewAt,
		}
		if isGovernanceDecisionHistoryReplay(ctx) {
			disposition, err := p.store.ApplyNHIReviewItemDecidedReplayTx(ctx, tx, e.TenantID, decision)
			if disposition != "" {
				slog.Warn("historical NHI review decision excluded from read state",
					"tenant_id", e.TenantID, "event_id", e.ID, "sequence", e.Sequence,
					"campaign_id", pl.CampaignID, "item_id", pl.ItemID, "reason", disposition)
			}
			return err
		}
		return p.store.ApplyNHIReviewItemDecidedTx(ctx, tx, e.TenantID, decision)
	case EventNHIAccessReviewItemRevocationRecorded:
		return p.applyNHIReviewRevocationRecorded(ctx, tx, e)
	case EventNHIAccessReviewItemClosed:
		return p.applyNHIReviewItemClosed(ctx, tx, e)
	case EventAccessChangeRequestCreated:
		var pl AccessChangeRequestCreated
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.ID == "" || pl.RequestedAction == "" || pl.RequesterSubject == "" || pl.NHIID == "" ||
			pl.NHIKind == "" || pl.DisplayName == "" || pl.Resource == "" || pl.Entitlement == "" ||
			pl.ChangeRef == "" || pl.Reason == "" || pl.RequiredApprovals < 1 {
			return fmt.Errorf("projections: %s requires id, action, requester, NHI, resource, entitlement, change_ref, reason, and required_approvals", e.Type)
		}
		changeSystem := pl.ChangeSystem
		if changeSystem == "" {
			changeSystem = "external"
		}
		risk := pl.Risk
		if risk == "" {
			risk = "medium"
		}
		return p.store.ApplyAccessChangeRequestCreatedTx(ctx, tx, store.AccessChangeRequest{
			ID: pl.ID, TenantID: e.TenantID, RequestedAction: pl.RequestedAction,
			RequesterSubject: pl.RequesterSubject, NHIID: pl.NHIID, NHIKind: pl.NHIKind,
			DisplayName: pl.DisplayName, OwnerRef: pl.OwnerRef, Resource: pl.Resource,
			Entitlement: pl.Entitlement, ChangeRef: pl.ChangeRef, ChangeSystem: changeSystem,
			ChangeURL: pl.ChangeURL, Risk: risk, Reason: pl.Reason, EvidenceRefs: pl.EvidenceRefs,
			Status: "pending", RequiredApprovals: pl.RequiredApprovals, CreatedAt: e.Time, UpdatedAt: e.Time,
		})
	case EventAccessChangeRequestDecided:
		var pl AccessChangeRequestDecided
		if err := decode(e, &pl); err != nil {
			return err
		}
		if pl.RequestID == "" || pl.Decision == "" || pl.ApproverSubject == "" {
			return fmt.Errorf("projections: %s requires request_id, decision, and approver_subject", e.Type)
		}
		decidedAt := pl.DecidedAt
		if decidedAt.IsZero() {
			decidedAt = e.Time
		}
		decision := store.AccessChangeDecision{
			RequestID: pl.RequestID, Decision: pl.Decision, ApproverSubject: pl.ApproverSubject,
			Reason: pl.Reason, DecisionEvidenceRefs: pl.DecisionEvidenceRefs, DecidedAt: decidedAt,
			SoleOperator: pl.SoleOperator,
		}
		if isGovernanceDecisionHistoryReplay(ctx) {
			skipped, err := p.store.ApplyAccessChangeRequestDecidedReplayTx(ctx, tx, e.TenantID, decision)
			if skipped {
				slog.Warn("historical access decision duplicate retained with first-writer authority",
					"tenant_id", e.TenantID, "event_id", e.ID, "sequence", e.Sequence,
					"request_id", pl.RequestID, "approver_subject", pl.ApproverSubject)
			}
			return err
		}
		return p.store.ApplyAccessChangeRequestDecidedTx(ctx, tx, e.TenantID, decision)
	case EventKeyCompromiseCAEffectCompleted:
		var pl KeyCompromiseCAEffectCompleted
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := ValidateKeyCompromiseCAEffectCompleted(pl); err != nil {
			return err
		}
		if _, ok := pl.OutboxRow(e.TenantID, e.SchemaVersion); !ok {
			return fmt.Errorf("projections: %s names no outbox row for this tenant", e.Type)
		}
		return nil
	case EventKeyCompromiseEffectRetried:
		var pl KeyCompromiseEffectRetried
		if err := decode(e, &pl); err != nil {
			return err
		}
		if err := ValidateKeyCompromiseEffectRetried(pl); err != nil {
			return err
		}
		if pl.Effect != KeyCompromiseEffectHost {
			// A CA retry re-arms an outbox command; the outbox is not a projection.
			return nil
		}
		retryRow, ok := pl.OutboxRow(e.TenantID, e.SchemaVersion)
		if !ok {
			return fmt.Errorf("projections: %s names no outbox row for this tenant", e.Type)
		}
		return p.store.ApplyKeyCompromiseHostRetryTx(ctx, tx, e.TenantID, pl.ReceiptID,
			pl.IdentityID, retryRow, pl.Attempt, e.Sequence, e.Time)
	default:
		// An identity lifecycle transition (identity.issued, …) updates the
		// identity's status AND is recorded in the identity_transitions read model
		// so History/State are a bounded, tenant-scoped read rather than a full
		// cross-tenant log replay (SPINE-001). Both writes share this transaction,
		// so the projection of one transition is atomic.
		if isLifecycleEvent(e.Type) {
			var pl identityTransition
			if err := decode(e, &pl); err != nil {
				return err
			}
			if err := validateLifecycleApprovalShape(e, pl); err != nil {
				return err
			}
			if pl.Approval != nil {
				request, err := p.store.GetOperationApprovalForUpdateTx(ctx, tx, e.TenantID, pl.Approval.RequestID)
				if err != nil {
					return err
				}
				identity, version, err := p.store.IdentityApprovalTargetTx(ctx, tx, e.TenantID, pl.IdentityID, true)
				if err != nil {
					return err
				}
				if err := validateLifecycleApprovalAuthority(e, pl, request, identity, version); err != nil {
					return err
				}
				if request.Status != store.ApprovalStatusConsumed && pl.Approval.Issuance != nil &&
					pl.Approval.Issuance.ProfileID != "" {
					if err := p.store.ValidateActiveProfileApprovalBindingTx(ctx, tx, e.TenantID, *pl.Approval.Issuance); err != nil {
						return err
					}
				}
				if err := p.store.ConsumeOperationApprovalTx(ctx, tx, e.TenantID, *pl.Approval, e.ID, e.Time); err != nil {
					return err
				}
			}
			if pl.Issuance != nil && pl.Issuance.ProfileID != "" {
				// A v5 non-approval issuance is still pinned to one active profile
				// revision. Rebuild checks the same revision at this exact log
				// position, so warm state and zero-state replay cannot disagree.
				if err := p.store.ValidateActiveProfileApprovalBindingTx(ctx, tx, e.TenantID, *pl.Issuance); err != nil {
					return err
				}
			}
			ownershipSchema := schemaVersionOf(e) == LifecycleOwnershipReadinessEventSchemaVersion ||
				(schemaVersionOf(e) == LifecycleCompletedSideEffectEventSchemaVersion && pl.To == "deployed")
			if ownershipSchema && p.ownershipAttestationCadence > 0 {
				if pl.OwnershipReadiness == nil || pl.To != "deployed" ||
					!pl.OwnershipReadiness.EvaluatedAt.Equal(e.Time) {
					return fmt.Errorf("projections: %s v%d is missing exact ownership-readiness authority", e.Type, schemaVersionOf(e))
				}
				if err := p.store.ValidateOwnershipReadinessEvidenceTx(ctx, tx, e.TenantID, *pl.OwnershipReadiness); err != nil {
					return fmt.Errorf("projections: %s ownership-readiness authority: %w", e.Type, err)
				}
			} else if pl.OwnershipReadiness != nil {
				return fmt.Errorf("projections: %s ownership-readiness payload/schema mismatch", e.Type)
			}
			if err := p.store.SetIdentityStatusTx(ctx, tx, e.TenantID, pl.IdentityID, pl.To); err != nil {
				return err
			}
			if err := p.store.AppendIdentityTransitionTx(ctx, tx, e.TenantID, store.IdentityTransition{
				IdentityID: pl.IdentityID, Seq: e.Sequence, FromState: pl.From, ToState: pl.To,
				EventType: e.Type, Reason: pl.Reason, OccurredAt: e.Time,
				IdempotencyKey: pl.IdempotencyKey, SubjectCSRPEM: pl.SubjectCSRPEM,
			}); err != nil {
				return err
			}
			if pl.CompromiseContainment != nil {
				c := pl.CompromiseContainment
				outboxID, outboxOK := OutboxRowAt(e.TenantID, EventIdentityRevoked, e.SchemaVersion, c.OutboxRef)
				if !outboxOK {
					return fmt.Errorf("projections: %s compromise containment names no outbox row for this tenant", e.Type)
				}
				identityID := c.IdentityID
				if err := p.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
					ID: c.ReceiptID, TenantID: e.TenantID, OutboxID: &outboxID,
					IdentityID: &identityID, EventSequence: e.Sequence,
					Destination: "endpoint.contain", Connector: c.Connector,
					Target: c.Target, Fingerprint: c.ExpectedFingerprint,
					Status: "containment_queued", Reason: "host containment queued",
					Detail:         "Awaiting the exact enrolled host agent; no stop or listener verification has happened.",
					IdempotencyKey: c.IdempotencyKey, CreatedAt: e.Time, UpdatedAt: e.Time,
				}); err != nil {
					return err
				}
			}
			if pl.To == "handed_over" {
				// Work queued for the site ends here; nothing else is terminal about it.
				_, err := p.stopIdentityWorkTx(ctx, tx, e.TenantID, pl.IdentityID, time.Now().UTC())
				return err
			}
			if pl.To == "revoked" || pl.To == "retired" {
				if _, err := p.stopIdentityWorkTx(ctx, tx, e.TenantID, pl.IdentityID, time.Now().UTC()); err != nil {
					return err
				}
				return p.store.CompleteIdentityTerminalCommandTx(ctx, tx, pl.IdentityID, e)
			}
			return nil
		}
		return nil
	}
}

func (p *Projector) applyRestoreDrillRecordedTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	if p.restoreDrillVerificationKeys == nil {
		return errors.New("projections: restore-drill verification keys are not configured")
	}
	var payload RestoreDrillRecorded
	if err := json.Unmarshal(e.Data, &payload); err != nil {
		return fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	if payload.AttestationID != RestoreDrillAttestationID(e.TenantID, payload.Evidence.DrillID) ||
		!payload.Evidence.Attestation.CompletedAt.Equal(e.Time) {
		return errors.New("projections: restore-drill event identity/time does not match signed evidence")
	}
	if err := backup.VerifyDrillEvidence(payload.Evidence, p.restoreDrillVerificationKeys); err != nil {
		return fmt.Errorf("projections: reject restore-drill evidence: %w", err)
	}
	evidenceJSON, err := json.Marshal(payload.Evidence)
	if err != nil {
		return fmt.Errorf("projections: encode restore-drill evidence: %w", err)
	}
	verifiedAt := e.Time.UTC()
	row := store.Attestation{
		ID: payload.AttestationID, TenantID: e.TenantID,
		Kind: RestoreDrillAttestationKind, Evidence: evidenceJSON,
		VerifiedAt: &verifiedAt, CreatedAt: e.Time.UTC(),
	}
	var destination, alertKey string
	var alertJSON []byte
	if payload.Evidence.AlertReason != "" {
		kind, severity := restoreDrillAlertVocabulary(payload.Evidence.AlertReason)
		alert := restoreDrillAlert{
			Kind: kind, TenantID: e.TenantID,
			OperationID: "restore-drill:" + payload.AttestationID,
			Subject:     "restore drill " + string(payload.Evidence.AlertReason),
			Detail:      payload.Evidence.Attestation.Detail, Severity: severity,
		}
		alertJSON, err = json.Marshal(alert)
		if err != nil {
			return fmt.Errorf("projections: encode restore-drill alert: %w", err)
		}
		destination = "notification.restore_drill"
		alertKey = "restore-drill-alert:" + payload.AttestationID
	}
	return p.store.ApplyRestoreDrillAttestationTx(ctx, tx, row, destination, alertJSON, alertKey)
}

func restoreDrillAlertVocabulary(reason RestoreDrillAlertReason) (string, string) {
	switch reason {
	case RestoreDrillAlertFailed:
		return "backup.restore_drill_failed", "critical"
	case RestoreDrillAlertSkipped:
		return "backup.restore_drill_skipped", "warning"
	default:
		return "backup.restore_drill_objective_breached", "warning"
	}
}

// restoreDrillAlert mirrors only the credential-free notification vocabulary
// this projector emits. The notify package consumes projections, so importing it
// here would create a cycle; JSON is the stable outbox contract between them.
type restoreDrillAlert struct {
	Kind        string `json:"kind"`
	TenantID    string `json:"tenant_id"`
	OperationID string `json:"operation_id,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Severity    string `json:"severity,omitempty"`
}

// adcsTemplateDriftAlert mirrors the credential-free subset consumed by the
// notification package. Importing notify here would create a projection cycle;
// JSON is the stable outbox contract.
type adcsTemplateDriftAlert struct {
	Kind        string `json:"kind"`
	TenantID    string `json:"tenant_id"`
	OperationID string `json:"operation_id,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Severity    string `json:"severity,omitempty"`
}

// pamCommandRiskAlertPayload mirrors the subset of notify.Alert a session
// risk alert carries (A275); JSON is the outbox contract, as for discovery.
type pamCommandRiskAlertPayload struct {
	Kind          string `json:"kind"`
	TenantID      string `json:"tenant_id"`
	OperationID   string `json:"operation_id"`
	Subject       string `json:"subject"`
	Detail        string `json:"detail"`
	Severity      string `json:"severity"`
	SessionID     string `json:"session_id"`
	RecordingPath string `json:"recording_path"`
}

// pamRecordingIncompleteAlertPayload is the credential-free outbox contract
// for a sealed privileged-session recording with no gateway final chunk.
type pamRecordingIncompleteAlertPayload struct {
	Kind          string `json:"kind"`
	TenantID      string `json:"tenant_id"`
	OperationID   string `json:"operation_id"`
	Subject       string `json:"subject"`
	Detail        string `json:"detail"`
	Severity      string `json:"severity"`
	SessionID     string `json:"session_id"`
	RecordingPath string `json:"recording_path"`
	FinalReceived bool   `json:"final_received"`
}

// PAMSessionRecordingPath is the console page that opens a session's
// recording (A275).
func PAMSessionRecordingPath(sessionID string) string { return "/admin/access?session=" + sessionID }

// PAMRecordingIncompleteAlert is derived from the immutable seal event so a
// replay creates the same outbox intent, never a new alert identity.
func PAMRecordingIncompleteAlert(tenantID, sessionID string) ([]byte, string, error) {
	key := "pam-recording-incomplete:" + sessionID
	payload, err := json.Marshal(pamRecordingIncompleteAlertPayload{
		Kind: "pam.recording.incomplete", TenantID: tenantID, OperationID: key,
		Subject:  "session/" + sessionID,
		Detail:   "The signed recording has no final chunk; the end of this privileged session may be missing. Inspect the gateway and recording before relying on this evidence.",
		Severity: "critical", SessionID: sessionID, RecordingPath: PAMSessionRecordingPath(sessionID), FinalReceived: false,
	})
	if err != nil {
		return nil, "", fmt.Errorf("projections: encode incomplete recording alert: %w", err)
	}
	return payload, key, nil
}

// PAMCommandRiskAlert is the risk alert an alerted command raises: what ran
// (its known operation names, never its text), where, by whom, and a link to
// the session's recording. It is built from the event alone, so a replay
// queues the same alert.
func PAMCommandRiskAlert(tenantID string, pl PAMCommandAlerted) ([]byte, string, error) {
	key := "pam-command-alert:" + pl.ID
	what := strings.Join(pl.Operations, ", ")
	payload, err := json.Marshal(pamCommandRiskAlertPayload{
		Kind: "pam.session.risk", TenantID: tenantID, OperationID: key,
		Subject: pl.TargetType + "/" + pl.TargetID,
		Detail: fmt.Sprintf("%s ran %s on %s/%s in privileged session %s, matching command rule %s (action %s).",
			pl.Subject, what, pl.TargetType, pl.TargetID, pl.SessionID, strings.Join(pl.RuleIDs, ", "), pl.ID),
		Severity: pl.Severity, SessionID: pl.SessionID, RecordingPath: PAMSessionRecordingPath(pl.SessionID),
	})
	if err != nil {
		return nil, "", fmt.Errorf("projections: encode session risk alert: %w", err)
	}
	return payload, key, nil
}

func adcsDriftTemplateNames(pl ADCSTemplateDriftObserved) []string {
	seen := make(map[string]bool)
	for _, change := range pl.Changes {
		if name := strings.TrimSpace(change.Template); name != "" {
			seen[name] = true
		}
	}
	for _, change := range pl.Lifecycle {
		if name := strings.TrimSpace(change.Template); name != "" {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return []string{"unknown template"}
	}
	return out
}

func adcsDriftAlertDetail(pl ADCSTemplateDriftObserved) string {
	parts := []string{
		"domain " + pl.Domain,
		"source " + pl.SourceID,
		"relay " + pl.ObservedBy + " (" + pl.AgentID + ")",
	}
	// The inbox is a page, not the evidence database. Keep it bounded while
	// carrying enough exact before/after facts to decide whether to open history.
	const maxFacts = 4
	for _, change := range pl.Changes {
		if len(parts) >= 3+maxFacts {
			break
		}
		fact := change.Template + ": " + change.Change
		if change.Before != "" || change.After != "" {
			fact += " Before: " + change.Before + "; after: " + change.After + "."
		}
		parts = append(parts, fact)
	}
	for _, change := range pl.Lifecycle {
		if len(parts) >= 3+maxFacts {
			break
		}
		parts = append(parts, change.Template+": template "+string(change.Lifecycle)+".")
	}
	return strings.Join(parts, " · ")
}

// validateLifecycleApprovalShape checks the immutable event bytes before any
// authority is consumed or identity/read-history row is changed. V4 means the
// payload carries one exact approval use. V5 means an issuance without approval
// carries one exact profile/TTL binding. Older schemas predate both capabilities
// and must never gain either through permissive JSON decoding. This check runs
// even when consumed_event_id already equals e.ID: JetStream duplicate
// suppression expires, so a later same-ID publish cannot retarget another row.
func validateLifecycleApprovalShape(e events.Event, pl identityTransition) error {
	// Ownership authority is for this identity, not merely a ready identity in
	// the same tenant. Check the binding before projection or outbox recovery
	// can consume any authority from the event.
	if pl.OwnershipReadiness != nil &&
		(pl.IdentityID == "" || pl.OwnershipReadiness.IdentityID != pl.IdentityID) {
		return fmt.Errorf("projections: %s ownership-readiness target mismatch", e.Type)
	}
	// Only a certificate that was in service may go on without a confirmed owner record.
	if pl.OwnershipReadiness != nil && pl.OwnershipReadiness.Mode == store.OwnershipReadinessLapsed &&
		e.Type != EventIdentityRenewed && e.Type != EventIdentityRenewalRecovered {
		return fmt.Errorf("projections: %s needs a confirmed owner record", e.Type)
	}
	hasApproval := pl.Approval != nil
	hasIssuance := pl.Issuance != nil
	schemaVersion := schemaVersionOf(e)
	if (schemaVersion == LifecycleSelectedRenewalEventSchemaVersion) != (pl.SelectedRenewal != nil) {
		return fmt.Errorf("projections: %s selected renewal payload/schema mismatch", e.Type)
	}
	if !IsKeyCompromiseLifecycleVersion(schemaVersion) && pl.CompromiseContainment != nil {
		return fmt.Errorf("projections: %s compromise containment payload/schema mismatch", e.Type)
	}
	if pl.SideEffect != nil && pl.SideEffect.Completed && schemaVersion != LifecycleCompletedSideEffectEventSchemaVersion {
		return fmt.Errorf("projections: %s completed side-effect payload/schema mismatch", e.Type)
	}
	switch schemaVersion {
	case LifecycleKeyCompromiseEventSchemaVersion, LifecycleKeyCompromiseRefEventSchemaVersion:
		c := pl.CompromiseContainment
		if hasIssuance || c == nil || e.Type != EventIdentityRevoked ||
			pl.To != "revoked" || pl.Reason != "keyCompromise" || pl.IdempotencyKey == "" ||
			pl.SideEffect == nil || pl.SideEffect.Completed ||
			pl.SideEffect.Destination != "revocation.publish" ||
			pl.SideEffect.IdempotencyKey != lifecycleApprovalOutboxKey(e.ID, pl.IdempotencyKey) ||
			len(pl.SideEffect.Payload) != 0 ||
			c.IdentityID != pl.IdentityID || c.IdempotencyKey != pl.IdempotencyKey ||
			c.Reason != pl.Reason || c.TargetID == "" || c.TargetRevision == "" ||
			c.RequiredAgentID == "" || !connector.CanRollbackOnHost(c.Connector) ||
			c.Target == "" || c.RequestedBy == "" || !c.outboxRowValidAt(e.TenantID, schemaVersion) ||
			c.ReceiptID != uuid.NewSHA1(uuid.NameSpaceOID,
				[]byte("endpoint-containment-receipt\x00"+e.TenantID+"\x00"+c.TargetID+"\x00"+c.IdempotencyKey)).String() ||
			(!hasApproval && e.ID != uuid.NewSHA1(uuid.NameSpaceOID,
				[]byte("identity-key-compromise\x00"+e.TenantID+"\x00"+pl.IdentityID+"\x00"+pl.IdempotencyKey)).String()) {
			return fmt.Errorf("projections: %s key-compromise authority is incomplete", e.Type)
		}
		if raw, err := hex.DecodeString(c.ExpectedFingerprint); err != nil || len(raw) != 32 ||
			strings.ToLower(c.ExpectedFingerprint) != c.ExpectedFingerprint {
			return fmt.Errorf("projections: %s exact compromised fingerprint is invalid", e.Type)
		}
		if !hasApproval {
			return nil
		}
	case LifecycleRenewalFailureRefEventSchemaVersion:
		if hasApproval || hasIssuance || e.Type != EventIdentityRenewalFailed ||
			pl.From != "renewing" || pl.To != "renewal_failed" || pl.SideEffect == nil || pl.SideEffect.Completed {
			return fmt.Errorf("projections: %s renewal-failure payload/schema mismatch", e.Type)
		}
		var alert struct {
			JobRef int64 `json:"renewal_job_id"`
		}
		if json.Unmarshal(pl.SideEffect.Payload, &alert) != nil {
			return fmt.Errorf("projections: %s renewal-failure alert is not decodable", e.Type)
		}
		if _, ok := OutboxRowAt(e.TenantID, e.Type, schemaVersion, alert.JobRef); !ok {
			return fmt.Errorf("projections: %s renewal-failure alert job is not a reference for this tenant", e.Type)
		}
		return nil
	case LifecycleSelectedRenewalEventSchemaVersion:
		ref, err := pl.SelectedRenewal.EvidenceRef()
		if err != nil || hasIssuance || pl.To != "renewing" || (pl.From != "deployed" && pl.From != "renewal_failed") || e.Type != EventIdentityRenewing || pl.IdempotencyKey == "" || pl.IdentityID == "" || pl.SubjectCSRPEM != "" || pl.SideEffect == nil || pl.SideEffect.Destination != "ca.renew" || len(pl.SideEffect.Payload) != 0 || pl.SideEffect.IdempotencyKey != lifecycleApprovalOutboxKey(e.ID, pl.IdempotencyKey) || pl.SelectedRenewal.ApprovalRequired != hasApproval {
			return fmt.Errorf("projections: invalid inventory-selected renewal")
		}
		if !hasApproval {
			return nil
		}
		if !slices.Contains(pl.Approval.EvidenceRefs, ref) {
			return fmt.Errorf("projections: approval did not cover the selected renewal")
		}
	case LifecycleApprovalEventSchemaVersion:
		if !hasApproval || hasIssuance {
			return fmt.Errorf("projections: %s approval payload/schema mismatch", e.Type)
		}
	case LifecycleIssuanceEventSchemaVersion:
		if hasApproval || !hasIssuance {
			return fmt.Errorf("projections: %s issuance payload/schema mismatch", e.Type)
		}
	case LifecycleOwnershipReadinessEventSchemaVersion:
		if hasApproval || hasIssuance || pl.OwnershipReadiness == nil || pl.To != "deployed" ||
			(e.Type != EventIdentityDeployed && e.Type != EventIdentityRenewed && e.Type != EventIdentityRenewalRecovered) {
			return fmt.Errorf("projections: %s ownership-readiness payload/schema mismatch", e.Type)
		}
		// Recovery accepts the standing or already-restored deployment. It needs
		// the same current ownership authority, but has no connector side effect:
		// enqueueing one here could redeploy after the host discarded its key.
		if e.Type == EventIdentityRenewalRecovered {
			if pl.From != "renewal_failed" || pl.SideEffect != nil {
				return fmt.Errorf("projections: %s ownership-readiness recovery mismatch", e.Type)
			}
			return nil
		}
		if pl.SideEffect == nil || pl.SideEffect.Destination != "connector.deploy" ||
			pl.SideEffect.IdempotencyKey != lifecycleApprovalOutboxKey(e.ID, pl.IdempotencyKey) {
			return fmt.Errorf("projections: %s ownership-readiness side-effect mismatch", e.Type)
		}
		return nil
	case LifecycleCompletedSideEffectEventSchemaVersion:
		issue := e.Type == EventIdentityIssued && pl.From == "requested" && pl.To == "issued"
		deploy := pl.To == "deployed" &&
			((e.Type == EventIdentityDeployed && pl.From == "issued") ||
				(e.Type == EventIdentityRenewed && pl.From == "renewing"))
		undeploy := e.Type == EventIdentityUndeployed && pl.From == "deployed" && pl.To == "issued"
		if hasApproval || hasIssuance || (!issue && !deploy && !undeploy) {
			return fmt.Errorf("projections: %s completed side-effect payload/schema mismatch", e.Type)
		}
		destination := "connector.deploy"
		if issue {
			destination = "ca.issue"
		} else if undeploy {
			destination = "connector.rollback"
			// B5-3: a host purge also completes the undeploy edge, as a removal.
			if pl.SideEffect != nil && pl.SideEffect.Destination == "endpoint.purge" {
				destination = "endpoint.purge"
			}
		}
		if pl.SideEffect == nil || !pl.SideEffect.Completed ||
			pl.SideEffect.Destination != destination ||
			pl.SideEffect.IdempotencyKey != lifecycleApprovalOutboxKey(e.ID, pl.IdempotencyKey) ||
			len(pl.SideEffect.Payload) != 0 || pl.SideEffect.RequiredAgentRole != "" ||
			// A host's signed installation check completes the first deployed edge of a
			// certificate that the requester installed, and no other.
			pl.SideEffect.ConfirmedBy != "" &&
				(e.Type != EventIdentityDeployed || pl.SideEffect.ConfirmedBy != InstallationCheckCompletedDestination) {
			return fmt.Errorf("projections: %s completed side-effect receipt mismatch", e.Type)
		}
		return nil
	default:
		if hasApproval {
			return fmt.Errorf("projections: %s approval payload/schema mismatch", e.Type)
		}
		if hasIssuance {
			return fmt.Errorf("projections: %s issuance payload/schema mismatch", e.Type)
		}
		return nil
	}
	if hasIssuance {
		if _, err := pl.Issuance.EvidenceRefs(); err != nil {
			return fmt.Errorf("projections: %s issuance binding is invalid: %w", e.Type, err)
		}
		expectedType, _, destination, ok := lifecycleApprovalEdge(pl.From, pl.To)
		if !ok || expectedType != EventIdentityIssued || e.Type != expectedType ||
			pl.From != "requested" || pl.To != "issued" {
			return fmt.Errorf("projections: %s issuance binding is on a non-issuance transition", e.Type)
		}
		if pl.SideEffect == nil || pl.SideEffect.Destination != destination ||
			pl.SideEffect.IdempotencyKey != lifecycleApprovalOutboxKey(e.ID, pl.IdempotencyKey) ||
			len(pl.SideEffect.Payload) != 0 {
			return fmt.Errorf("projections: %s issuance side-effect is not derived from the outer lifecycle event", e.Type)
		}
		return nil
	}
	approval := pl.Approval
	if approval.ResourceKind != "identity" || approval.ResourceID != pl.IdentityID ||
		approval.FromState != pl.From || approval.ToState != pl.To {
		return fmt.Errorf("projections: %s approval target mismatch", e.Type)
	}
	expectedType, expectedAction, destination, ok := lifecycleApprovalEdge(pl.From, pl.To)
	if !ok || e.Type != expectedType || approval.Action != expectedAction {
		return fmt.Errorf("projections: %s approval edge/action mismatch", e.Type)
	}
	if e.ID != LifecycleApprovalEventID(e.TenantID, *approval) {
		return fmt.Errorf("projections: %s approval event identity mismatch", e.Type)
	}
	if approval.Issuance != nil && (approval.Action != "issue" || pl.To != "issued") {
		return fmt.Errorf("projections: %s approval issuance binding is on a non-issuance transition", e.Type)
	}
	if pl.SideEffect == nil || pl.SideEffect.Destination != destination ||
		pl.SideEffect.IdempotencyKey != lifecycleApprovalOutboxKey(e.ID, pl.IdempotencyKey) ||
		len(pl.SideEffect.Payload) != 0 {
		return fmt.Errorf("projections: %s approval side-effect is not derived from the outer lifecycle event", e.Type)
	}
	return nil
}

// ValidateLifecycleApprovalEvent validates the self-contained v4 approval and v5
// non-approval issuance envelopes without touching a projection. The historical
// name stays source-compatible; boot reconciliation uses it before deriving an
// outbox command from retained history.
func ValidateLifecycleApprovalEvent(e events.Event) error {
	if schemaVersionOf(e) != LifecycleSelectedRenewalEventSchemaVersion && schemaVersionOf(e) != LifecycleApprovalEventSchemaVersion &&
		schemaVersionOf(e) != LifecycleIssuanceEventSchemaVersion &&
		schemaVersionOf(e) != LifecycleOwnershipReadinessEventSchemaVersion &&
		schemaVersionOf(e) != LifecycleCompletedSideEffectEventSchemaVersion &&
		schemaVersionOf(e) != LifecycleRenewalFailureRefEventSchemaVersion &&
		!IsKeyCompromiseLifecycleVersion(schemaVersionOf(e)) {
		return nil
	}
	var payload identityTransition
	if err := decode(e, &payload); err != nil {
		return err
	}
	return validateLifecycleApprovalShape(e, payload)
}

// LifecycleApprovalEventID is the sole immutable event identity allowed to spend
// one lifecycle approval. It is public so the command side and projector cannot
// drift into different replay identities.
func LifecycleApprovalEventID(tenantID string, approval store.OperationApprovalUse) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("approval-execution\x00"+tenantID+"\x00"+
		approval.RequestID+"\x00"+approval.IntentDigest)).String()
}

func lifecycleApprovalEdge(from, to string) (eventType, action, destination string, ok bool) {
	switch {
	case from == "requested" && to == "issued":
		return EventIdentityIssued, "issue", "ca.issue", true
	case (from == "deployed" || from == "renewal_failed") && to == "renewing":
		return EventIdentityRenewing, "issue", "ca.renew", true
	case from == "issued" && to == "revoked":
		return EventIdentityRevoked, "revoke", "revocation.publish", true
	case from == "deployed" && to == "revoked":
		return EventIdentityRevoked, "revoke", "revocation.publish", true
	case from == "renewing" && to == "revoked":
		return EventIdentityRevoked, "revoke", "revocation.publish", true
	case from == "renewal_failed" && to == "revoked":
		return EventIdentityRevoked, "revoke", "revocation.publish", true
	default:
		return "", "", "", false
	}
}

func lifecycleApprovalOutboxKey(eventID, requestKey string) string {
	requestKey = strings.TrimSpace(requestKey)
	if requestKey == "" {
		return eventID
	}
	return "transition:" + requestKey
}

func validateLifecycleApprovalAuthority(
	e events.Event,
	pl identityTransition,
	request store.OperationApprovalRequest,
	identity store.Identity,
	version uint64,
) error {
	approval := pl.Approval
	if approval == nil {
		return store.ErrApprovalNotReady
	}
	if request.ID != approval.RequestID || request.IntentDigest != approval.IntentDigest ||
		request.Reason != pl.Reason || approval.EvidenceRefs == nil ||
		approval.Reason != request.Reason || !sameLifecycleEvidence(approval.EvidenceRefs, request.EvidenceRefs) {
		return store.ErrApprovalDrifted
	}
	if err := ValidateLifecycleApprovalAttemptEvidence(request.EvidenceRefs, pl.IdempotencyKey, pl.SubjectCSRPEM); err != nil {
		return err
	}

	// A fresh projection must still see the exact reviewed state/version. An
	// at-least-once replay is allowed only when this same event is the consumed
	// authority and is the identity's current lifecycle version. A physically new
	// same-ID event after the broker dedup window therefore cannot retarget state.
	switch request.Status {
	case store.ApprovalStatusConsumed:
		if request.ConsumedEventID != e.ID || identity.Status != pl.To || version != e.Sequence {
			return store.ErrApprovalDrifted
		}
	default:
		if identity.Status != pl.From || version != approval.TargetVersion {
			return store.ErrApprovalDrifted
		}
	}
	return nil
}

func sameLifecycleEvidence(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// ValidateLifecycleApprovalAttemptEvidence proves that the exact HTTP retry key
// and CSR carried by a lifecycle command are the values reviewers saw as
// non-secret digests. It is also used by receiver-commit replay validation.
func ValidateLifecycleApprovalAttemptEvidence(refs []string, idempotencyKey, csrPEM string) error {
	if strings.TrimSpace(idempotencyKey) == "" {
		return fmt.Errorf("%w: approved lifecycle command has no idempotency key", store.ErrApprovalDrifted)
	}
	expectedKey := "idempotency-key-sha256:" + cryptoboundary.SHA256Hex([]byte(strings.TrimSpace(idempotencyKey)))
	if !hasOnlyExpectedLifecycleEvidence(refs, "idempotency-key-sha256:", expectedKey) {
		return fmt.Errorf("%w: approved lifecycle idempotency evidence changed", store.ErrApprovalDrifted)
	}
	expectedCSR := ""
	if csrPEM = strings.TrimSpace(csrPEM); csrPEM != "" {
		expectedCSR = "csr-sha256:" + cryptoboundary.SHA256Hex([]byte(csrPEM))
	}
	if !hasOnlyExpectedLifecycleEvidence(refs, "csr-sha256:", expectedCSR) {
		return fmt.Errorf("%w: approved lifecycle CSR evidence changed", store.ErrApprovalDrifted)
	}
	return nil
}

func hasOnlyExpectedLifecycleEvidence(refs []string, prefix, expected string) bool {
	count := 0
	for _, ref := range refs {
		if !strings.HasPrefix(ref, prefix) {
			continue
		}
		count++
		if ref != expected {
			return false
		}
	}
	if expected == "" {
		return count == 0
	}
	return count == 1
}

func validateTenantKeyDomainSnapshot(eventType string, pl TenantKeyDomainSnapshot) error {
	if pl.DomainID == "" || pl.Generation <= 0 ||
		pl.ProtectionMode != store.TenantKeyProtectionTenantDomain ||
		pl.WrapperKind == "" || pl.WrapperID == "" || len(pl.WrappedDomainKEK) == 0 {
		return fmt.Errorf("projections: %s requires domain_id, positive generation, tenant_domain protection, wrapper kind/id, and wrapped domain KEK", eventType)
	}
	if pl.OperationID == nil {
		return fmt.Errorf("projections: %s requires an operation_id UUID", eventType)
	}
	if _, err := uuid.Parse(*pl.OperationID); err != nil {
		return fmt.Errorf("projections: %s requires a valid operation_id UUID", eventType)
	}
	if pl.ProgressCompleted < 0 || pl.ProgressTotal < 0 || pl.ProgressCompleted > pl.ProgressTotal {
		return fmt.Errorf("projections: %s has invalid migration progress %d/%d", eventType, pl.ProgressCompleted, pl.ProgressTotal)
	}
	if !oneOf(pl.State,
		store.TenantKeyDomainStateMigrating,
		store.TenantKeyDomainStatePartial,
		store.TenantKeyDomainStateUnsealed,
		store.TenantKeyDomainStateSealQueued,
		store.TenantKeyDomainStateSealing,
		store.TenantKeyDomainStateSealed,
		store.TenantKeyDomainStateUnsealing,
		store.TenantKeyDomainStateRotating,
		store.TenantKeyDomainStateWrapperUnavailable,
		store.TenantKeyDomainStateWrongWrapper,
		store.TenantKeyDomainStateCorrupt) {
		return fmt.Errorf("projections: %s has unsupported tenant key-domain state %q", eventType, pl.State)
	}
	if !oneOf(pl.OperationKind,
		store.TenantKeyOperationMigrate,
		store.TenantKeyOperationSeal,
		store.TenantKeyOperationUnseal,
		store.TenantKeyOperationRotate) {
		return fmt.Errorf("projections: %s has unsupported operation kind %q", eventType, pl.OperationKind)
	}
	if !oneOf(pl.OperationStatus,
		store.TenantKeyOperationPending,
		store.TenantKeyOperationRunning,
		store.TenantKeyOperationCompleted,
		store.TenantKeyOperationFailed) {
		return fmt.Errorf("projections: %s has unsupported operation status %q", eventType, pl.OperationStatus)
	}
	if !oneOf(pl.LegacyHistoryExposure,
		store.TenantKeyLegacyNone,
		store.TenantKeyLegacyHotHistoryPending,
		store.TenantKeyLegacyExternalArchivesPossible) {
		return fmt.Errorf("projections: %s has unsupported legacy-history exposure %q", eventType, pl.LegacyHistoryExposure)
	}
	// A next generation is wholly present or wholly absent, exactly one
	// generation ahead, and exists only while a rotation runs (or on the record
	// a failed rotation marked corrupt).
	nextPresent := pl.NextGeneration != 0 || pl.NextWrapperKind != "" || pl.NextWrapperID != "" ||
		len(pl.NextWrappedDomainKEK) > 0
	switch {
	case nextPresent && (pl.NextGeneration != pl.Generation+1 ||
		strings.TrimSpace(pl.NextWrapperKind) == "" || strings.TrimSpace(pl.NextWrapperID) == "" ||
		len(pl.NextWrappedDomainKEK) == 0):
		return fmt.Errorf("projections: %s carries an incomplete next generation; it must be generation+1 with a wrapper kind/id and wrapped KEK", eventType)
	case nextPresent && !oneOf(pl.State, store.TenantKeyDomainStateRotating, store.TenantKeyDomainStateCorrupt):
		return fmt.Errorf("projections: %s carries a next generation outside a rotation", eventType)
	case !nextPresent && pl.State == store.TenantKeyDomainStateRotating:
		return fmt.Errorf("projections: %s is rotating without a next generation", eventType)
	}

	switch eventType {
	case EventTenantKeyDomainMigrationStarted:
		if pl.State != store.TenantKeyDomainStateMigrating ||
			pl.OperationKind != store.TenantKeyOperationMigrate ||
			!oneOf(pl.OperationStatus, store.TenantKeyOperationPending, store.TenantKeyOperationRunning) ||
			pl.LegacyHistoryExposure != store.TenantKeyLegacyHotHistoryPending {
			return fmt.Errorf("projections: %s must start a pending/running migration with hot history pending", eventType)
		}
	case EventTenantKeyDomainMigrationProgressed:
		if !oneOf(pl.State, store.TenantKeyDomainStateMigrating, store.TenantKeyDomainStatePartial) ||
			pl.OperationKind != store.TenantKeyOperationMigrate ||
			pl.OperationStatus != store.TenantKeyOperationRunning {
			return fmt.Errorf("projections: %s must carry running migration progress", eventType)
		}
	case EventTenantKeyDomainMigrationCompleted:
		if pl.OperationKind != store.TenantKeyOperationMigrate ||
			pl.OperationStatus != store.TenantKeyOperationCompleted ||
			pl.ProgressCompleted != pl.ProgressTotal {
			return fmt.Errorf("projections: %s must carry completed migration progress", eventType)
		}
		switch {
		case pl.State == store.TenantKeyDomainStateUnsealed &&
			pl.LegacyHistoryExposure == store.TenantKeyLegacyNone:
			// Strong independence is honest only after both hot and external history
			// are proven clean.
			if !hasNonBlankTenantKeyDomainEvidence(pl.TransitionEvidenceRefs) {
				return fmt.Errorf("projections: %s requires evidence before clearing legacy-history exposure", eventType)
			}
		case pl.State == store.TenantKeyDomainStatePartial &&
			pl.LegacyHistoryExposure == store.TenantKeyLegacyExternalArchivesPossible:
			// Hot state is migrated, but old backups/archives may still be
			// deployment-KEK decryptable, so the row remains explicitly partial.
		default:
			return fmt.Errorf("projections: %s may be unsealed only with no legacy exposure, or partial while external archives may remain", eventType)
		}
	case EventTenantKeyDomainMigrationFailed:
		if pl.OperationKind != store.TenantKeyOperationMigrate ||
			pl.OperationStatus != store.TenantKeyOperationFailed ||
			!oneOf(pl.State,
				store.TenantKeyDomainStatePartial,
				store.TenantKeyDomainStateWrapperUnavailable,
				store.TenantKeyDomainStateWrongWrapper,
				store.TenantKeyDomainStateCorrupt) ||
			pl.LastErrorCode == "" || pl.LastError == "" {
			return fmt.Errorf("projections: %s must preserve failed migration progress and a visible error", eventType)
		}
	case EventTenantKeyDomainSealRequested:
		if pl.State != store.TenantKeyDomainStateSealQueued ||
			pl.OperationKind != store.TenantKeyOperationSeal ||
			pl.OperationStatus != store.TenantKeyOperationPending ||
			strings.TrimSpace(pl.SealIdempotencyKey) == "" ||
			strings.TrimSpace(pl.SealRequestBinding) == "" {
			return fmt.Errorf("projections: %s must carry a queued seal operation with its idempotency key and request binding", eventType)
		}
	case EventTenantKeyDomainSealFailed:
		validRestoredState := (pl.State == store.TenantKeyDomainStateUnsealed &&
			pl.LegacyHistoryExposure == store.TenantKeyLegacyNone) ||
			(pl.State == store.TenantKeyDomainStatePartial &&
				pl.LegacyHistoryExposure == store.TenantKeyLegacyExternalArchivesPossible)
		if !validRestoredState || pl.OperationKind != store.TenantKeyOperationSeal ||
			pl.OperationStatus != store.TenantKeyOperationFailed || !pl.Retryable ||
			strings.TrimSpace(pl.LastErrorCode) == "" || strings.TrimSpace(pl.LastError) == "" {
			return fmt.Errorf("projections: %s must restore an available tenant-only state with a visible retryable seal failure", eventType)
		}
	case EventTenantKeyDomainSealed:
		if pl.State != store.TenantKeyDomainStateSealed ||
			pl.OperationKind != store.TenantKeyOperationSeal ||
			pl.OperationStatus != store.TenantKeyOperationCompleted {
			return fmt.Errorf("projections: %s must carry a completed sealed state", eventType)
		}
	case EventTenantKeyDomainUnsealRequested:
		if pl.State != store.TenantKeyDomainStateUnsealing ||
			pl.OperationKind != store.TenantKeyOperationUnseal ||
			!oneOf(pl.OperationStatus, store.TenantKeyOperationPending, store.TenantKeyOperationRunning) {
			return fmt.Errorf("projections: %s must carry a pending/running unseal operation", eventType)
		}
	case EventTenantKeyDomainUnsealed:
		if pl.State != store.TenantKeyDomainStateUnsealed ||
			pl.OperationKind != store.TenantKeyOperationUnseal ||
			pl.OperationStatus != store.TenantKeyOperationCompleted {
			return fmt.Errorf("projections: %s must carry a completed unsealed state", eventType)
		}
	case EventTenantKeyDomainRotationStarted, EventTenantKeyDomainRotationProgressed:
		// Only a completed migration can rotate, so hot history is never still
		// pending under a rotation.
		if pl.State != store.TenantKeyDomainStateRotating ||
			pl.OperationKind != store.TenantKeyOperationRotate ||
			pl.OperationStatus != store.TenantKeyOperationRunning ||
			pl.LegacyHistoryExposure == store.TenantKeyLegacyHotHistoryPending {
			return fmt.Errorf("projections: %s must carry a running rotation to the next generation", eventType)
		}
	case EventTenantKeyDomainRotationCompleted:
		if pl.State != store.TenantKeyDomainStateUnsealed ||
			pl.OperationKind != store.TenantKeyOperationRotate ||
			pl.OperationStatus != store.TenantKeyOperationCompleted ||
			pl.Generation < 2 || pl.ProgressCompleted != pl.ProgressTotal ||
			pl.LegacyHistoryExposure == store.TenantKeyLegacyHotHistoryPending ||
			!hasNonBlankTenantKeyDomainEvidence(pl.TransitionEvidenceRefs) {
			return fmt.Errorf("projections: %s must promote the next generation into an available state with completed progress and evidence", eventType)
		}
	case EventTenantKeyDomainRotationFailed:
		validFailedState := (pl.State == store.TenantKeyDomainStateRotating && pl.Retryable) ||
			(pl.State == store.TenantKeyDomainStateCorrupt && !pl.Retryable)
		if !validFailedState || pl.OperationKind != store.TenantKeyOperationRotate ||
			pl.OperationStatus != store.TenantKeyOperationFailed ||
			strings.TrimSpace(pl.LastErrorCode) == "" || strings.TrimSpace(pl.LastError) == "" {
			return fmt.Errorf("projections: %s must keep a retryable rotation with both generations, or mark the record corrupt, with a visible error", eventType)
		}
	}
	return nil
}

func (p *Projector) validateTenantKeyDomainExposureTransitionTx(
	ctx context.Context,
	tx pgx.Tx,
	e events.Event,
	pl TenantKeyDomainSnapshot,
) error {
	switch e.Type {
	case EventTenantKeyDomainMigrationStarted, EventTenantKeyDomainMigrationCompleted:
		return nil
	}

	current, err := p.store.GetTenantKeyDomainTx(ctx, tx, e.TenantID)
	if errors.Is(err, store.ErrTenantKeyDomainNotFound) {
		return fmt.Errorf("projections: %s requires an existing tenant key-domain transition", e.Type)
	}
	if err != nil {
		return fmt.Errorf("projections: read tenant key-domain transition guard: %w", err)
	}
	if e.Sequence <= current.LastTransitionSequence {
		return nil
	}
	if tenantKeyDomainExposureRank(pl.LegacyHistoryExposure) <
		tenantKeyDomainExposureRank(current.LegacyHistoryExposure) {
		return fmt.Errorf(
			"projections: %s cannot reduce legacy-history exposure from %q to %q",
			e.Type, current.LegacyHistoryExposure, pl.LegacyHistoryExposure,
		)
	}
	return nil
}

func tenantKeyDomainExposureRank(exposure string) int {
	switch exposure {
	case store.TenantKeyLegacyNone:
		return 0
	case store.TenantKeyLegacyExternalArchivesPossible:
		return 1
	case store.TenantKeyLegacyHotHistoryPending:
		return 2
	default:
		return 3
	}
}

func hasNonBlankTenantKeyDomainEvidence(refs []string) bool {
	for _, ref := range refs {
		if strings.TrimSpace(ref) != "" {
			return true
		}
	}
	return false
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// discoveryMetadataBool accepts both the server scanner's JSON booleans and
// the agent channel's string-valued metadata map. Discovery events are
// immutable, so projections must keep replaying both historical wire shapes.
func discoveryMetadataBool(raw json.RawMessage) bool {
	var value bool
	if err := json.Unmarshal(raw, &value); err == nil {
		return value
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return false
	}
	value, _ = strconv.ParseBool(text)
	return value
}

func validSHA256Reference(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(decoded) == 32 && strings.ToLower(value) == value
}

func decode(e events.Event, v any) error {
	if err := json.Unmarshal(e.Data, v); err != nil {
		return fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	return nil
}

// Project replays the log from the beginning and applies every event to the read
// model. It does NOT consult the projection checkpoint, so it always re-applies
// from sequence 0; ProjectCatchUp is the bounded boot path. Project remains for
// tests and for an explicit "apply everything from scratch" caller.
func (p *Projector) Project(ctx context.Context, log *events.Log) error {
	return p.withErasedHistory(ctx, log, func(read context.Context) error { return p.projectFromPlannedHistory(read, log) })
}

func (p *Projector) projectFromPlannedHistory(ctx context.Context, log *events.Log) error {
	quarantine := newTenantPoisonQuarantine(p.store)
	if err := p.validateSecretSyncRetainedHistory(ctx, log, false, false); err != nil {
		return err
	}
	secretAuthority, err := classifySecretSyncLifecycle(ctx, log, quarantine)
	if err != nil {
		return err
	}
	dynamicSecretAuthority, err := classifyDynamicSecretLifecycle(ctx, log, quarantine)
	if err != nil {
		return err
	}
	if err := p.resetEventProjections(ctx); err != nil {
		return err
	}
	if err := replayProjection(ctx, log, 0, func(e events.Event) error {
		if err := secretAuthority.quarantinePlan.recordForEvent(ctx, nil, e, quarantine); err != nil {
			return err
		}
		if err := dynamicSecretAuthority.quarantinePlan.recordForEvent(ctx, nil, e, quarantine); err != nil {
			return err
		}
		quarantined, err := quarantine.skip(ctx, e)
		if err != nil {
			return err
		}
		if quarantined {
			if quarantine.lastAppliedEventSequence == e.Sequence && e.Sequence != 0 {
				return quarantine.apply(ctx, e, func() error { return p.applyEventProjections(ctx, e) })
			}
			return nil
		}
		skip, err := secretAuthority.skip(e)
		if err != nil {
			return err
		}
		skipDynamicSecret, err := dynamicSecretAuthority.skip(e)
		if err != nil {
			return err
		}
		skip = skip || skipDynamicSecret
		if skip {
			return quarantine.apply(ctx, e, func() error {
				if err := ValidateSchemaVersion(e); err != nil {
					return err
				}
				return p.applyEventProjections(ctx, e)
			})
		}
		if isTenantLifecycleEventType(e.Type) {
			return quarantine.apply(ctx, e, func() error { return p.ApplyRetainedTenantLifecycle(ctx, e) })
		}
		return quarantine.apply(ctx, e, func() error { return p.Apply(governanceDecisionHistoryReplay(ctx), e) })
	}); err != nil {
		return err
	}
	return p.validateSecretSyncRetainedHistory(ctx, log, true, false)
}

// ProjectCatchUp brings the read model up to the head of the log by replaying
// ONLY the events after the persisted projection checkpoint — the high-water mark
// of the last sequence already applied (SPINE-007). The relational read model
// survives a restart in PostgreSQL, so on a warm boot there is nothing (or only a
// short tail) to re-apply; cold start no longer grows linearly with the lifetime
// event count.
//
// It advances the checkpoint as it applies (every checkpointEvery events and once
// at the end), so a crash mid-catch-up resumes from roughly where it stopped on
// the next boot. Applying an event is an idempotent upsert (Apply), so re-applying
// the last partially-checkpointed batch after a crash is harmless — the watermark
// is an optimization for WHERE to resume, never a correctness boundary. The log
// stays the source of truth (AN-2); an explicit Rebuild still re-derives from
// sequence 0 and resets the checkpoint.
func (p *Projector) ProjectCatchUp(ctx context.Context, log *events.Log) error {
	return p.store.WithRestoreCatchUpAdmission(ctx, func(admitted context.Context) error {
		return p.projectCatchUpAdmitted(admitted, log)
	})
}

func (p *Projector) projectCatchUpAdmitted(ctx context.Context, log *events.Log) error {
	// Select the key-state mode before the privacy/history replacement barrier.
	// Ordinary tails share admission with live writers; a retained offboard or
	// key snapshot needs exclusive admission before any replay transaction.
	needsExclusive := false
	err := p.store.WithGlobalKeyStateAdmission(ctx, store.KeyStateShared, func(admitted context.Context) error {
		if err := log.WithHistoryRead(admitted, func(read context.Context) error {
			from, err := p.store.ProjectionCheckpoint(read)
			if err != nil {
				return err
			}
			head, err := projectionHistoryHead(read, log)
			if err != nil {
				return err
			}
			if head <= from {
				return nil
			}
			return replayProjectionThrough(read, log, from+1, head, func(e events.Event) error {
				if isKeyStateMutationEventType(e.Type) {
					needsExclusive = true
				}
				return nil
			})
		}); err != nil || needsExclusive {
			return err
		}
		return p.store.WithPrivacyReadModelReplacementBarrier(admitted, func(barrierCtx context.Context) error {
			return p.projectCatchUpWithPrivacyBarrier(barrierCtx, log)
		})
	})
	if err != nil || !needsExclusive {
		return err
	}
	return p.store.WithGlobalKeyStateAdmission(ctx, store.KeyStateExclusive, func(admitted context.Context) error {
		return p.store.WithPrivacyReadModelReplacementBarrier(admitted, func(barrierCtx context.Context) error {
			return p.projectCatchUpWithPrivacyBarrier(barrierCtx, log)
		})
	})
}

func (p *Projector) projectCatchUpWithPrivacyBarrier(ctx context.Context, log *events.Log) error {
	return p.store.WithProjectionLock(ctx, func(locked context.Context) error {
		p.catchUpMu.Lock()
		defer p.catchUpMu.Unlock()
		// The erasure plan and the checks of retained history are only needed
		// for events that are read.
		if done, err := p.catchUpNothingNew(locked, log); err != nil || done {
			return err
		}
		for {
			err := p.withErasedHistory(locked, log, func(read context.Context) error {
				// The tail can advance PostgreSQL while the finite privacy plan is
				// being verified. Refresh that plan before any catch-up preflight
				// uses an older source cut; never mistake this for lost history.
				from, err := p.store.ProjectionCheckpoint(read)
				if err != nil {
					return fmt.Errorf("projections: read checkpoint: %w", err)
				}
				plannedHead, err := projectionHistoryHead(read, log)
				if err != nil {
					return err
				}
				if err := requireCatchUpHead(read, log, from, plannedHead); err != nil {
					return err
				}
				return p.projectCatchUpFromPlannedHistory(read, log)
			})
			if !errors.Is(err, errRefreshCatchUpPlan) {
				return err
			}
			if err := locked.Err(); err != nil {
				return err
			}
		}
	})
}

var errRefreshCatchUpPlan = errors.New("projections: refresh catch-up source view")

func requireCatchUpHead(ctx context.Context, log *events.Log, from, plannedHead uint64) error {
	if from <= plannedHead {
		return nil
	}
	currentHead, err := log.LastSequence(ctx)
	if err != nil {
		return fmt.Errorf("projections: verify catch-up history head: %w", err)
	}
	if currentHead >= from {
		return errRefreshCatchUpPlan
	}
	return fmt.Errorf("projections: checkpoint %d is beyond event history head %d", from, currentHead)
}

func (p *Projector) projectCatchUpFromPlannedHistory(ctx context.Context, log *events.Log) error {
	quarantine := newTenantPoisonQuarantine(p.store)
	var kept *catchUpMemory
	rebuilt := false
	rebuild := func(ctx context.Context) error {
		rebuilt, p.catchUpKept = true, nil
		return p.rebuildWithPrivacyBarrier(ctx, log)
	}
	// The caller already owns the projection advisory lock and one finite
	// current-custody verified history view. Preflights, optional projections,
	// core replay and final validation must all consume this same cut.
	if err := p.withErasedHistory(ctx, log, func(ctx context.Context) error {
		externalIssuer, err := p.externalIssuerProvenanceNeedsRebuild(ctx, log)
		if err != nil {
			return fmt.Errorf("projections: inspect external issuer provenance: %w", err)
		}
		if externalIssuer {
			if err := rebuild(ctx); err != nil {
				return fmt.Errorf("projections: rebuild external issuer provenance from retained history: %w", err)
			}
			return nil
		}
		derivedOrigin, err := p.keyOriginDerivationNeedsRebuild(ctx, log)
		if err != nil {
			return fmt.Errorf("projections: inspect derivable key origins: %w", err)
		}
		if derivedOrigin {
			if err := rebuild(ctx); err != nil {
				return fmt.Errorf("projections: rebuild derived key origins from retained history: %w", err)
			}
			return nil
		}
		legacyManagedLeaf, err := p.legacyManagedCAInventoryNeedsRebuild(ctx, log)
		if err != nil {
			return fmt.Errorf("projections: inspect legacy managed CA inventory: %w", err)
		}
		if legacyManagedLeaf {
			if err := rebuild(ctx); err != nil {
				return fmt.Errorf("projections: rebuild legacy managed CA inventory from retained history: %w", err)
			}
			return nil
		}
		legacyRollback, err := p.store.ConnectorRollbackProjectionNeedsRebuild(ctx)
		if err != nil {
			return fmt.Errorf("projections: inspect legacy rollback receipt order: %w", err)
		}
		if legacyRollback {
			// Warm migration rows and older snapshots have no per-receipt sequence.
			// Rebuild atomically from retained authority before a lagging durable tail
			// can consume old successes over them. A crash/error leaves the old model
			// intact, so the next boot still takes this recovery path.
			if err := rebuild(ctx); err != nil {
				return fmt.Errorf("projections: rebuild legacy rollback receipt order from retained history: %w", err)
			}
			return nil
		}
		return log.WithHistoryRead(ctx, func(readCtx context.Context) error {
			// The live tail advances independently of the catch-up advisory lock.
			// Read its checkpoint BEFORE sampling the log head: a checkpoint read
			// after replay can legitimately cover events appended after that head.
			// Keep both reads inside the history-generation fence, and reject actual
			// missing history before resetting any extension projection.
			from, err := p.store.ProjectionCheckpoint(readCtx)
			if err != nil {
				return fmt.Errorf("projections: read checkpoint: %w", err)
			}
			replayHead, err := projectionHistoryHead(readCtx, log)
			if err != nil {
				return fmt.Errorf("projections: capture catch-up history head: %w", err)
			}
			if err := requireCatchUpHead(readCtx, log, from, replayHead); err != nil {
				return err
			}
			if kept, err = p.lifecyclesThrough(readCtx, log, replayHead, from, quarantine); err != nil {
				return err
			}
			if err := p.checkSecretSyncTerminalRows(readCtx, kept.secret, quarantine, true, true); err != nil {
				return err
			}
			if err := p.backfillBreakglassIssueReceipts(readCtx, log, replayHead); err != nil {
				return fmt.Errorf("projections: backfill online break-glass issue receipts: %w", err)
			}
			if err := p.backfillBreakglassAuthorityReceipts(readCtx, log, replayHead); err != nil {
				return fmt.Errorf("projections: backfill break-glass authority receipts: %w", err)
			}
			if err := p.backfillCertificateIssuanceReceipts(readCtx, log, replayHead); err != nil {
				return fmt.Errorf("projections: backfill retained issuance facts: %w", err)
			}
			if err := p.backfillCertificateReprotectionIssuerNames(readCtx, log, replayHead); err != nil {
				return fmt.Errorf("projections: backfill CA re-protection issuer names: %w", err)
			}
			if err := p.completeRotationSchedules(readCtx, log); err != nil {
				return fmt.Errorf("projections: complete rotation schedules: %w", err)
			}
			secretAuthority, dynamicSecretAuthority := kept.secret, kept.dynamic
			if err := p.rebuildEventProjectionsThrough(readCtx, log, replayHead, quarantine,
				secretAuthority.quarantinePlan, dynamicSecretAuthority.quarantinePlan); err != nil {
				return err
			}
			var last uint64
			sinceCheckpoint := 0
			if from < replayHead {
				err = replayProjectionThrough(readCtx, log, from+1, replayHead, func(e events.Event) error {
					if err := secretAuthority.quarantinePlan.recordForEvent(readCtx, nil, e, quarantine); err != nil {
						return err
					}
					if err := dynamicSecretAuthority.quarantinePlan.recordForEvent(readCtx, nil, e, quarantine); err != nil {
						return err
					}
					quarantined, err := quarantine.skip(readCtx, e)
					if err != nil {
						return err
					}
					if !quarantined {
						skip, skipErr := secretAuthority.skip(e)
						if skipErr != nil {
							return skipErr
						}
						skipDynamicSecret, skipErr := dynamicSecretAuthority.skip(e)
						if skipErr != nil {
							return skipErr
						}
						skip = skip || skipDynamicSecret
						if !skip {
							if err := p.holdFailedErasure(readCtx, e, func() error {
								return quarantine.apply(readCtx, e, func() error {
									return p.applyCore(governanceDecisionHistoryReplay(readCtx), e)
								})
							}); err != nil {
								return err
							}
						}
					}
					last = e.Sequence
					sinceCheckpoint++
					if sinceCheckpoint < checkpointEvery {
						return nil
					}
					if err := p.store.AdvanceProjectionCheckpoint(readCtx, last); err != nil {
						return err
					}
					sinceCheckpoint = 0
					return nil
				})
				if err != nil {
					return err
				}
			}
			if replayHead > 0 {
				if err := p.store.AdvanceProjectionCheckpoint(readCtx, replayHead); err != nil {
					return fmt.Errorf("projections: advance checkpoint: %w", err)
				}
				// This program projected these events itself, so the recovery
				// passes for older programs need not look at them.
				if err := p.store.AdvanceProjectionRecoveryCursors(readCtx, from, replayHead); err != nil {
					return err
				}
			}
			kept.checkpoint = replayHead
			return nil
		})
	}); err != nil {
		return err
	}
	if rebuilt || kept == nil {
		return nil // the rebuild checked the retained history itself
	}
	return log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		return p.checkSecretSyncTerminalRows(readCtx, kept.secret, quarantine, true, false)
	})
}

// checkpointEvery is how many events ProjectCatchUp applies between watermark
// advances. A batch keeps the per-event write amplification low while bounding how
// much a crash forces a re-replay on the next boot.
const checkpointEvery = 256

// AdvanceCheckpoint moves the projection high-water mark forward to seq (SPINE-007).
// The tailing projection worker calls it after applying an out-of-band event so the
// boot catch-up watermark tracks the tail's position. The advance is monotonic
// (it never rewinds), so it is safe to call with sequences that may already be
// below the current watermark.
func (p *Projector) AdvanceCheckpoint(ctx context.Context, seq uint64) error {
	return p.store.AdvanceProjectionCheckpoint(ctx, seq)
}

// Rebuild discards the event-sourced read model and re-derives it from the whole
// log, reproducing the same state (AN-2). This is the disaster-recovery and
// migration primitive: the relational state is a pure function of the log.
//
// It is ATOMIC (RESIL-003): the truncate and the full replay run in ONE
// transaction, so a crash or error mid-rebuild rolls back to the prior read model
// rather than leaving a truncated/partial inventory the API might answer queries
// from. The transaction runs as the owner role (it must TRUNCATE and re-derive every
// tenant); each event is applied with the tenant GUC set, and every projection write
// carries its tenant_id explicitly, so AN-1 holds even with RLS bypassed for this
// trusted system operation.
func (p *Projector) Rebuild(ctx context.Context, log *events.Log) error {
	return p.store.WithRestoreRebuildAdmission(ctx, func(restoreCtx context.Context) error {
		return p.store.WithGlobalKeyStateAdmission(restoreCtx, store.KeyStateShared, func(admitted context.Context) error {
			return p.store.WithPrivacyReadModelReplacementBarrier(admitted, func(barrierCtx context.Context) error {
				return p.rebuildWithPrivacyBarrier(barrierCtx, log)
			})
		})
	})
}

func (p *Projector) rebuildFromPlannedHistory(ctx context.Context, log *events.Log) error {
	return log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		replayHead, err := projectionHistoryHead(readCtx, log)
		if err != nil {
			return fmt.Errorf("projections: capture rebuild history head: %w", err)
		}
		eventCheckpoints := map[string]audit.Checkpoint{}
		quarantine := newTenantPoisonQuarantine(p.store)
		// This rebuild re-derives every tenant from the start of history, so it
		// judges every quarantine again: a marker returns only for a record that
		// still cannot be applied.
		quarantine.rejudge = true
		secretAuthority, err := classifySecretSyncLifecycleThrough(readCtx, log, replayHead, quarantine)
		if err != nil {
			return fmt.Errorf("projections: preflight secret-sync lifecycle: %w", err)
		}
		dynamicSecretAuthority, err := classifyDynamicSecretLifecycleThrough(readCtx, log, replayHead, quarantine)
		if err != nil {
			return fmt.Errorf("projections: preflight dynamic-secret lifecycle: %w", err)
		}
		if err := replayProjectionThrough(readCtx, log, 1, replayHead, func(event events.Event) error {
			if event.Type != audit.EventTypeArchived {
				return nil
			}
			if err := ValidateSchemaVersion(event); err != nil {
				return err
			}
			var payload audit.ArchivedEvent
			if err := decode(event, &payload); err != nil {
				return err
			}
			if !payload.SourceHistoryRetained {
				return errors.New("projections: audit.archived does not attest retained AN-2 source history")
			}
			boundary, ok := payload.Boundary(event.TenantID, schemaVersionOf(event))
			if !ok {
				return errors.New("projections: audit.archived names a boundary this deployment did not reference for the tenant")
			}
			checkpoint := audit.Checkpoint{
				TenantID: event.TenantID, BoundarySeq: boundary,
				BoundaryHash: payload.BoundaryHash, RecordCount: payload.Count,
				ArchiveURI: payload.ArchiveURI,
			}
			if prior, ok := eventCheckpoints[event.TenantID]; !ok ||
				checkpoint.BoundarySeq > prior.BoundarySeq {
				eventCheckpoints[event.TenantID] = checkpoint
			}
			return nil
		}); err != nil {
			return fmt.Errorf("projections: preflight replayable audit checkpoints: %w", err)
		}
		eventCheckpointTenants := make([]string, 0, len(eventCheckpoints))
		for tenantID := range eventCheckpoints {
			eventCheckpointTenants = append(eventCheckpointTenants, tenantID)
		}
		sort.Strings(eventCheckpointTenants)
		for _, tenantID := range eventCheckpointTenants {
			checkpoint := eventCheckpoints[tenantID]
			if err := audit.VerifyCheckpointSourceRetained(readCtx, log, checkpoint); err != nil {
				return fmt.Errorf("projections: refuse lossy rebuild from audit.archived event: %w", err)
			}
		}
		checkpointTenants, err := p.store.ListAuditCheckpointTenants(readCtx)
		if err != nil {
			return fmt.Errorf("projections: list audit checkpoints before rebuild: %w", err)
		}
		for _, tenantID := range checkpointTenants {
			checkpoint, ok, err := p.store.LatestAuditCheckpoint(readCtx, tenantID)
			if err != nil {
				return fmt.Errorf("projections: read audit checkpoint before rebuild: %w", err)
			}
			if !ok {
				return fmt.Errorf("projections: audit checkpoint inventory lost tenant %s", tenantID)
			}
			if err := audit.VerifyCheckpointSourceRetained(readCtx, log, checkpoint); err != nil {
				return fmt.Errorf("projections: refuse lossy rebuild: %w", err)
			}
			eventCheckpoint, replayable := eventCheckpoints[tenantID]
			if !replayable ||
				eventCheckpoint.BoundarySeq != checkpoint.BoundarySeq ||
				eventCheckpoint.RecordCount != checkpoint.RecordCount ||
				eventCheckpoint.BoundaryHash != checkpoint.BoundaryHash ||
				eventCheckpoint.ArchiveURI != checkpoint.ArchiveURI {
				return fmt.Errorf(
					"projections: audit checkpoint for tenant %s has no exact replayable audit.archived v%d event; refusing to erase its served-view boundary",
					tenantID, audit.ArchivedEventSchemaVersion,
				)
			}
		}
		recoveryOperationID := ""
		var verifier func(context.Context, string, ApplicationSecretMutation) error
		var pairVerifier func(context.Context, string, []byte, []byte, []byte) (bool, error)
		if p.applicationSecretRecoveryVerifierFactory != nil || p.rewrapRecoveryPairVerifierFactory != nil {
			recoveryOperationID = uuid.NewString()
			if err := stageTenantKeyRecoveryHistoryThrough(readCtx, p.store, log, recoveryOperationID, replayHead); err != nil {
				return fmt.Errorf("projections: stage tenant key recovery history: %w", err)
			}
			if p.applicationSecretRecoveryVerifierFactory != nil {
				verifier, err = p.applicationSecretRecoveryVerifierFactory(recoveryOperationID)
				if err != nil || verifier == nil {
					return fmt.Errorf("projections: configure recovery receipt verifier: %w", errors.Join(err, errors.New("missing verifier")))
				}
			}
			if p.rewrapRecoveryPairVerifierFactory != nil {
				pairVerifier, err = p.rewrapRecoveryPairVerifierFactory(recoveryOperationID)
				if err != nil || pairVerifier == nil {
					return fmt.Errorf("projections: configure recovery pair verifier: %w", errors.Join(err, errors.New("missing verifier")))
				}
				readCtx = context.WithValue(readCtx, rewrapRecoveryPairVerifierContextKey{}, pairVerifier)
			}
			if verifier == nil && pairVerifier != nil {
				verifier = receiptVerifierFromPair(pairVerifier)
			}
			readCtx, err = store.WithRecoveryPairProofOperation(readCtx, recoveryOperationID)
			if err != nil {
				return err
			}
		}
		applyRebuild := func(rebuildCtx context.Context, tx pgx.Tx) error {
			readCtx = rebuildCtx
			crlReplay, err := newCRLPublicationReplay(readCtx, tx)
			if err != nil {
				return err
			}
			if err := quarantine.startRejudging(readCtx, tx); err != nil {
				return err
			}
			if err := p.resetEventProjectionsTx(readCtx, tx); err != nil {
				return err
			}
			// A237L4-L1: every event at or below the watermark was projected
			// before this rebuild, and the external effects its projection
			// queues (a decoy's alert, a report's removal) were queued then.
			// Read the mark before the reset below clears it.
			effectsQueuedThrough, err := p.store.ProjectionCheckpointTx(readCtx, tx)
			if err != nil {
				return err
			}
			// A full rebuild re-derives from sequence 0, so the projection checkpoint
			// (SPINE-007) is reset in the SAME transaction as truncate+replay. The
			// exact pinned head, not merely the last live callback, becomes the new
			// watermark: restored history can end in deleted positions or be all gaps.
			if err := p.store.ResetProjectionCheckpointTx(readCtx, tx); err != nil {
				return err
			}
			if err := replayProjectionThrough(readCtx, log, 0, replayHead, func(e events.Event) error {
				applyCtx := readCtx
				if err := secretAuthority.quarantinePlan.recordForEvent(applyCtx, tx, e, quarantine); err != nil {
					return err
				}
				if err := dynamicSecretAuthority.quarantinePlan.recordForEvent(applyCtx, tx, e, quarantine); err != nil {
					return err
				}
				quarantined, err := quarantine.skipWithReplayTx(applyCtx, e, tx)
				if err != nil {
					return err
				}
				if quarantined {
					return nil
				}
				if e.Sequence <= effectsQueuedThrough {
					applyCtx = store.WithEffectsAlreadyQueued(readCtx)
				}
				// The preflight authority marks exactly the secret-bearing source and
				// terminal sequences erased by an offboarded lifecycle. A later
				// registration of the same tenant UUID is classified independently.
				_, skipOffboardedSecretTarget := secretAuthority.skipSequences[e.Sequence]
				_, skipOffboardedDynamicSecret := dynamicSecretAuthority.skipSequences[e.Sequence]
				if isKeyStateMutationEventType(e.Type) {
					// Key-state projection owns the rebuild transaction itself and
					// must never be skipped after a failed custody transition.
					if skipOffboardedSecretTarget || skipOffboardedDynamicSecret {
						if err := ValidateSchemaVersion(e); err != nil {
							return err
						}
					} else {
						if err := p.applyForRebuild(applyCtx, tx, e); err != nil {
							return fmt.Errorf("projections: rebuild apply %s event %s at sequence %d: %w",
								e.Type, e.ID, e.Sequence, err)
						}
						if err := crlReplay.observe(e); err != nil {
							return err
						}
					}
					return p.applyEventProjectionsTx(applyCtx, tx, e)
				}
				// Each event uses a savepoint so a rejected tenant row cannot
				// abort the rebuild transaction for unrelated tenants.
				eventTx, err := tx.Begin(applyCtx)
				if err != nil {
					return err
				}
				var applyErr error
				if skipOffboardedSecretTarget || skipOffboardedDynamicSecret {
					applyErr = ValidateSchemaVersion(e)
				} else {
					if err := p.applyForRebuild(applyCtx, eventTx, e); err != nil {
						applyErr = fmt.Errorf(
							"projections: rebuild apply %s event %s at sequence %d: %w",
							e.Type, e.ID, e.Sequence, err)
					}
				}
				if applyErr != nil {
					if err := eventTx.Rollback(applyCtx); err != nil {
						return errors.Join(applyErr, err)
					}
					confined, err := quarantine.confineApplyFailure(applyCtx, tx, e, applyErr)
					if err != nil {
						return errors.Join(applyErr, err)
					}
					if confined {
						return nil
					}
					return applyErr
				}
				if err := p.applyEventProjectionsTx(applyCtx, eventTx, e); err != nil {
					if rollbackErr := eventTx.Rollback(applyCtx); rollbackErr != nil {
						return errors.Join(err, rollbackErr)
					}
					// A transactional extension leaves no committed state for this
					// event. Confine its stable data rejection through the same
					// tenant marker used by core replay.
					transactional := true
					for _, extension := range p.eventProjections {
						if extension == nil {
							continue
						}
						if _, ok := extension.(TransactionalEventProjection); !ok {
							transactional = false
							break
						}
					}
					if transactional {
						confined, quarantineErr := quarantine.confineApplyFailure(applyCtx, tx, e, err)
						if quarantineErr != nil {
							return errors.Join(err, quarantineErr)
						}
						if confined {
							return nil
						}
					}
					return err
				}
				if err := eventTx.Commit(applyCtx); err != nil {
					return err
				}
				if !skipOffboardedSecretTarget && !skipOffboardedDynamicSecret {
					return crlReplay.observe(e)
				}
				return nil
			}); err != nil {
				return err
			}
			if err := crlReplay.discardProvenCompleted(readCtx, p.store, tx); err != nil {
				return err
			}
			if err := p.store.SetProjectionCheckpointTx(readCtx, tx, replayHead); err != nil {
				return err
			}
			if err := p.store.SetLegacyManagedCAInventoryCheckedThroughTx(readCtx, tx, replayHead); err != nil {
				return err
			}
			if err := p.store.SetKeyOriginDerivationCheckedThroughTx(readCtx, tx, replayHead); err != nil {
				return err
			}
			if err := p.store.SetExternalIssuerCheckedThroughTx(readCtx, tx, replayHead); err != nil {
				return err
			}
			if recoveryOperationID != "" {
				if err := p.store.AssertNoRecoveryPairProofsTx(readCtx, tx, recoveryOperationID); err != nil {
					return err
				}
				return p.store.ClearTenantKeyRecoverySnapshotsTx(readCtx, tx, recoveryOperationID)
			}
			return nil
		}
		if recoveryOperationID != "" {
			return p.store.RebuildReadModelWithKeyStateContextTx(readCtx,
				func(proofCtx context.Context, tx pgx.Tx) error {
					if err := p.preverifyRewrappedMutationReceipts(proofCtx, tx, log, recoveryOperationID, verifier); err != nil {
						return err
					}
					if err := p.preverifyRewrappedSyncOutbox(proofCtx, tx, log, replayHead, recoveryOperationID, pairVerifier); err != nil {
						return err
					}
					return p.preverifyRewrappedSourcePairs(proofCtx, tx, log, replayHead, recoveryOperationID, pairVerifier)
				}, applyRebuild)
		}
		return p.store.RebuildReadModelWithKeyStateContextTx(readCtx, nil, applyRebuild)
	})
}

// Snapshot persists a per-tenant read-model snapshot at the current projection
// checkpoint (SPINE-007 / EXC-SCALE-01), so a later cold boot or DR restore can
// rehydrate from it and replay only the tail. It captures each tenant's read-model
// rows and stamps them with the global offset the read model has applied
// (ProjectionCheckpoint), then bounds catch-up at boot to O(events-since-snapshot)
// instead of O(lifetime events).
//
// The snapshot is purely an optimization (AN-2): the log stays the source of truth,
// a snapshot is reproducible by Rebuild from sequence 0, and a corrupt/missing one is
// ignored on boot in favor of a full replay. Store.WriteReadModelSnapshots owns the
// complete cross-replica lock order: shared privacy history operation, durable
// unfinished-preparation check, projection lock, then PostgreSQL capture. That keeps
// a snapshot writer out of both the live SQL-prepared cutover window and a crashed
// marker's recovery window.
//
// Per-tenant capture is tenant-scoped under RLS (AN-1): WriteTenantSnapshot runs in
// the tenant's RLS context, so a tenant's snapshot can only ever hold that tenant's
// rows. It returns the number of tenants snapshotted.
func (p *Projector) Snapshot(ctx context.Context) (int, error) {
	protection, err := p.snapshotProtection(ctx)
	if err != nil {
		return 0, err
	}
	if protection != nil {
		// Inline effects can be newer than the global tail checkpoint. Capture
		// only after normal source catch-up establishes the key's recorded cut.
		if err := p.ProjectCatchUp(ctx, p.eventProtectionErasurePlanner.Policy.Log); err != nil {
			return 0, err
		}
	}
	return p.store.WriteReadModelSnapshots(ctx, protection)
}

// RestoreFromSnapshot rehydrates the read model from the latest snapshots and then
// replays ONLY the events after the offset the snapshots cover (SPINE-007 /
// EXC-SCALE-01), so boot/restore is O(events-since-snapshot) rather than a full-log
// replay. It reports whether it handled the boot (restored == true): when no
// known-format snapshot exists it returns (false, nil) so the caller falls through to
// the existing checkpoint catch-up.
//
// The log remains the source of truth (AN-2): the restore-then-tail-replay runs in
// ONE owner-role transaction (atomic, like Rebuild — a crash mid-restore rolls back
// to the prior read model), and the replayed tail is applied with the SAME projection
// logic a rebuild uses. If the snapshot is corrupt or the restore fails for any
// reason, it FALLS BACK to a full Rebuild from sequence 0 (the log is truth) and
// still returns restored == true, so a bad snapshot can never leave the read model
// wrong — at worst it costs a one-time full replay. It takes the projection advisory
// lock so concurrent replica boots serialize (RESIL-004).
func (p *Projector) RestoreFromSnapshot(ctx context.Context, log *events.Log) (restored bool, err error) {
	err = p.store.WithRestoreSnapshotAdmission(ctx, func(admitted context.Context) error {
		return p.store.WithGlobalKeyStateAdmission(admitted, store.KeyStateShared,
			func(keyAdmitted context.Context) error {
				var restoreErr error
				restored, restoreErr = p.restoreFromSnapshotAdmitted(keyAdmitted, log)
				return restoreErr
			})
	})
	return restored, err
}

func (p *Projector) restoreFromSnapshotAdmitted(ctx context.Context, log *events.Log) (restored bool, err error) {
	if err := p.validateSecretSyncRetainedHistory(ctx, log, false, false); err != nil {
		return false, err
	}
	err = p.store.WithPrivacyReadModelReplacementBarrier(ctx, func(barrierCtx context.Context) error {
		var restoreErr error
		restored, restoreErr = p.restoreFromSnapshotWithPrivacyBarrier(barrierCtx, log)
		return restoreErr
	})
	if err != nil || !restored {
		return restored, err
	}
	return true, p.validateSecretSyncRetainedHistory(ctx, log, true, false)
}

func (p *Projector) restoreFromSnapshotWithPrivacyBarrier(
	ctx context.Context,
	log *events.Log,
) (restored bool, err error) {
	var handled bool
	lockErr := p.store.WithProjectionLock(ctx, func(ctx context.Context) error {
		from, err := p.store.LatestSnapshotOffset(ctx)
		if errors.Is(err, store.ErrNoSnapshot) {
			return nil // no snapshot — caller does the normal checkpoint catch-up
		}
		if err != nil {
			return err
		}
		// Only restore when the snapshot knows MORE than the current projection
		// checkpoint — i.e. the snapshot's covered offset is ahead of the watermark. That
		// is the DR/cold-start case: the read model and its checkpoint were lost (a fresh
		// PostgreSQL) but the snapshot survived, so the checkpoint reads 0 (or behind) and
		// the snapshot is the fast way back. On a WARM boot the checkpoint is at or ahead
		// of the snapshot, so we skip the (wasteful) truncate+reload and let the caller's
		// checkpoint catch-up replay just the short tail. This keeps the snapshot a pure
		// accelerator: it never penalizes a healthy restart, and the log stays truth.
		checkpoint, err := p.store.ProjectionCheckpoint(ctx)
		if err != nil {
			return fmt.Errorf("projections: read checkpoint for snapshot restore: %w", err)
		}
		if from <= checkpoint {
			return nil // checkpoint already covers the snapshot — normal catch-up suffices
		}
		handled = true
		// Atomic restore + tail replay in one transaction. RestoreSnapshotsTx truncates
		// the read model and reloads every tenant's snapshot rows; we then set the
		// checkpoint to the snapshot offset and replay the tail after it, advancing the
		// checkpoint to the new head — all committing or rolling back together.
		txErr := log.WithHistoryRead(ctx, func(readCtx context.Context) error {
			replayHead, herr := projectionHistoryHead(readCtx, log)
			if herr != nil {
				return fmt.Errorf("projections: capture snapshot-tail history head: %w", herr)
			}
			quarantine := newTenantPoisonQuarantine(p.store)
			secretAuthority, herr := classifySecretSyncLifecycleThrough(readCtx, log, replayHead, quarantine)
			if herr != nil {
				return fmt.Errorf("projections: classify snapshot-tail secret-sync lifecycle: %w", herr)
			}
			dynamicSecretAuthority, herr := classifyDynamicSecretLifecycleThrough(readCtx, log, replayHead, quarantine)
			if herr != nil {
				return fmt.Errorf("projections: classify snapshot-tail dynamic-secret lifecycle: %w", herr)
			}
			if replayHead < from {
				return fmt.Errorf(
					"projections: snapshot offset %d is beyond event history head %d",
					from, replayHead,
				)
			}
			protection, err := p.snapshotProtection(readCtx)
			if err != nil {
				return err
			}
			if err := p.store.RestoreReadModelWithKeyStateContextTx(readCtx, func(replayCtx context.Context, tx pgx.Tx) error {
				crlReplay, err := newCRLPublicationReplay(replayCtx, tx)
				if err != nil {
					return err
				}
				if _, rerr := p.store.RestoreSnapshotsTx(replayCtx, tx, protection); rerr != nil {
					return rerr
				}
				if serr := p.store.SetProjectionCheckpointTx(replayCtx, tx, from); serr != nil {
					return serr
				}
				if rerr := replayProjectionThrough(replayCtx, log, from+1, replayHead, func(e events.Event) error {
					if err := secretAuthority.quarantinePlan.recordForEvent(replayCtx, tx, e, quarantine); err != nil {
						return err
					}
					if err := dynamicSecretAuthority.quarantinePlan.recordForEvent(replayCtx, tx, e, quarantine); err != nil {
						return err
					}
					quarantined, err := quarantine.skipWithReplayTx(replayCtx, e, tx)
					if err != nil {
						return err
					}
					if quarantined {
						return nil
					}
					_, skipSecretSync := secretAuthority.skipSequences[e.Sequence]
					_, skipDynamicSecret := dynamicSecretAuthority.skipSequences[e.Sequence]
					if skipSecretSync || skipDynamicSecret {
						return ValidateSchemaVersion(e)
					}
					if err := p.applyForRebuild(replayCtx, tx, e); err != nil {
						return err
					}
					return crlReplay.observe(e)
				}); rerr != nil {
					return rerr
				}
				if err := crlReplay.discardProvenCompleted(replayCtx, p.store, tx); err != nil {
					return err
				}
				// Advance across every position in the pinned tail, including a
				// trailing or all-gap range that produced no live callbacks.
				return p.store.SetProjectionCheckpointTx(replayCtx, tx, replayHead)
			}); err != nil {
				return err
			}
			// Older snapshots can contain a correct successor ID and a stale CA
			// display name. The restored checkpoint cannot attest this newer
			// derived field; repair it from the retained type-indexed cutovers
			// before declaring the restored read model ready.
			return p.backfillCertificateReprotectionIssuerNames(readCtx, log, replayHead)
		})
		if txErr != nil {
			// The snapshot path failed (e.g. a corrupt payload). The log is the source of
			// truth, so fall back to a full rebuild from sequence 0 rather than serving a
			// partially-restored read model. Rebuild is itself atomic and resets the
			// checkpoint; we keep handled == true so the caller does not double-catch-up.
			if !errors.Is(txErr, store.ErrSnapshotErased) {
				return p.rebuildWithPrivacyBarrier(ctx, log)
			}
			if err := p.rebuildWithPrivacyBarrier(ctx, log); err != nil {
				return err
			}
			return p.store.DiscardErasedSnapshotGeneration(ctx, txErr)
		}
		return nil
	})
	if lockErr != nil {
		return handled, lockErr
	}
	return handled, nil
}

// applyForRebuild applies one event to the read model on the rebuild's single
// transaction (RESIL-003). It mirrors Apply's dispatch but shares one tx instead of
// opening a per-event transaction, so the whole rebuild commits or rolls back as a
// unit:
//   - tenant.registered  -> UpsertTenantTx (the tenant projection joins the rebuild tx)
//   - tenant.offboarded  -> delete this tenant's rows from the read-model tables on
//     the tx, so a rebuilt read model does not resurrect a deleted tenant. Only the
//     event-sourced read model (ReadModelTables) is in the rebuild's scope, so it does
//     not touch independent tenant tables (api_tokens, CT config), which are not
//     rebuilt from the log.
//   - everything else    -> set the tenant GUC on the tx, then ApplyTx.
func (p *Projector) applyForRebuild(ctx context.Context, tx pgx.Tx, e events.Event) error {
	return p.applyOnTx(store.WithRebuild(ctx), tx, e)
}

// applyOnTx applies one record of the pinned history on the caller's transaction.
func (p *Projector) applyOnTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	ctx = context.WithValue(ctx, canonicalReplayContextKey{}, true)
	if events.IsLegacyProviderCoreProjectionNoop(e) {
		return ValidateSchemaVersion(e)
	}
	switch e.Type {
	case EventTenantRegistered:
		if err := ValidateSchemaVersion(e); err != nil {
			return err
		}
		var payload tenantRegistered
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		managed, providerTenantID := managedTenantMetadata(e.Data)
		if err := p.store.UpsertTenantTx(ctx, tx, store.Tenant{
			TenantID: e.TenantID, Name: payload.Name, EventSeq: e.Sequence, CreatedAt: e.Time,
			Managed: managed, ProviderTenantID: providerTenantID,
		}); err != nil || !managed {
			return err
		}
		if err := p.store.SetTenantGUCTx(ctx, tx, e.TenantID); err != nil {
			return err
		}
		return p.applyRegisteredControlPlaneKeygenTx(ctx, tx, e)
	case EventTenantOffboarded:
		if err := ValidateSchemaVersion(e); err != nil {
			return err
		}
		var payload tenantOffboarded
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if err := p.store.SetTenantGUCTx(ctx, tx, e.TenantID); err != nil {
			return err
		}
		// The rebuild owns exactly the event-sourced read model, so it erases this
		// tenant's read-model rows here (the equivalent, within the rebuild's scope, of
		// the live OffboardTenant) rather than re-running the full cross-table erase.
		if err := p.store.DeleteProjectionTenantQuarantineTx(ctx, tx, e.TenantID); err != nil {
			return err
		}
		return p.store.DeleteTenantReadModelTx(ctx, tx, e.TenantID)
	default:
		storageTenant := e.TenantID
		if e.Type == audit.EventTypeArchived {
			var err error
			storageTenant, err = store.AuditCheckpointRLSID(e.TenantID)
			if err != nil {
				return err
			}
		}
		if err := p.store.SetTenantGUCTx(ctx, tx, storageTenant); err != nil {
			return err
		}
		return p.ApplyTx(governanceDecisionHistoryReplay(ctx), tx, e)
	}
}

func projectionADCSWorstSeverity(findings []adcsdiscovery.Finding) string {
	worst := ""
	best := 0
	for _, finding := range findings {
		rank := 0
		switch finding.Severity {
		case adcsdiscovery.SeverityMedium:
			rank = 1
		case adcsdiscovery.SeverityHigh:
			rank = 2
		case adcsdiscovery.SeverityCritical:
			rank = 3
		}
		if rank > best {
			best, worst = rank, string(finding.Severity)
		}
	}
	return worst
}

// TicketIntakeDeleted names one tenant-local schedule; it never drops its audit history.
type TicketIntakeDeleted struct {
	System string `json:"system"`
	Name   string `json:"name"`
}

func tokenAttestationField(t *EdgeTokenAttestation, field func(*EdgeTokenAttestation) string) string {
	if t == nil {
		return ""
	}
	return field(t)
}

// validAuditFeedAuthScheme is the closed set of credential schemes (P5-L4):
// an Elasticsearch feed may present its credential as an API key (empty),
// with basic auth or as a bearer token; every other provider has one scheme.
func validAuditFeedAuthScheme(provider, scheme string) bool {
	switch scheme {
	case "":
		return true
	case "basic", "bearer":
		return provider == "elastic"
	default:
		return false
	}
}

// applyCBOMAssetObserved projects one CBOM observation, alone
// (cbom.asset.observed) or in a batch (cbom.assets.observed, X6-O1).
func (p *Projector) applyCBOMAssetObserved(ctx context.Context, tx pgx.Tx, e events.Event, pl CBOMAssetObserved) error {
	if pl.ID == "" || pl.Kind == "" || pl.Location == "" || pl.Strength == "" {
		return fmt.Errorf("projections: %s requires id, kind, location, and strength", e.Type)
	}
	return p.store.ApplyCryptoAssetObservedTx(ctx, tx, store.CryptoAsset{
		ID: pl.ID, TenantID: e.TenantID, Kind: pl.Kind, Location: pl.Location, CertificateFingerprint: pl.CertificateFingerprint,
		Algorithm: pl.Algorithm, KeyBits: pl.KeyBits, Protocol: pl.Protocol,
		Cipher: pl.Cipher, Library: pl.Library, Strength: pl.Strength,
		QuantumVulnerable: pl.QuantumVulnerable, OutOfPolicy: pl.OutOfPolicy,
		Reasons: pl.Reasons, ImportSource: pl.ImportSource,
		ConfigSource: pl.ConfigSource, ProductVersion: pl.ProductVersion, Supplier: pl.Supplier, ObservedBy: pl.ObservedBy,
	}, e.Sequence, e.Time)
}

func validOwnerRole(role string) bool { return role == OwnerRoleOwner || role == OwnerRoleBackup }
