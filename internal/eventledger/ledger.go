// SPDX-License-Identifier: BUSL-1.1

// Package eventledger is the single source of truth that binds every mutating
// served GA capability to the immutable AN-2 event it emits (COVER-008). The audit
// finding was that some mutating GA paths had no defined event, so an auditor could
// not filter the who-did-what-when trail by the feature or action that produced it.
//
// It is a leaf package with no trstctl-internal imports on purpose: the audit query
// layer (internal/audit) is downstream of internal/store, which imports internal/audit
// for its checkpoint types, so internal/audit cannot import internal/projections
// (that would be an import cycle). A standalone ledger that both internal/audit and
// internal/projections can read keeps the catalog in one place. internal/projections
// re-exports it and a projections test cross-checks every event string here against
// the projector's event-type constants, so the two can never drift.
//
// The ledger closes the gap two ways, both enforced by tests:
//
//   - completeness: every entry names a non-empty event type, and every event the
//     orchestrator/lifecycle actually emits maps back to a ledger entry (no served
//     mutation can quietly emit an event that is not cataloged, and no cataloged
//     action can point at an empty event);
//   - filterability: the audit query layer resolves a feature_id/action filter to
//     the event types in this ledger, so an operator can ask "show me every
//     revocation" without memorizing raw event-type strings.
//
// Feature ids match the catalog in docs/features.tsv; actions are the stable verb an
// operator reasons about. The ledger is keyed by (feature_id, action) so the same
// action under different features stays distinct, and one logical action can emit
// several event types (e.g. a profile version emits profile.created or
// profile.updated; a renewal emits identity.renewing then identity.renewed).
package eventledger

import "sort"

// Event type names. These mirror internal/projections' Event* constants; a
// projections test asserts they stay equal so the catalog cannot drift from the
// shapes the projector actually decodes.
const (
	EventCertificateRecorded                      = "certificate.recorded"
	EventCertificateCustodyAttested               = "certificate.custody.attested"
	EventCertificateCustodyDeviceAttested         = "certificate.custody.device_attested"
	EventCertificateRevoked                       = "certificate.revoked"
	EventCertificateRevocationBatchApplied        = "certificate.revocation.batch.applied"
	EventCertificateSubjectKeyCompromised         = "certificate.subject_key.compromised"
	EventCertificateSuperseded                    = "certificate.superseded"
	EventCACeremonyStarted                        = "ca.ceremony.started"
	EventCACeremonyApproved                       = "ca.ceremony.approved"
	EventCACeremonyCancelled                      = "ca.ceremony.cancelled"
	EventCARootCreated                            = "ca.root.created"
	EventCAAuthorityImported                      = "ca.authority.imported"
	EventCAAuthorityRotated                       = "ca.authority.rotated"
	EventCAAuthorityRekeyed                       = "ca.authority.rekeyed"
	EventCAAuthorityRevoked                       = "ca.authority.revoked"
	EventCAAuthorityLastCRLPublished              = "ca.authority.last_crl_published"
	EventCACrossSigned                            = "ca.cross_signed"
	EventCAIntermediateCreated                    = "ca.intermediate.created"
	EventCAIntermediateCSRIssued                  = "ca.intermediate_csr.issued"
	EventCAEndEntityIssued                        = "ca.endentity.issued"
	EventCAUpstreamStandingApprovalGranted        = "ca.upstream_standing_approval.granted"
	EventCAUpstreamStandingApprovalRevoked        = "ca.upstream_standing_approval.revoked"
	EventAccessBundleStandingApprovalGranted      = "access.bundle_standing_approval.granted"
	EventAccessBundleStandingApprovalRevoked      = "access.bundle_standing_approval.revoked"
	EventAccessBundleStandingApprovalUsed         = "access.bundle_standing_approval.used"
	EventBillingSyncQueued                        = "provider.billing_sync.queued"
	EventBillingSyncHeld                          = "provider.billing_sync.held"
	EventBillingSyncDelivered                     = "provider.billing_sync.delivered"
	EventBillingSyncFailed                        = "provider.billing_sync.failed"
	EventPSATicketRequested                       = "provider.psa_ticket.requested"
	EventPSATicketRecorded                        = "provider.psa_ticket.recorded"
	EventRMMDeviceObserved                        = "provider.rmm_device.observed"
	EventRMMDeviceActionRequested                 = "provider.rmm_device.action_requested"
	EventRMMDeviceActionRecorded                  = "provider.rmm_device.action_recorded"
	EventDocRecordRecorded                        = "provider.doc_record.recorded"
	EventBreakglassIssued                         = "breakglass.issued"
	EventBreakglassCARotated                      = "breakglass.ca.rotated"
	EventBreakglassCACrossSigned                  = "breakglass.ca.cross_signed"
	EventOCSPResponderRotated                     = "ca.ocsp_responder.rotated"
	EventDiscoverySegmentUpserted                 = "discovery.segment.upserted"
	EventDiscoverySourceUpserted                  = "discovery.source.upserted"
	EventDiscoveryScheduleUpserted                = "discovery.schedule.upserted"
	EventDiscoverySchedulePaused                  = "discovery.schedule.paused"
	EventDiscoveryScheduleResumed                 = "discovery.schedule.resumed"
	EventDiscoveryScheduleRetired                 = "discovery.schedule.retired"
	EventSSHTrustCollectionQueued                 = "ssh.trust_collection.queued"
	EventInspectionDiscoveryQueued                = "discovery.inspection.queued"
	EventDiscoveryRunQueued                       = "discovery.run.queued"
	EventRevocationProbeQueued                    = "revocation.probe.queued"
	EventRevocationProbeRequested                 = "revocation.probe.requested"
	EventRevocationHealthObserved                 = "revocation.health.observed"
	EventMigrationRunRecorded                     = "migration.run.recorded"
	EventMigrationLedRunStarted                   = "migration.led_run.started"
	EventMigrationLedRunAdvanced                  = "migration.led_run.advanced"
	EventDiscoveryFindingTriageChanged            = "discovery.finding.triage_changed"
	EventACMEDNS01ProviderConfigUpserted          = "acme.dns01.provider_config.upserted"
	EventACMEDNS01ProviderConfigDeleted           = "acme.dns01.provider_config.deleted"
	EventACMEDNS01Preflighted                     = "acme.dns01.preflighted"
	EventACMEDNS01RecordPresented                 = "acme.dns01.record.presented"
	EventACMEDNS01RecordCleaned                   = "acme.dns01.record.cleaned"
	EventMDMSCEPPolicyUpserted                    = "mdm.scep_policy.upserted"
	EventMDMSCEPPolicyDeleted                     = "mdm.scep_policy.deleted"
	EventMDMSCEPChallengeRotated                  = "mdm.scep_challenge.rotated"
	EventWorkloadAttesterTrustSourceUpserted      = "workload.attester_trust_source.upserted"
	EventWorkloadAttesterTrustSourceRotated       = "workload.attester_trust_source.rotated"
	EventWorkloadAttesterTrustSourceRevoked       = "workload.attester_trust_source.revoked"
	EventWorkloadAttesterTrustSourceDeleted       = "workload.attester_trust_source.deleted"
	EventSecretSyncWorkloadIdentityUpserted       = "secret.sync.workload_identity_source.upserted"
	EventSecretSyncWorkloadIdentityDeleted        = "secret.sync.workload_identity_source.deleted"
	EventComplianceReportScheduleUpserted         = "compliance.report_schedule.upserted"
	EventComplianceReportRunRecorded              = "compliance.report_run.recorded"
	EventSecretRotationScheduleUpserted           = "secret.rotation_schedule.upserted"
	EventSecretRotationSchedulePaused             = "secret.rotation_schedule.paused"
	EventSecretRotationScheduleResumed            = "secret.rotation_schedule.resumed"
	EventSecretRotationScheduleRetired            = "secret.rotation_schedule.retired"
	EventSecretRotationScheduleRan                = "secret.rotation_schedule.ran"
	EventSecretStaticRotationQueued               = "secret.static_rotation.queued"
	EventSecretStaticRotationAdvanced             = "secret.static_rotation.advanced"
	EventCBOMAssetObserved                        = "cbom.asset.observed"
	EventCBOMAssetsObserved                       = "cbom.assets.observed"
	EventCBOMTLSAssessed                          = "cbom.tls.assessed"
	EventCBOMSourceReconciled                     = "cbom.source.reconciled"
	EventCBOMImportReconciled                     = "cbom.import.reconciled"
	EventPQCMigrationCampaignStarted              = "pqc.migration_campaign.started"
	EventPQCMigrationCampaignUpdated              = "pqc.migration_campaign.updated"
	EventPQCMigrationCampaignFindingDispositioned = "pqc.migration_campaign.finding_dispositioned"
	EventPQCMigrationCampaignClosed               = "pqc.migration_campaign.closed"
	EventPQCPilotStarted                          = "pqc.pilot.started"
	EventPQCPilotWaveDispatched                   = "pqc.pilot.wave_dispatched"
	EventPQCPilotWaveAssessed                     = "pqc.pilot.wave_assessed"
	EventPQCPilotReportSigned                     = "pqc.pilot.report_signed"
	EventPQCPilotWaveTrafficChecked               = "pqc.pilot.wave_traffic_checked"
	EventLicensedCryptoMigrationStarted           = "licensed_crypto.migration.started"
	EventLicensedCryptoMigrationAssetCompleted    = "licensed_crypto.migration.asset_completed"
	EventLicensedCryptoMigrationRollbackCompleted = "licensed_crypto.migration.rollback_completed"
	EventIdentityCreated                          = "identity.created"
	EventIdentityIssued                           = "identity.issued"
	EventFirstIssuanceRetryRequested              = "issuance.retry_requested"
	EventKubernetesTrustRolloutStarted            = "kubernetes.trust_rollout.started"
	EventKubernetesTrustRolloutPaused             = "kubernetes.trust_rollout.paused"
	EventKubernetesTrustRolloutResumed            = "kubernetes.trust_rollout.resumed"
	EventIdentityDeployed                         = "identity.deployed"
	EventIdentityUndeployed                       = "identity.undeployed"
	EventIdentityRenewing                         = "identity.renewing"
	EventIdentityRenewed                          = "identity.renewed"
	// A renewal that produced no new certificate, and the operator's later
	// acceptance that the existing one stands. Both are recorded rather than
	// papered over: every other exit from renewing fires an external side effect,
	// so without these a failed renewal had to re-deploy, be revoked, or wedge.
	EventIdentityRenewalFailed           = "identity.renewal_failed"
	EventIdentityRenewalRecovered        = "identity.renewal_recovered"
	EventIdentityRevoked                 = "identity.revoked"
	EventIdentityRetired                 = "identity.retired"
	EventIdentityHandedOver              = "identity.handed_over"
	EventIdentityTakenBack               = "identity.taken_back"
	EventIdentityHandOverBatchAuthorized = "identity.hand_over.batch.authorized"
	EventIssuerCreated                   = "issuer.created"
	EventDeploymentTargetUpserted        = "deployment_target.upserted"
	EventDeploymentTargetDeleted         = "deployment_target.deleted"
	EventIdentityConnectorTargetBound    = "identity.connector_target_bound"
	EventConnectorDeliveryRecorded       = "connector.delivery.recorded"
	EventLifecycleRotationRecorded       = "lifecycle.rotation.recorded"
	EventIncidentExecutionRecorded       = "incident.execution.recorded"
	EventIncidentFleetReissuanceRecorded = "incident.fleet_reissuance.recorded"
	EventRemediationPlaybookRunRecorded  = "remediation.playbook_run.recorded"
	EventResponseIntegrationDispatched   = "response.integration.dispatched"
	EventAuditFeedDestinationConfigured  = "audit.feed.destination.configured"
	EventAuditFeedScheduleChecked        = "audit.feed.schedule.checked"
	EventAuditFeedBatchQueued            = "audit.feed.batch.queued"
	EventAuditFeedBatchDelivered         = "audit.feed.batch.delivered"
	EventAuditFeedBatchFailed            = "audit.feed.batch.failed"
	EventOwnerCreated                    = "owner.created"
	EventOwnerUpdated                    = "owner.updated"
	EventOwnerDeleted                    = "owner.deleted"
	EventOwnershipAttested               = "owner.ownership_attested"
	EventOwnerReattestationRequested     = "owner.reattestation.requested"
	EventOwnershipExceptionGranted       = "ownership.exception.granted"
	EventOwnershipExceptionRevoked       = "ownership.exception.revoked"
	EventOwnershipRoleAsked              = "ownership.role_asked"
	EventOwnershipRoleAnswered           = "ownership.role_answered"
	EventTenantMemberUpserted            = "tenant.member.upserted"
	EventTenantMemberOffboarded          = "tenant.member.offboarded"
	EventAPITokenCreated                 = "api_token.created"
	EventAPITokenRevoked                 = "api_token.revoked"
	EventHoneyTokenCreated               = "honeytoken.created"
	EventHoneyTokenTriggered             = "honeytoken.triggered"
	EventHoneyTokenRevoked               = "honeytoken.revoked"
	EventAWSHoneyTokenCreated            = "honeytoken.aws.created"
	EventAWSHoneyScanPage                = "honeytoken.aws.scan_page"
	EventAWSHoneyTokenRearmed            = "honeytoken.aws.rearmed"
	EventPAMSessionStarted               = "pam.session.started"
	EventPAMCommandBlocked               = "pam.command.blocked"
	EventPAMCommandApprovalRequested     = "pam.command.approval_requested"
	EventPAMCommandReviewRequested       = "pam.command.review_requested"
	EventPAMCommandReviewDecided         = "pam.command.review_decided"
	EventPAMSessionActivationRequested   = "pam.session.activation_requested"
	EventPAMSessionActivationRepeated    = "pam.session.activation_repeated"
	EventPAMSSHSigningRecoveryRequested  = "pam.session.ssh_signing_recovery_requested"
	EventPAMSSHSigningRecovered          = "pam.session.ssh_signing_recovered"
	EventPAMSessionActivationReleased    = "pam.session.activation_released"
	EventPAMSessionTargetCleanup         = "pam.session.target_cleanup"
	EventPAMSessionExpired               = "pam.session.expired"
	EventPAMSessionRevocationRequested   = "pam.session.revocation_requested"
	EventPAMSessionRevocationFailed      = "pam.session.revocation_failed"
	EventPAMSessionRevoked               = "pam.session.revoked"
	EventPAMDiscoveryScanQueued          = "pam.discovery.scan_queued"
	EventPAMDiscoveryRunCompleted        = "pam.discovery.run_completed"

	EventServiceReconciliationReviewProposed   = "pam.service_dependents.reconcile_review_proposed"
	EventServiceDependentRotationQueued        = "pam.service_dependents.rotation_queued"
	EventServiceDependentRotationInverse       = "pam.service_dependents.rotation_inverse"
	EventServiceDependentDirectoryApplyStarted = "pam.service_dependents.directory_apply_started"
	EventServiceDependentDirectoryRestored     = "pam.service_dependents.directory_restored"
	EventServiceDependentManifestOpened        = "pam.service_dependents.manifest_opened"
	EventServiceDependentManifestPageRecorded  = "pam.service_dependents.manifest_page_recorded"
	EventServiceDependentManifestSealed        = "pam.service_dependents.manifest_sealed"
	EventServiceDependentStepRecoveryQueued    = "pam.service_dependents.step_recovery_queued"
	EventServiceDependentStepQueued            = "pam.service_dependents.step_queued"
	EventServiceDependentCursorAdvanced        = "pam.service_dependents.cursor_advanced"
	EventServiceDependentStepObserved          = "pam.service_dependents.step_observed"

	EventServiceDependentHostSaved       = "pam.service_dependents.host_saved"
	EventServiceDependentScanQueued      = "pam.service_dependents.scan_queued"
	EventWindowsLocalAccountScanQueued   = "pam.windows_local_accounts.scan_queued"
	EventWindowsLocalAccountScanObserved = "pam.windows_local_accounts.scan_observed"
	EventWindowsLocalAccountScanFailed   = "pam.windows_local_accounts.scan_failed"
	EventWindowsLocalRestoreQueued       = "pam.windows_local_accounts.restore_queued"
	EventWindowsLocalRotationObserved    = "pam.windows_local_accounts.rotation_observed"
	EventServiceDependentScanObserved    = "pam.service_dependents.scan_observed"
	EventServiceDependentScanFailed      = "pam.service_dependents.scan_failed"

	EventProfileCreated                     = "profile.created"
	EventProfileUpdated                     = "profile.updated"
	EventPrivacySubjectErased               = "privacy.subject.erased"
	EventHistoryTenantDataRewriteContinuity = "history.tenant_data_rewrite.continuity"
	EventPrivacyRetentionEnforced           = "privacy.retention.enforced"
	EventPrivacyArchiveErasureAttested      = "privacy.archive_erasure.attested"
	EventNHIAccessReviewCampaignStarted     = "nhi.access_review.campaign.started"
	EventNHIAccessReviewItemDecided         = "nhi.access_review.item.decided"
	EventNHIAccessReviewItemRevoked         = "nhi.access_review.item.revocation_recorded"
	EventNHIAccessReviewItemClosed          = "nhi.access_review.item.closed"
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
	EventMCPToolAuthorized                  = "mcp.tool.authorized"
	EventPKIEngineRequestAuthorized         = "pki.engine.request_authorized"
	EventPersonalKeysSet                    = "tenant.personal_keys.set"
	EventSignInChecksSet                    = "tenant.sign_in_checks.set"
	EventGovernanceChangeAuthorized         = "governance.change.authorized"
	EventApprovalRequested                  = "approval.requested"
	EventApprovalDecisionRecorded           = "approval.decision.recorded"
	EventApprovalStatusChanged              = "approval.request.status_changed"
	EventApprovalCSRAttached                = "approval.csr.attached"
	EventApprovalSelfRefused                = "approval.self_approval.refused"
)

// FeatureEvent is one row of the event-name ledger: the immutable AN-2 event types
// a single served mutating action emits. EventTypes holds one or more types when an
// action's event name depends on state (first-vs-later version, create-vs-update,
// the two phases of a renewal).
type FeatureEvent struct {
	FeatureID  string   // catalog feature id, e.g. "F9"
	Feature    string   // human title, for audit UI labels
	Action     string   // stable operator verb, e.g. "revoke"
	OpID       string   // the served OpenAPI operationId that drives this action
	EventTypes []string // the immutable event type(s) the action emits (AN-2)
}

// ledger is the authoritative feature/action -> event-name mapping for every
// mutating served GA path. Adding a served mutation without adding its row here
// (or the orchestrator emitting an event type absent from here) fails the
// projections completeness test.
var ledger = []FeatureEvent{
	// F1 — Certificate inventory.
	{"F1", "Certificate inventory", "ingest", "ingestCertificate", []string{EventCertificateRecorded}},
	{"B5", "Certificate key custody", "attest", "agent job receipt", []string{EventCertificateCustodyAttested}},
	{"B5", "Certificate key custody", "device_attest", "ACME device-attest-01 finalize", []string{EventCertificateCustodyDeviceAttested}},
	// F47 — X.509 revocation infrastructure (served revocation of an inventoried cert).
	{"F47", "X.509 revocation infrastructure", "revoke", "transitionIdentity", []string{EventCertificateRevoked}},
	{"F47", "X.509 revocation infrastructure", "record_compromised_key", "transitionIdentity", []string{EventCertificateSubjectKeyCompromised}},
	{"F47", "X.509 revocation infrastructure", "supersede", "transitionIdentity", []string{EventCertificateSuperseded}},
	{"F47", "X.509 revocation infrastructure", "rotate_ocsp_responder", "respondOCSP", []string{EventOCSPResponderRotated}},

	// F2 — Discovery (sources, schedules, runs).
	{"F2", "Network discovery", "declare_segment", "createDiscoverySegment", []string{EventDiscoverySegmentUpserted}},
	{"F2", "Network discovery", "create_source", "createDiscoverySource", []string{EventDiscoverySourceUpserted}},
	{"F2", "Network discovery", "create_schedule", "createDiscoverySchedule", []string{EventDiscoveryScheduleUpserted}},
	{"F2", "Network discovery", "pause_schedule", "pauseDiscoverySchedule", []string{EventDiscoverySchedulePaused}},
	{"F2", "Network discovery", "resume_schedule", "resumeDiscoverySchedule", []string{EventDiscoveryScheduleResumed}},
	{"F2", "Network discovery", "retire_schedule", "retireDiscoverySchedule", []string{EventDiscoveryScheduleRetired}},
	{"F2", "Network discovery", "start_run", "startDiscoveryRun", []string{EventDiscoveryRunQueued, EventSSHTrustCollectionQueued, EventInspectionDiscoveryQueued}},
	{"R1", "Revocation monitoring", "queue_probe", "listRevocationHealth", []string{EventRevocationProbeQueued}},
	{"R1", "Revocation monitoring", "observe_health", "listRevocationHealth", []string{EventRevocationHealthObserved}},
	{"R1", "Revocation monitoring", "request_probe", "probeRevocationHealth", []string{EventRevocationProbeRequested, EventRevocationProbeQueued}},
	{"H2", "CA migration waves", "record_run", "startMigrationRun", []string{EventMigrationRunRecorded}},
	{"F2", "Network discovery", "triage_finding", "claimDiscoveryFinding", []string{EventDiscoveryFindingTriageChanged}},
	{"F2", "Network discovery", "dismiss_finding", "dismissDiscoveryFinding", []string{EventDiscoveryFindingTriageChanged}},
	{"F52", "Cryptographic Bill of Materials", "scan", "startCBOMScan", []string{EventCBOMAssetObserved, EventCBOMSourceReconciled, EventCBOMTLSAssessed}},
	{"F52", "Cryptographic Bill of Materials", "import", "importCBOM", []string{EventDiscoverySourceUpserted, EventDiscoveryRunQueued, EventCBOMAssetObserved, EventCBOMAssetsObserved, EventCBOMImportReconciled}},
	{"F52", "Cryptographic Bill of Materials", "start_campaign", "startPQCMigrationCampaign", []string{EventPQCMigrationCampaignStarted}},
	{"F52", "Cryptographic Bill of Materials", "update_campaign", "updatePQCMigrationCampaign", []string{EventPQCMigrationCampaignUpdated}},
	{"F52", "Cryptographic Bill of Materials", "record_readiness", "setPQCMigrationCampaignReadiness", []string{EventPQCMigrationCampaignUpdated}},
	{"F52", "Cryptographic Bill of Materials", "record_finding_disposition", "dispositionPQCMigrationFinding", []string{EventPQCMigrationCampaignFindingDispositioned}},
	{"F52", "Cryptographic Bill of Materials", "close_campaign", "closePQCMigrationCampaign", []string{EventPQCMigrationCampaignClosed}},
	{"F52", "Cryptographic Bill of Materials", "start_pilot", "startPQCPilot", []string{EventPQCPilotStarted, EventPQCPilotWaveDispatched}},
	{"F52", "Cryptographic Bill of Materials", "assess_pilot_wave", "reportPQCPilotWave", []string{EventPQCPilotWaveAssessed, EventPQCPilotWaveDispatched, EventPQCPilotReportSigned, EventPQCPilotWaveTrafficChecked}},

	// F69-F74 — served ACME DNS-01 provider configuration and validation policy.
	{"F69", "DNS-01 challenge automation", "configure_provider", "createACMEDNS01ProviderConfig", []string{EventACMEDNS01ProviderConfigUpserted}},
	{"F69", "DNS-01 challenge automation", "delete_provider", "deleteACMEDNS01ProviderConfig", []string{EventACMEDNS01ProviderConfigDeleted}},
	{"F69", "DNS-01 challenge automation", "preflight", "preflightACMEDNS01", []string{EventACMEDNS01Preflighted}},
	{"F69", "DNS-01 challenge automation", "publish_challenge", "acceptACMEDNS01Challenge", []string{EventACMEDNS01RecordPresented}},
	{"F69", "DNS-01 challenge automation", "cleanup_challenge", "acceptACMEDNS01Challenge", []string{EventACMEDNS01RecordCleaned}},
	{"F70", "DNS-provider plugin framework", "configure_provider", "createACMEDNS01ProviderConfig", []string{EventACMEDNS01ProviderConfigUpserted}},
	{"F70", "DNS-provider plugin framework", "delete_provider", "deleteACMEDNS01ProviderConfig", []string{EventACMEDNS01ProviderConfigDeleted}},
	{"F71", "CNAME delegation for validation isolation", "preflight_delegation", "preflightACMEDNS01", []string{EventACMEDNS01Preflighted}},
	{"F72", "CAA policy enforcement and management", "preflight_caa", "preflightACMEDNS01", []string{EventACMEDNS01Preflighted}},
	{"F73", "Multi-method domain-validation policy", "preflight_method", "preflightACMEDNS01", []string{EventACMEDNS01Preflighted}},
	{"F74", "Automated wildcard issuance and renewal", "preflight_wildcard", "preflightACMEDNS01", []string{EventACMEDNS01Preflighted}},

	// F56 — served MDM/SCEP challenge policy management for Intune/JAMF profiles.
	{"F56", "Intune / MDM enrollment integration", "create_policy", "createMDMSCEPPolicy", []string{EventMDMSCEPPolicyUpserted}},
	{"F56", "Intune / MDM enrollment integration", "delete_policy", "deleteMDMSCEPPolicy", []string{EventMDMSCEPPolicyDeleted}},
	{"F56", "Intune / MDM enrollment integration", "rotate_challenge", "rotateMDMSCEPChallenge", []string{EventMDMSCEPChallengeRotated}},

	// F30 — workload attestation trust-source lifecycle.
	{"F30", "Workload attestation chain", "configure_trust_source", "createWorkloadAttesterTrustSource", []string{EventWorkloadAttesterTrustSourceUpserted}},
	{"F30", "Workload attestation chain", "rotate_trust_source", "rotateWorkloadAttesterTrustSource", []string{EventWorkloadAttesterTrustSourceRotated}},
	{"F30", "Workload attestation chain", "revoke_trust_source", "revokeWorkloadAttesterTrustSource", []string{EventWorkloadAttesterTrustSourceRevoked}},
	{"F30", "Workload attestation chain", "offboard_trust_source", "deleteWorkloadAttesterTrustSource", []string{EventWorkloadAttesterTrustSourceDeleted}},

	// F68 — tenant-authored AWS workload federation for the existing bounded
	// secret-sync outbox. Runtime status events are worker evidence, while these
	// two API mutations own the configuration lifecycle.
	{"F68", "Secret sync / platform integrations", "configure_workload_identity", "createSecretSyncWorkloadIdentitySource", []string{EventSecretSyncWorkloadIdentityUpserted}},
	{"F68", "Secret sync / platform integrations", "update_workload_identity", "updateSecretSyncWorkloadIdentitySource", []string{EventSecretSyncWorkloadIdentityUpserted}},
	{"F68", "Secret sync / platform integrations", "offboard_workload_identity", "deleteSecretSyncWorkloadIdentitySource", []string{EventSecretSyncWorkloadIdentityDeleted}},

	// F4/F6 — CA-agnostic issuance and lifecycle automation, driven by the lifecycle
	// state machine (internal/orchestrator/lifecycle.go). Each transition emits one
	// identity.* event; the ledger lists them under their owning feature.
	{"F4", "CA-agnostic outbound issuance", "issue", "transitionIdentity", []string{EventIdentityIssued}},
	{"F4", "CA-agnostic outbound issuance", "retry_issuance", "retryFirstIssuance", []string{EventFirstIssuanceRetryRequested}},
	{"F4", "CA-agnostic outbound issuance", "start_kubernetes_trust_rollout", "startKubernetesTrustRollout", []string{EventKubernetesTrustRolloutStarted}},
	{"F4", "CA-agnostic outbound issuance", "pause_kubernetes_trust_rollout", "pauseKubernetesTrustRollout", []string{EventKubernetesTrustRolloutPaused}},
	{"F4", "CA-agnostic outbound issuance", "resume_kubernetes_trust_rollout", "resumeKubernetesTrustRollout", []string{EventKubernetesTrustRolloutResumed}},
	{"F6", "Lifecycle automation", "create_identity", "createIdentity", []string{EventIdentityCreated}},
	{"F6", "Lifecycle automation", "deploy", "transitionIdentity", []string{EventIdentityDeployed}},
	{"F6", "Lifecycle automation", "rollback", "verifiedHostRollback", []string{EventIdentityUndeployed}},
	{"F6", "Lifecycle automation", "renew", "transitionIdentity", []string{
		EventIdentityRenewing, EventIdentityRenewed,
		EventIdentityRenewalFailed, EventIdentityRenewalRecovered,
	}},
	{"F6", "Lifecycle automation", "revoke", "transitionIdentity", []string{EventIdentityRevoked}},
	{"F6", "Lifecycle automation", "retire", "transitionIdentity", []string{EventIdentityRetired}},
	{"F6", "Lifecycle automation", "hand_over", "handOverIdentities", []string{EventIdentityHandOverBatchAuthorized, EventIdentityHandedOver}},
	{"F6", "Lifecycle automation", "take_back", "takeBackIdentities", []string{EventIdentityTakenBack}},
	{"F6", "Lifecycle automation", "rotation_recorded", "executeIncident", []string{EventLifecycleRotationRecorded}},

	// F48 — Private/enterprise CA hierarchy (issuer registration + served hierarchy).
	{"F48", "Private/enterprise CA hierarchy management", "create_issuer", "createIssuer", []string{EventIssuerCreated}},
	{"F48", "Private/enterprise CA hierarchy management", "start_ceremony", "createCACeremony", []string{EventCACeremonyStarted}},
	{"F48", "Private/enterprise CA hierarchy management", "approve_ceremony", "approveCACeremony", []string{EventCACeremonyApproved}},
	{"F48", "Private/enterprise CA hierarchy management", "cancel_ceremony", "cancelCACeremony", []string{EventCACeremonyCancelled}},
	{"F48", "Private/enterprise CA hierarchy management", "create_root", "createRootCA", []string{EventCARootCreated}},
	{"F48", "Private/enterprise CA hierarchy management", "import_offline_root", "importOfflineRootCA", []string{EventCARootCreated}},
	{"F48", "Private/enterprise CA hierarchy management", "import_existing_ca", "importExistingCA", []string{EventCAAuthorityImported}},
	{"F48", "Private/enterprise CA hierarchy management", "import_ca_key", "importCAKey", []string{EventCAAuthorityImported}},
	{"F48", "Private/enterprise CA hierarchy management", "create_intermediate", "createIntermediateCA", []string{EventCAIntermediateCreated}},
	{"F48", "Private/enterprise CA hierarchy management", "create_offline_intermediate_csr", "createOfflineIntermediateCSR", []string{EventCAIntermediateCSRIssued}},
	{"F48", "Private/enterprise CA hierarchy management", "import_offline_intermediate", "importOfflineIntermediateCA", []string{EventCAIntermediateCreated}},
	{"F48", "Private/enterprise CA hierarchy management", "issue_external_intermediate", "issueIntermediateCAFromCSR", []string{EventCAIntermediateCSRIssued}},
	{"F48", "Private/enterprise CA hierarchy management", "grant_upstream_standing_approval", "grantCAUpstreamStandingApproval", []string{EventCAUpstreamStandingApprovalGranted}},
	{"F48", "Private/enterprise CA hierarchy management", "revoke_upstream_standing_approval", "revokeCAUpstreamStandingApproval", []string{EventCAUpstreamStandingApprovalRevoked}},
	{"F48", "Private/enterprise CA hierarchy management", "issue_leaf", "issueHierarchyLeaf", []string{EventCAEndEntityIssued}},
	{"F48", "Private/enterprise CA hierarchy management", "rotate_authority", "rotateCAAuthority", []string{EventCAAuthorityRotated}},
	{"F48", "Private/enterprise CA hierarchy management", "rekey_authority", "rekeyCAAuthority", []string{EventCAAuthorityRekeyed}},
	{"F48", "Private/enterprise CA hierarchy management", "revoke_authority", "revokeCAAuthority", []string{EventCAAuthorityRevoked}},
	{"F48", "Private/enterprise CA hierarchy management", "publish_last_crl", "publishCALastCRL", []string{EventCAAuthorityLastCRLPublished}},
	{"F48", "Private/enterprise CA hierarchy management", "cross_sign_authority", "crossSignCAAuthority", []string{EventCACrossSigned}},
	{"F48", "Private/enterprise CA hierarchy management", "import_offline_cross_sign", "importOfflineRootCrossSign", []string{EventCACrossSigned}},
	{"F48", "Private/enterprise CA hierarchy management", "rekey_offline_root", "rekeyOfflineRoot", []string{EventCAAuthorityRekeyed}},

	// F34 — exact-ceremony online break-glass lifecycle plus offline reconciliation.
	{"F34", "Break-glass procedures", "start_issue_ceremony", "startBreakglassIssueCeremony", []string{EventCACeremonyStarted}},
	{"F34", "Break-glass procedures", "issue", "issueBreakglass", []string{EventBreakglassIssued}},
	{"F34", "Break-glass procedures", "start_rotation_ceremony", "startBreakglassRotationCeremony", []string{EventCACeremonyStarted}},
	{"F34", "Break-glass procedures", "rotate", "rotateBreakglass", []string{EventBreakglassCARotated}},
	{"F34", "Break-glass procedures", "start_cross_sign_ceremony", "startBreakglassCrossSignCeremony", []string{EventCACeremonyStarted}},
	{"F34", "Break-glass procedures", "cross_sign", "crossSignBreakglass", []string{EventBreakglassCACrossSigned}},
	{"F34", "Break-glass procedures", "reconcile", "reconcileBreakglass", []string{EventBreakglassIssued}},

	// F7 — Deployment connectors (delivery receipts are event-sourced evidence).
	{"F7", "Deployment connectors", "upsert_target", "createConnectorTarget", []string{EventDeploymentTargetUpserted}},
	{"F7", "Deployment connectors", "delete_target", "deleteConnectorTarget", []string{EventDeploymentTargetDeleted}},
	{"F7", "Deployment connectors", "bind_target", "bindIdentityConnectorTarget", []string{EventIdentityConnectorTargetBound}},
	{"F7", "Deployment connectors", "record_delivery", "executeIncident", []string{EventConnectorDeliveryRecorded}},

	// F47 — Incident remediation evidence pack.
	{"F47", "Incident remediation", "execute_incident", "executeIncident", []string{EventIncidentExecutionRecorded}},
	{"F47", "Incident remediation", "run_playbook", "runRemediationPlaybook", []string{EventRemediationPlaybookRunRecorded}},
	{"F47", "Incident remediation", "dispatch_response_integrations", "dispatchResponseIntegrations", []string{EventResponseIntegrationDispatched}},
	{"F9", "Audit log surfaces", "configure_feed", "putAuditFeed", []string{EventAuditFeedDestinationConfigured}},
	{"F9", "Audit log surfaces", "check_feed_schedule", "auditFeedScheduler", []string{EventAuditFeedScheduleChecked}},
	{"F9", "Audit log surfaces", "queue_feed_batch", "auditFeedScheduler", []string{EventAuditFeedBatchQueued}},
	{"F9", "Audit log surfaces", "deliver_feed_batch", "auditFeedOutboxWorker", []string{EventAuditFeedBatchDelivered, EventAuditFeedBatchFailed}},
	{"F32", "CA compromise fleet reissuance", "start_fleet_reissuance", "startFleetReissuance", []string{EventIncidentFleetReissuanceRecorded, EventMigrationLedRunStarted}},
	{"F32", "CA compromise fleet reissuance", "remove_old_anchors", "removeFleetReissuanceAnchors", []string{EventIncidentFleetReissuanceRecorded, EventMigrationLedRunAdvanced}},
	{"F32", "CA compromise fleet reissuance", "pause_fleet_reissuance", "pauseFleetReissuance", []string{EventIncidentFleetReissuanceRecorded}},
	{"F32", "CA compromise fleet reissuance", "resume_fleet_reissuance", "resumeFleetReissuance", []string{EventIncidentFleetReissuanceRecorded}},
	{"F32", "CA compromise fleet reissuance", "rollback_fleet_reissuance", "rollbackFleetReissuance", []string{EventIncidentFleetReissuanceRecorded}},
	{"F32", "CA compromise fleet reissuance", "take_back_fleet_reissuance", "takeBackFleetReissuance", []string{EventIncidentFleetReissuanceRecorded, EventMigrationLedRunAdvanced}},
	{"F32", "CA compromise fleet reissuance", "revoke_replaced_fleet_reissuance", "revokeReplacedFleetReissuance", []string{EventIncidentFleetReissuanceRecorded, EventMigrationLedRunAdvanced}},

	// F8 — RBAC: owners, tenant members, API tokens.
	{"F8", "RBAC", "create_owner", "createOwner", []string{EventOwnerCreated}},
	{"F8", "RBAC", "update_owner", "updateOwner", []string{EventOwnerUpdated}},
	{"F8", "RBAC", "delete_owner", "deleteOwner", []string{EventOwnerDeleted}},
	{"F8", "Ownership accountability", "attest_owner", "attestOwner", []string{EventOwnershipAttested}},
	{"F8", "Ownership accountability", "grant_exception", "grantOwnershipException", []string{EventOwnershipExceptionGranted}},
	{"F8", "Ownership accountability", "revoke_exception", "revokeOwnershipException", []string{EventOwnershipExceptionRevoked}},
	{"F8", "Ownership accountability", "ask_role", "askOwnerRole", []string{EventOwnershipRoleAsked}},
	{"F8", "Ownership accountability", "answer_role", "answerOwnerRole", []string{EventOwnershipRoleAnswered}},
	{"F8", "Ownership accountability", "request_reattestation", "ownershipReattestationScheduler", []string{EventOwnerReattestationRequested}},
	{"F8", "RBAC", "upsert_member", "upsertMember", []string{EventTenantMemberUpserted}},
	{"F8", "RBAC", "offboard_member", "offboardMember", []string{EventTenantMemberOffboarded}},
	{"F8", "RBAC", "create_api_token", "createAPIToken", []string{EventAPITokenCreated}},
	{"F8", "RBAC", "revoke_api_token", "revokeAPIToken", []string{EventAPITokenRevoked}},
	{"F39", "Honeytoken exposure detection", "create_honey_token", "createHoneyToken", []string{EventHoneyTokenCreated}},
	{"F39", "Honeytoken exposure detection", "revoke_honey_token", "revokeHoneyToken", []string{EventHoneyTokenRevoked}},
	{"F39", "Honeytoken exposure detection", "trigger_honey_token", "recordHoneyTokenTrigger", []string{EventHoneyTokenTriggered}},
	{"F39", "Honeytoken exposure detection", "register_decoy_secret", "registerDecoySecret", []string{EventHoneyTokenCreated}},
	{"F39", "Honeytoken exposure detection", "retire_decoy_secret", "retireDecoySecret", []string{EventHoneyTokenRevoked}},
	{"F39", "Honeytoken exposure detection", "read_decoy_secret", "recordDecoySecretRead", []string{EventHoneyTokenTriggered}},
	{"F39", "Honeytoken exposure detection", "create_database_decoy", "createDatabaseDecoy", []string{EventHoneyTokenCreated}},
	{"F39", "Honeytoken exposure detection", "retire_database_decoy", "retireDatabaseDecoy", []string{EventHoneyTokenRevoked}},
	{"F39", "Honeytoken exposure detection", "observe_decoy_login", "watchDecoyLoginsOnce", []string{EventHoneyTokenTriggered}},
	{"F39", "Honeytoken exposure detection", "register_decoy_file", "reportDecoys", []string{EventHoneyTokenCreated, EventHoneyTokenRevoked}},
	{"F39", "Honeytoken exposure detection", "observe_decoy_file_open", "reportDecoys", []string{EventHoneyTokenTriggered}},
	{"F39", "Honeytoken exposure detection", "retire_decoy_file", "retireDecoyFile", []string{EventHoneyTokenRevoked}},
	{"F39", "Honeytoken exposure detection", "register_kubernetes_decoy", "registerKubernetesDecoy", []string{EventHoneyTokenCreated}},
	{"F39", "Honeytoken exposure detection", "retire_kubernetes_decoy", "retireKubernetesDecoy", []string{EventHoneyTokenRevoked}},
	{"F39", "Honeytoken exposure detection", "observe_kubernetes_decoy", "reportKubernetesAuditEvents", []string{EventHoneyTokenTriggered}},
	{"F61", "AI-agent / NHI identity broker", "revoke_agent_identity", "revokeBrokerAgentIdentity", []string{EventCertificateRevocationBatchApplied}},

	// F40 — per-tenant cryptographic custody. The migration operation reports
	// resumable progress/failure through the same served command, while seal and
	// unseal expose requested, completed, and bounded-worker failure evidence.
	{"F40", "Multi-tenant deployment topology", "migrate_key_domain", "migrateTenantKeyDomain", []string{
		EventTenantKeyDomainMigrationStarted,
		EventTenantKeyDomainMigrationProgressed,
		EventTenantKeyDomainMigrationCompleted,
		EventTenantKeyDomainMigrationFailed,
	}},
	{"F40", "Multi-tenant deployment topology", "seal_key_domain", "sealTenantKeyDomain", []string{
		EventTenantKeyDomainSealRequested,
		EventTenantKeyDomainSealFailed,
		EventTenantKeyDomainSealed,
	}},
	{"F40", "Multi-tenant deployment topology", "unseal_key_domain", "unsealTenantKeyDomain", []string{
		EventTenantKeyDomainUnsealRequested,
		EventTenantKeyDomainUnsealed,
	}},
	{"F40", "Multi-tenant deployment topology", "rotate_key_domain", "rotateTenantKeyDomain", []string{
		EventTenantKeyDomainRotationStarted,
		EventTenantKeyDomainRotationProgressed,
		EventTenantKeyDomainRotationCompleted,
		EventTenantKeyDomainRotationFailed,
	}},

	{"F33", "Just-in-time issuance with approval flows", "scan_privileged_accounts", "runPAMDiscovery", []string{EventPAMDiscoveryScanQueued, EventPAMDiscoveryRunCompleted}},
	{"F33", "Just-in-time issuance with approval flows", "select_service_account_host", "savePAMServiceDependentHost", []string{EventServiceDependentHostSaved}},
	{"F33", "Just-in-time issuance with approval flows", "scan_windows_local_administrators", "runPAMWindowsLocalAccountInventory", []string{EventWindowsLocalAccountScanQueued, EventWindowsLocalAccountScanObserved, EventWindowsLocalAccountScanFailed}},
	{"F33", "Just-in-time issuance with approval flows", "scan_service_account_dependents", "runPAMServiceDependentInventory", []string{EventServiceDependentScanQueued, EventServiceDependentScanObserved, EventServiceDependentScanFailed}},
	{"F33", "Just-in-time issuance with approval flows", "review_service_account_reconciliation", "requestPAMServiceReconciliationApproval", []string{EventServiceReconciliationReviewProposed, EventApprovalRequested}},
	{"F33", "Just-in-time issuance with approval flows", "rotate_service_account_dependents", "queuePAMServiceDependentRotation", []string{EventServiceDependentRotationQueued, EventServiceDependentRotationInverse, EventServiceDependentDirectoryApplyStarted, EventServiceDependentDirectoryRestored, EventServiceDependentStepQueued, EventServiceDependentStepObserved, EventServiceDependentCursorAdvanced}},
	{"F33", "Just-in-time issuance with approval flows", "open_service_account_review", "openPAMServiceDependentReview", []string{EventServiceDependentManifestOpened}},
	{"F33", "Just-in-time issuance with approval flows", "append_service_account_review", "appendPAMServiceDependentReviewPage", []string{EventServiceDependentManifestPageRecorded}},
	{"F33", "Just-in-time issuance with approval flows", "seal_service_account_review", "sealPAMServiceDependentReview", []string{EventServiceDependentManifestSealed}},
	{"F33", "Just-in-time issuance with approval flows", "recover_service_account_dependents", "queuePAMServiceDependentRecovery", []string{EventServiceDependentStepRecoveryQueued}},
	// F33 — Just-in-time privileged access sessions.
	// Gateway checks continue the exact outbox-backed admitted session job.
	{"F33", "Just-in-time issuance with approval flows", "evaluate_pam_command", "openPAMSession", []string{EventPAMCommandBlocked, EventPAMCommandReviewRequested, EventPAMCommandApprovalRequested, EventPAMCommandReviewDecided}},
	{"F33", "Just-in-time issuance with approval flows", "open_pam_session", "openPAMSession", []string{EventPAMSessionStarted}},
	{"F33", "Just-in-time issuance with approval flows", "activate_pam_session", "openPAMSession", []string{EventPAMSessionActivationRequested, EventPAMSessionActivationRepeated, EventPAMSessionActivationReleased, EventPAMSessionTargetCleanup}},
	{"F33", "Just-in-time issuance with approval flows", "recover_pam_ssh_signing", "openPAMSession", []string{EventPAMSSHSigningRecoveryRequested, EventPAMSSHSigningRecovered}},
	{"F33", "Just-in-time issuance with approval flows", "expire_pam_session", "openPAMSession", []string{EventPAMSessionExpired}},
	{"F33", "Just-in-time issuance with approval flows", "revoke_pam_session", "revokePAMSession", []string{EventPAMSessionRevocationRequested, EventPAMSessionRevocationFailed, EventPAMSessionRevoked}},
	// OD-9: an access bundle's standing approval for one delegated account.
	{"F33", "Just-in-time issuance with approval flows", "grant_bundle_standing_approval", "grantAccessBundleStandingApproval", []string{EventAccessBundleStandingApprovalGranted}},
	{"F33", "Just-in-time issuance with approval flows", "revoke_bundle_standing_approval", "revokeAccessBundleStandingApproval", []string{EventAccessBundleStandingApprovalRevoked}},
	{"F33", "Just-in-time issuance with approval flows", "use_bundle_standing_approval", "requestPAMSession", []string{EventAccessBundleStandingApprovalUsed}},
	{"F33", "Just-in-time issuance with approval flows", "request_operation_approval", "transitionIdentity", []string{
		EventApprovalRequested,
		EventApprovalStatusChanged,
		EventApprovalCSRAttached,
	}},
	{"F33", "Just-in-time issuance with approval flows", "decide_operation_approval", "approveApprovalRequest", []string{
		EventApprovalDecisionRecorded,
		EventApprovalStatusChanged,
		EventApprovalSelfRefused,
	}},

	// F28 — policy/governance access-change approval workflow with PR evidence.
	{"F28", "Policy engine", "create_access_change_request", "createAccessChangeRequest", []string{EventAccessChangeRequestCreated}},
	{"F28", "Policy engine", "decide_access_change_request", "decideAccessChangeRequest", []string{EventAccessChangeRequestDecided}},

	// F4 — Certificate profiles (a version emits created on v1, updated after).
	{"F4", "Certificate profiles", "create_profile", "createProfile", []string{EventProfileCreated, EventProfileUpdated}},

	// F78 — spending permission to attempt one exact tool call is distinct
	// from the target operation's own record of completion.
	{"F78", "MCP server", "authorize_tool", "callMCPTool", []string{EventMCPToolAuthorized}},

	// F8 — an organization's rule for the access keys its people make.
	{"F8", "RBAC", "set_personal_keys", "setPersonalAccessKeys", []string{EventPersonalKeysSet}},
	// F8 — how often the source of a sign-in is asked again.
	{"F8", "RBAC", "set_sign_in_checks", "setSignInChecks", []string{EventSignInChecksSet}},

	// F67 — a second person's approval of one certificate from the secret store.
	{"F67", "Dynamic PKI secrets", "authorize_request", "issuePKISecret", []string{EventPKIEngineRequestAuthorized}},

	// F28 — a change of how the tenant is governed records why and what changes.
	{"F28", "Policy engine", "decide_governance_change", "activatePolicyVersion", []string{EventGovernanceChangeAuthorized}},

	// F79 — Privacy operations (subject erasure, retention enforcement).
	{"F79", "Privacy subject erasure", "erase_subject", "erasePrivacySubject", []string{
		EventPrivacySubjectErased,
		EventHistoryTenantDataRewriteContinuity,
	}},
	{"F79", "Privacy retention", "enforce_retention", "enforcePrivacyRetention", []string{EventPrivacyRetentionEnforced}},
	{"F79", "Privacy archive erasure evidence", "attest_archive_erasure", "attestPrivacyArchiveErasure", []string{EventPrivacyArchiveErasureAttested}},

	// F62 — IGA-grade NHI access-review / certification campaigns.
	{"F62", "Cryptographic compliance reporting & posture dashboards", "schedule_report", "createComplianceReportSchedule", []string{EventComplianceReportScheduleUpserted, EventComplianceReportRunRecorded}},
	{"F62", "NHI access certification campaigns", "start_nhi_review", "startNHIReviewCampaign", []string{EventNHIAccessReviewCampaignStarted}},
	{"F62", "NHI access certification campaigns", "decide_nhi_review_item", "decideNHIReviewItem", []string{EventNHIAccessReviewItemDecided}},
	{"F62", "NHI access certification campaigns", "act_on_nhi_review_revoke", "decideNHIReviewItem", []string{EventNHIAccessReviewItemRevoked}},
	{"F62", "NHI access certification campaigns", "close_nhi_review_item", "reconcileNHIReviewRevocations", []string{EventNHIAccessReviewItemClosed}},
	{"F62", "NHI access certification campaigns", "generate_nhi_review_campaign", "generateNHIReviewCampaign", []string{EventNHIAccessReviewCampaignStarted}},

	// F37 — rollback-safe static secret rotation schedules.
	{"F37", "Secret rotation engine", "schedule_secret_rotation", "createSecretRotationSchedule", []string{EventSecretRotationScheduleUpserted}},
	{"F37", "Secret rotation engine", "pause_secret_rotation_schedule", "pauseSecretRotationSchedule", []string{EventSecretRotationSchedulePaused}},
	{"F37", "Secret rotation engine", "resume_secret_rotation_schedule", "resumeSecretRotationSchedule", []string{EventSecretRotationScheduleResumed}},
	{"F37", "Secret rotation engine", "retire_secret_rotation_schedule", "retireSecretRotationSchedule", []string{EventSecretRotationScheduleRetired}},
	{"F37", "Secret rotation engine", "run_due_secret_rotations", "runDueSecretRotationSchedules", []string{EventSecretRotationScheduleRan}},
	{"F37", "Secret rotation engine", "rotate_static_secret", "rotateStaticSecret", []string{EventSecretStaticRotationQueued, EventSecretStaticRotationAdvanced, EventWindowsLocalRestoreQueued, EventWindowsLocalRotationObserved}},
}

// eventTypeSet is the flattened set of every event type cataloged above, built
// once. It is the denominator the completeness test uses to prove no emitted event
// escapes the ledger.
var eventTypeSet = func() map[string]struct{} {
	s := make(map[string]struct{})
	for _, fe := range ledger {
		for _, t := range fe.EventTypes {
			s[t] = struct{}{}
		}
	}
	return s
}()

// Ledger returns a copy of the feature/action -> event-name ledger. Callers (the
// audit query layer, conformance tests) read it; they do not mutate it.
func Ledger() []FeatureEvent {
	out := make([]FeatureEvent, len(ledger))
	copy(out, ledger)
	return out
}

// EventTypesForFeatureAction resolves a (feature_id, action) selector to the event
// types it emits, for audit filtering. featureID and action are matched
// case-sensitively; either may be empty to widen the match:
//
//   - both empty: returns (nil, false) so the caller skips the filter entirely;
//   - featureID only: every event type any action of that feature emits;
//   - action only: every event type that action emits across features;
//   - both set: that action's event types.
//
// ok reports whether the selector named anything to filter on. A selector that
// matches no ledger row returns (nil, true): the audit query then yields zero
// records, which is the correct answer for "filter by a feature/action that has no
// events" rather than silently returning the unfiltered log.
func EventTypesForFeatureAction(featureID, action string) (types []string, ok bool) {
	if featureID == "" && action == "" {
		return nil, false
	}
	seen := map[string]struct{}{}
	for _, fe := range ledger {
		if featureID != "" && fe.FeatureID != featureID {
			continue
		}
		if action != "" && fe.Action != action {
			continue
		}
		for _, t := range fe.EventTypes {
			if _, dup := seen[t]; dup {
				continue
			}
			seen[t] = struct{}{}
			types = append(types, t)
		}
	}
	sort.Strings(types)
	return types, true
}

// HasEventType reports whether t is cataloged in the ledger. The completeness test
// uses it to assert every emitted lifecycle/orchestrator event type maps back to a
// ledger entry.
func HasEventType(t string) bool {
	_, ok := eventTypeSet[t]
	return ok
}

// EventTypes returns every distinct event type the ledger catalogs, sorted.
func EventTypes() []string {
	out := make([]string, 0, len(eventTypeSet))
	for t := range eventTypeSet {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
