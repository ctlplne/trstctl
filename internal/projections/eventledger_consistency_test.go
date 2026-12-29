// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"testing"

	"trstctl.com/trstctl/internal/eventledger"
	"trstctl.com/trstctl/internal/projections"
)

// projectionEventConstants is the set of event-type strings the projector decodes.
// It mirrors the Event* constants in projections.go. The ledger (internal/eventledger)
// duplicates these strings as literals because it is a leaf package that internal/audit
// can import without an import cycle; this test pins the duplication to the projector's
// constants so the two can never silently drift (COVER-008).
var projectionEventConstants = map[string]string{
	projections.EventCertificateRecorded:                      "EventCertificateRecorded",
	projections.EventCertificateCustodyAttested:               "EventCertificateCustodyAttested",
	projections.EventCertificateCustodyDeviceAttested:         "EventCertificateCustodyDeviceAttested",
	projections.EventCertificateRevoked:                       "EventCertificateRevoked",
	projections.EventCertificateSubjectKeyCompromised:         "EventCertificateSubjectKeyCompromised",
	projections.EventCertificateSuperseded:                    "EventCertificateSuperseded",
	projections.EventCertificateReprotectionCutover:           "EventCertificateReprotectionCutover",
	projections.EventCACeremonyStarted:                        "EventCACeremonyStarted",
	projections.EventCACeremonyApproved:                       "EventCACeremonyApproved",
	projections.EventCACeremonyCancelled:                      "EventCACeremonyCancelled",
	projections.EventCARootCreated:                            "EventCARootCreated",
	projections.EventCAAuthorityImported:                      "EventCAAuthorityImported",
	projections.EventCAAuthorityRotated:                       "EventCAAuthorityRotated",
	projections.EventCAAuthorityRekeyed:                       "EventCAAuthorityRekeyed",
	projections.EventCAAuthorityRevoked:                       "EventCAAuthorityRevoked",
	projections.EventCAAuthorityLastCRLPublished:              "EventCAAuthorityLastCRLPublished",
	projections.EventCACrossSigned:                            "EventCACrossSigned",
	projections.EventCAIntermediateCreated:                    "EventCAIntermediateCreated",
	projections.EventCAIntermediateCSRIssued:                  "EventCAIntermediateCSRIssued",
	projections.EventCAUpstreamStandingApprovalGranted:        "EventCAUpstreamStandingApprovalGranted",
	projections.EventCAUpstreamStandingApprovalRevoked:        "EventCAUpstreamStandingApprovalRevoked",
	projections.EventCAUpstreamStandingApprovalSigned:         "EventCAUpstreamStandingApprovalSigned",
	projections.EventAccessBundleStandingApprovalGranted:      "EventAccessBundleStandingApprovalGranted",
	projections.EventAccessBundleStandingApprovalRevoked:      "EventAccessBundleStandingApprovalRevoked",
	projections.EventAccessBundleStandingApprovalUsed:         "EventAccessBundleStandingApprovalUsed",
	projections.EventBillingSyncQueued:                        "EventBillingSyncQueued",
	projections.EventBillingSyncHeld:                          "EventBillingSyncHeld",
	projections.EventBillingSyncDelivered:                     "EventBillingSyncDelivered",
	projections.EventBillingSyncFailed:                        "EventBillingSyncFailed",
	projections.EventPSATicketRequested:                       "EventPSATicketRequested",
	projections.EventPSATicketRecorded:                        "EventPSATicketRecorded",
	projections.EventRMMDeviceObserved:                        "EventRMMDeviceObserved",
	projections.EventRMMDeviceActionRequested:                 "EventRMMDeviceActionRequested",
	projections.EventRMMDeviceActionRecorded:                  "EventRMMDeviceActionRecorded",
	projections.EventDocRecordRecorded:                        "EventDocRecordRecorded",
	projections.EventCAEndEntityIssued:                        "EventCAEndEntityIssued",
	projections.EventBreakglassIssued:                         "EventBreakglassIssued",
	projections.EventBreakglassCARotated:                      "EventBreakglassCARotated",
	projections.EventBreakglassCACrossSigned:                  "EventBreakglassCACrossSigned",
	projections.EventOCSPResponderRotated:                     "EventOCSPResponderRotated",
	projections.EventDiscoverySourceUpserted:                  "EventDiscoverySourceUpserted",
	projections.EventDiscoverySegmentUpserted:                 "EventDiscoverySegmentUpserted",
	projections.EventDiscoveryScheduleUpserted:                "EventDiscoveryScheduleUpserted",
	projections.EventDiscoverySchedulePaused:                  "EventDiscoverySchedulePaused",
	projections.EventDiscoveryScheduleResumed:                 "EventDiscoveryScheduleResumed",
	projections.EventDiscoveryScheduleRetired:                 "EventDiscoveryScheduleRetired",
	projections.EventInspectionDiscoveryQueued:                "EventInspectionDiscoveryQueued",
	projections.EventSSHTrustCollectionQueued:                 "EventSSHTrustCollectionQueued",
	projections.EventDiscoveryRunQueued:                       "EventDiscoveryRunQueued",
	projections.EventRevocationProbeQueued:                    "EventRevocationProbeQueued",
	projections.EventRevocationHealthObserved:                 "EventRevocationHealthObserved",
	projections.EventMigrationRunRecorded:                     "EventMigrationRunRecorded",
	projections.EventMigrationLedRunStarted:                   "EventMigrationLedRunStarted",
	projections.EventMigrationLedRunAdvanced:                  "EventMigrationLedRunAdvanced",
	projections.EventDiscoveryFindingTriageChanged:            "EventDiscoveryFindingTriageChanged",
	projections.EventACMEDNS01ProviderConfigUpserted:          "EventACMEDNS01ProviderConfigUpserted",
	projections.EventACMEDNS01ProviderConfigDeleted:           "EventACMEDNS01ProviderConfigDeleted",
	projections.EventACMEDNS01Preflighted:                     "EventACMEDNS01Preflighted",
	projections.EventACMEDNS01RecordPresented:                 "EventACMEDNS01RecordPresented",
	projections.EventACMEDNS01RecordCleaned:                   "EventACMEDNS01RecordCleaned",
	projections.EventMDMSCEPPolicyUpserted:                    "EventMDMSCEPPolicyUpserted",
	projections.EventMDMSCEPPolicyDeleted:                     "EventMDMSCEPPolicyDeleted",
	projections.EventMDMSCEPChallengeRotated:                  "EventMDMSCEPChallengeRotated",
	projections.EventWorkloadAttesterTrustSourceUpserted:      "EventWorkloadAttesterTrustSourceUpserted",
	projections.EventWorkloadAttesterTrustSourceRotated:       "EventWorkloadAttesterTrustSourceRotated",
	projections.EventWorkloadAttesterTrustSourceRevoked:       "EventWorkloadAttesterTrustSourceRevoked",
	projections.EventWorkloadAttesterTrustSourceDeleted:       "EventWorkloadAttesterTrustSourceDeleted",
	projections.EventSecretSyncWorkloadIdentityUpserted:       "EventSecretSyncWorkloadIdentityUpserted",
	projections.EventSecretSyncWorkloadIdentityDeleted:        "EventSecretSyncWorkloadIdentityDeleted",
	projections.EventComplianceReportScheduleUpserted:         "EventComplianceReportScheduleUpserted",
	projections.EventComplianceReportRunRecorded:              "EventComplianceReportRunRecorded",
	projections.EventSecretRotationScheduleUpserted:           "EventSecretRotationScheduleUpserted",
	projections.EventSecretRotationSchedulePaused:             "EventSecretRotationSchedulePaused",
	projections.EventSecretRotationScheduleResumed:            "EventSecretRotationScheduleResumed",
	projections.EventSecretRotationScheduleRetired:            "EventSecretRotationScheduleRetired",
	projections.EventSecretRotationScheduleRan:                "EventSecretRotationScheduleRan",
	projections.EventSecretStaticRotationQueued:               "EventSecretStaticRotationQueued",
	projections.EventSecretStaticRotationAdvanced:             "EventSecretStaticRotationAdvanced",
	projections.EventCBOMAssetObserved:                        "EventCBOMAssetObserved",
	projections.EventCBOMAssetsObserved:                       "EventCBOMAssetsObserved",
	projections.EventCBOMTLSAssessed:                          "EventCBOMTLSAssessed",
	projections.EventCBOMSourceReconciled:                     "EventCBOMSourceReconciled",
	projections.EventCBOMImportReconciled:                     "EventCBOMImportReconciled",
	projections.EventPQCMigrationCampaignStarted:              "EventPQCMigrationCampaignStarted",
	projections.EventPQCMigrationCampaignUpdated:              "EventPQCMigrationCampaignUpdated",
	projections.EventPQCMigrationCampaignFindingDispositioned: "EventPQCMigrationCampaignFindingDispositioned",
	projections.EventPQCMigrationCampaignClosed:               "EventPQCMigrationCampaignClosed",
	projections.EventLicensedCryptoMigrationStarted:           "EventLicensedCryptoMigrationStarted",
	projections.EventLicensedCryptoMigrationAssetCompleted:    "EventLicensedCryptoMigrationAssetCompleted",
	projections.EventLicensedCryptoMigrationRollbackCompleted: "EventLicensedCryptoMigrationRollbackCompleted",
	projections.EventIdentityCreated:                          "EventIdentityCreated",
	projections.EventIdentityIssued:                           "EventIdentityIssued",
	projections.EventFirstIssuanceRetryRequested:              "EventFirstIssuanceRetryRequested",
	projections.EventKubernetesTrustRolloutStarted:            "EventKubernetesTrustRolloutStarted",
	projections.EventKubernetesTrustRolloutPaused:             "EventKubernetesTrustRolloutPaused",
	projections.EventKubernetesTrustRolloutResumed:            "EventKubernetesTrustRolloutResumed",
	projections.EventIdentityDeployed:                         "EventIdentityDeployed",
	projections.EventIdentityUndeployed:                       "EventIdentityUndeployed",
	projections.EventIdentityRenewing:                         "EventIdentityRenewing",
	projections.EventIdentityRenewed:                          "EventIdentityRenewed",
	projections.EventIdentityRevoked:                          "EventIdentityRevoked",
	projections.EventIdentityRetired:                          "EventIdentityRetired",
	projections.EventIssuerCreated:                            "EventIssuerCreated",
	projections.EventDeploymentTargetUpserted:                 "EventDeploymentTargetUpserted",
	projections.EventDeploymentTargetDeleted:                  "EventDeploymentTargetDeleted",
	projections.EventIdentityConnectorTargetBound:             "EventIdentityConnectorTargetBound",
	projections.EventConnectorDeliveryRecorded:                "EventConnectorDeliveryRecorded",
	projections.EventLifecycleRotationRecorded:                "EventLifecycleRotationRecorded",
	projections.EventIncidentExecutionRecorded:                "EventIncidentExecutionRecorded",
	projections.EventIncidentFleetReissuanceRecorded:          "EventIncidentFleetReissuanceRecorded",
	projections.EventRemediationPlaybookRunRecorded:           "EventRemediationPlaybookRunRecorded",
	projections.EventResponseIntegrationDispatched:            "EventResponseIntegrationDispatched",
	projections.EventAuditFeedDestinationConfigured:           "EventAuditFeedDestinationConfigured",
	projections.EventAuditFeedScheduleChecked:                 "EventAuditFeedScheduleChecked",
	projections.EventAuditFeedBatchQueued:                     "EventAuditFeedBatchQueued",
	projections.EventAuditFeedBatchDelivered:                  "EventAuditFeedBatchDelivered",
	projections.EventAuditFeedBatchFailed:                     "EventAuditFeedBatchFailed",
	projections.EventOwnerCreated:                             "EventOwnerCreated",
	projections.EventOwnerUpdated:                             "EventOwnerUpdated",
	projections.EventOwnerDeleted:                             "EventOwnerDeleted",
	projections.EventOwnershipAttested:                        "EventOwnershipAttested",
	projections.EventOwnershipAssigned:                        "EventOwnershipAssigned",
	projections.EventOwnerReattestationRequested:              "EventOwnerReattestationRequested",
	projections.EventOwnershipExceptionGranted:                "EventOwnershipExceptionGranted",
	projections.EventOwnershipExceptionRevoked:                "EventOwnershipExceptionRevoked",
	projections.EventOwnershipRoleAsked:                       "EventOwnershipRoleAsked",
	projections.EventOwnershipRoleAnswered:                    "EventOwnershipRoleAnswered",
	projections.EventTenantMemberUpserted:                     "EventTenantMemberUpserted",
	projections.EventTenantMemberOffboarded:                   "EventTenantMemberOffboarded",
	projections.EventAPITokenCreated:                          "EventAPITokenCreated",
	projections.EventAPITokenRevoked:                          "EventAPITokenRevoked",
	projections.EventHoneyTokenCreated:                        "EventHoneyTokenCreated",
	projections.EventHoneyTokenTriggered:                      "EventHoneyTokenTriggered",
	projections.EventHoneyTokenRevoked:                        "EventHoneyTokenRevoked",
	projections.EventPAMSessionStarted:                        "EventPAMSessionStarted",
	projections.EventPAMTargetRegistered:                      "EventPAMTargetRegistered",
	projections.EventPAMTargetDisabled:                        "EventPAMTargetDisabled",
	projections.EventPAMTargetUpdated:                         "EventPAMTargetUpdated",
	projections.EventPAMRecordingChunkStored:                  "EventPAMRecordingChunkStored",
	projections.EventPAMRecordingSealed:                       "EventPAMRecordingSealed",
	projections.EventPAMAccountHealthChecked:                  "EventPAMAccountHealthChecked",
	projections.EventPAMTemplateSaved:                         "EventPAMTemplateSaved",
	projections.EventPAMCommandBlocked:                        "EventPAMCommandBlocked",
	projections.EventPAMCommandAlerted:                        "EventPAMCommandAlerted",
	projections.EventPAMCommandApprovalRequested:              "EventPAMCommandApprovalRequested",
	projections.EventPAMCommandReviewRequested:                "EventPAMCommandReviewRequested",
	projections.EventPAMCommandReviewDecided:                  "EventPAMCommandReviewDecided",
	projections.EventPAMTemplateDeleted:                       "EventPAMTemplateDeleted",
	projections.EventPAMAutoApprovalRuleSaved:                 "EventPAMAutoApprovalRuleSaved",
	projections.EventPAMAutoApprovalRuleDeleted:               "EventPAMAutoApprovalRuleDeleted",
	projections.EventPAMAutoApprovalEvaluated:                 "EventPAMAutoApprovalEvaluated",
	projections.EventPAMAutoApprovalApplied:                   "EventPAMAutoApprovalApplied",
	projections.EventCloudMachineChangeProposed:               "EventCloudMachineChangeProposed",
	projections.EventCloudMachineChangeProgressed:             "EventCloudMachineChangeProgressed",
	projections.EventPAMFolderSaved:                           "EventPAMFolderSaved",
	projections.EventPAMGatewayPoolSaved:                      "EventPAMGatewayPoolSaved",
	projections.EventPAMGatewayPoolDeleted:                    "EventPAMGatewayPoolDeleted",
	projections.EventPAMFolderDeleted:                         "EventPAMFolderDeleted",
	projections.EventPAMTargetFolderSet:                       "EventPAMTargetFolderSet",
	projections.EventPAMEmergencyRespondersSet:                "EventPAMEmergencyRespondersSet",
	projections.EventPAMEmergencyResponderRemoved:             "EventPAMEmergencyResponderRemoved",
	projections.EventPAMEmergencyFailed:                       "EventPAMEmergencyFailed",
	projections.EventPAMEmergencyOpened:                       "EventPAMEmergencyOpened",
	projections.EventPAMEmergencyReviewed:                     "EventPAMEmergencyReviewed",
	projections.EventPAMDiscoverySourceSaved:                  "EventPAMDiscoverySourceSaved",
	projections.EventPAMDiscoverySourceDeleted:                "EventPAMDiscoverySourceDeleted",
	projections.EventPAMDiscoveryScanQueued:                   "EventPAMDiscoveryScanQueued",
	projections.EventServiceReconciliationReviewProposed:      "EventServiceReconciliationReviewProposed",
	projections.EventServiceDependentRotationQueued:           "EventServiceDependentRotationQueued",
	projections.EventServiceDependentRotationInverse:          "EventServiceDependentRotationInverse",
	projections.EventServiceDependentDirectoryApplyStarted:    "EventServiceDependentDirectoryApplyStarted",
	projections.EventServiceDependentDirectoryRestored:        "EventServiceDependentDirectoryRestored",
	projections.EventServiceDependentManifestOpened:           "EventServiceDependentManifestOpened",
	projections.EventServiceDependentManifestPageRecorded:     "EventServiceDependentManifestPageRecorded",
	projections.EventServiceDependentManifestSealed:           "EventServiceDependentManifestSealed",
	projections.EventServiceDependentStepRecoveryQueued:       "EventServiceDependentStepRecoveryQueued",
	projections.EventServiceDependentStepQueued:               "EventServiceDependentStepQueued",
	projections.EventServiceDependentCursorAdvanced:           "EventServiceDependentCursorAdvanced",
	projections.EventServiceDependentStepObserved:             "EventServiceDependentStepObserved",
	projections.EventServiceDependentHostSaved:                "EventServiceDependentHostSaved",
	projections.EventWindowsLocalRotationObserved:             "EventWindowsLocalRotationObserved",
	projections.EventWindowsLocalRestoreQueued:                "EventWindowsLocalRestoreQueued",
	projections.EventWindowsLocalAccountScanQueued:            "EventWindowsLocalAccountScanQueued",
	projections.EventWindowsLocalAccountScanObserved:          "EventWindowsLocalAccountScanObserved",
	projections.EventWindowsLocalAccountScanFailed:            "EventWindowsLocalAccountScanFailed",
	projections.EventServiceDependentScanQueued:               "EventServiceDependentScanQueued",
	projections.EventServiceDependentScanObserved:             "EventServiceDependentScanObserved",
	projections.EventServiceDependentScanFailed:               "EventServiceDependentScanFailed",
	projections.EventPAMDiscoveryRunCompleted:                 "EventPAMDiscoveryRunCompleted",
	projections.EventPAMDiscoveryImported:                     "EventPAMDiscoveryImported",
	projections.EventPAMDiscoveryDismissed:                    "EventPAMDiscoveryDismissed",
	projections.EventPAMCheckoutRevealed:                      "EventPAMCheckoutRevealed",
	projections.EventPAMCheckoutEnded:                         "EventPAMCheckoutEnded",
	projections.EventPAMCheckoutEmergencyReleased:             "EventPAMCheckoutEmergencyReleased",
	projections.EventPAMSignInsCollected:                      "EventPAMSignInsCollected",
	projections.EventPAMSignInsPurged:                         "EventPAMSignInsPurged",
	projections.EventPAMSessionGatewayEnded:                   "EventPAMSessionGatewayEnded",
	projections.EventPAMSessionAccountRotationQueued:          "EventPAMSessionAccountRotationQueued",
	projections.EventPAMRecordingLegalHold:                    "EventPAMRecordingLegalHold",
	projections.EventPAMRecordingDeleted:                      "EventPAMRecordingDeleted",
	projections.EventPAMRecordingRead:                         "EventPAMRecordingRead",
	projections.EventPAMRecordingSearched:                     "EventPAMRecordingSearched",
	projections.EventPAMAccountFlagged:                        "EventPAMAccountFlagged",
	projections.EventPAMAccountFlagCleared:                    "EventPAMAccountFlagCleared",
	projections.EventPAMAccountFlagActioned:                   "EventPAMAccountFlagActioned",
	projections.EventPAMSessionActivationRequested:            "EventPAMSessionActivationRequested",
	projections.EventPAMSessionActivationRepeated:             "EventPAMSessionActivationRepeated",
	projections.EventPAMSSHSigningRecoveryRequested:           "EventPAMSSHSigningRecoveryRequested",
	projections.EventPAMSSHSigningRecovered:                   "EventPAMSSHSigningRecovered",
	projections.EventPAMSessionActivationReleased:             "EventPAMSessionActivationReleased",
	projections.EventPAMSessionTargetCleanup:                  "EventPAMSessionTargetCleanup",
	projections.EventPAMSessionExpired:                        "EventPAMSessionExpired",
	projections.EventPAMSessionRevocationRequested:            "EventPAMSessionRevocationRequested",
	projections.EventPAMSessionRevocationFailed:               "EventPAMSessionRevocationFailed",
	projections.EventPAMSessionRevoked:                        "EventPAMSessionRevoked",
	projections.EventProfileCreated:                           "EventProfileCreated",
	projections.EventProfileUpdated:                           "EventProfileUpdated",
	projections.EventPrivacySubjectErased:                     "EventPrivacySubjectErased",
	projections.EventHistoryTenantDataRewriteContinuity:       "EventHistoryTenantDataRewriteContinuity",
	projections.EventPrivacyRetentionEnforced:                 "EventPrivacyRetentionEnforced",
	projections.EventPrivacyArchiveErasureAttested:            "EventPrivacyArchiveErasureAttested",
	projections.EventNHIAccessReviewCampaignStarted:           "EventNHIAccessReviewCampaignStarted",
	projections.EventNHIAccessReviewItemDecided:               "EventNHIAccessReviewItemDecided",
	projections.EventAccessChangeRequestCreated:               "EventAccessChangeRequestCreated",
	projections.EventAccessChangeRequestDecided:               "EventAccessChangeRequestDecided",
	projections.EventTenantKeyDomainMigrationStarted:          "EventTenantKeyDomainMigrationStarted",
	projections.EventTenantKeyDomainMigrationProgressed:       "EventTenantKeyDomainMigrationProgressed",
	projections.EventTenantKeyDomainMigrationCompleted:        "EventTenantKeyDomainMigrationCompleted",
	projections.EventTenantKeyDomainMigrationFailed:           "EventTenantKeyDomainMigrationFailed",
	projections.EventTenantKeyDomainSealRequested:             "EventTenantKeyDomainSealRequested",
	projections.EventTenantKeyDomainSealFailed:                "EventTenantKeyDomainSealFailed",
	projections.EventTenantKeyDomainSealed:                    "EventTenantKeyDomainSealed",
	projections.EventTenantKeyDomainUnsealRequested:           "EventTenantKeyDomainUnsealRequested",
	projections.EventTenantKeyDomainUnsealed:                  "EventTenantKeyDomainUnsealed",
	projections.EventTenantKeyDomainRotationStarted:           "EventTenantKeyDomainRotationStarted",
	projections.EventTenantKeyDomainRotationProgressed:        "EventTenantKeyDomainRotationProgressed",
	projections.EventTenantKeyDomainRotationCompleted:         "EventTenantKeyDomainRotationCompleted",
	projections.EventTenantKeyDomainRotationFailed:            "EventTenantKeyDomainRotationFailed",
	projections.EventMCPToolAuthorized:                        "EventMCPToolAuthorized",
	projections.EventPKIEngineRequestAuthorized:               "EventPKIEngineRequestAuthorized",
	projections.EventPersonalKeysSet:                          "EventPersonalKeysSet",
	projections.EventSignInChecksSet:                          "EventSignInChecksSet",
	projections.EventGovernanceChangeAuthorized:               "EventGovernanceChangeAuthorized",
	projections.EventApprovalRequested:                        "EventApprovalRequested",
	projections.EventApprovalDecisionRecorded:                 "EventApprovalDecisionRecorded",
	projections.EventApprovalStatusChanged:                    "EventApprovalStatusChanged",
	projections.EventApprovalCSRAttached:                      "EventApprovalCSRAttached",
	projections.EventApprovalSelfRefused:                      "EventApprovalSelfRefused",
	projections.EventIdentityRenewalFailed:                    "EventIdentityRenewalFailed",
	projections.EventIdentityRenewalRecovered:                 "EventIdentityRenewalRecovered",
	projections.EventIdentityHandedOver:                       "EventIdentityHandedOver",
	projections.EventIdentityTakenBack:                        "EventIdentityTakenBack",
	projections.EventIdentityHandOverBatchAuthorized:          "EventIdentityHandOverBatchAuthorized",
	projections.EventPQCPilotStarted:                          "EventPQCPilotStarted",
	projections.EventPQCPilotWaveDispatched:                   "EventPQCPilotWaveDispatched",
	projections.EventPQCPilotWaveAssessed:                     "EventPQCPilotWaveAssessed",
	projections.EventPQCPilotReportSigned:                     "EventPQCPilotReportSigned",
	projections.EventPQCPilotWaveTrafficChecked:               "EventPQCPilotWaveTrafficChecked",
	projections.EventRevocationProbeRequested:                 "EventRevocationProbeRequested",
	projections.EventCertificateRevocationBatchApplied:        "EventCertificateRevocationBatchApplied",
	projections.EventNHIAccessReviewItemRevocationRecorded:    "EventNHIAccessReviewItemRevocationRecorded",
	projections.EventNHIAccessReviewItemClosed:                "EventNHIAccessReviewItemClosed",
}

// TestEventLedgerConstantsMatchProjector asserts every event type the ledger
// catalogs is a real projector event constant — so the leaf-package literals
// cannot drift from the shapes the projector actually decodes. A typo in the ledger
// (an event type the projector never emits) fails here.
func TestEventLedgerConstantsMatchProjector(t *testing.T) {
	for _, typ := range eventledger.EventTypes() {
		if _, ok := projectionEventConstants[typ]; !ok {
			t.Errorf("ledger catalogs event %q that is not a projector event constant; the catalog has drifted from internal/projections", typ)
		}
	}
}

// TestEventLedgerEntriesNonEmpty asserts every ledger row names a feature id, an
// action, and at least one non-empty event type. This is the "no cataloged action
// points at an empty event name" half of the COVER-008 completeness contract.
func TestEventLedgerEntriesNonEmpty(t *testing.T) {
	for _, fe := range projections.EventLedger() {
		if fe.FeatureID == "" || fe.Action == "" {
			t.Errorf("ledger row %+v missing feature id or action", fe)
		}
		if len(fe.EventTypes) == 0 {
			t.Errorf("ledger row %s/%s has no event type", fe.FeatureID, fe.Action)
		}
		for _, typ := range fe.EventTypes {
			if typ == "" {
				t.Errorf("ledger row %s/%s has an empty event type", fe.FeatureID, fe.Action)
			}
		}
	}
}

func TestMCPAuthorizationIsSearchableSeparatelyFromCompletion(t *testing.T) {
	types, ok := projections.EventTypesForFeatureAction("F78", "authorize_tool")
	if !ok || len(types) != 1 || types[0] != projections.EventMCPToolAuthorized {
		t.Fatalf("MCP authorization filter returned %v, known %t", types, ok)
	}
}

func TestOperationApprovalEventsAreCataloguedAUD77(t *testing.T) {
	for _, typ := range []string{
		projections.EventApprovalRequested,
		projections.EventApprovalDecisionRecorded,
		projections.EventApprovalStatusChanged,
	} {
		if !projections.LedgerHasEventType(typ) {
			t.Errorf("AUD-77 operation approval event %q is missing from the event ledger", typ)
		}
	}
}

// TestEventTypesForFeatureActionResolves checks the audit-filter resolver: a
// feature+action returns its event types, a feature alone widens to all its actions'
// types, an empty selector signals "no filter", and an unknown selector signals
// "filter set but matched nothing" (so the audit query returns zero records rather
// than the unfiltered log).
func TestEventTypesForFeatureActionResolves(t *testing.T) {
	if types, ok := projections.EventTypesForFeatureAction("F6", "revoke"); !ok || len(types) != 1 || types[0] != projections.EventIdentityRevoked {
		t.Fatalf("F6/revoke = %v ok=%v, want [%s]", types, ok, projections.EventIdentityRevoked)
	}
	// A renewal emits four phases now, not two: start, success, failure, and the
	// operator accepting that the existing certificate stands. The last two exist
	// because every other exit from renewing fires an external side effect, so
	// without them a failed renewal had to re-deploy a certificate that was never
	// renewed, be revoked, or sit in renewing forever.
	//
	// Asserted as a set rather than a count, so adding a phase has to be a
	// deliberate edit here rather than bumping a number.
	wantRenew := map[string]bool{
		projections.EventIdentityRenewing:         true,
		projections.EventIdentityRenewed:          true,
		projections.EventIdentityRenewalFailed:    true,
		projections.EventIdentityRenewalRecovered: true,
	}
	types, ok := projections.EventTypesForFeatureAction("F6", "renew")
	if !ok || len(types) != len(wantRenew) {
		t.Fatalf("F6/renew = %v ok=%v, want exactly %d event types", types, ok, len(wantRenew))
	}
	for _, got := range types {
		if !wantRenew[got] {
			t.Errorf("F6/renew includes unexpected event %q", got)
		}
	}
	// Feature alone widens to all that feature's event types (more than one action).
	if types, ok := projections.EventTypesForFeatureAction("F8", ""); !ok || len(types) < 2 {
		t.Fatalf("F8 (feature only) = %v ok=%v, want several event types", types, ok)
	}
	// Empty selector: no filter.
	if types, ok := projections.EventTypesForFeatureAction("", ""); ok || types != nil {
		t.Fatalf("empty selector = %v ok=%v, want (nil,false)", types, ok)
	}
	// Unknown selector: filter set, nothing matched.
	if types, ok := projections.EventTypesForFeatureAction("F999", "nope"); !ok || len(types) != 0 {
		t.Fatalf("unknown selector = %v ok=%v, want ([],true)", types, ok)
	}
}
