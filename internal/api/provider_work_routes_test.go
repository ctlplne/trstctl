// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// Every operation that changes something is either refused for a provider's work session or
// named here with the reason why it may be used. A new one has to say which: what leaves its
// operator a way back in, or takes an approval away, is refused.
func TestEveryChangeAnswersForAProviderWorkSession(t *testing.T) {
	allowed := map[string]string{}
	for reason, operations := range map[string]string{
		"ends or narrows something, and is listed with the session": "endOrderedRollout leaveOutOrderedRolloutUnit takeBackOrderedRolloutRun pauseOrderedRolloutRun removeADCSForest removeADCSProgram rollbackADCSGroup removePolicySite pausePolicyRollout leaveOutPolicySite takeBackPolicyRollout endPolicyCenter refusePolicyRelease closePolicyExemption disableCMDBSyncInstance removeCMDBSyncInstance closeIdentities bulkRevokeCertificates removeDistrustedRoot revokeOAuthGrantAtProvider " +
			"blockOAuthAppAtProvider retireDecoySecret retireDatabaseDecoy retireDecoyFile retireKubernetesDecoy " +
			"revokeBrokerAgentIdentity revokeWorkloadIdentity purgeDeletedSecret removeSecretScopedSync " +
			"rollBackSecretMigration " +
			"revokeAccessRun deleteOwner revokeOwnershipException revokeTSACertificate revokeEdgeDelegation " +
			"deleteMDMSCEPPolicy pauseKubernetesTrustRollout revokeWorkloadAttesterTrustSource " +
			"deleteWorkloadAttesterTrustSource revokeSSHCertificate retireSSHHost withdrawApprovalRequest " +
			"revokeRogueCertificateAtIssuer pauseDiscoverySchedule retireDiscoverySchedule " +
			"dismissDiscoveryFinding deleteConnectorTarget cancelConnectorTargetWork closeServiceNowTicket " +
			"pauseFleetReissuance disablePAMTarget withdrawPAMRequest terminatePAMSession revokePAMSession " +
			"pauseMigrationRun endMigrationRun closePQCMigrationCampaign revokeAgentCertificate offboardAgent " +
			"endAgentJob pauseSecretRotationSchedule retireSecretRotationSchedule " +
			"deleteSecretSyncWorkloadIdentitySource deleteSecret revokeDynamicSecretLease revokeHoneyToken " +
			"retireAWSHoneyToken revokeMachineSession revokeOwnMachineSession disableMachineAuthMethod " +
			"deleteTransitKey revokeManagedKey zeroizeManagedKey closeIncidentExecution closeTicket " +
			"disableKeyVaultCertificate removeKMIPClient closePAMTerminal deletePAMDiscoverySource " +
			"dismissPAMDiscoveredAccount deletePAMGatewayPool deactivateACMEAccount disableACMEEABCredential " +
			"deleteACMEDNS01ProviderConfig cancelCACeremony revokeCAUpstreamStandingApproval revokeCASerial " +
			"revokeCAAuthority disableCodeSigningKey pauseComplianceReportSchedule containEndpoint purgeEndpoint " +
			"deleteNotificationChannel deleteNotificationRoutingPolicy deleteTicketIntakeSchedule " +
			"cancelIssuanceRequest pauseAgentUpgradeCampaign cancelAgentUpgradeCampaign removeSlackLink " +
			"uninstallSlackApp revokeSPIFFEUpstreamJWTKey revokeOwnAPIKey removeFleetReissuanceAnchors " +
			"revokeReplacedFleetReissuance requestBreakglassOfflineRevocation ",
		"works on the organization's inventory, certificates, keys, secrets and hosts; it leaves the operator " +
			"no sign-in of their own, and is listed with the session": "startOrderedRolloutRun retryOrderedRolloutRun resumeOrderedRolloutRun addADCSForest readADCSForest markApplianceHSMKeyRemoved saveADCSProgram startADCSWave continueADCSGroup retireADCSAuthority createPolicyRelease publishPolicyRelease submitPolicyReport startPolicyRollout advancePolicyRollout resumePolicyRollout setPolicyCenterKinds importPolicyOffer checkPolicyCenter createPolicyExemption adoptSSHKRL previewCMDBSyncInstance syncCMDBSyncInstance decideCMDBSyncItem issueEphemeralCredential moveDiscoveryFindingSecret requestInstallationCheck " +
			"unblockOAuthAppAtProvider replaceCloudAccessKey annotateFindingAtProvider reviewApplicationCatalog " +
			"registerDecoySecret createDatabaseDecoy registerKubernetesDecoy reportKubernetesAuditEvents " +
			"changeLocalPassphrase importCBOM applySecretPromotion applySecretRestore restoreDeletedSecret " +
			"defineSecretScopedSync replaceSecretScopedSync setSecretScopedSyncMode applySecretScopedSync " +
			"reportSecretDelivery assessSecretMigration stageSecretMigration cutOverSecretMigration " +
			"reissueSecretMigrationCredentials verifyApplicationBackends reviewApplicationBackends " +
			"saveRehearsalScenario reviseRehearsalScenario startRehearsalRun issueHierarchyLeaf " +
			"scanPAMAccountFlags requestPAMAccountAction applyPAMAccountAction runPAMWindowsLocalAccountInventory " +
			"appendPAMServiceDependentReviewPage sealPAMServiceDependentReview queuePAMServiceDependentRecovery " +
			"previewPAMServiceDependentRotation requestPAMServiceReconciliationApproval " +
			"queuePAMServiceDependentRotation savePAMServiceDependentHost runPAMServiceDependentInventory " +
			"putACMECAAPolicy requestADCSDecisionApproval createOwner updateOwner attestOwner assignOwnership " +
			"grantOwnershipException createIssuer activateProtocolProfile rotateTSACertificate " +
			"putEdgeSegmentPolicy reconcileEdgeDelegation resumeExternalCAHeldIssue checkExternalCA " +
			"issueExternalCA startKubernetesTrustRollout resumeKubernetesTrustRollout issueAttestedSVID " +
			"requestSSHTrustFleetApproval issueSSHCertificate issueAttestedSSHUserCert resetSSHKRLAdoption " +
			"issueBrokerAgentIdentity createIdentity handOverIdentities bulkRevokeIdentities transitionIdentity " +
			"changeIdentityProfile resumeIdentityRenewal executeKeyCompromise retryKeyCompromiseEffect " +
			"probeNHIExposure validateNHIAttackPaths handOffStaleNHIs decommissionNHI dryRunPolicy " +
			"ingestCertificate recoverPKISecretLeaf recoverManagedCALeaf takeBackCertificates " +
			"takedownRogueCertificate submitCertificateTransparency retryFirstIssuance createDiscoverySource " +
			"updateDiscoverySource createDiscoverySegment createDiscoverySchedule resumeDiscoverySchedule " +
			"startDiscoveryRun retryDiscoveryRun runWeakKeyAudit updateCTMonitoring claimDiscoveryFinding " +
			"resolveDiscoveryFinding testConnectorTarget " +
			"deployConnectorTarget rollbackConnectorTarget bindIdentityConnectorTarget " +
			"proveEnrollmentDiagnosticFixed retryHostDelivery createEndpointBinding executeIncident " +
			"startFleetReissuance createServiceNowTicket dispatchResponseIntegrations resumeFleetReissuance " +
			"rollbackFleetReissuance runRemediationPlaybook acceptOwnerRemediationAction updateOwnProfile " +
			"checkPAMTargetHealth requestPAMSession openPAMSession " +
			"placePAMSessionRecordingLegalHold releasePAMSessionRecordingLegalHold createProfile " +
			"restoreProfileVersion enforcePrivacyRetention attestPrivacyArchiveErasure " +
			"requestEventProtection startCryptoReadinessAction startMigrationRun resumeMigrationRun " +
			"rollbackMigrationRun startCBOMScan startPQCMigrationCampaign updatePQCMigrationCampaign " +
			"setPQCMigrationCampaignReadiness dispositionPQCMigrationFinding startPQCPilot createSecret " +
			"importSecrets recoverSecretAt retryStaticSecretRotationRetirement rotateStaticSecret " +
			"createSecretRotationSchedule resumeSecretRotationSchedule runDueSecretRotationSchedules " +
			"createSecretSyncWorkloadIdentitySource updateSecretSyncWorkloadIdentitySource syncSecret " +
			"reconcileSecretSync receiveSecretRepositoryWebhook ingestThirdPartySecretScan scanSecrets " +
			"rotateSecret replaceTOTPProviderSeed issueDynamicSecretLease renewDynamicSecretLease " +
			"createHoneyToken createAWSHoneyToken rearmAWSHoneyToken createShare redeemShare issuePKISecret " +
			"createTransitKey rotateTransitKey trimTransitKey encryptTransit rewrapTransit hmacTransit " +
			"signTransit generateManagedKey rotateManagedKey verifyManagedKeyCustody syncApplicationTicket " +
			"recoverCertificateDER createCMDBCertificateExport createFactoryBatch reconcileFactoryBatch " +
			"startIssuerMove continueIssuerMove rollbackIssuerMove revokeIssuerMoveLeftovers requestMDMCheckInWaveApproval " +
			"executeMDMCheckInWave requestMDMCheckInApproval executeMDMCheckIn openPAMTerminal " +
			"writePAMTerminalInput resizePAMTerminal runPAMQuery requestPAMCheckout revealPAMCheckout " +
			"checkInPAMCheckout openPAMEmergencyCheckout savePAMDiscoverySource runPAMDiscovery " +
			"requestPAMDiscoveryImport applyPAMDiscoveryImport savePAMGatewayPool openPAMEmergencySession " +
			"probeRevocationHealth preflightACMEDNS01 " +
			"runACMEDNS01Qualification retryACMEDNS01QualificationCleanup startBreakglassIssueCeremony " +
			"issueBreakglass startBreakglassRotationCeremony rotateBreakglass startBreakglassCrossSignCeremony " +
			"crossSignBreakglass reconcileBreakglass createCACeremony createRootCA importOfflineRootCA " +
			"importExistingCA prepareExistingImportCSR prepareCAKeyImport importCAKey createIntermediateCA " +
			"createOfflineIntermediateCSR importOfflineIntermediateCA issueIntermediateCAFromCSR " +
			"rotateCAAuthority rekeyCAAuthority crossSignCAAuthority importOfflineRootCrossSign rekeyOfflineRoot " +
			"attachCodeSigningKeyCertificate detachCodeSigningKeyCertificate issueCodeSigningKeyCertificate " +
			"enableCodeSigningKey createCodeSigningKeyCSR signCodeArtifact signCodeArtifactKeyless " +
			"resumeComplianceReportSchedule runComplianceReportScheduleNow " +
			"placeComplianceReportLegalHold releaseComplianceReportLegalHold placeArchiveLegalHold " +
			"releaseArchiveLegalHold requeueComplianceReportRun requestEndpointRecoveryCheck " +
			"testNotificationChannel " +
			"createNotificationRoutingPolicy updateNotificationRoutingPolicy markNotificationRead " +
			"acceptExpiryNotice resolveExpiryNotice handOffExpiryNotice requeueNotification " +
			"recordObservation answerOwnerRole askOwnerRoles changeExpiryCoverage importOwnership " +
			"resolveOwnershipConflict runCMDBReconcileNow openIssuanceRequest " +
			"prepareIssuanceRequest completeIssuanceRequest " +
			"openAgentUpgradeCampaign resumeAgentUpgradeCampaign assignAgentUpgradeRing " +
			"autoAssignAgentUpgradeRings migrateTenantKeyDomain sealTenantKeyDomain rotateTenantKeyDomain " +
			"unsealTenantKeyDomain rotateDeploymentKEK modernizeADCSTemplate ingestADCSDatabase " +
			"collectADCSDatabase provisionManagedTenant openPAMServiceDependentReview publishSPIFFEUpstreamJWTKey " +
			"applySwitchingImport watchSwitchingImport cutOverSwitchingWave resumeSwitchingWave " +
			"rollbackSwitchingWave confirmVerificationAddress rotateWorkloadJWTKey takeBackIdentities " +
			"takeBackFleetReissuance refreshACMEARI putBackHostFile releaseHostFile " +
			"createCodeSigningKey exchangeCodeSigningKey deleteDiscoverySource removeCloudCopy " +
			"declareIncidentRecord closeIncidentRecord publishCALastCRL ",
		"is refused where the token is stored, and one made before ends with the session": "createEnrollmentToken",
	} {
		for _, operation := range strings.Fields(operations) {
			allowed[operation] = reason
		}
	}
	seen := map[string]bool{}
	for _, r := range New(nil, nil, nil).routes() {
		if !r.mutation && r.method != http.MethodDelete {
			continue
		}
		seen[r.opID] = true
		refused := providerWorkRefusalFor(r) != ""
		switch {
		case refused && allowed[r.opID] != "":
			t.Errorf("%s is refused for a work session and also listed as allowed", r.opID)
		case !refused && allowed[r.opID] == "":
			t.Errorf("%s %s (%s) is neither refused for a provider's work session nor listed with a reason", r.method, r.path, r.opID)
		}
	}
	for operation := range allowed {
		if !seen[operation] {
			t.Errorf("%s is listed for a work session but changes nothing any more", operation)
		}
	}
}

// A secret sync that runs by itself goes on sending after a work session ended.
func TestAWorkSessionSetsUpNoSyncThatRunsByItself(t *testing.T) {
	ctx := context.WithValue(t.Context(), principalCtxKey, authz.Principal{TenantID: "t", Subject: "provider:p", ProviderWork: true})
	if err := refuseSelfDeliveryInWorkSession(ctx, "auto"); err == nil {
		t.Error("a work session set up a sync that runs by itself")
	}
	if err := refuseSelfDeliveryInWorkSession(ctx, "manual"); err != nil {
		t.Errorf("manual mode: %v", err)
	}
	own := context.WithValue(t.Context(), principalCtxKey, authz.Principal{TenantID: "t", Subject: "admin"})
	if err := refuseSelfDeliveryInWorkSession(own, "auto"); err != nil {
		t.Errorf("the customer's own administrator: %v", err)
	}
}
