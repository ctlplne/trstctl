// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// A permission that a bundle may carry ends up in the key of an access run, which somebody
// else makes. A new permission is barred from bundles or named here with the reason.
func TestEveryPermissionIsBarredFromBundlesOrNamed(t *testing.T) {
	// What a bundle may carry: reading, operating what exists, and asking.
	const reads = "reads only"
	const works = "a run does this work itself; it decides about nobody"
	carried := map[authz.Permission]string{}
	for _, name := range authz.KnownPermissions() {
		p := authz.Permission(name)
		switch {
		case accessBundleRefused[p]:
		case strings.HasSuffix(name, ":read"):
			carried[p] = reads
		case slices.Contains(bundleWorkPermissions, p):
			carried[p] = works
		default:
			t.Errorf("%s is neither barred from access bundles nor named as something a run may hold", name)
		}
	}
	for _, p := range bundleWorkPermissions {
		if carried[p] != works {
			t.Errorf("%s is named as a permission of runs and is no such permission", p)
		}
	}
	if !accessBundleRefused[authz.AccessReview] {
		t.Error("a bundle may carry access:review, so somebody can decide in a reviewer's name")
	}
}

// Every operation that changes something either records a decision, and then asks whether the
// caller's credential may decide, or is named here with why it does not.
func TestEveryChangingOperationDecidesOrSaysWhyNot(t *testing.T) {
	named := map[string]string{}
	for reason, operations := range operationsThatDecideNothing {
		for _, op := range strings.Fields(operations) {
			if named[op] != "" {
				t.Errorf("%s is named twice", op)
			}
			named[op] = reason
		}
	}
	seen := map[string]bool{}
	for _, r := range New(nil, nil, nil).routes() {
		if !r.mutation && r.method != http.MethodDelete {
			continue
		}
		seen[r.opID] = true
		switch {
		case decides(r) && named[r.opID] != "":
			t.Errorf("%s decides and is also named as deciding nothing", r.opID)
		case decides(r) && !r.mutation:
			t.Errorf("%s decides and is no mutation, so nothing asks its caller", r.opID)
		case !decides(r) && named[r.opID] == "":
			t.Errorf("%s %s (%s) records no decision and does not say why: add it to decisionRoutes or name it", r.method, r.path, r.opID)
		}
	}
	for op := range named {
		if !seen[op] {
			t.Errorf("%s is named but is no such operation", op)
		}
	}
}

// operationsThatDecideNothing names, by reason, every changing operation that records no
// decision.
var operationsThatDecideNothing = map[string]string{
	"records what the administrator of a network HSM did there; it changes nothing on any device":                                     "markApplianceHSMKeyRemoved",
	"the setup of the organization: before its first member the host token is the only credential, and its guard holds it afterwards": "confirmSetupKeyBackup selectSetupIssuer setSetupGuideCompletion renameTenant",
	"a setting of the organization by its administrator; a change that needs a second person asks for that decision": "putSingleOperator setTenantLocalSignin releaseUncertainDelivery putControlPlaneKeygen allowSoftwareKey " +
		"putProviderAccessPolicy putProviderPermissions endProviderWork putTenantSignIn switchOnTenantSignIn " +
		"setSignInChecks testSignInCheck " +
		"switchOffTenantSignIn requestDNSName putAuditFeed acknowledgeRestoreNotice setPersonalAccessKeys " +
		"setPAMEmergencyResponders provisionManagedTenant",
	"releases a legal hold, which is held to a second person, whose approval is a decision": "releaseArchiveLegalHold releaseComplianceReportLegalHold releasePAMSessionRecordingLegalHold",
	"asks for something that somebody else decides, or withdraws one's own request": "requestPAMSession requestPAMCheckout withdrawPAMRequest createAccessChangeRequest requestPAMAccountAction " +
		"requestPAMDiscoveryImport requestPAMServiceReconciliationApproval requestSSHTrustFleetApproval " +
		"proposeCloudMachineChange requestADCSDecisionApproval requestMDMCheckInApproval " +
		"requestMDMCheckInWaveApproval openIssuanceRequest cancelIssuanceRequest withdrawApprovalRequest " +
		"requestEventProtection openPAMCase",
	"carries out what was approved, or what a person decided, with the caller's own rights": "applyPAMAccountAction applyPAMDiscoveryImport executeCloudMachineChange executeADCSDecision " +
		"completeIssuanceRequest executeMDMCheckIn executeMDMCheckInWave applyChangeSet " +
		"retryAccessCampaignWithdrawal retryNHIReviewRevocation",
	"the caller's own sessions, keys, notices and profile": "createOwnAPIKey revokeOwnAPIKey issueAccessRun revokeAccessRun checkInPAMCheckout closePAMTerminal " +
		"openPAMEmergencyCheckout openPAMEmergencySession openPAMSession openPAMTerminal resizePAMTerminal " +
		"revealPAMCheckout revokePAMSession runPAMQuery writePAMTerminalInput changeLocalPassphrase " +
		"updateOwnProfile revokeOwnMachineSession removeSlackLink markNotificationRead",
	"ends access, stops work or keeps something, which needs no person": "terminatePAMSession endSSOPersonSessions revokeAPIToken revokeAccessBundleStandingApproval " +
		"ungrantAccessBundle deleteAccessBundle offboardMember withdrawBrokerAgent offboardAgent endAgentJob " +
		"revokeAgentCertificate placeArchiveLegalHold placeComplianceReportLegalHold " +
		"placePAMSessionRecordingLegalHold holdPAMCaseRecordings stopAccessCampaign disablePAMTarget",
	"sets up who has access and what reviews it, only as far as the caller holds the rights, and asks for a decision where a second person decides": "addSecretProjectEnvironment createAPIToken createAccessBundle updateAccessBundle grantAccessBundle " +
		"createSecretProject renameSecretProject renameSecretProjectEnvironment defineTenantCustomRole " +
		"deleteTenantCustomRole deletePAMAutoApprovalRule upsertMember registerBrokerAgent releaseBrokerAgent " +
		"createAccessCampaign startAccessCampaignRound startNHIReviewCampaign generateNHIReviewCampaign " +
		"issueEphemeralAPIKey applySecretMigrationPermissions deleteSecretProjectMember putSecretProjectMember " +
		"createEnrollmentToken grantAgentRoles",
	"works on a case as one of its people, recorded under that name; closing it is the decision": "addPAMCaseEvidence addPAMCaseLine addPAMCaseNote linkPAMCaseSession setPAMCasePerson unlinkPAMCaseSession",
	"takes what a workload or another system proves or reports": "issueAttestedSSHUserCert issueAttestedSVID reportKubernetesAuditEvents receiveSecretScanHook " +
		"submitPolicyReport importPolicyOffer checkPolicyCenter receiveSecretRepositoryWebhook " +
		"ingestThirdPartySecretScan reportSecretDelivery machineLogin redeemShare",
	"manages the accounts, folders and discovery of privileged access": "registerPAMTarget updatePAMTarget checkPAMTargetHealth createPAMTemplate updatePAMTemplate " +
		"deletePAMTemplate scanPAMAccountFlags savePAMDiscoverySource deletePAMDiscoverySource runPAMDiscovery " +
		"dismissPAMDiscoveredAccount runPAMWindowsLocalAccountInventory openPAMServiceDependentReview " +
		"appendPAMServiceDependentReviewPage sealPAMServiceDependentReview queuePAMServiceDependentRecovery " +
		"previewPAMServiceDependentRotation queuePAMServiceDependentRotation savePAMServiceDependentHost " +
		"runPAMServiceDependentInventory savePAMFolder deletePAMFolder setPAMTargetFolder savePAMGatewayPool " +
		"deletePAMGatewayPool",
	"operates agents": "openAgentUpgradeCampaign resumeAgentUpgradeCampaign assignAgentUpgradeRing autoAssignAgentUpgradeRings " +
		"startSSHTrustFleet recordSSHTrustRollout pauseAgentUpgradeCampaign cancelAgentUpgradeCampaign",
	"manages reports": "createComplianceReportSchedule pauseComplianceReportSchedule resumeComplianceReportSchedule " +
		"runComplianceReportScheduleNow requeueComplianceReportRun",
	"issues through the gates that ask for approvals where they are needed": "resumeExternalCAHeldIssue issueExternalCA issueSSHCertificate issueBrokerAgentIdentity retryFirstIssuance " +
		"proveEnrollmentDiagnosticFixed startBreakglassIssueCeremony issueBreakglass reconcileBreakglass " +
		"revokeBrokerAgentIdentity issueHierarchyLeaf",
	"asks for a certificate":    "issueEphemeralCredential",
	"revokes, which ends trust": "requestBreakglassOfflineRevocation revokeWorkloadIdentity releaseWorkloadIdentity revokeCASerial",
	"works on certificates and deployments": "startKubernetesTrustRollout pauseKubernetesTrustRollout resumeKubernetesTrustRollout revokeSSHCertificate " +
		"ingestCertificate recoverPKISecretLeaf recoverManagedCALeaf takeBackCertificates " +
		"submitCertificateTransparency refreshACMEARI createCMDBCertificateExport putTicketIntakeSchedule " +
		"deleteTicketIntakeSchedule putMDMPollSchedule probeRevocationHealth recoverCertificateDER " +
		"applySwitchingImport watchSwitchingImport",
	"manages connections and delivers through them": "takedownRogueCertificate createConnectorTarget updateConnectorTarget deleteConnectorTarget " +
		"testConnectorTarget deployConnectorTarget rollbackConnectorTarget cancelConnectorTargetWork withdrawSoftwareKey " +
		"requestInstallationCheck bindIdentityConnectorTarget retryHostDelivery createEndpointBinding " +
		"containEndpoint requestEndpointRecoveryCheck purgeEndpoint removeDistrustedRoot revokeOAuthGrantAtProvider " +
		"blockOAuthAppAtProvider unblockOAuthAppAtProvider replaceCloudAccessKey annotateFindingAtProvider " +
		"verifyApplicationBackends reviewApplicationBackends startSlackInstall setSlackApprovalChannel " +
		"uninstallSlackApp createCMDBSyncInstance updateCMDBSyncInstance removeCMDBSyncInstance " +
		"setCMDBSyncCredential previewCMDBSyncInstance enableCMDBSyncInstance disableCMDBSyncInstance " +
		"syncCMDBSyncInstance cutOverSwitchingWave resumeSwitchingWave rollbackSwitchingWave startIssuerMove " +
		"continueIssuerMove rollbackIssuerMove putBackHostFile releaseHostFile",
	"manages decoys": "createHoneyToken revokeHoneyToken createAWSHoneyToken retireAWSHoneyToken rearmAWSHoneyToken",
	"finds and records what exists": "probeNHIExposure validateNHIAttackPaths createDiscoverySource updateDiscoverySource createDiscoverySegment " +
		"deleteDiscoverySource createDiscoverySchedule pauseDiscoverySchedule resumeDiscoverySchedule " +
		"retireDiscoverySchedule startDiscoveryRun retryDiscoveryRun runWeakKeyAudit updateCTMonitoring " +
		"claimDiscoveryFinding dismissDiscoveryFinding moveDiscoveryFindingSecret resolveDiscoveryFinding " +
		"startCryptoReadinessAction startCBOMScan startPQCMigrationCampaign updatePQCMigrationCampaign " +
		"setPQCMigrationCampaignReadiness dispositionPQCMigrationFinding closePQCMigrationCampaign startPQCPilot " +
		"recordObservation importCBOM ingestADCSDatabase collectADCSDatabase",
	"manages what installations share, by its administrator": "createEstateShare endEstateShare registerEstateInstallation removeEstateInstallation importEstateBundle " +
		"collectEstateInstallation setEstateInstallationSchedule setEstateViewer",
	"manages identities; an action that needs two people asks for their approvals": "retireSSHHost createIdentity closeIdentities handOverIdentities takeBackIdentities bulkRevokeIdentities " +
		"transitionIdentity changeIdentityProfile resumeIdentityRenewal executeKeyCompromise " +
		"retryKeyCompromiseEffect decommissionNHI bulkRevokeCertificates revokeRogueCertificateAtIssuer " +
		"prepareIssuanceRequest revokeIssuerMoveLeftovers disableKeyVaultCertificate",
	"runs a rehearsal": "startRehearsalRun",
	"changes how a certificate reaches several places, and asks for a decision where a second person decides": "createOrderedRollout updateOrderedRollout " +
		"endOrderedRollout leaveOutOrderedRolloutUnit",
	"runs what was approved, or puts it back": "startOrderedRolloutRun retryOrderedRolloutRun takeBackOrderedRolloutRun " +
		"pauseOrderedRolloutRun resumeOrderedRolloutRun",
	"moves certificates to another authority; each group and each exception is decided on its own": "addADCSForest removeADCSForest " +
		"readADCSForest setADCSForestSchedule saveADCSProgram removeADCSProgram startADCSWave continueADCSGroup rollbackADCSGroup",
	"responds to incidents; an action that needs two people asks for their approvals": "executeIncident startFleetReissuance closeServiceNowTicket createServiceNowTicket " +
		"dispatchResponseIntegrations pauseFleetReissuance resumeFleetReissuance rollbackFleetReissuance " +
		"takeBackFleetReissuance revokeReplacedFleetReissuance removeFleetReissuanceAnchors runRemediationPlaybook " +
		"syncApplicationTicket saveRehearsalScenario reviseRehearsalScenario closeIncidentExecution " +
		"declareIncidentRecord closeIncidentRecord closeTicket",
	"manages certificate authorities and protocols; a ceremony asks its custodians": "createIssuer activateProtocolProfile rotateTSACertificate revokeTSACertificate putEdgeSegmentPolicy " +
		"mintEdgeDelegation revokeEdgeDelegation reconcileEdgeDelegation createMDMSCEPPolicy updateMDMSCEPPolicy " +
		"deleteMDMSCEPPolicy rotateMDMSCEPChallenge checkExternalCA createWorkloadAttesterTrustSource " +
		"updateWorkloadAttesterTrustSource rotateWorkloadAttesterTrustSource revokeWorkloadAttesterTrustSource " +
		"deleteWorkloadAttesterTrustSource createACMEDNS01ProviderConfig updateACMEDNS01ProviderConfig " +
		"deleteACMEDNS01ProviderConfig preflightACMEDNS01 runACMEDNS01Qualification " +
		"retryACMEDNS01QualificationCleanup deactivateACMEAccount disableACMEEABCredential enableACMEEABCredential " +
		"updateACMEEABPolicy rotateACMEEABCredential publishSPIFFEUpstreamJWTKey revokeSPIFFEUpstreamJWTKey " +
		"startBreakglassRotationCeremony rotateBreakglass startBreakglassCrossSignCeremony crossSignBreakglass " +
		"putACMECAAPolicy createCACeremony cancelCACeremony createRootCA importOfflineRootCA importExistingCA " +
		"prepareExistingImportCSR prepareCAKeyImport importCAKey createIntermediateCA createOfflineIntermediateCSR " +
		"importOfflineIntermediateCA issueIntermediateCAFromCSR revokeCAUpstreamStandingApproval rotateCAAuthority " +
		"rekeyCAAuthority revokeCAAuthority crossSignCAAuthority importOfflineRootCrossSign rekeyOfflineRoot " +
		"rotateWorkloadJWTKey createFactoryBatch reconcileFactoryBatch",
	"manages keys":     "trimTransitKey deleteTransitKey",
	"signs with a key": "signCodeArtifact signCodeArtifactKeyless",
	"manages keys; a destructive change asks for approvals": "startMigrationRun pauseMigrationRun resumeMigrationRun endMigrationRun rollbackMigrationRun " +
		"createTransitKey rotateTransitKey encryptTransit rewrapTransit hmacTransit signTransit generateManagedKey " +
		"rotateManagedKey revokeManagedKey zeroizeManagedKey verifyManagedKeyCustody publishCALastCRL " +
		"registerKMIPClient issueKMIPClientEnrollment removeKMIPClient attachCodeSigningKeyCertificate " +
		"detachCodeSigningKeyCertificate issueCodeSigningKeyCertificate createCodeSigningKey exchangeCodeSigningKey " +
		"disableCodeSigningKey enableCodeSigningKey createCodeSigningKeyCSR migrateTenantKeyDomain " +
		"sealTenantKeyDomain rotateTenantKeyDomain unsealTenantKeyDomain rotateDeploymentKEK",
	"manages notices": "createNotificationChannel updateNotificationChannel deleteNotificationChannel testNotificationChannel " +
		"createNotificationRoutingPolicy updateNotificationRoutingPolicy deleteNotificationRoutingPolicy " +
		"requeueNotification registerObserver updateObserver",
	"keeps owner records": "createOwner updateOwner deleteOwner assignOwnership grantOwnershipException revokeOwnershipException " +
		"handOffStaleNHIs askOwnerRoles changeExpiryCoverage importOwnership putCMDBReconcileSchedule " +
		"runCMDBReconcileNow reviewApplicationCatalog",
	"manages policy": "createPolicyVersion activatePolicyVersion rollbackPolicyVersion dryRunPolicy",
	"publishes this installation's own settings to others": "createPolicyRelease publishPolicyRelease enrollPolicySite removePolicySite startPolicyRollout " +
		"advancePolicyRollout pausePolicyRollout resumePolicyRollout leaveOutPolicySite takeBackPolicyRollout " +
		"setPolicyCenterKinds endPolicyCenter createPolicyExemption closePolicyExemption",
	"carries out privacy duties; an erasure that needs two people asks for their approvals": "erasePrivacySubject enforcePrivacyRetention attestPrivacyArchiveErasure",
	"manages certificate profiles; an edit that needs two people asks for their approval":   "createProfile restoreProfileVersion modernizeADCSTemplate",
	"manages secrets; a sensitive change asks for approvals": "createSecret importSecrets recoverSecretAt retryStaticSecretRotationRetirement rotateStaticSecret " +
		"createSecretRotationSchedule pauseSecretRotationSchedule resumeSecretRotationSchedule " +
		"retireSecretRotationSchedule runDueSecretRotationSchedules createSecretSyncWorkloadIdentitySource " +
		"updateSecretSyncWorkloadIdentitySource deleteSecretSyncWorkloadIdentitySource syncSecret " +
		"reconcileSecretSync scanSecrets rotateSecret deleteSecret replaceTOTPProviderSeed issueDynamicSecretLease " +
		"renewDynamicSecretLease revokeDynamicSecretLease createShare issuePKISecret revokeMachineSession " +
		"disableMachineAuthMethod enableMachineAuthMethod registerDecoySecret retireDecoySecret createDatabaseDecoy " +
		"retireDatabaseDecoy retireDecoyFile registerKubernetesDecoy retireKubernetesDecoy applySecretPromotion " +
		"applySecretRestore restoreDeletedSecret purgeDeletedSecret defineSecretScopedSync replaceSecretScopedSync " +
		"removeSecretScopedSync setSecretScopedSyncMode applySecretScopedSync removeCloudCopy assessSecretMigration " +
		"stageSecretMigration cutOverSecretMigration reissueSecretMigrationCredentials rollBackSecretMigration",
	"carries revocations over":                    "adoptSSHKRL",
	"needs a signed reset, which is the decision": "resetSSHKRLAdoption",
}

// bundleWorkPermissions are the permissions beside reading that a run may hold.
var bundleWorkPermissions = []authz.Permission{
	authz.AccessSessionsOpen, authz.AgentsHeartbeat, authz.AgentsJobComplete, authz.AgentsJobPoll, authz.AgentsJobReport,
	authz.AgentsTrustManage, authz.AgentsVerify, authz.AgentsWrite, authz.AuditArchiveRead, authz.AuditWrite, authz.CertsAttest,
	authz.CertsIssue, authz.CertsRequest, authz.CertsRevoke, authz.CertsWrite, authz.ChangesWrite,
	authz.ConnectorsWrite, authz.DecoyEventsReport, authz.DecoysWrite, authz.DiscoveryWrite, authz.EstateExport,
	authz.EstateManage, authz.IdentitiesWrite, authz.IncidentsGameDay, authz.IncidentsWrite, authz.IssuersWrite,
	authz.KeysApprove, authz.KeysSign, authz.KeysWrite, authz.NotificationsWrite, authz.OperationsPlatformRead,
	authz.OwnersWrite, authz.PolicyFleetManage, authz.PolicyFleetSync, authz.PolicyWrite, authz.PrivacyWrite,
	authz.PrivateEgress, authz.ProfilesWrite, authz.ProviderPermissionsWrite, authz.RecordingsExport, authz.SSHKRLAdopt,
	authz.SecretsWrite,
}
