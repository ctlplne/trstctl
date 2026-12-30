// SPDX-License-Identifier: BUSL-1.1

package api

// runtimeRouteAvailability answers a narrower question than the OpenAPI route
// registry: can this exact control-plane process run the operation right now?
//
// Routes for optional services remain in OpenAPI so an operator can discover the
// product contract. Many also remain mounted so a direct caller receives the
// handler's fail-closed problem response. The capability view uses this registry
// to stop a declared route from being mistaken for a configured service.
func (a *API) runtimeRouteAvailability(r route, tenantID string) (bool, string) {
	switch r.opID {
	case "createPolicyVersion", "activatePolicyVersion", "rollbackPolicyVersion":
		_, configured := a.liveLifecyclePolicy()
		return runtimeDependency(configured && a.log != nil && a.store != nil,
			"Live lifecycle policy is disabled or its durable storage is unavailable. Enable ca.policy.enabled before authoring or activating rules.")
	case "listPolicyVersions":
		return runtimeDependency(a.log != nil,
			"The policy event log is unavailable. Recorded versions alone do not prove runtime enforcement.")
	case "retryFirstIssuance":
		return runtimeDependency(a.firstIssuanceRetry != nil,
			"The first-certificate recovery service is not configured in this deployment.")
	case "executeIncident":
		return false, retiredIncidentReason
	case "listIncidentExecutions", "getIncidentExecution",
		"startFleetReissuance", "listFleetReissuanceRuns", "getFleetReissuanceRun",
		"pauseFleetReissuance", "resumeFleetReissuance", "rollbackFleetReissuance", "exportFleetReissuanceEvidence",
		"takeBackFleetReissuance", "revokeReplacedFleetReissuance", "removeFleetReissuanceAnchors",
		"listRemediationPlaybooks", "runRemediationPlaybook", "listRemediationPlaybookRuns", "getRemediationPlaybookRun",
		"listOwnerRemediationActions", "acceptOwnerRemediationAction", "dispatchResponseIntegrations":
		return runtimeDependency(a.remediation,
			"Automated response is turned off in this deployment. Configure the remediation service before running or reading response jobs.")

	case "getProtocolProfile", "activateProtocolProfile":
		return runtimeDependency(a.protocolProfile != nil && a.protocolProfile.AvailableForTenant(tenantID),
			"The evaluation profile is unavailable for this workspace. Check the server's protocol settings.")

	case "createCACeremony", "getCACeremony", "approveCACeremony",
		"listCAAuthorities", "createRootCA", "importOfflineRootCA", "importExistingCA", "createIntermediateCA",
		"createOfflineIntermediateCSR", "importOfflineIntermediateCA", "issueIntermediateCAFromCSR", "listCASignedIntermediates", "issueHierarchyLeaf", "evaluateHierarchyLeaf",
		"rotateCAAuthority", "rekeyCAAuthority", "crossSignCAAuthority", "getCACrossSignReceipt", "importOfflineRootCrossSign", "rekeyOfflineRoot", "getOfflineRootRekeyReceipt":
		return runtimeDependency(a.caHierarchy != nil,
			"The native CA hierarchy service is not configured in this deployment.")
	case "listCADiscoveryInventory":
		return runtimeDependency(a.caHierarchy != nil || a.externalCAs != nil,
			"CA discovery needs either the native CA hierarchy or an external CA integration; neither is configured.")
	case "listEdgeSegmentPolicies", "putEdgeSegmentPolicy", "mintEdgeDelegation", "listEdgeDelegations",
		"getEdgeDelegation", "revokeEdgeDelegation", "reconcileEdgeDelegation":
		return runtimeDependency(a.edgeDelegations != nil,
			"Delegated edge CA service is not configured in this deployment.")
	case "listExternalCAs", "issueExternalCA":
		return runtimeDependency(a.externalCAs != nil,
			"No external CA service is configured in this deployment.")
	case "previewAttestedSVID", "issueAttestedSVID":
		configured := a.attestedIssuer != nil
		if service, ok := a.attestedIssuer.(interface{ AttestedIssuanceAvailable() bool }); ok {
			configured = service.AttestedIssuanceAvailable()
		}
		return runtimeDependency(configured,
			"Attested workload issuance is not configured in this deployment.")
	case "previewSSHTrustFleet", "requestSSHTrustFleetApproval", "startSSHTrustFleet", "listSSHTrustFleetRollouts", "getSSHTrustFleetRollout":
		return runtimeDependency(a.sshTrustFleet != nil, "SSH fleet execution requires the enrolled agent channel in this deployment.")
	case "getSSHStatus", "recordSSHTrustRollout", "previewSSHCertificate", "issueSSHCertificate", "previewAttestedSSHUserCert", "issueAttestedSSHUserCert", "revokeSSHCertificate", "adoptSSHKRL", "listSSHKRLAdoptions", "getSSHKRLAdoption", "resetSSHKRLAdoption", "getSSHKRLFleet", "retireSSHHost":
		configured := a.sshWorkflow != nil
		if service, ok := a.sshWorkflow.(interface{ SSHWorkflowAvailable(string) bool }); ok {
			configured = service.SSHWorkflowAvailable(tenantID)
		}
		return runtimeDependency(configured, "SSH certificates are unavailable for this workspace. Check evaluation profile activation, protocols.ssh.enabled and protocols.ssh.tenant_id on the control plane.")
	case "getOIDCIssuer":
		configured := a.oidcIssuer != nil
		if service, ok := a.oidcIssuer.(interface{ OIDCIssuerAvailable(string) bool }); ok {
			configured = service.OIDCIssuerAvailable(tenantID)
		}
		return runtimeDependency(configured, "The OpenID issuer is unavailable for this workspace. Check evaluation profile activation, the SPIFFE tenant configuration and protocols.spiffe.oidc_issuer_url.")
	case "listWorkloadJWTKeys", "rotateWorkloadJWTKey":
		configured := a.workloadJWTKeys != nil
		if service, ok := a.workloadJWTKeys.(interface{ WorkloadJWTKeysAvailable(string) bool }); ok {
			configured = service.WorkloadJWTKeysAvailable(tenantID)
		}
		return runtimeDependency(configured, "Workload signing keys are unavailable for this workspace. Check evaluation profile activation, protocols.spiffe.enabled and the SPIFFE tenant configuration.")
	case "issueBrokerAgentIdentity", "previewBrokerAgentIdentity":
		configured := a.broker != nil
		// The assembled server is attached before optional issuance services
		// are built. Its non-nil wrapper alone is not runtime availability.
		if source, ok := a.broker.(interface{ BrokerIdentityAvailable() bool }); ok {
			configured = source.BrokerIdentityAvailable()
		}
		return runtimeDependency(configured,
			"The short-lived agent identity broker is not configured in this deployment.")
	case "previewEphemeralCredential", "issueEphemeralCredential", "approveEphemeralCredential":
		return runtimeDependency(a.ephemeralIssuanceAvailable(),
			"Attestation-gated temporary credential issuance is not configured in this deployment.")
	case "requestPAMSession", "getPAMRequestProgress", "listPAMOwnRequests", "withdrawPAMRequest", "openPAMSession", "listPAMSessions", "getPAMSession", "revokePAMSession",
		"registerPAMTarget", "updatePAMTarget", "getPAMTarget", "listPAMTargets", "disablePAMTarget":
		return a.pamRouteAvailability(a.pam != nil)
	case "checkPAMTargetHealth":
		_, ok := a.pam.(PAMAccountHealthChecker)
		return a.pamRouteAvailability(ok)
	case "listPAMDiscoverySources", "savePAMDiscoverySource", "deletePAMDiscoverySource", "runPAMDiscovery",
		"listPAMDiscoveryRuns", "getPAMDiscoveryRun", "listPAMDiscoveredAccounts", "dismissPAMDiscoveredAccount",
		"requestPAMDiscoveryImport", "applyPAMDiscoveryImport", "listPAMImportedAccounts":
		_, ok := a.pam.(PAMDiscoveryService)
		return a.pamRouteAvailability(ok)
	case "listPAMAccountFlags", "scanPAMAccountFlags", "requestPAMAccountAction", "applyPAMAccountAction":
		_, ok := a.pam.(PAMAccountFlagService)
		return a.pamRouteAvailability(ok)
	case "listPAMCheckouts", "getPAMCheckout", "requestPAMCheckout", "revealPAMCheckout", "checkInPAMCheckout":
		_, ok := a.pam.(PAMCheckoutService)
		return a.pamRouteAvailability(ok)
	case "listPAMEmergencyGrants", "listPAMEmergencyResponders", "setPAMEmergencyResponders", "openPAMEmergencySession", "reviewPAMEmergencyGrant":
		_, ok := a.pam.(PAMEmergencyService)
		return a.pamRouteAvailability(ok)
	case "openPAMEmergencyCheckout":
		_, ok := a.pam.(PAMEmergencyCheckoutService)
		return a.pamRouteAvailability(ok)
	case "listPAMTemplates", "getPAMTemplate", "createPAMTemplate", "updatePAMTemplate", "deletePAMTemplate":
		_, ok := a.pam.(PAMTemplateService)
		return a.pamRouteAvailability(ok)
	case "listPAMFolders", "savePAMFolder", "deletePAMFolder", "setPAMTargetFolder":
		_, ok := a.pam.(PAMFolderService)
		return a.pamRouteAvailability(ok)
	case "listPAMGatewayPools", "savePAMGatewayPool", "deletePAMGatewayPool":
		_, ok := a.pam.(PAMGatewayPoolService)
		return a.pamRouteAvailability(ok)
	case "listPAMSignIns":
		_, ok := a.pam.(PAMSignInService)
		return a.pamRouteAvailability(ok)
	case "listPAMAutoApprovalRules", "savePAMAutoApprovalRule", "deletePAMAutoApprovalRule":
		_, ok := a.pam.(PAMAutoApprovalRuleService)
		return a.pamRouteAvailability(ok)
	case "listPAMWindowsLocalAccountHosts", "listPAMWindowsLocalAccountScans", "getPAMWindowsLocalAccountScan", "runPAMWindowsLocalAccountInventory":
		_, ok := a.pam.(PAMWindowsLocalAccountService)
		return a.pamRouteAvailability(ok)
	case "openPAMServiceDependentReview", "previewPAMServiceDependentRotation":
		if a.secrets == nil {
			return false, "Service account rotation requires the native secret store."
		}
		_, ok := a.pam.(PAMServiceDependentDiscoveryService)
		return a.pamRouteAvailability(ok)
	case "listPAMServiceDependentHosts", "getPAMServiceDependentScan", "runPAMServiceDependentInventory", "savePAMServiceDependentHost":
		_, ok := a.pam.(PAMServiceDependentDiscoveryService)
		return a.pamRouteAvailability(ok)
	case "openPAMTerminal", "closePAMTerminal", "readPAMTerminalOutput", "resizePAMTerminal", "writePAMTerminalInput", "runPAMQuery", "listPAMSessionPods", "listPAMTerminals":
		_, ok := a.pam.(PAMBrowserBridge)
		return a.pamRouteAvailability(ok)
	case "terminatePAMSession", "getPAMSessionRecording", "readPAMSessionRecordingFrames", "readPAMSessionRecordingIndex",
		"verifyPAMSessionRecording", "exportPAMSessionRecording", "placePAMSessionRecordingLegalHold", "releasePAMSessionRecordingLegalHold":
		_, ok := a.pam.(PAMRecordingService)
		return a.pamRouteAvailability(ok)
	case "listEstateShares", "createEstateShare", "endEstateShare", "exportEstateShare", "listEstateInstallations", "registerEstateInstallation",
		"removeEstateInstallation", "importEstateBundle", "collectEstateInstallation", "setEstateInstallationSchedule", "getEstatePicture", "listEstateItems", "listEstateConflicts",
		"decideEstateConflict", "getEstateProgress", "exportEstate", "getEstateEvidence", "setEstateViewer", "listEstateViewers",
		"listEstateShareFetches", "confirmEstateShare", "previewEstateCard":
		return runtimeDependency(a.estate != nil, EstateUnavailable)
	case "listCMDBSyncInstances", "createCMDBSyncInstance", "getCMDBSyncInstance", "updateCMDBSyncInstance", "removeCMDBSyncInstance",
		"setCMDBSyncCredential", "previewCMDBSyncInstance", "enableCMDBSyncInstance", "disableCMDBSyncInstance", "syncCMDBSyncInstance",
		"listCMDBSyncItems", "decideCMDBSyncItem":
		return runtimeDependency(a.cmdbSync != nil, CMDBSyncUnavailable)
	case "listPAMCases", "openPAMCase", "getPAMCase", "setPAMCasePerson", "linkPAMCaseSession", "unlinkPAMCaseSession", "addPAMCaseEvidence",
		"getPAMCaseTimeline", "addPAMCaseLine", "listPAMCaseNotes", "addPAMCaseNote", "holdPAMCaseRecordings", "releasePAMCaseHolds",
		"submitPAMCase", "reviewPAMCase", "reopenPAMCase", "exportPAMCase":
		return runtimeDependency(a.pamCases != nil, PAMCasesUnlicensed)
	case "listAccessCampaigns", "createAccessCampaign", "stopAccessCampaign", "startAccessCampaignRound", "getAccessCampaignRound",
		"closeAccessCampaignRound", "reassignAccessCampaignItems", "retryAccessCampaignWithdrawal", "getAccessCampaignResult",
		"listAccessCampaignQueue", "decideAccessCampaignItems", "listAccessDelegations", "createAccessDelegation", "endAccessDelegation",
		"listAccessExceptions", "answerAccessException":
		return runtimeDependency(a.accessCampaigns != nil, AccessCampaignsUnlicensed)
	case "listPolicyReleases", "createPolicyRelease", "getPolicyRelease", "publishPolicyRelease", "listPolicySites", "enrollPolicySite",
		"getPolicySiteCard", "removePolicySite", "getPolicyOffer", "submitPolicyReport", "listPolicyRollouts", "startPolicyRollout",
		"advancePolicyRollout", "pausePolicyRollout", "resumePolicyRollout", "leaveOutPolicySite", "takeBackPolicyRollout",
		"listPolicyCenters", "acceptPolicyCenter", "setPolicyCenterKinds", "endPolicyCenter", "importPolicyOffer", "checkPolicyCenter",
		"exportPolicyReport", "previewPolicyRelease", "applyPolicyRelease", "refusePolicyRelease", "listPolicyExemptions",
		"createPolicyExemption", "closePolicyExemption":
		return runtimeDependency(a.policyFleet != nil, PolicyFleetUnlicensed)
	case "listApplianceHSMSupport", "listApplianceHSMKeys", "markApplianceHSMKeyRemoved":
		return runtimeDependency(a.applianceHSM != nil, ApplianceHSMUnlicensed)
	case "listADCSForests", "addADCSForest", "getADCSForest", "removeADCSForest", "readADCSForest", "setADCSForestSchedule", "listADCSForestCertificates", "getADCSForestDependencies", "listADCSPrograms",
		"saveADCSProgram", "getADCSProgram", "removeADCSProgram", "previewADCSProgram", "decideADCSGroup", "startADCSWave", "continueADCSGroup",
		"rollbackADCSGroup", "getADCSRetirement", "acceptADCSException", "retireADCSAuthority", "getADCSProgramEvidence":
		return runtimeDependency(a.adcsForests != nil, ADCSForestsUnavailable)
	case "searchPAMRecordings":
		if a.pamRecordingSearch == nil {
			return false, PAMRecordingSearchUnlicensed
		}
		_, ok := a.pam.(PAMRecordingService)
		return a.pamRouteAvailability(ok)
	case "listPAMCommandActions":
		_, ok := a.pam.(PAMCommandActionService)
		return a.pamRouteAvailability(ok)
	case "listAuditArchives", "downloadAuditArchive":
		return runtimeDependency(a.auditArchives != nil, "Audit archive download is not configured in this deployment.")
	case "listSlackChannels", "listSlackLinks", "createSlackLinkCode", "removeSlackLink", "setSlackApprovalChannel", "startSlackInstall", "uninstallSlackApp":
		return runtimeDependency(a.slackApp != nil, "The Slack app is not configured in this deployment.")
	case "listTSACertificates", "rotateTSACertificate", "revokeTSACertificate":
		configured := a.tsaCertificates != nil
		if source, ok := a.tsaCertificates.(interface{ TSACertificatesAvailable(string) bool }); ok {
			configured = source.TSACertificatesAvailable(tenantID)
		}
		return runtimeDependency(configured, "Timestamp authority certificate management is not available for this tenant.")
	case "listApprovalRequests":
		_, listReady := a.approvals.(ApprovalRequestLister)
		return runtimeDependency(a.approvals != nil && listReady,
			"The dual-control approval queue is not configured in this deployment.")
	case "approveApprovalRequest", "denyApprovalRequest":
		return runtimeDependency(a.approvals != nil,
			"The dual-control approval service is not configured in this deployment.")

	case "listManagedKeys", "getManagedKey", "getManagedKeyOperation":
		return runtimeDependency(a.managedKeys != nil && a.store != nil, "Managed HSM or cloud KMS key lifecycle storage is not configured in this deployment.")
	case "generateManagedKey", "approveManagedKeyAction", "rotateManagedKey", "revokeManagedKey", "zeroizeManagedKey":
		return runtimeDependency(a.managedKeys != nil,
			"Managed HSM or cloud KMS key lifecycle is not configured in this deployment.")
	case "listKMIPClients", "registerKMIPClient", "issueKMIPClientEnrollment", "removeKMIPClient":
		return runtimeDependency(a.kmipClientRegistrations != nil && a.kmipClientRegistrations(),
			"KMIP client registrations are not served: the licensed KMIP listener is not running, or protocols.kmip.client_registrations is off.")
	case "listTransitKeys", "listTransitKeyVersions", "createTransitKey", "rotateTransitKey", "trimTransitKey", "deleteTransitKey", "encryptTransit", "decryptTransit", "rewrapTransit",
		"hmacTransit", "signTransit", "verifyTransit":
		return runtimeDependency(a.transit != nil,
			"The Transit cryptography service is not configured in this deployment.")
	case "previewCodeArtifact", "previewCodeArtifactKeyless":
		return runtimeDependency(a.codeSigning != nil && a.commandMAC != nil,
			"Code-signing preview needs the signing runtime and server-keyed review evidence; one or both are not configured.")
	case "signCodeArtifact", "signCodeArtifactKeyless":
		return runtimeDependency(a.codeSigning != nil,
			"The code-signing service is not configured in this deployment.")
	case "submitCertificateTransparency":
		return runtimeDependency(a.ctSubmission != nil,
			"Certificate Transparency submission is not configured in this deployment.")

	case "previewSecretScan", "scanSecrets":
		return runtimeDependency(a.secrets != nil && a.secrets.be.SecretScanner != nil,
			"Secret scanning requires the native secret store and a configured scanner.")
	case "previewSecretCreate", "previewSecretAccess", "createSecret", "importSecrets", "listSecrets", "getSecret", "getSecretVersion", "recoverSecretAt", "rotateSecret", "deleteSecret",
		"listDeletedSecrets", "restoreDeletedSecret", "purgeDeletedSecret",
		"previewStaticSecretRotation", "rotateStaticSecret", "listStaticSecretRotations", "getStaticSecretRotation", "retryStaticSecretRotationRetirement",
		"previewAWSHoneyToken", "createAWSHoneyToken", "listAWSHoneyTokens", "getAWSHoneyToken", "rearmAWSHoneyToken", "retireAWSHoneyToken",
		"createSecretRotationSchedule", "listSecretRotationSchedules", "getSecretRotationSchedule", "runDueSecretRotationSchedules",
		"pauseSecretRotationSchedule", "resumeSecretRotationSchedule", "retireSecretRotationSchedule",
		"registerDecoySecret", "createDatabaseDecoy", "retireDatabaseDecoy",
		"previewPKISecret", "getSecretSyncJob", "reconcileSecretSync",
		"previewSecretSync", "syncSecret", "receiveSecretRepositoryWebhook", "ingestThirdPartySecretScan", "approveSecretChange",
		"listDynamicSecretProviders", "previewDynamicSecretLease", "issueDynamicSecretLease", "listMyDynamicSecretLeases", "getDynamicSecretLease", "renewDynamicSecretLease", "revokeDynamicSecretLease",
		"previewShare", "createShare", "redeemShare", "issuePKISecret", "previewMachineLogin", "machineLogin", "replaceTOTPProviderSeed", "listMachineAuthMethods", "listMachineSessions",
		"revokeMachineSession", "revokeOwnMachineSession", "disableMachineAuthMethod", "enableMachineAuthMethod",
		"createSecretProject", "listSecretProjects", "getSecretProject", "addSecretProjectEnvironment", "renameSecretProject", "renameSecretProjectEnvironment", "putSecretProjectMember", "deleteSecretProjectMember",
		"explainSecretProjectMemberAccess",
		"previewSecretPromotion", "applySecretPromotion", "previewSecretRestore", "applySecretRestore",
		"defineSecretScopedSync", "replaceSecretScopedSync", "listSecretScopedSyncs", "getSecretScopedSync", "removeSecretScopedSync", "previewSecretScopedSync", "applySecretScopedSync", "setSecretScopedSyncMode",
		"reportSecretDelivery", "listSecretDeliveries",
		"assessSecretMigration", "listSecretMigrations", "getSecretMigration", "stageSecretMigration",
		"applySecretMigrationPermissions", "cutOverSecretMigration", "reissueSecretMigrationCredentials", "rollBackSecretMigration":
		return runtimeDependency(a.secrets != nil,
			"The native secret store is turned off in this deployment. Enable it before storing, revealing, rotating, sharing, or leasing application secrets.")

	case "draftChangeSet":
		_, err := a.draftModel()
		return runtimeDependency(err == nil, "Drafting a change set requires a configured model. You can still plan a change set manually.")
	case "aiQuery", "aiRCA", "listMCPTools", "callMCPTool":
		return runtimeDependency(a.ai != nil,
			"The optional AI query service is turned off. Runtime status remains available without enabling model access.")
	case "previewCBOMScan", "startCBOMScan", "listCBOMAssets":
		return runtimeDependency(a.cbom != nil,
			"The cryptographic inventory scanner is not configured in this deployment.")
	case "previewEndpointContainment", "containEndpoint", "previewKeyCompromise", "executeKeyCompromise":
		if err := a.validateContainmentExecutionReady(); err != nil {
			return false, err.Error()
		}
		return true, ""
	case "previewEndpointPurge", "purgeEndpoint":
		if err := a.validatePurgeExecutionReady(); err != nil {
			return false, err.Error()
		}
		return true, ""
	case "readKeyCompromise", "retryKeyCompromiseEffect":
		// A missing agent must not hide history or prevent a CA-only retry.
		return runtimeDependency(a.orch != nil, "Key compromise status is unavailable.")
	case "getReportSigningKey":
		return runtimeDependency(len(a.reportSigningPublicKeyDER()) != 0, "No governance verification key is attached for signed compliance reports.")
	case "getComplianceEvidencePack":
		return runtimeDependency(a.complianceEvidence != nil,
			"Signed compliance evidence export is not configured in this deployment.")
	default:
		return true, ""
	}
}

func (a *API) ephemeralIssuanceAvailable() bool {
	if service, ok := a.ephemeral.(interface{ EphemeralIssuanceAvailable() bool }); ok {
		return service.EphemeralIssuanceAvailable()
	}
	return a.ephemeral != nil
}

func runtimeDependency(ready bool, unavailableDetail string) (bool, string) {
	if ready {
		return true, ""
	}
	return false, unavailableDetail
}

// A server wrapper can implement a broker interface before PAM is enabled.
// Keep the operation-specific interface check as well for partial providers.
func (a *API) pamRouteAvailability(supported bool) (bool, string) {
	if source, ok := a.pam.(interface{ PAMAvailable() bool }); ok {
		supported = supported && source.PAMAvailable()
	}
	return runtimeDependency(supported, "The privileged access broker or the requested broker feature is not configured in this deployment.")
}
