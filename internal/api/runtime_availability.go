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
	case "executeIncident", "listIncidentExecutions", "getIncidentExecution",
		"startFleetReissuance", "listFleetReissuanceRuns", "getFleetReissuanceRun",
		"pauseFleetReissuance", "resumeFleetReissuance", "rollbackFleetReissuance", "exportFleetReissuanceEvidence",
		"listRemediationPlaybooks", "runRemediationPlaybook", "listRemediationPlaybookRuns", "getRemediationPlaybookRun",
		"listOwnerRemediationActions", "acceptOwnerRemediationAction", "dispatchResponseIntegrations":
		return runtimeDependency(a.remediation,
			"Automated response is turned off in this deployment. Configure the remediation service before running or reading response jobs.")

	case "getProtocolProfile", "activateProtocolProfile":
		return runtimeDependency(a.protocolProfile != nil && a.protocolProfile.AvailableForTenant(tenantID),
			"The evaluation profile is unavailable for this workspace. Check the server's protocol settings.")

	case "createCACeremony", "getCACeremony", "approveCACeremony",
		"listCAAuthorities", "createRootCA", "importOfflineRootCA", "importExistingCA", "createIntermediateCA",
		"createOfflineIntermediateCSR", "importOfflineIntermediateCA", "issueIntermediateCAFromCSR", "issueHierarchyLeaf", "evaluateHierarchyLeaf",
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
		return runtimeDependency(a.attestedIssuer != nil,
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
		return runtimeDependency(a.ephemeral != nil,
			"Attestation-gated temporary credential issuance is not configured in this deployment.")
	case "requestPAMSession", "getPAMRequestProgress", "openPAMSession", "listPAMSessions", "getPAMSession":
		return runtimeDependency(a.pam != nil,
			"The just-in-time privileged access broker is not configured in this deployment.")
	case "listApprovalRequests":
		_, listReady := a.approvals.(ApprovalRequestLister)
		return runtimeDependency(a.approvals != nil && listReady,
			"The dual-control approval queue is not configured in this deployment.")
	case "approveApprovalRequest", "denyApprovalRequest":
		return runtimeDependency(a.approvals != nil,
			"The dual-control approval service is not configured in this deployment.")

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

	case "previewSecretCreate", "previewSecretAccess", "createSecret", "importSecrets", "listSecrets", "getSecret", "getSecretVersion", "recoverSecretAt", "rotateSecret", "deleteSecret",
		"listDeletedSecrets", "restoreDeletedSecret", "purgeDeletedSecret",
		"rotateStaticSecret", "createSecretRotationSchedule", "listSecretRotationSchedules", "runDueSecretRotationSchedules",
		"previewSecretSync", "syncSecret", "receiveSecretRepositoryWebhook", "ingestThirdPartySecretScan", "scanSecrets", "approveSecretChange",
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

	case "aiQuery", "aiRCA", "listMCPTools", "callMCPTool":
		return runtimeDependency(a.ai != nil,
			"The optional AI query service is turned off. Runtime status remains available without enabling model access.")
	case "previewCBOMScan", "startCBOMScan", "listCBOMAssets":
		return runtimeDependency(a.cbom != nil,
			"The cryptographic inventory scanner is not configured in this deployment.")
	case "getComplianceEvidencePack":
		return runtimeDependency(a.complianceEvidence != nil,
			"Signed compliance evidence export is not configured in this deployment.")
	default:
		return true, ""
	}
}

func runtimeDependency(ready bool, unavailableDetail string) (bool, string) {
	if ready {
		return true, ""
	}
	return false, unavailableDetail
}
