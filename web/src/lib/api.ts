import { lifecycleCommandKey } from "@/lib/lifecycleCommand";
// Typed client over the trstctl REST surface (S3.3 / S7.1 / S7.3). All requests
// carry the session cookie; a 401 surfaces as UnauthorizedError so the auth layer
// can redirect to login. Mutations send an Idempotency-Key (AN-5).
//
// FE↔BE contract (SURFACE-005 / EXC-WIRE-04): the resource shapes below are NOT
// hand-written — they are re-exported from ./api-types.gen.ts, which is generated
// from the SERVED OpenAPI contract (internal/api/testdata/openapi.golden.json, pinned
// == the live spec by the Go test TestOpenAPIGolden). So if the backend adds, renames,
// or removes a field, the generated types change and any code in the SPA that reads a
// now-missing field fails `tsc` — the drift cannot ship silently. Regenerate with
// `npm run gen:api`; `npm run build` runs `gen:api --check` first and fails on drift.
import { bootstrapApi, type BootstrapApi } from "./bootstrapApi";
import { createPreviewAwareApi, mutate, mutateForAuthenticatedBrowserTenant, newIdempotencyKey, req } from "./apiTransport";
import { reqReceived } from "./receivedText";
export {
  ApiError,
  ReauthenticationRequiredError,
  UnauthorizedError,
  apiErrorMessage,
  csrfHeaders,
  mutate,
  previewRefusal,
  previewTransportIsIsolated,
  req,
  setAuthenticatedBrowserTenantID,
  setPreviewTransportIsolation,
} from "./apiTransport";
export { loginURL } from "./bootstrapApi";
import * as estate from "./estateApi";
import * as changeSets from "./changeSetsApi";
import * as agentAccess from "./agentAccessApi";
import * as decoy from "./decoyApi";
import * as slack from "./slackApi";
import * as secretProjects from "./secretProjectsApi";
import * as scopedSyncs from "./scopedSyncsApi";
import * as cloud from "./cloudApi";
import * as secretMigrations from "./secretMigrationsApi";
import * as agentIdentity from "./agentIdentityApi";
import * as accessReview from "./accessReviewApi";
import * as endpointRecovery from "./endpointRecoveryApi";
import * as installationChecks from "./installationCheckApi";
import * as verificationAddress from "./verificationSuggestionsApi";
import * as certificateImports from "./certificateImportsApi";
import * as certificateBytes from "./certificateBytesApi";
import { downloadAuditExport as downloadAuditExportImpl, downloadSameOriginFile } from "./auditExport";
import { auditQueryParams, auditReadSignal } from "./auditQuery";
import type {
  FirstIssuanceRetry,
  FirstIssuanceRetryRequest,
  CapabilityView,
  CryptoReadiness,
  CryptoReadinessExport,
  CMDBReconcileRunNow,
  CMDBReconcileSchedule,
  CMDBReconcileScheduleInput,
  IssuanceRequest,
  IdentityIssuanceResult,
  IssuanceRequestInput,
  IssuanceRequestList,
  IssuanceRequestPreparation,
  IssuanceRequestPreview,
  IssuanceRequestIssuerList,
  MDMCheckInWave,
  MDMCheckInWaveApproval,
  MDMCheckInWaveList,
  MDMCheckInWaveRequest,
  MDMCheckInWaveStart,
  MDMDeviceList,
  MDMDeviceTrace,
  MDMPollSchedule,
  MDMPollScheduleInput,
  MDMPollScheduleList,
  TicketIntakeSchedule,
  TicketIntakeScheduleList,
  TicketIntakeInput,
  AgentUpgradeCampaign,
  AgentUpgradeCampaignInput,
  AgentRingAutoAssignment,
  AgentRingAutoAssignInput,
  AgentRingInput,
  OwnershipConflictList,
  OwnershipImportResult,
  DRPosture,
  RestoreNotice,
  UpgradePreflight,
  SecretRotationScheduleRun,
  MDMSCEPPolicyRequest,
  MDMSCEPPolicy,
  AccessChangeDecisionRequest,
  AccessChangeRequest,
  AccessChangeRequestCreateRequest,
  AccessChangeRequestList,
  ACMEARIPosture,
  ACMEAccount,
  ACMEAccountList,
  ACMEEABCredential,
  ACMEEABPolicyUpdate,
  ACMEEABPosture,
  ACMEEABRotationRequest,
  ACMEOperatorPlan,
  ACMEOrder,
  ACMEOrderList,
  AgentJobPosture,
  BulkheadStats,
  RenewalSLO,
  OperationLedgerItem,
  OperationLedgerPage,
  OperationLedgerDetail,
  OperationsDashboard,
  IdentityRevocationReport,
  IssuerCapabilityMatrix,
  RevocationNotices,
  ACMEDNS01Preflight,
  ACMEDNS01PreflightRequest,
  ACMEDNS01QualificationPreview,
  ACMEDNS01QualificationRequest,
  ACMEDNS01QualificationRun,
  ACMEDNS01QualificationRunList,
  ACMEDNS01ProviderCatalog,
  ACMEDNS01ProviderCatalogItem,
  ACMEDNS01ProviderConfig,
  ACMEDNS01ProviderConfigList,
  ACMEUpstreamAuthorizationList,
  EndpointVerification,
  EndpointVerificationList,
  EndpointKeyCustodyList,
  EnrollmentDiagnostic,
  EnrollmentDiagnosticList,
  EnrollmentDiagnosticVerification,
  ACMEDNS01ProviderConfigRequest,
  ActiveActiveIssuancePlan,
  ADCSInventorySource as GenADCSInventorySource,
  ADCSEnrollmentService as GenADCSEnrollmentService,
  ADCSPosture as GenADCSPosture,
  ADCSIssuerHealth as GenADCSIssuerHealth,
  ADCSIssuerHealthList as GenADCSIssuerHealthList,
  ADCSModernizePlan as GenADCSModernizePlan,
  ADCSModernizeRequest as GenADCSModernizeRequest,
  ADCSModernizeResult as GenADCSModernizeResult,
  ADCSDriftHistory as GenADCSDriftHistory,
  ADCSDatabaseList as GenADCSDatabaseList,
  ADCSDatabaseCollectRequest as GenADCSDatabaseCollectRequest,
  ADCSDatabaseCollection as GenADCSDatabaseCollection,
  ADCSTemplate as GenADCSTemplate,
  Agent as GenAgent,
  AgentList as GenAgentList,
  AgentCertRevocation,
  AgentCertRevocationRequest,
  AgentJobEndRequest,
  AgentJobEndResponse,
  AgentOffboardRequest,
  AgentOffboardResponse,
  AgentRoleGrantRequest,
  AIAnswer as GenAIAnswer,
  AIQueryRequest,
  AIStatus as GenAIStatus,
  APIToken,
  APITokenCreateRequest,
  APITokenCreateResponse,
  APITokenList,
  OwnAPIKeyRequest,
  PersonalKeySetting,
  Approval as GenApproval,
  ApprovalDecision as GenApprovalDecision,
  ApprovalRequestList as GenApprovalRequestList,
  ApprovalRequest,
  Attestation as GenAttestation,
  AttestedSVID as GenAttestedSVID,
  AttestedSVIDPreview as GenAttestedSVIDPreview,
  AttestedSVIDRequest,
  AuditAnchoringStatus,
  AuditArchiveDownload,
  AuditArchiveSegment,
  AuditArchiveSegmentList,
  AuditBundle,
  TSACertificate,
  TSACertificateList,
  TSARotation,
  AuditFeed,
  AuditFeedList,
  AuditFeedPreview,
  AuditFeedRequest,
  AuditEvent as GenAuditEvent,
  AuditEventList,
  BreakglassAuthorityReceipt,
  BreakglassAuthorityReceiptList,
  BreakglassBundle,
  BreakglassCeremony,
  BreakglassCrossSign,
  BreakglassCrossSignRequest,
  BreakglassIssueExecutionRequest,
  BreakglassIssueIntentRequest,
  BreakglassIssuePlanPreview,
  BreakglassIssueReceipt,
  BreakglassIssueReceiptList,
  BreakglassIssueRequest,
  BreakglassIssueResponse,
  BreakglassReconcileRequest,
  BreakglassReconcileResponse,
  BreakglassRotation,
  BreakglassRotationIntent,
  BreakglassRotationRequest,
  BrokerAgentIdentity as GenBrokerAgentIdentity,
  BrokerAgentIdentityHistory,
  BrokerAgentIdentityHistoryList,
  BrokerAgentIdentityPreview,
  BrokerAgentIdentityRequest,
  BulkRevokeRequest,
  BulkRevokeResult,
  CAAuthority,
  CAAuthorityList,
  CAAuthorityRekeyRequest,
  CAAuthorityRevocation,
  CAAuthorityRevokeRequest,
  CAAuthorityRotation,
  CAAuthorityRotationPlanPreview,
  CAAuthorityRotationRequest,
  CACrossSign,
  CACrossSignRequest,
  CACeremonyPlanPreview,
  CACeremonyStartRequest,
  CACreateIntermediateRequest,
  CACreateOfflineIntermediateCSRRequest,
  CACreateRootRequest,
  CADiscoveryInventory,
  CAImportExistingRequest,
  CAImportOfflineIntermediateRequest,
  CAImportOfflineRootRequest,
  CAIntermediateCSR,
  CAIssuedIntermediate,
  CAIssuedLeaf,
  CAIssueIntermediateRequest,
  CAIssueLeafRequest,
  CALeafEvaluation,
  CAOfflineRootRekey,
  CAOfflineRootRekeyRequest,
  CAOfflineCrossSignImportRequest,
  CAKeyCeremony,
  CASignedIntermediateList,
  CAUpstreamStandingApproval,
  CAUpstreamStandingApprovalGrantRequest,
  CBOMAsset as GenCBOMAsset,
  CBOMImport,
  CBOMInventory,
  CBOMCycloneDXExport,
  ApplicationCatalogReview,
  ApplicationEstate,
  ApplicationEstateIdentity,
  ApplicationCatalogComparison,
  ApplicationTicketSelection,
  ApplicationTicketStatus,
  CBOMMigrationProgress,
  CBOMScan,
  CBOMScanPreview,
  CBOMScanRequest,
  Certificate as GenCertificate,
  CertificateHealthDashboard as GenCertificateHealthDashboard,
  CertificateIngest,
  CertificateKeyAttestation,
  CertificateList,
  CloudSecretManagerIntegration,
  CodeSigningKeyCertificate,
  CodeSigningIdentity,
  CodeSigningIdentityList,
  CodeSigningKeylessRequest,
  CodeSigningPreview,
  CodeSigningRequest,
  CodeSigningSignature,
  ComplianceEvidencePack,
  ComplianceInventoryReport,
  ComplianceReportSchedule,
  ComplianceReportScheduleList,
  ComplianceReportSchedulePreview,
  ComplianceReportScheduleRequest,
  ComplianceReportRun,
  ComplianceReportRunList,
  ConnectorCatalog,
  ConnectorCatalogItem,
  ConnectorDelivery,
  HostDeliveryRetry,
  HostDeliveryRetryAccepted,
  ConnectorWorkCancellation,
  ConnectorDeliveryList,
  ConnectorTargetActionRequest,
  CoverageCandidate,
  CoverageCandidates,
  EndpointContainmentPreview,
  EndpointContainmentRequest,
  EndpointRecoveryCheck,
  EndpointRecoveryCheckRequest,
  InstallationCheck,
  InstallationCheckPreview,
  InstallationCheckRequest,
  VerificationAddressConfirmation,
  VerificationSuggestions,
  EndpointRecoveryReadiness,
  KeyCompromisePlan,
  KeyCompromiseExecutionRequest,
  KeyCompromiseResult,
  KeyCompromiseRetryRequest,
  KMIPClientEnrollment,
  KMIPClientList,
  KMIPClientRegisterRequest,
  RelayPluginRuntime,
  RelayPluginModuleInput,
  ContextualRiskPriorities as GenContextualRiskPriorities,
  UrgentRiskSummary as GenUrgentRiskSummary,
  ContextualRiskPriority as GenContextualRiskPriority,
  CredentialRisk as GenCredentialRisk,
  CredentialRiskList,
  CRLDistribution,
  CRLDistributionList,
  RevocationCachePosture,
  RevocationHealth,
  RevocationProbeNow,
  RevocationRelayWait,
  RevocationRelayWaits,
  CTLogSubmission,
  CTLogSubmissionRequest,
  CTMonitoring,
  CTMonitoringRequest,
  DeploymentTarget,
  DeploymentTargetList,
  DeploymentTargetRequest,
  IdentityRenewalResumeRequest,
  DiscoveryCapability,
  DiscoveryCapabilityCatalog,
  DiscoveryCapabilityField,
  DiscoveryCapabilityProvider,
  DiscoveryCoverage,
  DiscoveryFinding,
  DiscoveryFindingList,
  DiscoveryFindingResolutionRequest,
  DiscoveryFindingTriageRequest,
  DistrustedRootRemovalRequest,
  DiscoveryMonitoring,
  DiscoveryPlanPreview,
  DiscoveryRun,
  DiscoveryRunList,
  DiscoveryRunRequest,
  DiscoverySchedule,
  DiscoveryScheduleList,
  DiscoveryScheduleRequest,
  DiscoverySegment,
  DiscoverySegmentCoverage,
  DiscoverySegmentRequest,
  DiscoverySource,
  DiscoverySourceList,
  DiscoverySourceRequest,
  DriftRemediation,
  DriftRemediationDecision,
  DriftRemediationDecisionRequest,
  DriftRemediationFinding,
  DynamicLease,
  DynamicLeaseHistory,
  DynamicLeaseReceipt,
  DynamicLeasePreview,
  DynamicLeaseRenewRequest,
  DynamicLeaseRequest,
  DynamicSecretProviderCatalog,
  HoneyToken,
  HoneyTokenCreateRequest,
  HoneyTokenCreateResponse,
  HoneyTokenList,
  AWSHoneyAccountCatalog,
  AWSHoneyToken,
  AWSHoneyTokenList,
  AWSHoneyTokenCreateRequest,
  AWSHoneyTokenCreateResponse,
  AWSHoneyTokenPreview,
  AWSHoneyTokenDetail,
  EndpointBinding,
  EndpointBindingPlanRequest,
  EndpointBindingPreview,
  EndpointBindingRequest,
  EnrollmentPlanPreview as GenEnrollmentPlanPreview,
  EnrollmentToken as GenEnrollmentToken,
  EnrollmentTokenRequest as GenEnrollmentTokenRequest,
  EnterpriseSupportStatus,
  EphemeralAPIKey,
  EphemeralAPIKeyPreview,
  EphemeralAPIKeyRequest,
  EphemeralApproval,
  EphemeralApprovalRequest,
  EphemeralCredential,
  EphemeralCredentialPreview,
  EphemeralCredentialRequest,
  EventProtectionAccepted,
  EventProtectionPlan,
  EventProtectionRequest,
  EventProtectionStatus,
  ADCSPendingRequests,
  ExternalCA as GenExternalCA,
  ExternalCACheck as GenExternalCACheck,
  ExternalCAHeldIssue,
  ExternalCAHeldIssueList,
  ExternalCAHeldIssueResume,
  ExternalCAIssuedCertificate,
  ExternalCAIssueRequest,
  ExternalCAList,
  FleetReissuanceActionRequest,
  FleetReissuanceEvidence,
  FleetReissuancePreview,
  FleetReissuanceRequest,
  EvidenceReport,
  FleetReissuanceRun,
  FleetReissuanceRunList,
  FleetReissuanceTakeBackRequest,
  GraphImpact,
  GraphTrustStores,
  MigrationAssessment,
  MigrationCohortPlan,
  MigrationRun,
  MigrationRunActionRequest,
  MigrationRunList,
  MigrationRunStartPending,
  MigrationRunStartRequest,
  UnownedQueue,
  RetirementChecklist,
  GraphNode,
  BrokerAgentIdentityRevokeRequest,
  DatabaseDecoy,
  DatabaseDecoyCreateRequest,
  DatabaseDecoyCreateResponse,
  DatabaseDecoyList,
  DecoyFile,
  DecoyFileList,
  DecoySecret,
  DecoySecretList,
  DecoySecretRegisterRequest,
  KubernetesDecoy,
  KubernetesDecoyList,
  KubernetesDecoyRegisterRequest,
  KubernetesDecoyRegistration,
  Brand,
  SlackApp,
  SlackApprovalChannel,
  SlackChannelList,
  SlackInstallStart,
  SlackLinkCode,
  SlackLinkList,
  SecretAccessExplain,
  SecretProject,
  SecretProjectCreateRequest,
  SecretProjectEnvironmentRequest,
  SecretProjectList,
  SecretProjectMemberRequest,
  SecretProjectRenameRequest,
  SecretPromotionPlan,
  SecretPromotionRequest,
  SecretRestorePlan,
  SecretRestoreRequest,
  SecretVersionBatchReceipt,
  SecretMigration,
  SecretMigrationList,
  SecretMigrationRequest,
  ChangeImpact,
  SecretScopedSync,
  SecretScopedSyncApplyRequest,
  SecretScopedSyncList,
  SecretScopedSyncModeRequest,
  SecretScopedSyncPlan,
  SecretScopedSyncReceipt,
  SecretScopedSyncRequest,
  GraphPath,
  GraphQueryResult,
  GraphReachable,
  GraphReachers,
  GraphResponse,
  Identity as GenIdentity,
  IdentityList,
  IdentityDeploymentEvidence,
  ApplicationBackendReview,
  ApplicationBackendReviewRequest,
  ApplicationRecheckRequest,
  ApplicationRecheckReceipt,
  IdentityApplicationAlertPage,
  IdentityApplicationApprovalPage,
  IdentityApplicationView,
  IdentityTransitionPreview as GenIdentityTransitionPreview,
  IdentityCloseItem,
  IdentityCloseRequest,
  IdentityCloseResult,
  IdentityHandOverRequest,
  IdentityHandOverResult,
  IdentityTakeBackRequest,
  IdentityTakeBackResult,
  HandedOverList,
  IdentityProfileRequest,
  IdentityProfileResult,
  IdentityConnectorTargetRequest,
  IdentityRequest,
  IncidentExecution,
  IncidentExecutionList,
  IncidentExecutionRequest,
  Issuer as GenIssuer,
  IssuerRequest,
  ITSMTicket,
  KubernetesCSRSupport,
  KubernetesCertManagerRequests,
  KubernetesSecretOperator,
  KubernetesTrustBundleDistribution,
  KubernetesTrustRollout,
  KubernetesTrustRolloutList,
  KubernetesTrustRolloutRequest,
  MachineAuthMethod,
  MachineAuthMethodList,
  MachineAuthMethodOverride,
  MachineLoginPreview,
  MachineLoginPreviewRequest,
  MachineLoginRequest,
  MachineLoginResponse,
  MachineSession,
  MachineSessionList,
  ManagedKey,
  ManagedKeyOperation,
  ManagedKeyRecord,
  ManagedKeyRecordList,
  ManagedKeyCustodyPlan,
  ManagedKeyGenerateRequest,
  ManagedKeyGenerationPreview,
  ManagedKeyGenerationPreviewRequest,
  ManagedOfferingStatus,
  ManagedTenant,
  ManagedTenantProvisionRequest,
  MCPToolCall,
  MCPToolList,
  MCPToolResult,
  MDMSCEPChallengeRotationPreview,
  MDMSCEPChallengeRotated,
  MDMSCEPPolicyPreview,
  MDMSCEPPolicyList,
  MDMSCEPStatus,
  Member,
  MemberList,
  MemberProfileRequest,
  MemberRequest,
  NHIComplianceReport,
  NHIDecommissionRequest,
  NHIDecommissionResponse,
  NHIExposurePosture,
  NHIExposureProbeRequest,
  NHIExposureProbeResult,
  NHIAttackPathRequest,
  NHIAttackPathResult,
  OAuthProviderActionRequest,
  OAuthProviderActionResult,
  CloudKeyReplaceRequest,
  CloudKeyActionResult,
  FindingAnnotationRequest,
  FindingAnnotationResult,
  NHIExposureAttackPath,
  NHIPostureAutomation,
  NHIInventory,
  BrokerAgent,
  BrokerAgentList,
  BrokerAgentRegistrationRequest,
  BrokerAgentResult,
  BrokerAgentWithdrawal,
  BrokerAgentWithdrawalPreview,
  WorkloadRevocationPlan,
  NHIInventoryItem,
  NHIOverPrivilegePosture,
  NHIPolicyCompliance,
  NHIReviewCampaign,
  NHIReviewCampaignList,
  NHIReviewCampaignStartRequest,
  NHIReviewDecisionRequest,
  NHIReviewRevocationRetryRequest,
  NHIReviewItem,
  NHIShadowPosture,
  NHIStalePosture,
  NHIStaleHandoffRequest,
  NHIStaleHandoffResult,
  NHIStaticPosture,
  ExpiryResolutionRequest,
  Notification,
  NotificationChannel,
  NotificationChannelList,
  HomeAttention,
  NotificationChannelRequest,
  NotificationChannelTest,
  NotificationChannelTestRequest,
  NotificationList,
  NotificationRoutingPolicy,
  NotificationRoutingPolicyList,
  NotificationRoutingPolicyPreview,
  NotificationRoutingPolicyRequest,
  NotificationRoutingPreview,
  OffboardMemberRequest,
  OffboardMemberResponse,
  OIDCMappingStatus,
  OutboxCircuit,
  OutboxCircuitList,
  Owner as GenOwner,
  ExpiryCoverage,
  ExpiryCoverageChange,
  OwnerRemediationAcceptRequest,
  OwnerRemediationQueue,
  OwnerRemediationRun,
  OwnershipAssignmentRequest,
  OwnershipAssignmentResult,
  OwnerResponsibility,
  OwnerRoleAnswerRequest,
  OwnerRoleAnswerResult,
  OwnerRoleAskResult,
  OwnerRoleRequestList,
  OutboxReconciliationConflictList,
  OwnerRequest,
  OwnershipAttribution,
  OwnershipAttributionItem,
  OwnershipException,
  OwnershipExceptionList,
  OwnershipExceptionRequest,
  OwnershipExceptionRevokeRequest,
  PAMApprovalRequest,
  PAMOwnRequest,
  PAMOwnRequestList,
  PAMCommandAction,
  PAMCommandActionList,
  PAMCommandRule,
  PAMCommandPolicy,
  PAMRequestProgress,
  PAMRecordingFrames,
  PAMRecording,
  PAMRecordingVerification,
  PAMSession,
  PAMSessionActivationRequest,
  PAMSessionList,
  PAMSessionRequest,
  PAMAutoApprovalRule,
  PAMAutoApprovalRuleList,
  PAMAutoApprovalRuleRequest,
  PAMFolder,
  PAMFolderList,
  PAMFolderRequest,
  PAMGatewayPool,
  PAMGatewayPoolList,
  PAMGatewayPoolRequest,
  PAMAccessTemplate,
  PAMAccessTemplateList,
  PAMAccessTemplateRequest,
  PAMTarget,
  PAMTargetList,
  PAMDiscoverySource,
  PAMDiscoverySourceList,
  PAMDiscoveryRun,
  PAMDiscoveredAccount,
  PAMDiscoveredAccountList,
  PAMDiscoveryImportRequest,
  PAMDiscoveryImportReview,
  PAMImportedAccountList,
  PAMServiceDependentHost,
  PAMServiceDependentHostList,
  PAMServiceDependentScan,
  PAMWindowsLocalAccountScan,
  PAMWindowsLocalAccountHostList,
  PAMWindowsLocalAccountScanList,
  PAMServiceReconciliationApprovalRequest,
  PAMServiceReconciliationApproval,
  PAMServiceReconciliationReview,
  PAMServiceReconciliationPendingReview,
  PAMServiceDependentReviewOpenRequest,
  PAMServiceDependentReview,
  PAMServiceDependentReviewPageRequest,
  PAMServiceDependentReviewPage,
  PAMServiceDependentReviewSealRequest,
  PAMServiceDependentRecoveryReview,
  PAMServiceDependentRecoveryRequest,
  PAMServiceDependentRecoveryQueued,
  PAMServiceDependentRotationPreviewRequest,
  PAMServiceDependentRotationPreview,
  PAMServiceDependentRotationRequest,
  PAMServiceDependentRotationView,
  PAMServiceDependentRotationStepList,
  PAMCheckout,
  PAMCheckoutList,
  PAMCheckoutRequest,
  PAMCheckoutReveal,
  PAMCheckoutRevealRequest,
  PAMCheckoutReview,
  PAMEmergencyCheckout,
  PAMEmergencyGrant,
  PAMEmergencyGrantList,
  PAMEmergencyReviewRequest,
  PAMEmergencyResponders,
  PAMEmergencySessionRequest,
  PAMSignIn,
  PAMSignInList,
  PAMRecordingSearchHit,
  PAMRecordingSearchResult,
  PAMAccountFlag,
  PAMAccountFlagList,
  PAMAccountActionRequest,
  PAMAccountActionReview,
  PAMTargetRequest,
  PAMTargetUpdateRequest,
  PAMQueryRequest,
  PAMQueryResult,
  PAMSessionPods,
  PAMTerminal,
  PAMTerminalList,
  PAMTerminalOutput,
  PAMTerminalRequest,
  PKISecret,
  PKISecretPreview,
  PKISecretRequest,
  PlatformDistributionStatus,
  PolicyDryRun,
  PolicyDryRunRequest,
  PolicyVersion,
  PolicyVersionActionRequest,
  PolicyVersionList,
  PolicyVersionRequest,
  PrivacyArchiveErasureAttestation,
  PrivacyArchiveErasureAttestationList,
  PrivacyArchiveErasureAttestationRequest,
  PrivacyCatalog,
  PrivacyRetentionPreview,
  PrivacyRetentionRun,
  PrivacyRetentionRunList,
  PrivacySubjectErasure,
  PrivacySubjectErasureList,
  PrivacySubjectErasurePreview,
  PrivacySubjectErasureRequest,
  PrivacySubjectExport,
  PrivacySubjectExportRequest,
  PQCMigrationCampaign,
  PQCMigrationCampaignCloseRequest,
  PQCMigrationCampaignClosure,
  PQCMigrationCampaignFinding,
  PQCMigrationCampaignList,
  PQCMigrationCampaignReadinessRequest,
  PQCMigrationCampaignStartRequest,
  PQCMigrationCampaignUpdateRequest,
  PQCMigrationFindingDispositionRequest,
  PQCPilot,
  PQCPilotList,
  PQCPilotStartRequest,
  PendingApprovalRequest as GenPendingApprovalRequest,
  Profile as GenProfile,
  ProfileApprovalResponse,
  ProfileEditApprovalList,
  ProfileEditApprovalRecord,
  ProfileRequest,
  ProfileRestorePreview,
  ProfileRestoreRequest,
  ProtocolProfileStatus,
  RCARequest,
  RemediationPlaybook,
  RemediationPlaybookCatalog,
  RemediationPlaybookRun,
  RemediationPlaybookRunList,
  RemediationPlaybookRunRequest,
  ResponseIntegrationDispatch,
  ResponseIntegrationDispatchRequest,
  RogueCertificateFinding,
  RogueCertificatePosture,
  RogueCertificateRevokeRequest,
  RogueCertificateTakedownRequest,
  RogueIssuerRevocation,
  Role,
  RoleList,
  TenantCustomRoleRequest,
  LifecycleAutomationPlan,
  CertificateAssuranceRecord,
  ValidityReadinessExport,
  ValidityReadinessReport,
  RotationRun,
  RotationRunList,
  ScaleOrchestrationPlan,
  SecretAccessPreview,
  SecretAccessPreviewRequest,
  SecretImportRequest,
  SecretImportResponse,
  SecretApproval as GenSecretApproval,
  SecretApprovalRequest as GenSecretApprovalRequest,
  SecretDeliveries,
  SecretMeta,
  SecretMetaList,
  SecretStoreCreatePreview,
  SecretHistory,
  SecretRecoverRequest,
  SecretRepositoryScanPosture,
  SecretRepositoryWebhookReceipt,
  SecretRepositoryWebhookRequest,
  SecretCreateRequest,
  SecretRotateRequest,
  SecretRotation,
  SecretRotationDueRun,
  SecretRotationPreview,
  SecretRotationRequest,
  SecretStaticRotation,
  SecretStaticRotationList,
  SecretRotationSchedule,
  SecretRotationScheduleList,
  SecretRotationScheduleRequest,
  SecretScan,
  SecretScanPreview,
  SecretScanRequest,
  SecretSync,
  SecretSyncJob,
  SecretSyncReconcileRequest,
  SecretSyncReconcileResult,
  SecretSyncPreview,
  SecretSyncRequest,
  SecretSyncTargetCatalog,
  SecretSyncWorkloadIdentitySource,
  SecretSyncWorkloadIdentitySourceList,
  SecretSyncWorkloadIdentitySourceRequest,
  SecretValue,
  SecretWorkloadInjection,
  ServiceNowTicketRequest,
  ShareRedeemRequest,
  SharePreview,
  SharePreviewRequest,
  ShareRequest,
  ShareToken,
  ShareValue,
  SystemReadout,
  TenantKeyDomainMigrateRequest,
  TenantKeyDomainRotateRequest,
  TenantKeyDomainSealReceipt,
  TenantKeyDomainStatus,
  DeploymentKEKRotateRequest,
  DeploymentKEKStatus,
  SSHAttestedUserCert,
  SSHAttestedUserCertPreview,
  SSHAttestedUserCertRequest,
  SSHCertificate,
  SSHCertificatePreview,
  SSHCertificateRequest,
  SSHFleetInventory,
  SSHHostCertificate,
  SSHHostRetirement,
  SSHHostRetireRequest,
  SSHHostTrust,
  SSHHostTrustView,
  SSHKRLFleet,
  SSHKRLHost,
  SSHRevokeCertificateRequest,
  SSHStatus,
  SSHTrustFleetPreview,
  SSHTrustFleetPreviewInput,
  SSHTrustFleetPlanInput,
  SSHTrustFleetApproval,
  SSHTrustFleetRollout,
  SSHTrustFleetList,
  SSHTrustFleetStartInput,
  SSHTrustRollout,
  SSHTrustRolloutRequest,
  ThirdPartySecretScanIngestRequest,
  ThirdPartySecretScanPosture,
  ThirdPartySecretScanReceipt,
  TransitCiphertext,
  TransitDecryptRequest,
  TransitEncryptRequest,
  TransitHMAC,
  TransitHMACRequest,
  TransitionRequest,
  TransitKey,
  TransitKeyList,
  TransitKeyRequest,
  TransitKeyVersionList,
  TransitPlaintext,
  TransitPosture,
  TransitRewrapRequest,
  TransitRotateRequest,
  TransitSignature,
  TransitSignRequest,
  TransitVerify,
  TransitVerifyRequest,
  UnvaultedSecretPosture,
  WorkloadAttesterTrustSource,
  WorkloadAttesterTrustSourceList,
  WorkloadAttesterTrustSourceRequest,
  WorkloadAttesterTrustSourceRevoked,
  WorkloadAttesterTrustSourceRevokeRequest,
  WorkloadAttesterTrustSourceRotated,
  WorkloadAttesterTrustSourceRotateRequest,
  WorkloadAttesterTrustSourceTestRequest,
  WorkloadAttesterTrustSourceTestResult,
  OIDCIssuer,
  WorkloadJWTKeys,
  WorkloadJWTKeyRotateRequest,
  EdgeSegmentPolicyList,
  EdgeSegmentPolicy,
  EdgeSegmentPolicyInput,
  EdgeDelegationList,
  FactoryBatch,
  FactoryBatchDetail,
  FactoryBatchList,
  FactoryBatchRequest,
  FactoryManifest,
  FactoryReconcileRequest,
  FactoryReconcileResult,
  EdgeDelegation,
  EdgeDelegationDetail,
  EdgeDelegationMintInput,
  EdgeDelegationRevokeInput,
  EdgeReconcileInput,
  EdgeReconcileResult,
  ControlPlaneKeygen,
  ControlPlaneKeygenInput,
  TenantLocalSigninPolicy,
  Governance,
  PolicyTry,
  PolicyTryRequest,
  SingleOperator,
  SingleOperatorInput,
  TenantSetupChecklist,
  SetupIssuerSelection,
  UncertainDeliveryList,
  UncertainDeliveryRelease,
  UncertainDeliveryReleaseInput,
  PKISecretLeafRecovery as PKISecretLeafRecoveryResult,
  CertificateTakeBackRequest,
  CertificateTakeBackResult,
  CASerialRevocationRequest,
  CASerialRevocation,
} from "./api-types.gen";

// Re-export the generated, contract-bound resource types under the names the SPA uses.
export type Certificate = GenCertificate;
export type CertificateHealthDashboard = GenCertificateHealthDashboard;
export type CertificatePage = CertificateList;
export type CertificateOrder = "subject_asc" | "subject_desc" | "expires_asc" | "expires_desc";
export type CertificateIngestRequest = CertificateIngest;
export type CTSubmission = CTLogSubmission;
export type CTSubmissionRequest = CTLogSubmissionRequest;
// C4: XREC's authority-agreement surface.
//
// Hand-declared rather than generated. The route is licensed (Enterprise
// `reconcile`) and its schemas are contributed at attach time by ee/, so they
// are not in the core OpenAPI golden the generator reads. Keep this in step
// with internal/reconcile/api/openapi.go by hand.
export interface AuthorityWitnessClassCount {
  class: string;
  count: number;
}
export interface AuthorityAgreement {
  authority_id: string;
  witnesses: AuthorityWitnessClassCount[];
  total: number;
  last_witness_at?: string;
}
export interface AuthorityAgreementReport {
  authorities: AuthorityAgreement[];
  open_witnesses: number;
  /** How far the projection has consumed the log. Every count above is only as current as this. */
  replay_watermark: number;
  median_resolution_seconds: number;
  resolved_in_window: number;
  /** False means the zeros are the absence of collection, not the absence of disagreement. */
  configured: boolean;
  /** False means NO reconciliation schedule exists — nothing is looking for divergence at all. */
  collecting: boolean;
  detail: string;
  guidance: string;
}

/** L2 invoice evidence. Licensed route, so hand-declared like the block above. */
export interface UsageEvidenceLine {
  meter: string;
  kind: string;
  value: number;
  unit?: string;
}
export interface UsageEvidenceReconciliation {
  meter?: string;
  metered?: number;
  event_history?: number;
  /** An independent source existed and was consulted; false means "nothing to check against", not "checked and failed". */
  checked?: boolean;
  matches?: boolean;
  source?: string;
  note?: string;
}
export interface UsageEvidenceSignature {
  alg?: string;
  key_id?: string;
  jws?: string;
}
// M2-L1: Enterprise governance misuse findings, newest first (a licensed
// route: a server without it answers 404, a lapsed license 402).
export interface MisuseFinding {
  id: string;
  rule: "new_source_lease" | "secret_read_burst" | "new_source_secret_read";
  credential_id: string;
  principal: string;
  source: string;
  window_start: string;
  observed_count: number;
  baseline: number;
  alerted: boolean;
  detected_at: string;
}

export interface MisuseFindingList {
  items: MisuseFinding[];
  next_cursor: string;
}

// M2-L2: the thresholds misuse detection uses for this tenant (licensed).
export interface MisusePolicyThresholds {
  normal_days: number;
  burst_floor: number;
  burst_factor: number;
  burst_lookback_days: number;
  hourly_alert_cap: number;
}

export interface MisusePolicy extends MisusePolicyThresholds {
  custom: boolean;
  set_by?: string;
  set_by_person?: string;
  updated_at?: string;
}

// M2-L3: the incident a misuse finding opened for its API token (licensed).
export type MisuseIncidentResolution = "token_revoked" | "expected_use" | "other";

export interface MisuseIncident {
  id: string;
  credential_id: string;
  principal: string;
  status: "open" | "closed";
  opened_at: string;
  findings: number;
  closed_at?: string;
  closed_by?: string;
  resolution?: MisuseIncidentResolution;
  note?: string;
}

export interface MisuseIncidentList {
  items: MisuseIncident[];
}

export interface UsageEvidence {
  customer_id: string;
  period_start: string;
  period_end: string;
  lines?: UsageEvidenceLine[];
  /** Read this BEFORE the numbers: false means the totals are a partial view, not an invoice. */
  signable: boolean;
  /** Why it may or may not be signed, in words a finance team can act on. */
  reason: string;
  observed_from?: string;
  observed_to?: string;
  /** Per-meter cross-check against the event history; part of what the signature attests. */
  reconciliation?: UsageEvidenceReconciliation[];
  digest: string;
  /** Detached JWS over the canonical bytes. Present ONLY when signable; its absence is itself information. */
  signature?: UsageEvidenceSignature;
  guidance?: string;
}

export type { CTMonitoring, CTMonitoringRequest };

/** A105: a discovery triage status a findings filter accepts; "unmanaged" includes findings never triaged. */
export type DiscoveryTriageFilter = "unmanaged" | "investigating" | "managed" | "dismissed" | "remediated" | "accepted_risk";

/** A105: one page of a Posture dashboard's findings; its summary counts every finding. */
export interface DiscoveryDashboardPageOptions {
  limit?: number;
  cursor?: string;
  triageStatus?: DiscoveryTriageFilter;
}

/** A105: server-side filters on the discovery findings list. */
export interface DiscoveryFindingListOptions {
  id?: string;
  order?: "ref_asc" | "ref_desc" | "risk_asc" | "risk_desc";
  limit?: number;
  cursor?: string;
  runId?: string;
  sourceKind?: string;
  kind?: string;
  /** Leave out the findings of one kind, such as the roots that hosts trust. */
  excludeKind?: string;
  /** Only the findings that still need a decision, or only the others. */
  state?: "open" | "closed";
  triageStatus?: DiscoveryTriageFilter;
  /** A172-L2: every finding that names one certificate or key fingerprint. */
  fingerprint?: string;
  /** Part of the finding's reference or of the comment on an SSH key. */
  query?: string;
  /** The first page also returns totals: the counts of every finding the other filters match. */
  totals?: boolean;
}
export type { DRPosture, DRDrill, RestoreNotice, PKISecretLeafRecovery, CertificateTakeBackRequest, CertificateTakeBackResult } from "./api-types.gen";
export type { UpgradePreflight } from "./api-types.gen";
export type { MDMCheckInWave, MDMCheckInWaveApproval, MDMCheckInWaveRequest, MDMCheckInWaveStart } from "./api-types.gen";
export type { ChangeApplication, ChangeApplyRequest, ChangeDraft, ChangeDraftRequest, ChangePlan, ChangeSet } from "./api-types.gen";
export type {
  AccessActivityExport,
  AccessActivityList,
  AccessAuthority,
  AccessBundle,
  AccessBundleGrantChange,
  AccessBundleRequest,
  AccessBundleStandingApproval,
  AccessBundleStandingApprovalRevoked,
  AccessRun,
  AccessRunIssued,
} from "./api-types.gen";
export type { AccessActivityFilter } from "./agentAccessApi";
export type { CryptoReadiness, CryptoReadinessAction, CryptoReadinessExport, CryptoReadinessRow, CryptoDependent } from "./api-types.gen";
export type { CertificateAssuranceRecord, AssuranceRecord } from "./api-types.gen";
export type { Governance, PolicyTry, PolicyTryRequest, NHIReviewItemRequest } from "./api-types.gen";
export type { KMIPClient, KMIPClientEnrollment, KMIPClientList, KMIPClientRegisterRequest } from "./api-types.gen";
export type { GraphAccessGrant, GraphAccessLink } from "./api-types.gen";
export type { DecoySecret, DecoySecretList, DecoySecretRegisterRequest } from "./api-types.gen";
export type { DeletedSecret, DeletedSecretList } from "./api-types.gen";
export type { MigrationPlannedCohort } from "./api-types.gen";
export type { SlackApp, SlackApprovalChannel, SlackChannelList, SlackInstallStart, SlackLinkCode, SlackLinkList } from "./api-types.gen";
export type { IdentityApplicationAlertPage, IdentityApplicationApprovalPage, IdentityApplicationView } from "./api-types.gen";
export type {
  SecretAccessExplain,
  SecretProject,
  SecretProjectCreateRequest,
  SecretProjectEnvironmentRequest,
  SecretProjectList,
  SecretProjectMemberRequest,
  SecretProjectRenameRequest,
  SecretPromotionPlan,
  SecretPromotionRequest,
  SecretRestorePlan,
  SecretRestoreRequest,
  SecretVersionBatchReceipt,
  SecretMigration,
  SecretMigrationList,
  SecretMigrationRequest,
  ChangeImpact,
  SecretScopedSync,
  SecretScopedSyncApplyRequest,
  SecretScopedSyncList,
  SecretScopedSyncModeRequest,
  SecretScopedSyncPlan,
  SecretScopedSyncReceipt,
  SecretScopedSyncRequest,
} from "./api-types.gen";
export type {
  DatabaseDecoy,
  DatabaseDecoyCreateRequest,
  DatabaseDecoyCreateResponse,
  DatabaseDecoyList,
  DecoyFile,
  DecoyFileList,
  DynamicSecretConfiguredProvider,
  KubernetesDecoy,
  KubernetesDecoyList,
  KubernetesDecoyRegisterRequest,
  KubernetesDecoyRegistration,
} from "./api-types.gen";
export type { BrokerAgentIdentityRevokeRequest } from "./api-types.gen";
export type {
  ValidityReadinessCertificate,
  ValidityReadinessExport,
  ValidityReadinessProfile,
  ValidityReadinessReport,
  ValidityReadinessStep,
} from "./api-types.gen";
export type { OwnershipConflictList, OwnershipConflict, OwnershipImportResult } from "./api-types.gen";
export type { CMDBReconcileRunNow, CMDBReconcileSchedule, CMDBReconcileScheduleInput } from "./api-types.gen";
export type { ControlPlaneKeygen, ControlPlaneKeygenInput } from "./api-types.gen";
export type { TenantLocalSigninPolicy, SingleOperator, SingleOperatorInput, TenantSetupChecklist, SetupIssuerSelection } from "./api-types.gen";
export type { UncertainDelivery, UncertainDeliveryList, UncertainDeliveryRelease, UncertainDeliveryReleaseInput } from "./api-types.gen";

/** Marks an approval as the tenant's only operator approving their own request; sent only from the distinct console action. */
export type SingleOperatorApprovalOptions = { singleOperator?: boolean };
export type { CertificateKeyAttestation } from "./api-types.gen";

/** A95: the customer's Provider-access policy. */
export interface ProviderAccessPolicy {
  edit_revision?: string;
  configured: boolean;
  require_tenant_consent: boolean;
  approvals: number;
  set_by?: string;
  set_at?: string;
  guidance: string;
}

/** A95: a Provider emergency request recorded under this tenant. */
export interface ProviderAccessRequest {
  grant_id: string;
  operator_email: string;
  reason: string;
  requested_at: string;
  expires_at: string;
  approvals: number;
  denied: boolean;
}

/** A95: one subject's decision on a Provider grant. */
export interface ProviderAccessConsent {
  grant_id: string;
  subject: string;
  approve: boolean;
  reason?: string;
  decided_at: string;
}
export type { IssuanceRequestList, IssuanceRequest, IssuanceRequestInput, IssuanceRequestPreparation, IssuanceRequestPreview } from "./api-types.gen";
export type { TicketIntakeInput, TicketIntakeSchedule, TicketIntakeScheduleList } from "./api-types.gen";
export type { MDMDeviceList, MDMDevice, MDMDeviceTrace, MDMPollSchedule, MDMPollScheduleInput, MDMPollScheduleList } from "./api-types.gen";
export type { AgentUpgradeCampaign } from "./api-types.gen";
export type { ACMEDNS01CAAPolicyEvidence, ACMEDNS01CAAPolicyRecord } from "./api-types.gen";
export type {
  ACMEDNS01QualificationCheck,
  ACMEDNS01QualificationPreview,
  ACMEDNS01QualificationRequest,
  ACMEDNS01QualificationRun,
  ACMEDNS01QualificationRunList,
} from "./api-types.gen";
export type { OutboxReconciliationConflict, OutboxReconciliationConflictList } from "./api-types.gen";
export type {
  CapabilityView,
  CapabilityViewItem,
  CapabilityViewStage,
  CapabilityViewActions,
  CapabilityUnavailableAction,
  CapabilityLicensePosture,
} from "./api-types.gen";
export type Owner = GenOwner;
export type { OwnershipException, OwnershipExceptionRequest, OwnershipExceptionRevokeRequest } from "./api-types.gen";
export type Issuer = GenIssuer;
export type ExternalCA = GenExternalCA;
export type ExternalCACheck = GenExternalCACheck;
export { newIdempotencyKey };
export type CADiscovery = CADiscoveryInventory;
export type Identity = GenIdentity;
export type IdentityTransitionPreview = GenIdentityTransitionPreview;
export interface IdentityStatusCounts {
  total: number;
  by_status: Record<string, number>;
}
export type ADCSPosture = GenADCSPosture;
export type ADCSIssuerHealth = GenADCSIssuerHealth;
export type ADCSIssuerHealthList = GenADCSIssuerHealthList;
export type ADCSModernizePlan = GenADCSModernizePlan;
export type ADCSModernizeRequest = GenADCSModernizeRequest;
export type ADCSModernizeResult = GenADCSModernizeResult;
export type ADCSDriftHistory = GenADCSDriftHistory;
export type ADCSInventorySource = GenADCSInventorySource;
export type ADCSEnrollmentService = GenADCSEnrollmentService;
export type ADCSDatabaseList = GenADCSDatabaseList;
export type ADCSDatabaseCollectRequest = GenADCSDatabaseCollectRequest;
export type ADCSDatabaseCollection = GenADCSDatabaseCollection;
export type ADCSTemplate = GenADCSTemplate;
export type Agent = GenAgent;
export type AgentList = GenAgentList;
export type EnrollmentPlanPreview = GenEnrollmentPlanPreview;
export type EnrollmentToken = GenEnrollmentToken;
export type EnrollmentTokenRequest = GenEnrollmentTokenRequest;
export type Attestation = GenAttestation;
export type AttestedSVID = GenAttestedSVID;
export type AttestedSVIDPreview = GenAttestedSVIDPreview;
export type BrokerAgentIdentity = GenBrokerAgentIdentity;
export type { BrokerAgentIdentityHistory, BrokerAgentIdentityHistoryList, BrokerAgentIdentityPreview };
export interface BrokerHistoryQuery {
  limit?: number;
  cursor?: string;
  q?: string;
  method?: string;
  state?: BrokerAgentIdentityHistory["state"];
}
export type CBOMAsset = GenCBOMAsset;
export type {
  PQCPilot,
  PQCPilotList,
  PQCPilotStartRequest,
  PQCMigrationCampaign,
  PQCMigrationCampaignCloseRequest,
  PQCMigrationCampaignClosure,
  PQCMigrationCampaignFinding,
  PQCMigrationCampaignList,
  PQCMigrationCampaignReadinessRequest,
  PQCMigrationCampaignStartRequest,
  PQCMigrationCampaignUpdateRequest,
  PQCMigrationFindingDispositionRequest,
};
// These four shapes come from internal/pqcmigration's runtime OpenAPI schemas. They
// intentionally remain beside the browser client rather than in the core SDK
// golden: a core-only binary does not mount or advertise licensed routes.
export interface PQCMigrationRequest {
  asset_ids: string[];
  target_algorithm: "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
  protocol: "acme" | "host-csr";
  rollback_on_failure: boolean;
  tls_bindings?: Array<{
    asset_id: string;
    target_id: string;
    desired: {
      minimum_version: string;
      cipher_suites: string[];
      key_exchange_groups: string[];
    };
  }>;
  certificate_bindings?: Array<{ asset_id: string; identity_id: string; target_id: string }>;
}

export interface PQCMigrationPlanReissue {
  asset_id: string;
  identity_id: string;
  target_id: string;
  predecessor_fingerprint: string;
  location: string;
  current_algorithm: string;
  target_algorithm: string;
  effective_algorithm: string;
  protocol: string;
  rollback_on_failure: boolean;
  // A hybrid leaf's move to pure ML-DSA, held until the identity's
  // relying-party acknowledgment quorum is met.
  cutover?: boolean;
}

export interface PQCMigrationPlanResidual {
  id: string;
  status: string;
  reason: string;
}

export interface PQCMigrationPlan {
  reissues: PQCMigrationPlanReissue[];
  tls_rollouts: Array<{
    asset_id: string;
    location: string;
    finding_kind: string;
    target_id: string;
    rollback_on_failure: boolean;
  }>;
  residuals: PQCMigrationPlanResidual[];
  reissue_count: number;
  tls_rollout_count: number;
}

export interface PQCMigrationRun {
  run_id: string;
  queued: number;
  certificate_reissues_queued: number;
  certificate_cutovers_awaiting_acknowledgment?: number;
  tls_findings_queued: number;
  target_algorithm: string;
  effective_algorithm: string;
  protocol: string;
  rollback_configured: boolean;
  migration_progress: CBOMMigrationProgress;
  queued_at: string;
}

export interface PQCMigrationFindingProgress {
  certificate_fingerprint?: string;
  target_algorithm?: string;
  effective_algorithm?: string;
  run_id: string;
  asset_id: string;
  finding_kind: string;
  target_id: string;
  target_revision: string;
  connector: string;
  status: string;
  host_readback?: {
    served: {
      address: string;
      server_name: string;
      tls_version: number;
      cipher_suite: number;
      key_exchange_group?: string;
      leaf_fingerprint: string;
    };
    agent_id: string;
    job_id: number;
    attempt: number;
    evidence_digest: string;
    receipt_statement: string;
    receipt_signature: string;
    receipt_signer_fingerprint: string;
  };
  certificate_readback?: {
    transcript: {
      Address: string;
      ServerName: string;
      Vantage: string;
      Reached: boolean;
      ExpectedFingerprint: string;
      ObservedFingerprint: string;
      Mismatch: string;
    };
    agent_id: string;
    job_id: number;
    attempt: number;
    evidence_digest: string;
    receipt_statement: string;
    receipt_signature: string;
    receipt_signer_fingerprint: string;
  };
  failure?: string;
  updated_at: string;
}

export interface PQCMigrationProgress {
  issued?: number;
  rollback_unverified?: number;
  awaiting_acknowledgment?: number;
  run_id: string;
  total: number;
  queued: number;
  applied: number;
  failed: number;
  rolled_back: number;
  findings: PQCMigrationFindingProgress[];
}

export interface PQCMigrationRollback {
  run_id: string;
  queued: number;
  reason: string;
  migration_progress: CBOMMigrationProgress;
  queued_at: string;
}
export type AIAnswer = GenAIAnswer;
export type AIStatus = GenAIStatus;
export type CredentialRisk = GenCredentialRisk;
export type ContextualRiskPriorities = GenContextualRiskPriorities;
export type UrgentRiskSummary = GenUrgentRiskSummary;
export type ContextualRiskPriority = GenContextualRiskPriority;
export type Approval = GenApproval;
export type ApprovalAction = ApprovalRequest["action"];
export type PendingApprovalStatus = GenPendingApprovalRequest["status"];

/** AUD-77: one immutable approval intent served by the control plane.
 *
 * The request id says which approval object an operator is deciding. The
 * digest binds that decision to the exact resource version and operation
 * intent, so a later lifecycle change cannot silently reuse an older vote.
 * These aliases stay mechanically bound to the served OpenAPI schema. */
export type PendingApprovalRequest = GenPendingApprovalRequest;
export type PendingApprovalRequestList = GenApprovalRequestList;
export type ApprovalRequestDecision = GenApprovalDecision;
export type SecretApproval = GenSecretApproval;
export type SecretApprovalRequest = GenSecretApprovalRequest;
export type SecretApprovalAction = GenSecretApprovalRequest["action"];
export type AuditEvent = GenAuditEvent;
export type AuditWindow = AuditEventList;
export type AuditReadableEvent = NonNullable<AuditWindow["readable_events"]>[number];
export type Profile = GenProfile;
export type { ProfileEditApprovalList, ProfileEditApprovalRecord };
export type ProfileMutationResult = Profile | ProfileApprovalResponse;
export type IssueCertificateInput = {
  name: string;
  /** A complete, currently attested owner. Issuance never invents a bare
   * owner because that creates a certificate that deployment must reject. */
  ownerId: string;
  issuerId?: string;
  wildcardBlastRadiusAcknowledged?: boolean;
  /** A PKCS#10 request the operator generated on the host that will use the
   * certificate. When supplied, trstctl signs it and generates no key, so the
   * private key never reaches the control plane. Omitting it uses the deprecated
   * server-side keygen path. */
  subjectCSRPEM?: string;
};
export type {
  SecretRotationScheduleRun,
  MDMSCEPChallengeRotationPreview,
  MDMSCEPPolicyRequest,
  MDMSCEPPolicy,
  MDMSCEPPolicyPreview,
  AccessChangeDecisionRequest,
  AccessChangeRequest,
  AccessChangeRequestCreateRequest,
  AccessChangeRequestList,
  ACMEARIPosture,
  ACMEAccount,
  ACMEAccountList,
  ACMEEABCredential,
  ACMEEABPolicyUpdate,
  ACMEEABPosture,
  ACMEEABRotationRequest,
  ACMEOperatorPlan,
  ACMEOrder,
  ACMEOrderList,
  AgentJobPosture,
  BulkheadStats,
  RenewalSLO,
  OperationLedgerItem,
  OperationLedgerPage,
  OperationLedgerDetail,
  OperationsDashboard,
  IdentityRevocationReport,
  IssuerCapabilityMatrix,
  RevocationNotices,
  ACMEDNS01Preflight,
  ACMEDNS01PreflightRequest,
  ACMEDNS01ProviderCatalog,
  ACMEDNS01ProviderCatalogItem,
  ACMEDNS01ProviderConfig,
  ACMEDNS01ProviderConfigList,
  ACMEUpstreamAuthorizationList,
  EndpointVerification,
  EndpointVerificationList,
  EndpointKeyCustodyList,
  EnrollmentDiagnostic,
  EnrollmentDiagnosticList,
  EnrollmentDiagnosticVerification,
  ACMEDNS01ProviderConfigRequest,
  ActiveActiveIssuancePlan,
  AgentCertRevocation,
  AgentCertRevocationRequest,
  APIToken,
  APITokenCreateRequest,
  APITokenCreateResponse,
  APITokenList,
  OwnAPIKeyRequest,
  PersonalKeySetting,
  AuditAnchoringStatus,
  AuditArchiveDownload,
  AuditArchiveSegment,
  AuditArchiveSegmentList,
  AuditBundle,
  TSACertificate,
  TSACertificateList,
  TSARotation,
  AuditFeed,
  AuditFeedList,
  AuditFeedPreview,
  AuditFeedRequest,
  BreakglassAuthorityReceipt,
  BreakglassAuthorityReceiptList,
  BreakglassBundle,
  BreakglassCeremony,
  BreakglassCrossSign,
  BreakglassCrossSignRequest,
  BreakglassIssueExecutionRequest,
  BreakglassIssueIntentRequest,
  BreakglassIssuePlanPreview,
  BreakglassIssueReceipt,
  BreakglassIssueReceiptList,
  BreakglassIssueRequest,
  BreakglassIssueResponse,
  BreakglassReconcileRequest,
  BreakglassReconcileResponse,
  BreakglassRotation,
  BreakglassRotationIntent,
  BreakglassRotationRequest,
  BulkRevokeRequest,
  BulkRevokeResult,
  CAAuthority,
  CAAuthorityList,
  CAAuthorityRevocation,
  CAAuthorityRevokeRequest,
  CAAuthorityRotation,
  CAAuthorityRotationPlanPreview,
  CAAuthorityRotationRequest,
  CACrossSign,
  CACrossSignRequest,
  CACeremonyPlanPreview,
  CACeremonyStartRequest,
  CACreateIntermediateRequest,
  CACreateOfflineIntermediateCSRRequest,
  CACreateRootRequest,
  CAImportExistingRequest,
  CAImportOfflineIntermediateRequest,
  CAImportOfflineRootRequest,
  CAIntermediateCSR,
  CAIssuedIntermediate,
  CAIssuedLeaf,
  CAIssueIntermediateRequest,
  CAIssueLeafRequest,
  CALeafEvaluation,
  CAOfflineRootRekey,
  CAOfflineRootRekeyRequest,
  CAOfflineCrossSignImportRequest,
  CAKeyCeremony,
  CASignedIntermediateList,
  CAUpstreamStandingApproval,
  CAUpstreamStandingApprovalGrantRequest,
  CBOMImport,
  CBOMInventory,
  CBOMCycloneDXExport,
  ApplicationCatalogReview,
  ApplicationEstate,
  ApplicationEstateIdentity,
  ApplicationCatalogComparison,
  ApplicationTicketSelection,
  ApplicationTicketStatus,
  CBOMMigrationProgress,
  CBOMScan,
  CBOMScanPreview,
  CBOMScanRequest,
  CloudSecretManagerIntegration,
  CodeSigningKeyCertificate,
  CodeSigningIdentity,
  CodeSigningIdentityList,
  CodeSigningKeylessRequest,
  CodeSigningPreview,
  CodeSigningRequest,
  CodeSigningSignature,
  ComplianceEvidencePack,
  ComplianceInventoryReport,
  ComplianceReportSchedule,
  ComplianceReportScheduleList,
  ComplianceReportSchedulePreview,
  ComplianceReportScheduleRequest,
  ComplianceReportRun,
  ComplianceReportRunList,
  ConnectorCatalog,
  ConnectorCatalogItem,
  ConnectorDelivery,
  HostDeliveryRetry,
  HostDeliveryRetryAccepted,
  ConnectorDeliveryList,
  ConnectorTargetActionRequest,
  CoverageCandidate,
  CoverageCandidates,
  EndpointContainmentPreview,
  EndpointContainmentRequest,
  EndpointRecoveryCheck,
  EndpointRecoveryCheckRequest,
  InstallationCheck,
  InstallationCheckPreview,
  InstallationCheckRequest,
  VerificationAddressConfirmation,
  VerificationSuggestions,
  EndpointRecoveryReadiness,
  KeyCompromisePlan,
  KeyCompromiseExecutionRequest,
  KeyCompromiseResult,
  KeyCompromiseRetryRequest,
  RelayPluginRuntime,
  RelayPluginModuleInput,
  CRLDistribution,
  CRLDistributionList,
  RevocationCachePosture,
  RevocationHealth,
  RevocationProbeNow,
  RevocationRelayWait,
  RevocationRelayWaits,
  DeploymentTarget,
  DeploymentTargetList,
  DeploymentTargetRequest,
  IdentityRenewalResumeRequest,
  DiscoveryCapability,
  DiscoveryCapabilityCatalog,
  DiscoveryCapabilityField,
  DiscoveryCapabilityProvider,
  DiscoveryCoverage,
  DiscoveryFinding,
  DiscoveryFindingList,
  DiscoveryFindingResolutionRequest,
  DiscoveryFindingTriageRequest,
  DistrustedRootRemovalRequest,
  DiscoveryMonitoring,
  DiscoveryPlanPreview,
  DiscoveryRun,
  DiscoveryRunList,
  DiscoveryRunRequest,
  DiscoverySchedule,
  DiscoveryScheduleList,
  DiscoveryScheduleRequest,
  DiscoverySegment,
  DiscoverySegmentCoverage,
  DiscoverySegmentRequest,
  DiscoverySource,
  DiscoverySourceList,
  DiscoverySourceRequest,
  DriftRemediation,
  DriftRemediationDecision,
  DriftRemediationDecisionRequest,
  DriftRemediationFinding,
  DynamicLease,
  DynamicLeaseHistory,
  DynamicLeaseReceipt,
  DynamicLeasePreview,
  DynamicLeaseRenewRequest,
  DynamicLeaseRequest,
  DynamicSecretProviderCatalog,
  HoneyToken,
  HoneyTokenCreateRequest,
  HoneyTokenCreateResponse,
  HoneyTokenList,
  AWSHoneyAccountCatalog,
  AWSHoneyToken,
  AWSHoneyTokenList,
  AWSHoneyTokenCreateRequest,
  AWSHoneyTokenCreateResponse,
  AWSHoneyTokenPreview,
  AWSHoneyTokenDetail,
  EnterpriseSupportStatus,
  EphemeralAPIKey,
  EphemeralAPIKeyPreview,
  EphemeralAPIKeyRequest,
  EphemeralApproval,
  EphemeralApprovalRequest,
  EphemeralCredential,
  EphemeralCredentialPreview,
  EphemeralCredentialRequest,
  EventProtectionAccepted,
  EventProtectionPlan,
  EventProtectionRequest,
  EventProtectionStatus,
  ADCSPendingRequests,
  ExternalCAHeldIssue,
  ExternalCAHeldIssueResume,
  ExternalCAIssuedCertificate,
  ExternalCAIssueRequest,
  FleetReissuanceActionRequest,
  FleetReissuanceEvidence,
  FleetReissuancePreview,
  FleetReissuanceRequest,
  EvidenceReport,
  FleetReissuanceRun,
  FleetReissuanceRunList,
  FleetReissuanceTakeBackRequest,
  GraphImpact,
  GraphTrustStores,
  MigrationAssessment,
  MigrationCohortPlan,
  MigrationRun,
  MigrationRunActionRequest,
  MigrationRunList,
  MigrationRunStartPending,
  MigrationRunStartRequest,
  UnownedQueue,
  RetirementChecklist,
  GraphNode,
  GraphPath,
  GraphQueryResult,
  GraphReachable,
  GraphReachers,
  GraphResponse,
  IdentityCloseItem,
  IdentityCloseRequest,
  IdentityCloseResult,
  IdentityHandOverRequest,
  IdentityHandOverResult,
  IdentityTakeBackRequest,
  IdentityTakeBackResult,
  HandedOverList,
  IdentityProfileRequest,
  IdentityProfileResult,
  IdentityConnectorTargetRequest,
  IncidentExecution,
  IncidentExecutionList,
  IncidentExecutionRequest,
  IssuerRequest,
  ITSMTicket,
  KubernetesCSRSupport,
  KubernetesCertManagerRequests,
  KubernetesSecretOperator,
  KubernetesTrustBundleDistribution,
  KubernetesTrustRollout,
  KubernetesTrustRolloutList,
  KubernetesTrustRolloutRequest,
  MachineAuthMethod,
  MachineAuthMethodList,
  MachineAuthMethodOverride,
  MachineLoginPreview,
  MachineLoginPreviewRequest,
  MachineLoginRequest,
  MachineLoginResponse,
  MachineSession,
  MachineSessionList,
  ManagedKey,
  ManagedKeyOperation,
  ManagedKeyRecord,
  ManagedKeyRecordList,
  ManagedKeyCustodyPlan,
  ManagedKeyGenerateRequest,
  ManagedKeyGenerationPreview,
  ManagedKeyGenerationPreviewRequest,
  ManagedOfferingStatus,
  ManagedTenant,
  ManagedTenantProvisionRequest,
  MDMSCEPChallengeRotated,
  MDMSCEPPolicyList,
  MDMSCEPStatus,
  Member,
  MemberList,
  MemberProfileRequest,
  MemberRequest,
  NHIComplianceReport,
  NHIDecommissionRequest,
  NHIDecommissionResponse,
  NHIExposurePosture,
  NHIExposureProbeRequest,
  NHIExposureProbeResult,
  NHIAttackPathRequest,
  NHIAttackPathResult,
  OAuthProviderActionRequest,
  OAuthProviderActionResult,
  CloudKeyReplaceRequest,
  CloudKeyActionResult,
  FindingAnnotationRequest,
  FindingAnnotationResult,
  NHIExposureAttackPath,
  NHIPostureAutomation,
  NHIInventory,
  BrokerAgent,
  BrokerAgentList,
  BrokerAgentRegistrationRequest,
  BrokerAgentResult,
  BrokerAgentWithdrawal,
  BrokerAgentWithdrawalPreview,
  WorkloadRevocationPlan,
  NHIInventoryItem,
  NHIOverPrivilegePosture,
  NHIPolicyCompliance,
  NHIReviewCampaign,
  NHIReviewCampaignList,
  NHIReviewCampaignStartRequest,
  NHIReviewDecisionRequest,
  NHIReviewRevocationRetryRequest,
  NHIReviewItem,
  NHIShadowPosture,
  NHIStalePosture,
  NHIStaleHandoffRequest,
  NHIStaleHandoffResult,
  NHIStaticPosture,
  Notification,
  NotificationChannel,
  NotificationChannelList,
  HomeAttention,
  NotificationChannelRequest,
  NotificationChannelTest,
  NotificationChannelTestRequest,
  NotificationList,
  NotificationRoutingPolicy,
  NotificationRoutingPolicyList,
  NotificationRoutingPolicyPreview,
  NotificationRoutingPolicyRequest,
  NotificationRoutingPreview,
  OffboardMemberRequest,
  OffboardMemberResponse,
  OIDCMappingStatus,
  OutboxCircuit,
  OutboxCircuitList,
  OwnerRemediationAcceptRequest,
  OwnerRemediationQueue,
  OwnerRemediationRun,
  OwnershipAssignmentRequest,
  OwnershipAssignmentResult,
  OwnerResponsibility,
  OwnerRoleAnswerRequest,
  OwnerRoleAnswerResult,
  OwnerRoleAskResult,
  OwnerRoleRequestList,
  OwnershipAttribution,
  OwnershipAttributionItem,
  PAMApprovalRequest,
  PAMOwnRequest,
  PAMOwnRequestList,
  PAMCommandAction,
  PAMCommandActionList,
  PAMCommandRule,
  PAMCommandPolicy,
  PAMRequestProgress,
  PAMSession,
  PAMSessionActivationRequest,
  PAMSessionList,
  PAMSessionRequest,
  PAMTarget,
  PAMTargetList,
  PAMDiscoverySource,
  PAMDiscoverySourceList,
  PAMDiscoveryRun,
  PAMDiscoveredAccount,
  PAMDiscoveredAccountList,
  PAMDiscoveryImportRequest,
  PAMDiscoveryImportReview,
  PAMImportedAccountList,
  PAMServiceDependentHost,
  PAMServiceDependentHostList,
  PAMServiceDependentScan,
  PAMWindowsLocalAccountScan,
  PAMWindowsLocalAccountHostList,
  PAMWindowsLocalAccountScanList,
  PAMServiceReconciliationApprovalRequest,
  PAMServiceReconciliationApproval,
  PAMServiceReconciliationReview,
  PAMServiceReconciliationPendingReview,
  PAMServiceDependentReviewOpenRequest,
  PAMServiceDependentReview,
  PAMServiceDependentReviewPageRequest,
  PAMServiceDependentReviewPage,
  PAMServiceDependentReviewSealRequest,
  PAMServiceDependentRecoveryReview,
  PAMServiceDependentRecoveryRequest,
  PAMServiceDependentRecoveryQueued,
  PAMServiceDependentRotationPreviewRequest,
  PAMServiceDependentRotationPreview,
  PAMServiceDependentRotationRequest,
  PAMServiceDependentRotationView,
  PAMServiceDependentRotationStepList,
  PAMCheckout,
  PAMCheckoutList,
  PAMCheckoutRequest,
  PAMCheckoutReveal,
  PAMCheckoutRevealRequest,
  PAMCheckoutReview,
  PAMEmergencyCheckout,
  PAMEmergencyGrant,
  PAMEmergencyGrantList,
  PAMEmergencyReviewRequest,
  PAMEmergencyResponders,
  PAMEmergencySessionRequest,
  PAMSignIn,
  PAMSignInList,
  PAMRecordingSearchHit,
  PAMRecordingSearchResult,
  PAMAccountFlag,
  PAMAccountFlagList,
  PAMAccountActionRequest,
  PAMAccountActionReview,
  PAMTargetRequest,
  PAMTargetUpdateRequest,
  PAMQueryRequest,
  PAMQueryResult,
  PAMSessionPods,
  PAMTerminal,
  PAMTerminalList,
  PAMTerminalOutput,
  PAMTerminalRequest,
  PKISecret,
  PKISecretPreview,
  PKISecretRequest,
  PlatformDistributionStatus,
  PolicyDryRun,
  PolicyDryRunRequest,
  PolicyVersion,
  PolicyVersionActionRequest,
  PolicyVersionList,
  PolicyVersionRequest,
  ProtocolProfileStatus,
  ProfileApprovalResponse,
  ProfileRestorePreview,
  ProfileRestoreRequest,
  PrivacyArchiveErasureAttestation,
  PrivacyArchiveErasureAttestationList,
  PrivacyArchiveErasureAttestationRequest,
  PrivacyCatalog,
  PrivacyRetentionPreview,
  PrivacyRetentionRun,
  PrivacyRetentionRunList,
  PrivacySubjectErasure,
  PrivacySubjectErasureList,
  PrivacySubjectErasurePreview,
  PrivacySubjectErasureRequest,
  PrivacySubjectExport,
  PrivacySubjectExportRequest,
  RemediationPlaybook,
  RemediationPlaybookCatalog,
  RemediationPlaybookRun,
  RemediationPlaybookRunList,
  RemediationPlaybookRunRequest,
  ResponseIntegrationDispatch,
  ResponseIntegrationDispatchRequest,
  RogueCertificateFinding,
  RogueCertificatePosture,
  RogueCertificateRevokeRequest,
  RogueIssuerRevocation,
  Role,
  RoleList,
  TenantCustomRoleRequest,
  LifecycleAutomationPlan,
  RotationRun,
  RotationRunList,
  ScaleOrchestrationPlan,
  SecretAccessPreview,
  SecretAccessPreviewRequest,
  SecretImportRequest,
  SecretImportResponse,
  SecretDeliveries,
  SecretMeta,
  SecretMetaList,
  SecretStoreCreatePreview,
  SecretHistory,
  SecretRecoverRequest,
  SecretRepositoryScanPosture,
  SecretRepositoryWebhookReceipt,
  SecretRepositoryWebhookRequest,
  SecretCreateRequest,
  SecretRotateRequest,
  SecretRotation,
  SecretRotationDueRun,
  SecretRotationPreview,
  SecretRotationRequest,
  SecretStaticRotation,
  SecretStaticRotationList,
  SecretRotationSchedule,
  SecretRotationScheduleList,
  SecretRotationScheduleRequest,
  SecretScan,
  SecretScanPreview,
  SecretScanRequest,
  SecretSync,
  SecretSyncJob,
  SecretSyncReconcileRequest,
  SecretSyncReconcileResult,
  SecretSyncPreview,
  SecretSyncRequest,
  SecretSyncTargetCatalog,
  SecretSyncWorkloadIdentitySource,
  SecretSyncWorkloadIdentitySourceList,
  SecretSyncWorkloadIdentitySourceRequest,
  SecretValue,
  SecretWorkloadInjection,
  ServiceNowTicketRequest,
  ShareRedeemRequest,
  SharePreview,
  SharePreviewRequest,
  ShareRequest,
  ShareToken,
  ShareValue,
  SystemReadout,
  TenantKeyDomainMigrateRequest,
  TenantKeyDomainRotateRequest,
  TenantKeyDomainSealReceipt,
  TenantKeyDomainStatus,
  DeploymentKEKRotateRequest,
  DeploymentKEKStatus,
  SSHAttestedUserCert,
  SSHAttestedUserCertPreview,
  SSHAttestedUserCertRequest,
  SSHCertificate,
  SSHCertificatePreview,
  SSHCertificateRequest,
  SSHFleetInventory,
  SSHHostCertificate,
  SSHHostRetirement,
  SSHHostRetireRequest,
  SSHHostTrust,
  SSHHostTrustView,
  SSHKRLFleet,
  SSHKRLHost,
  SSHRevokeCertificateRequest,
  SSHStatus,
  SSHTrustFleetPreview,
  SSHTrustFleetPreviewInput,
  SSHTrustFleetPlanInput,
  SSHTrustFleetApproval,
  SSHTrustFleetRollout,
  SSHTrustFleetList,
  SSHTrustFleetStartInput,
  SSHTrustRollout,
  SSHTrustRolloutRequest,
  ThirdPartySecretScanIngestRequest,
  ThirdPartySecretScanPosture,
  ThirdPartySecretScanReceipt,
  TransitCiphertext,
  TransitDecryptRequest,
  TransitEncryptRequest,
  TransitHMAC,
  TransitHMACRequest,
  TransitKey,
  TransitKeyList,
  TransitKeyRequest,
  TransitKeyVersionList,
  TransitPlaintext,
  TransitPosture,
  TransitRewrapRequest,
  TransitRotateRequest,
  TransitSignature,
  TransitSignRequest,
  TransitVerify,
  TransitVerifyRequest,
  UnvaultedSecretPosture,
  WorkloadAttesterTrustSource,
  WorkloadAttesterTrustSourceList,
  WorkloadAttesterTrustSourceRequest,
  WorkloadAttesterTrustSourceRevoked,
  WorkloadAttesterTrustSourceRevokeRequest,
  WorkloadAttesterTrustSourceRotated,
  WorkloadAttesterTrustSourceRotateRequest,
  WorkloadAttesterTrustSourceTestRequest,
  WorkloadAttesterTrustSourceTestResult,
};
// TransitionTo is the set of lifecycle targets the served contract accepts; the UI's
// transition actions are typed against it so an invalid target fails the build.
export type TransitionTo = TransitionRequest["to"];

// Me is the browser-session principal returned by GET /auth/me. It is NOT a REST
// component schema (it comes from the auth/session layer, not the resource API), so it
// is hand-written here rather than generated — and stays minimal by design (subject +
// tenant; no token/secret ever crosses to the client; SURFACE-I01).
export interface Me {
  local_reauthentication?: boolean;
  signed_in_at?: string;
  can_invite_administrator?: boolean;
  /** Set in a provider's work session: whose workspace this is and until when. */
  provider_work?: { workspace: string; role: string; expires_at: string };
  passkey_enrollment?: "available" | "server_name_required";
  subject: string;
  tenant_id: string;
  email?: string;
  roles?: string[];
  permissions?: string[];
  locale?: string;
  time_zone?: string;
}

/** Public, boolean-only browser bootstrap metadata. No IdP endpoint, issuer,
 * tenant mapping, license content, or other pre-auth configuration detail is
 * included. */
export interface AuthMethods {
  oidc: boolean;
  saml: boolean;
  ldap: boolean;
  /** Kerberos/GSSAPI browser login is mounted (A79); absent on older servers. */
  kerberos?: boolean;
  /** NTLM browser login through a domain-joined helper is mounted (A80). */
  ntlm?: boolean;
  /** The LDAP self-service password change route is mounted (A81). */
  ldap_password_change?: boolean;
  /** Passphrase sign-in is available: the first administrator has claimed the install. */
  local?: boolean;
  local_passkey?: boolean;
  /** The install is unclaimed and waiting for its first administrator. */
  local_setup?: boolean;
  /** Boolean-only public preflight. Provider identity, license, and customer
   * metadata remain inside the separately authenticated Provider plane. */
  provider_plane: boolean;
}

export interface AuditQuery {
  /** Server-owned selector. Unknown values are rejected, never made unscoped. */
  tool?: string;
  featureID?: string;
  action?: string;
  type?: string;
  since?: string;
  until?: string;
  asOf?: number;
  q?: string;
  /** A name, identity ID, certificate ID, serial or fingerprint: every record about it. */
  about?: string;
  /** "all" is for an export, which holds every matching event and not one page of the list. */
  limit?: number | "all";
  window?: "earliest" | "latest";
  /** Where a numbered part of a large export starts, and the chain head that it continues. */
  after?: number;
  chainFrom?: string;
}

export interface RiskQuery {
  sort?: "score" | "expiry";
  minScore?: number;
  /** The least privilege to list. */
  privilege?: "low" | "standard" | "high" | "critical";
  owner?: "active" | "inactive";
  /** Rows to return. The counts of the answer cover all rows. */
  limit?: number;
}

export interface ProtocolRuntimeStatus {
  protocol: string;
  endpoint: string;
  enabled: boolean;
  served: boolean;
  status_code?: number;
  detail?: string;
}

export interface ProtocolRuntimeStatusList {
  source: "public_responder_probe";
  checked_at: string;
  items: ProtocolRuntimeStatus[];
}

export type ESTQualificationCheckID = "ca-chain" | "csr-rules" | "auth-gate";

export interface ESTQualificationCheck {
  id: ESTQualificationCheckID;
  method: "GET" | "POST";
  endpoint: string;
  expected: string;
  status_code?: number;
  passed: boolean;
  detail: string;
}

export interface ESTQualificationResult {
  checked_at: string;
  passed: boolean;
  checks: ESTQualificationCheck[];
}

export type SCEPQualificationCheckID = "capabilities" | "ca-material" | "empty-message-gate";

export interface SCEPQualificationCheck {
  id: SCEPQualificationCheckID;
  method: "GET" | "POST";
  endpoint: string;
  expected: string;
  status_code?: number;
  passed: boolean;
  detail: string;
}

export interface SCEPQualificationResult {
  checked_at: string;
  passed: boolean;
  checks: SCEPQualificationCheck[];
}

/** Which CA answers SCEP clients: the managed CA that signs the devices, or the built-in issuing CA. */
export interface SCEPIssuer {
  served: boolean;
  ca: "managed" | "built_in";
  fallback?: string;
  detail: string;
}

export interface CMPQualificationCheck {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
  recovery?: string;
}

export interface CMPQualification {
  checked_at: string;
  ready: boolean;
  effect_free: boolean;
  endpoint: string;
  profile: string;
  binding_mode: "subject-bound" | "registration-authority";
  client_trust_anchor_count: number;
  checks: CMPQualificationCheck[];
  preview_writes: string[];
  preview_external_effects: string[];
  preview_signer_calls: string[];
  proof: string[];
  blockers: string[];
}

export interface TSAQualificationCheck {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
  recovery?: string;
}

export interface TSAQualification {
  checked_at: string;
  ready: boolean;
  effect_free: boolean;
  endpoint: string;
  policy_oid: string;
  checks: TSAQualificationCheck[];
  preview_writes: string[];
  preview_external_effects: string[];
  preview_signer_calls: string[];
  proof: string[];
  blockers: string[];
}

export interface SPIFFEQualificationCheck {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
  recovery?: string;
}

export interface SPIFFEHostCertificate {
  serial: string;
  not_after: string;
  agent: string;
  issued_at: string;
}

export interface SPIFFEHostEntry {
  spiffe_id: string;
  agent: string;
  agent_serving: boolean;
  last_certificate?: SPIFFEHostCertificate;
}

export interface SPIFFEQualification {
  checked_at: string;
  ready: boolean;
  effect_free: boolean;
  trust_domain: string;
  socket_uri: string;
  transport: "unix";
  socket_mode: string;
  registration_entry_count: number;
  hybrid_svids: boolean;
  local_socket_deprecated: boolean;
  local_workloads_served: boolean;
  supported_operations: string[];
  host_agents_serving: number;
  host_entries: SPIFFEHostEntry[];
  checks: SPIFFEQualificationCheck[];
  preview_writes: string[];
  preview_external_effects: string[];
  preview_signer_calls: string[];
  proof: string[];
  blockers: string[];
  client_boundary: string;
}

export type EditionTier = "community" | "enterprise" | "provider";
export type EditionState = "community" | "active" | "grace" | "read_only";
export type FeatureMode = "enabled" | "read_only" | "off";

export interface EditionFeature {
  name: string;
  tier: EditionTier;
  licensed: boolean;
  mode: FeatureMode;
}

export interface UsageMeterDefinition {
  name: string;
  classification: string;
  primary_billable: boolean;
  notes?: string;
}

export interface EditionPackagingEntry {
  id: string;
  name: string;
  column: string;
  buyer_fit: string;
  license_boundary: string;
  billing: string;
  included: string[];
}

export interface EditionPackaging {
  category_label: string;
  positioning: string;
  billable_unit: string;
  provider_billing_unit: string;
  no_per_certificate_billing: boolean;
  no_ephemeral_identity_billing: boolean;
  certificate_counters_classification: string;
  managed_boundary: string;
  commercial_posture: string;
  bundled_non_production_deployments: number;
  non_production_support_posture: string;
  evidence_rail: string[];
  editions: EditionPackagingEntry[];
  meters: UsageMeterDefinition[];
}

export interface FIPSStatus {
  module_active: boolean;
  required: boolean;
  self_test_passed: boolean;
  capability_id?: string;
  validated_module_path?: boolean;
  standard?: string;
  module?: string;
  build_target?: string;
  runtime_activation?: string[];
  ci_gate?: string;
  crypto_boundary?: string;
  product_certification_residual?: string;
}

export interface EditionsInfo {
  tier: EditionTier;
  state: EditionState;
  customer?: string;
  license_id?: string;
  install_id?: string;
  not_before?: string;
  not_yet_valid?: boolean;
  expires_at?: string;
  read_only_at?: string;
  deployment_entitlement?: {
    deployment_id?: string;
    environment: "production" | "non_production";
    production_units_consumed: number;
    bundled_non_production_deployments: number;
    registered_non_production_deployments: number;
    non_production_slots_remaining: number;
  };
  tenant_band?: number;
  managed_customer_band?: number;
  rights?: Array<"self_host" | "managed_service" | "resale">;
  features: EditionFeature[];
  fips: FIPSStatus;
  packaging: EditionPackaging;
}

// AUD-42: this licensed command is intentionally typed beside the shared HTTP
// client. Community builds can still compile the thin client, but an unlicensed
// server has no POST route and therefore fails closed before any command exists.
export interface CARetirementStatementRequest {
  final_epoch: number;
  operator: string;
  not_after: number;
}
export interface CARetirementStatement {
  statement: string;
  statement_sha256: string;
  key_class: string;
}
export interface CARetirementApproval {
  operator: string;
  not_after: number;
  signature: string;
}

export interface CARetirementRequest {
  approvals?: CARetirementApproval[];
  final_epoch: number;
  confirm_irreversible: true;
}

export interface CARetirementReceipt {
  key_id: string;
  command_event_id: string;
  status: string;
  ledger_position: number;
  final_epoch: number;
}

export interface CARetirementRetryRequest {
  command_event_id: string;
  expected_attempts: number;
  reason: string;
  confirm_irreversible: true;
}

export interface CARetirementRetryReceipt {
  key_id: string;
  command_event_id: string;
  grant_event_id: string;
  outbox_id: number;
  attempts_before: number;
  attempt_limit: number;
  status: string;
}

export interface CAKeyDependentReleaseRequest {
  certificate_id: string;
  expected_certificate_sha256: string;
  ceremony_id: string;
  reason: "expired-requester-custody-external-use-risk-accepted" | "revoked-unserved-host-custody-external-use-risk-accepted";
  risk_accepted: true;
}

export interface CAKeyDependentReleaseReceipt {
  key_id: string;
  certificate_id: string;
  ceremony_id: string;
  release_event_id: string;
  certificate_sha256: string;
  status: "released";
}

// VDEC is attached outside the core OpenAPI generator. These public receipts
// carry no host key material.
export interface CAReprotectionSelection {
  certificate_id: string;
  successor_authority_id: string;
  target_id: string;
  expected_target_revision: string;
  expected_fingerprint: string;
  ttl_seconds: number;
}

export interface CAReprotectionPlan {
  job_id: string;
  identity_id: string;
  profile_name?: string;
  certificate_id: string;
  successor_authority_id: string;
  predecessor_fingerprint: string;
  predecessor_spki_sha256: string;
  target_id: string;
  target_revision_id: string;
  required_agent_id: string;
  connector: string;
  verify_address: string;
  verify_server_name: string;
  ttl_seconds: number;
  recorded: boolean;
}

export interface CAReprotectionPreview extends CAReprotectionPlan {
  ready: boolean;
  effect_free: boolean;
}

export interface CAReprotectionStartReceipt {
  key_id: string;
  planned: number;
  enqueued: number;
  jobs: Array<{ id: string; kind: string; dependent_class: string; dependent_ref: string; enqueued: boolean }>;
}

function enrollmentTokenRequest(input?: EnrollmentTokenRequest): EnrollmentTokenRequest | undefined {
  const allowedIdentity = input?.allowed_identity?.trim();
  const roles = input?.roles ?? [];
  // A2: the capability grant must reach the wire. This builder once rebuilt the
  // body from allowed_identity alone and silently dropped roles — the console's
  // role selector minted host-only tokens no matter what the operator chose,
  // and the page test missed it because it asserted against a mocked client.
  // The wire-level test in api.test.ts is what pins this now.
  if (!allowedIdentity && roles.length === 0 && !input?.require_unused_identity) return undefined;
  return {
    ...(allowedIdentity ? { allowed_identity: allowedIdentity } : {}),
    ...(input?.require_unused_identity ? { require_unused_identity: true } : {}),
    ...(roles.length > 0 ? { roles } : {}),
  };
}

/** postRead sends a read-only POST. These endpoints accept structured bodies but do
 * not mutate state, so they deliberately do not carry Idempotency-Key. */
function postRead<T>(path: string, body?: unknown, send: <U>(path: string, init?: RequestInit) => Promise<U> = req): Promise<T> {
  return send<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export function firstCertificateIdentityRequest(input: Omit<IssueCertificateInput, "ownerId">, ownerId: string): IdentityRequest {
  const wildcardAttrs =
    input.name.trim().startsWith("*.") && input.wildcardBlastRadiusAcknowledged
      ? {
          attributes: {
            validation_method: "dns-01",
            wildcard_blast_radius_acknowledged: true,
          },
        }
      : {};
  return {
    kind: "x509_certificate",
    name: input.name,
    owner_id: ownerId,
    ...(input.issuerId ? { issuer_id: input.issuerId } : {}),
    ...wildcardAttrs,
  };
}

/** Api is the client surface the UI depends on; it is mockable in tests. The
 * request inputs are the OpenAPI-generated request bodies (OwnerRequest,
 * IssuerRequest, IdentityRequest, TransitionRequest) so a mutation cannot send a
 * field the server does not accept — the same contract guarantee as the responses. */
/** LogoutResult is returned when the identity provider must also end its
 * session (SAML single logout): the browser follows logout_url. */
export interface LogoutResult {
  logout_url?: string;
}

export interface Api {
  me(): Promise<Me>;
  authMethods(): Promise<AuthMethods>;
  logout(): Promise<LogoutResult | void>;
  /** Server-derived product posture for the current principal. Source paths and QA evidence never cross this boundary. */
  capabilities(): Promise<CapabilityView>;
  editions(): Promise<EditionsInfo>;
  enterpriseSupportStatus(): Promise<EnterpriseSupportStatus>;
  managedOfferingStatus(): Promise<ManagedOfferingStatus>;
  scaleOrchestration(): Promise<ScaleOrchestrationPlan>;
  platformSystem(): Promise<SystemReadout>;
  /** J2: when the backup last VERIFIED, and what the last restore drill found. */
  drPosture(): Promise<DRPosture>;
  restoreNotice(): Promise<RestoreNotice>;
  acknowledgeRestoreNotice(idempotencyKey?: string): Promise<RestoreNotice>;
  upgradePreflight(): Promise<UpgradePreflight>;
  tenantKeyDomain(): Promise<TenantKeyDomainStatus>;
  migrateTenantKeyDomain(input: TenantKeyDomainMigrateRequest): Promise<TenantKeyDomainStatus>;
  sealTenantKeyDomain(): Promise<TenantKeyDomainSealReceipt>;
  unsealTenantKeyDomain(): Promise<TenantKeyDomainStatus>;
  /** A129: rotate the tenant domain key; an empty input keeps the current wrapper. */
  rotateTenantKeyDomain(input?: TenantKeyDomainRotateRequest): Promise<TenantKeyDomainStatus>;
  /** A198: the deployment KEK's custody and latest rotation. */
  deploymentKEK(): Promise<DeploymentKEKStatus>;
  /** A198: rotate the deployment KEK under a configured wrapper (the operator tenant only). */
  rotateDeploymentKEK(input: DeploymentKEKRotateRequest): Promise<DeploymentKEKStatus>;
  activeActiveIssuance(): Promise<ActiveActiveIssuancePlan>;
  provisionManagedTenant(
    input: ManagedTenantProvisionRequest,
    idempotencyKey?: string,
    expectedPrincipal?: Pick<Me, "tenant_id" | "subject">,
  ): Promise<ManagedTenant>;
  certificatePage(options?: {
    order?: CertificateOrder;
    limit?: number;
    cursor?: string;
    expiringFrom?: string;
    expiringBefore?: string;
    query?: string;
    /** Only certificates in this state. */
    status?: "active" | "superseded" | "revoked";
    /** Only those that a person has to look at, by expiry. */
    needsAction?: boolean;
    signal?: AbortSignal;
  }): Promise<CertificatePage>;
  certificateHealth(signal?: AbortSignal): Promise<CertificateHealthDashboard>;
  crlDistributions(): Promise<CRLDistributionList>;
  revocationCaches(): Promise<RevocationCachePosture>;
  revocationHealth(): Promise<RevocationHealth>;
  probeRevocationHealth(idempotencyKey?: string): Promise<RevocationProbeNow>;
  revocationRelayWaits(): Promise<RevocationRelayWaits>;
  rogueCertificates(): Promise<RogueCertificatePosture>;
  takedownRogueCertificate(input: RogueCertificateTakedownRequest, idempotencyKey?: string): Promise<ConnectorDelivery>;
  revokeRogueCertificateAtIssuer(input: RogueCertificateRevokeRequest, idempotencyKey?: string): Promise<RogueIssuerRevocation>;
  submitCertificateTransparency(input: CTSubmissionRequest): Promise<CTSubmission>;
  ctMonitoring(options?: DiscoveryDashboardPageOptions): Promise<CTMonitoring>;
  /** C4: whether the configured authorities agree. Licensed; 402/403 when not entitled. */
  authorityAgreement(): Promise<AuthorityAgreementReport>;
  usageEvidence(periodStart: string, periodEnd: string): Promise<UsageEvidence>;
  /** M2-L1: misuse findings of this tenant's API tokens, newest first; licensed. */
  misuseFindings(options?: { rule?: MisuseFinding["rule"]; credentialId?: string; cursor?: string; limit?: number }): Promise<MisuseFindingList>;
  /** M2-L2: this tenant's misuse detection thresholds; licensed. */
  misusePolicy(): Promise<MisusePolicy>;
  /** M2-L2: set this tenant's misuse detection thresholds (policy:write). */
  setMisusePolicy(input: MisusePolicyThresholds, idempotencyKey?: string): Promise<MisusePolicy>;
  /** M2-L3: this tenant's misuse incidents, newest first; licensed. */
  misuseIncidents(status?: "open" | "closed"): Promise<MisuseIncidentList>;
  /** M2-L3: close a misuse incident with its resolution (incidents:write). */
  closeMisuseIncident(id: string, input: { resolution: MisuseIncidentResolution; note?: string }, idempotencyKey?: string): Promise<MisuseIncident>;
  /** M2: crypto assets sequenced for migration by observed dependency, not severity alone. */
  cryptoReadiness(): Promise<CryptoReadiness>;
  cryptoReadinessExport(): Promise<CryptoReadinessExport>;
  /** I2: ownership an import refused to overwrite, and changes it made and recorded. */
  ownershipConflicts(page?: { limit: number; cursor?: string }): Promise<OwnershipConflictList>;
  importOwnership(csv: string, idempotencyKey: string): Promise<OwnershipImportResult>;
  /** I2: close a disagreement. The reason is required — see the route's own guard. */
  resolveOwnershipConflict(id: string, resolution: string): Promise<unknown>;
  /** I2: whether ownership is actually being re-read from the CMDB, and why the last read failed. */
  /** Owner decision 2026-10-24: whether the control plane may generate subject keys for this tenant. */
  controlPlaneKeygen(): Promise<ControlPlaneKeygen>;
  putControlPlaneKeygen(input: ControlPlaneKeygenInput, idempotencyKey?: string): Promise<ControlPlaneKeygen>;
  /** Whether the only operator of this tenant may approve their own requests; changing it needs an administrator. */
  tenantSetupChecklist(): Promise<TenantSetupChecklist>;
  renameTenant(name: string, idempotencyKey?: string, edit_revision?: string): Promise<TenantSetupChecklist>;
  setSetupGuideCompletion(completed: boolean, idempotencyKey?: string): Promise<TenantSetupChecklist>;
  selectSetupIssuer(input: SetupIssuerSelection, idempotencyKey?: string): Promise<TenantSetupChecklist>;
  confirmSetupKeyBackup(idempotencyKey?: string): Promise<TenantSetupChecklist>;
  tenantLocalSignin(): Promise<TenantLocalSigninPolicy>;
  setTenantLocalSignin(enabled: boolean, idempotencyKey: string, edit_revision?: string): Promise<TenantLocalSigninPolicy>;
  singleOperator(): Promise<SingleOperator>;
  putSingleOperator(input: SingleOperatorInput, idempotencyKey?: string): Promise<SingleOperator>;
  uncertainDeliveries(): Promise<UncertainDeliveryList>;
  releaseUncertainDelivery(ref: number, input: UncertainDeliveryReleaseInput, idempotencyKey?: string): Promise<UncertainDeliveryRelease>;
  /** A95: the customer's side of Provider emergency access. */
  providerAccessPolicy(): Promise<ProviderAccessPolicy>;
  putProviderAccessPolicy(
    input: { require_tenant_consent: boolean; approvals?: number },
    idempotencyKey?: string,
    expectedPrincipal?: Pick<Me, "tenant_id" | "subject">,
  ): Promise<ProviderAccessPolicy>;
  providerAccessRequests(): Promise<ProviderAccessRequest[]>;
  providerAccessConsents(grantId: string): Promise<ProviderAccessConsent[]>;
  consentProviderAccess(
    grantId: string,
    input: { approve: boolean; reason?: string },
    idempotencyKey?: string,
    expectedPrincipal?: Pick<Me, "tenant_id" | "subject">,
  ): Promise<ProviderAccessConsent>;
  cmdbSchedule(): Promise<CMDBReconcileSchedule>;
  putCMDBSchedule(input: CMDBReconcileScheduleInput, idempotencyKey?: string): Promise<CMDBReconcileSchedule>;
  /** A87: start a sweep now as the scheduler's own durable relay job. */
  runCMDBScheduleNow(idempotencyKey?: string): Promise<CMDBReconcileRunNow>;
  /** I3: the request queue, including the denied and expired rows an audit needs. */
  issuanceRequests(): Promise<IssuanceRequestList>;
  issuanceRequest(id: string): Promise<IssuanceRequest>;
  identityIssuanceResult(id: string, requestKey: string): Promise<IdentityIssuanceResult>;
  retryFirstIssuance(
    id: string,
    input: FirstIssuanceRetryRequest,
    key: string,
    reviewedBy: { tenant_id: string; subject: string },
  ): Promise<FirstIssuanceRetry>;
  issuanceRequestIssuers(): Promise<IssuanceRequestIssuerList>;
  /** I3/AUD-78: open a request without pretending it is already an identity. */
  createIssuanceRequest(input: IssuanceRequestInput): Promise<IssuanceRequest>;
  /** F4: validate and normalize the exact request without writing state or contacting a CA. */
  previewIssuanceRequest(input: IssuanceRequestInput): Promise<IssuanceRequestPreview>;
  /** I3: record an independent approval. Approval is a decision, not issuance. */
  approveIssuanceRequest(id: string, options?: SingleOperatorApprovalOptions): Promise<IssuanceRequest>;
  /** I3: deny one exact request with a reason the requester can act on. */
  denyIssuanceRequest(id: string, reason: string): Promise<IssuanceRequest>;
  /** I3: let the original requester withdraw a request they no longer need. */
  cancelIssuanceRequest(id: string): Promise<IssuanceRequest>;
  /** I3: create or recover the exact requested identity without claiming it is issued. */
  prepareIssuanceRequest(id: string): Promise<IssuanceRequestPreparation>;
  /** I3: close only after matching signer-backed certificate evidence exists. */
  completeIssuanceRequest(id: string): Promise<IssuanceRequest>;
  /** I3/AUD-47: one provider's durable relay cursor, coverage, terminal run, and failure. */
  ticketIntakeSchedule(system?: "servicenow" | "jira", name?: string): Promise<TicketIntakeSchedule>;
  ticketIntakeSchedules(): Promise<TicketIntakeScheduleList>;
  deleteTicketIntakeSchedule(system: "servicenow" | "jira", name: string, idempotencyKey: string): Promise<void>;
  /** I3: save one reviewed relay binding; retry the same key after an uncertain response. */
  putTicketIntakeSchedule(input: TicketIntakeInput, idempotencyKey: string): Promise<TicketIntakeSchedule>;
  /** I5: read-only MDM device correlation; unobserved is counted apart from failed. */
  mdmDevices(): Promise<MDMDeviceList>;
  /** N9-L2: ask reviewers to approve checking in every device of a wave. */
  requestMDMCheckInWaveApproval(mdm: string, input: MDMCheckInWaveRequest): Promise<MDMCheckInWaveApproval>;
  /** N9-L2: run an approved wave: one check-in per device it names. */
  executeMDMCheckInWave(mdm: string, input: MDMCheckInWaveStart): Promise<MDMCheckInWave>;
  /** N9-L2: an MDM's check-in waves with their progress. */
  mdmCheckInWaves(mdm: string): Promise<MDMCheckInWave[]>;
  /** I5/AUD-45: relay-only Intune/Jamf schedules, including waiting/failure state. */
  mdmPollSchedules(): Promise<MDMPollScheduleList>;
  /** I5: configure a tenant-scoped read-only relay poll; the bearer remains a secret reference. */
  putMDMPollSchedule(input: MDMPollScheduleInput): Promise<MDMPollSchedule>;
  /** I5: evidence-backed requested/issued/installed/renewing trace for one device. */
  mdmDeviceTrace(mdm: string, id: string): Promise<MDMDeviceTrace>;
  /** A5: staged rollout state, ring assignment, and the fleet version histogram. */
  agentUpgradeCampaign(page?: { holding_state?: string; holding_offset?: number; holding_limit?: number }): Promise<AgentUpgradeCampaign>;
  openAgentUpgradeCampaign(input: AgentUpgradeCampaignInput, key: string, account: Me, signal: AbortSignal): Promise<AgentUpgradeCampaign>;
  pauseAgentUpgradeCampaign(revision: string, key: string, account: Me, signal: AbortSignal): Promise<AgentUpgradeCampaign>;
  resumeAgentUpgradeCampaign(revision: string, key: string, account: Me, signal: AbortSignal): Promise<AgentUpgradeCampaign>;
  cancelAgentUpgradeCampaign(revision: string, key: string, account: Me, signal: AbortSignal): Promise<AgentUpgradeCampaign>;
  assignAgentUpgradeRing(input: AgentRingInput, key: string, account: Me, signal: AbortSignal): Promise<AgentRingInput>;
  autoAssignAgentUpgradeRings(input: AgentRingAutoAssignInput, key: string, account: Me, signal: AbortSignal): Promise<AgentRingAutoAssignment>;
  updateCTMonitoring(input: CTMonitoringRequest): Promise<CTMonitoring>;
  acmeARIPosture(options?: { limit?: number; cursor?: string }): Promise<ACMEARIPosture>;
  /** Ask the certificate's CA for its renewal window now. */
  refreshACMEARI(certificateID: string): Promise<{ certificate_id: string }>;
  /** F5: server-owned, effect-free ACME readiness, next action, and recovery plan. */
  acmeOperatorPlan(): Promise<ACMEOperatorPlan>;
  /** A52: the served ACME server's accounts, secret-free. */
  acmeAccounts(): Promise<ACMEAccountList>;
  /** A52: one account's orders with authorizations, challenges and the issued certificate record. */
  acmeAccountOrders(accountID: string): Promise<ACMEOrderList>;
  /** A52: retire an account; its pending orders are cancelled, issued certificates stay. */
  deactivateACMEAccount(accountID: string): Promise<ACMEAccount>;
  acmeEABCredentials(): Promise<ACMEEABPosture>;
  setACMEEABCredentialDisabled(kid: string, disabled: boolean): Promise<ACMEEABCredential>;
  /** A53: replace one credential's scope, quota, window and pinned profile at runtime. */
  updateACMEEABPolicy(kid: string, update: ACMEEABPolicyUpdate): Promise<ACMEEABCredential>;
  /** A50/A54: register a successor credential from a secret-store reference; the key never travels. */
  rotateACMEEABCredential(kid: string, input: ACMEEABRotationRequest): Promise<ACMEEABCredential>;
  acmeDNS01Providers(): Promise<ACMEDNS01ProviderCatalog>;
  acmeDNS01ProviderConfigs(): Promise<ACMEDNS01ProviderConfigList>;
  acmeUpstreamAuthorizations(): Promise<ACMEUpstreamAuthorizationList>;
  endpointVerifications(): Promise<EndpointVerificationList>;
  // B2: where each deployment target's private key is generated.
  endpointKeyCustody(): Promise<EndpointKeyCustodyList>;
  // I4: recent enrollment refusals, classified.
  enrollmentDiagnostics(): Promise<EnrollmentDiagnosticList>;
  /** I4/AUD-49: queue one network relay to re-check the exact failed target. */
  proveEnrollmentDiagnosticFixed(id: string): Promise<EnrollmentDiagnosticVerification>;
  getCertificate(id: string, options?: { includePublicChain?: boolean; signal?: AbortSignal; review?: true }): Promise<Certificate>;
  getCertificateByFingerprint(sha256: string): Promise<Certificate>;
  previewSwitchingImport: typeof certificateImports.previewSwitchingImport;
  applySwitchingImport: typeof certificateImports.applySwitchingImport;
  listSwitchingImports: typeof certificateImports.listSwitchingImports;
  getSwitchingImport: typeof certificateImports.getSwitchingImport;
  exportSelectedCertificates: typeof certificateImports.exportSelectedCertificates;
  switchingImportRows: typeof certificateImports.switchingImportRows;
  previewSwitchingWave: typeof certificateImports.previewSwitchingWave;
  cutOverSwitchingWave: typeof certificateImports.cutOverSwitchingWave;
  listSwitchingWaves: typeof certificateImports.listSwitchingWaves;
  rollbackSwitchingWave: typeof certificateImports.rollbackSwitchingWave;
  resumeSwitchingWave: typeof certificateImports.resumeSwitchingWave;
  recoverCertificateDER: typeof certificateBytes.recoverCertificateDER;
  /** A131: a certificate's device-bound custody evidence, complete for offline re-verification. */
  certificateKeyAttestation(id: string): Promise<CertificateKeyAttestation>;
  certificateAssuranceRecord(id: string): Promise<CertificateAssuranceRecord>;
  ingestCertificate(input: CertificateIngestRequest): Promise<Certificate>;
  owners(init?: RequestInit): Promise<Owner[]>;
  createOwner(input: OwnerRequest, idempotencyKey?: string, expectedPrincipal?: Pick<Me, "tenant_id" | "subject">): Promise<Owner>;
  expiryCoverage(init?: RequestInit): Promise<ExpiryCoverage>;
  changeExpiryCoverage(input: ExpiryCoverageChange, key: string, reviewedBy: Pick<Me, "tenant_id" | "subject">): Promise<ExpiryCoverage>;
  assignOwnership(
    input: OwnershipAssignmentRequest,
    idempotencyKey?: string,
    expectedPrincipal?: Pick<Me, "tenant_id" | "subject">,
  ): Promise<OwnershipAssignmentResult>;
  attestOwner(id: string, idempotencyKey?: string, expectedPrincipal?: Pick<Me, "tenant_id" | "subject">): Promise<Owner>;
  ownerResponsibility(id: string, signal?: AbortSignal): Promise<OwnerResponsibility>;
  answerOwnerRole(id: string, input: OwnerRoleAnswerRequest, idempotencyKey?: string): Promise<OwnerRoleAnswerResult>;
  askOwnerRoles(ownerId?: string, idempotencyKey?: string): Promise<OwnerRoleAskResult>;
  ownerRoleRequests(signal?: AbortSignal): Promise<OwnerRoleRequestList>;
  ownershipExceptions(identityId: string): Promise<OwnershipException[]>;
  grantOwnershipException(identityId: string, input: OwnershipExceptionRequest): Promise<OwnershipException>;
  revokeOwnershipException(identityId: string, exceptionId: string, input: OwnershipExceptionRevokeRequest): Promise<OwnershipException>;
  issuers(): Promise<Issuer[]>;
  issuerCapabilities(): Promise<IssuerCapabilityMatrix>;
  revocationNotices(): Promise<RevocationNotices>;
  createIssuer(input: IssuerRequest): Promise<Issuer>;
  protocolProfileStatus(): Promise<ProtocolProfileStatus>;
  activateProtocolProfile(): Promise<ProtocolProfileStatus>;
  checkExternalCA(id: string, idempotencyKey: string): Promise<ExternalCACheck>;
  externalCAs(init?: Pick<RequestInit, "headers" | "signal">): Promise<ExternalCA[]>;
  issueExternalCA(id: string, input: ExternalCAIssueRequest, idempotencyKey?: string): Promise<ExternalCAIssuedCertificate>;
  /** N1-L1: issuances an AD CS authority holds for a CA manager's approval. */
  externalCAHeldIssues(id: string): Promise<ExternalCAHeldIssue[]>;
  /** N1-L1: reads a held request back by its CA request id and finishes its issuance once approved. */
  resumeExternalCAHeldIssue(id: string, requestID: number): Promise<ExternalCAHeldIssueResume>;
  /** N1-L2: the requests an AD CS issuer's CA holds for approval, from the relay's latest read. */
  adcsPendingRequests(id: string): Promise<ADCSPendingRequests>;
  caDiscoveryInventory(): Promise<CADiscovery>;
  identities(): Promise<Identity[]>;
  identityStatusSummary(): Promise<IdentityStatusCounts>;
  identityPage(options?: {
    limit?: number;
    cursor?: string;
    query?: string;
    kind?: string;
    agent?: string;
    attention?: string;
    signal?: AbortSignal;
  }): Promise<IdentityList>;
  homeAttention(): Promise<HomeAttention>;
  /** AUD-77: real pending intents only; lifecycle inventory is not an approval queue. */
  approvalRequests(): Promise<PendingApprovalRequest[]>;
  /** One newest-first page across all statuses; a completed decision stays visible after it leaves the pending queue. */
  approvalRequestHistory(options: { cursor: string; limit: number }): Promise<PendingApprovalRequestList>;
  /** How many requests wait that only an administrator may see and decide. */
  approvalsForAdministrators(): Promise<number>;
  /** AUD-77: bind the vote to both the immutable request id and its intent digest. */
  approveApprovalRequest(id: string, intentDigest: string, options?: SingleOperatorApprovalOptions): Promise<ApprovalRequestDecision>;
  /** AUD-77: deny the immutable request itself; never mutate its target resource. */
  denyApprovalRequest(id: string, intentDigest: string, reason: string): Promise<ApprovalRequestDecision>;
  /** The requester takes back a request that nobody has used. */
  withdrawApprovalRequest(id: string): Promise<PendingApprovalRequest>;
  /** With a limit, that many rows. The summaries always count all of them. */
  nhiInventory(options?: { limit?: number }): Promise<NHIInventory>;
  nhiShadowPosture(): Promise<NHIShadowPosture>;
  nhiPolicyCompliance(): Promise<NHIPolicyCompliance>;
  nhiOverPrivilegePosture(): Promise<NHIOverPrivilegePosture>;
  nhiStalePosture(): Promise<NHIStalePosture>;
  handOffStaleNHIs(input: NHIStaleHandoffRequest, idempotencyKey?: string): Promise<NHIStaleHandoffResult>;
  nhiStaticPosture(): Promise<NHIStaticPosture>;
  nhiExposurePosture(): Promise<NHIExposurePosture>;
  /** A102: queue a live reachability probe of exposed NHI endpoints on a network relay. */
  probeNHIExposure(input: NHIExposureProbeRequest, idempotencyKey?: string): Promise<NHIExposureProbeResult>;
  validateNHIAttackPaths(input: NHIAttackPathRequest, idempotencyKey?: string): Promise<NHIAttackPathResult>;
  nhiPostureAutomation(): Promise<NHIPostureAutomation>;
  decommissionNHI(input: NHIDecommissionRequest): Promise<NHIDecommissionResponse>;
  /** With match, only the records with one of these IDs, references or names. The summary counts all. */
  ownershipAttribution(options?: { limit?: number; match?: string[] }): Promise<OwnershipAttribution>;
  getIdentity(id: string): Promise<Identity>;
  identityDeploymentEvidence(id: string): Promise<IdentityDeploymentEvidence>;
  identityApplication(id: string, signal?: AbortSignal): Promise<IdentityApplicationView>;
  exportApplicationCBOM(id: string, version?: CBOMCycloneDXExport["spec_version"]): Promise<CBOMCycloneDXExport>;
  verifyApplicationBackends(id: string, input: ApplicationRecheckRequest, idempotencyKey: string): Promise<ApplicationRecheckReceipt>;
  reviewApplicationBackends(id: string, input: ApplicationBackendReviewRequest, idempotencyKey: string): Promise<ApplicationBackendReview>;
  /** A244-L3: the view's approvals and alerts past its first page. */
  identityApplicationApprovals(id: string, cursor: string): Promise<IdentityApplicationApprovalPage>;
  identityApplicationAlerts(id: string, cursor: string): Promise<IdentityApplicationAlertPage>;
  createIdentity(input: IdentityRequest, idempotencyKey?: string): Promise<Identity>;
  previewSelectedRenewal(
    id: string,
    certificateID: string,
    account: { tenant_id: string; subject: string },
    signal?: AbortSignal,
  ): Promise<IdentityTransitionPreview>;
  applySelectedRenewal(
    plan: IdentityTransitionPreview,
    account: { tenant_id: string; subject: string },
    signal: AbortSignal,
    closedRequestId?: string,
  ): Promise<Identity>;
  previewIdentityTransition(id: string, to: TransitionRequest["to"], reason?: string, subjectCSRPEM?: string): Promise<IdentityTransitionPreview>;
  transitionIdentity(
    id: string,
    to: TransitionRequest["to"],
    reason?: string,
    subjectCSRPEM?: string,
    idempotencyKey?: string,
    expectedVersion?: number,
  ): Promise<Identity>;
  previewKeyCompromise(id: string, targetID: string): Promise<KeyCompromisePlan>;
  executeKeyCompromise(id: string, input: KeyCompromiseExecutionRequest, idempotencyKey: string): Promise<KeyCompromiseResult>;
  readKeyCompromise(id: string, requestKey: string): Promise<KeyCompromiseResult>;
  retryKeyCompromise(id: string, input: KeyCompromiseRetryRequest, idempotencyKey: string): Promise<KeyCompromiseResult>;
  /** Compatibility route for identity decisions; the complete immutable request
   * binding is mandatory, just like the canonical approval-request route. */
  approveIdentityAction(id: string, input: ApprovalRequest): Promise<Approval>;
  /** issueCertificate is the one-call convenience the wizard and the "issue"
   * action use: it ensures an owner, creates the identity, and issues it. */
  issueCertificate(input: IssueCertificateInput): Promise<Identity>;
  agents(name?: string): Promise<Agent[]>;
  agentPage(options?: { limit?: number; cursor?: string; query?: string }): Promise<AgentList>;
  previewEnrollmentPlan(input?: EnrollmentTokenRequest): Promise<EnrollmentPlanPreview>;
  createEnrollmentToken(input?: EnrollmentTokenRequest): Promise<EnrollmentToken>;
  offboardAgent(id: string, input: AgentOffboardRequest): Promise<AgentOffboardResponse>;
  /** Ends a job that the agent holds and will not report. */
  endAgentJob(id: string, jobID: number, input: AgentJobEndRequest, idempotencyKey?: string): Promise<AgentJobEndResponse>;
  /** grantAgentRoles records the roles an agent's next certificate carries;
   * its next renewal signs them (needs agents:relay.grant). */
  grantAgentRoles(id: string, input: AgentRoleGrantRequest): Promise<Agent>;
  discoveryCapabilities(): Promise<DiscoveryCapabilityCatalog>;
  previewDiscoveryPlan(input: DiscoverySourceRequest): Promise<DiscoveryPlanPreview>;
  preflightDiscoverySource(id: string): Promise<DiscoveryPlanPreview>;
  deleteDiscoverySource: typeof cloud.deleteDiscoverySource;
  cloudFootprint: typeof cloud.cloudFootprint;
  previewCloudRemoval: typeof cloud.previewCloudRemoval;
  removeCloudCopy: typeof cloud.removeCloudCopy;
  createDiscoverySegment(input: DiscoverySegmentRequest, idempotencyKey?: string): Promise<DiscoverySegment>;
  discoverySources(options?: { limit?: number; cursor?: string }): Promise<DiscoverySourceList>;
  createDiscoverySource(input: DiscoverySourceRequest): Promise<DiscoverySource>;
  updateDiscoverySource(id: string, input: DiscoverySourceRequest): Promise<DiscoverySource>;
  discoverySchedules(options?: { limit?: number; cursor?: string }): Promise<DiscoveryScheduleList>;
  createDiscoverySchedule(input: DiscoveryScheduleRequest): Promise<DiscoverySchedule>;
  getDiscoverySchedule(id: string): Promise<DiscoverySchedule>;
  pauseDiscoverySchedule(id: string): Promise<DiscoverySchedule>;
  resumeDiscoverySchedule(id: string): Promise<DiscoverySchedule>;
  retireDiscoverySchedule(id: string): Promise<DiscoverySchedule>;
  discoveryRuns(options?: { limit?: number; cursor?: string; order?: "id" | "recent" }): Promise<DiscoveryRunList>;
  getDiscoveryRun(id: string, accountChangesAfter?: string, init?: RequestInit): Promise<DiscoveryRun>;
  startDiscoveryRun(input: DiscoveryRunRequest): Promise<DiscoveryRun>;
  retryDiscoveryRun(id: string): Promise<DiscoveryRun>;
  /** AUD-O1: run the weak-key audit now, or the run already queued or running. */
  runWeakKeyAudit(): Promise<DiscoveryRun>;
  discoveryMonitoring(options?: { limit?: number; cursor?: string }): Promise<DiscoveryMonitoring>;
  /** F1: AD CS certificate template posture observed by an in-domain relay. */
  adcsPosture(): Promise<ADCSPosture>;
  adcsDrift(): Promise<ADCSDriftHistory>;
  adcsIssuerHealth(): Promise<ADCSIssuerHealthList>;
  previewADCSModernize(input: ADCSModernizeRequest): Promise<ADCSModernizePlan>;
  modernizeADCSTemplate(input: ADCSModernizeRequest): Promise<ADCSModernizeResult>;
  /** F4: per-CA certificate-database lifecycle visibility. */
  adcsDatabases(): Promise<ADCSDatabaseList>;
  collectADCSDatabase(input: ADCSDatabaseCollectRequest): Promise<ADCSDatabaseCollection>;
  discoveryCoverage(options?: { class?: string; sourceKind?: string }): Promise<DiscoveryCoverage>;
  driftRemediation(options?: DiscoveryDashboardPageOptions): Promise<DriftRemediation>;
  decideDriftRemediation(id: string, input: DriftRemediationDecisionRequest): Promise<DriftRemediationDecision>;
  discoveryFindings(options?: DiscoveryFindingListOptions): Promise<DiscoveryFindingList>;
  claimDiscoveryFinding(
    id: string,
    input: DiscoveryFindingTriageRequest,
    idempotencyKey?: string,
    reviewedBy?: Pick<Me, "tenant_id" | "subject">,
  ): Promise<DiscoveryFinding>;
  dismissDiscoveryFinding(id: string, input: DiscoveryFindingTriageRequest): Promise<DiscoveryFinding>;
  /** A106: investigate, record remediated, accept the risk until a time, or reopen. */
  resolveDiscoveryFinding(id: string, input: DiscoveryFindingResolutionRequest): Promise<DiscoveryFinding>;
  removeDistrustedRoot(id: string, input: DistrustedRootRemovalRequest): Promise<ConnectorDelivery>;
  revokeOAuthGrantAtProvider(id: string, input: OAuthProviderActionRequest): Promise<OAuthProviderActionResult>;
  annotateFindingAtProvider(id: string, input: FindingAnnotationRequest): Promise<FindingAnnotationResult>;
  blockOAuthAppAtProvider(id: string, input: OAuthProviderActionRequest): Promise<OAuthProviderActionResult>;
  /** A171-L1: undo a block at the provider. */
  unblockOAuthAppAtProvider(id: string, input: OAuthProviderActionRequest): Promise<OAuthProviderActionResult>;
  /** M3-L4: replace an AWS IAM user key with a dynamic-secret role; IAM sets the key Inactive. */
  replaceCloudAccessKey(id: string, input: CloudKeyReplaceRequest): Promise<CloudKeyActionResult>;
  connectorCatalog(options?: { limit?: number; cursor?: string }): Promise<ConnectorCatalog>;
  connectorTargets(init?: Pick<RequestInit, "headers" | "signal">): Promise<DeploymentTargetList>;
  createConnectorTarget(input: DeploymentTargetRequest, idempotencyKey?: string): Promise<DeploymentTarget>;
  previewEndpointBinding(input: EndpointBindingPlanRequest): Promise<EndpointBindingPreview>;
  createEndpointBinding(input: EndpointBindingRequest, idempotencyKey?: string): Promise<EndpointBinding>;
  bindIdentityConnectorTarget(id: string, input: IdentityConnectorTargetRequest): Promise<Identity>;
  resumeIdentityRenewal(id: string, input: IdentityRenewalResumeRequest): Promise<Identity>;
  testConnectorTarget(id: string): Promise<ConnectorDelivery>;
  deployConnectorTarget(id: string, input: ConnectorTargetActionRequest, idempotencyKey?: string): Promise<Identity>;
  rollbackConnectorTarget(id: string, input: ConnectorTargetActionRequest): Promise<ConnectorDelivery>;
  cancelConnectorTargetWork(id: string, input: ConnectorTargetActionRequest, idempotencyKey?: string): Promise<ConnectorWorkCancellation>;
  allowSoftwareKey(id: string, input: { reason: string }): Promise<DeploymentTarget>;
  withdrawSoftwareKey(id: string): Promise<DeploymentTarget>;
  previewEndpointContainment(id: string): Promise<EndpointContainmentPreview>;
  previewEndpointPurge(id: string): Promise<EndpointContainmentPreview>;
  purgeEndpoint(id: string, input: EndpointContainmentRequest, idempotencyKey?: string): Promise<ConnectorDelivery>;
  containEndpoint(id: string, input: EndpointContainmentRequest, idempotencyKey?: string): Promise<ConnectorDelivery>;
  requestEndpointRecoveryCheck(targetId: string, input: EndpointRecoveryCheckRequest, idempotencyKey?: string): Promise<EndpointRecoveryCheck>;
  getEndpointRecoveryCheck(targetId: string): Promise<EndpointRecoveryCheck>;
  previewInstallationCheck(identityId: string, targetId: string, renewalKey: InstallationCheckRequest["renewal_key"]): Promise<InstallationCheckPreview>;
  requestInstallationCheck(identityId: string, input: InstallationCheckRequest, idempotencyKey?: string): Promise<InstallationCheck>;
  getInstallationCheck(identityId: string): Promise<InstallationCheck>;
  verificationSuggestions(targetId: string): Promise<VerificationSuggestions>;
  confirmVerificationAddress(targetId: string, input: VerificationAddressConfirmation, idempotencyKey?: string): Promise<DeploymentTarget>;
  /** With attention, only the current failed or unfinished deliveries; a first page also carries total and failed. */
  connectorDeliveries(options?: {
    limit?: number;
    cursor?: string;
    identityId?: string;
    idempotencyKey?: string;
    attention?: boolean;
  }): Promise<ConnectorDeliveryList>;
  lifecycleAutomationPlan(): Promise<LifecycleAutomationPlan>;
  validityReadiness(): Promise<ValidityReadinessReport>;
  validityReadinessExport(): Promise<ValidityReadinessExport>;
  /** With attention, only identities whose newest run failed or is under way; a first page also carries total and failed. */
  rotationRuns(options?: { limit?: number; cursor?: string; identityId?: string; attention?: boolean }): Promise<RotationRunList>;
  executeIncident(input: IncidentExecutionRequest): Promise<IncidentExecution>;
  dispatchResponseIntegrations(input: ResponseIntegrationDispatchRequest): Promise<ResponseIntegrationDispatch>;
  createServiceNowTicket(input: ServiceNowTicketRequest): Promise<ITSMTicket>;
  incidentExecutions(options?: { limit?: number; cursor?: string; identityId?: string }): Promise<IncidentExecutionList>;
  outboxReconciliationConflicts(): Promise<OutboxReconciliationConflictList>;
  getIncidentExecution(id: string): Promise<IncidentExecution>;
  remediationPlaybooks(): Promise<RemediationPlaybookCatalog>;
  runRemediationPlaybook(id: string, input: RemediationPlaybookRunRequest): Promise<RemediationPlaybookRun>;
  remediationPlaybookRuns(options?: { limit?: number; cursor?: string; playbookId?: string }): Promise<RemediationPlaybookRunList>;
  getRemediationPlaybookRun(id: string): Promise<RemediationPlaybookRun>;
  ownerRemediationActions(options?: { ownerId?: string }): Promise<OwnerRemediationQueue>;
  acceptOwnerRemediationAction(id: string, input: OwnerRemediationAcceptRequest): Promise<OwnerRemediationRun>;
  previewFleetReissuance(input: FleetReissuanceRequest): Promise<FleetReissuancePreview>;
  startFleetReissuance(input: FleetReissuanceRequest): Promise<FleetReissuanceRun>;
  fleetReissuanceRuns(options?: { limit?: number; cursor?: string; issuerId?: string }): Promise<FleetReissuanceRunList>;
  getFleetReissuanceRun(id: string): Promise<FleetReissuanceRun>;
  incidentEvidenceReport(from: string): Promise<EvidenceReport>;
  pauseFleetReissuance(id: string, input: FleetReissuanceActionRequest): Promise<FleetReissuanceRun>;
  resumeFleetReissuance(id: string, input: FleetReissuanceActionRequest): Promise<FleetReissuanceRun>;
  rollbackFleetReissuance(id: string, input: FleetReissuanceActionRequest): Promise<FleetReissuanceRun>;
  takeBackFleetReissuance(id: string, input: FleetReissuanceTakeBackRequest): Promise<FleetReissuanceRun>;
  revokeReplacedFleetReissuance(id: string, input: FleetReissuanceActionRequest): Promise<FleetReissuanceRun>;
  removeFleetReissuanceAnchors(id: string, input: FleetReissuanceActionRequest): Promise<FleetReissuanceRun>;
  followFleetReissuanceRun(id: string): Promise<FleetReissuanceRun>;
  exportFleetReissuanceEvidence(id: string): Promise<FleetReissuanceEvidence>;
  previewBreakglassIssue(input: BreakglassIssueIntentRequest): Promise<BreakglassIssuePlanPreview>;
  startBreakglassIssueCeremony(input: BreakglassIssueIntentRequest): Promise<BreakglassCeremony>;
  breakglassIssue(input: BreakglassIssueExecutionRequest): Promise<BreakglassIssueResponse>;
  breakglassIssues(options?: { limit?: number; cursor?: string }): Promise<BreakglassIssueReceiptList>;
  getBreakglassIssue(ceremonyId: string): Promise<BreakglassIssueReceipt>;
  startBreakglassRotationCeremony(input: BreakglassRotationIntent): Promise<BreakglassCeremony>;
  rotateBreakglass(input: BreakglassRotationRequest): Promise<BreakglassRotation>;
  startBreakglassCrossSignCeremony(input: BreakglassCrossSignRequest): Promise<BreakglassCeremony>;
  crossSignBreakglass(input: BreakglassCrossSignRequest): Promise<BreakglassCrossSign>;
  breakglassAuthorityReceipts(options?: { limit?: number; cursor?: string }): Promise<BreakglassAuthorityReceiptList>;
  getBreakglassAuthorityReceipt(ceremonyId: string): Promise<BreakglassAuthorityReceipt>;
  breakglassReconcile(input: BreakglassReconcileRequest): Promise<BreakglassReconcileResponse>;
  previewCode(input: CodeSigningRequest): Promise<CodeSigningPreview>;
  previewCodeKeyless(input: CodeSigningKeylessRequest): Promise<CodeSigningPreview>;
  signCode(input: CodeSigningRequest, idempotencyKey?: string): Promise<CodeSigningSignature>;
  signCodeKeyless(input: CodeSigningKeylessRequest, idempotencyKey?: string): Promise<CodeSigningSignature>;
  codeSigningIdentities(): Promise<CodeSigningIdentityList>;
  codeSigningKeyCertificate(keyID: string): Promise<CodeSigningKeyCertificate>;
  attachCodeSigningKeyCertificate(keyID: string, chainPEM: string, idempotencyKey?: string): Promise<CodeSigningKeyCertificate>;
  risk(options?: RiskQuery): Promise<CredentialRisk[]>;
  /** The list together with the counts of all credentials that the filters let through. */
  riskRanking(options?: RiskQuery): Promise<CredentialRiskList>;
  /** With a limit, the first rows. Both summaries always count all of them. */
  contextualRiskPriorities(options?: { limit?: number }): Promise<ContextualRiskPriorities>;
  profiles(init?: Pick<RequestInit, "headers" | "signal">): Promise<Profile[]>;
  profileEditApprovals(): Promise<ProfileEditApprovalList>;
  getProfileEditApproval(id: string): Promise<ProfileEditApprovalRecord>;
  approveProfileEditApproval(id: string, options?: SingleOperatorApprovalOptions): Promise<ProfileEditApprovalRecord>;
  denyProfileEditApproval(id: string, reason: string): Promise<ProfileEditApprovalRecord>;
  getProfileVersion(name: string, version: number): Promise<Profile>;
  createProfile(input: ProfileRequest): Promise<ProfileMutationResult>;
  previewProfileRestore(name: string, version: number, input: ProfileRestoreRequest): Promise<ProfileRestorePreview>;
  restoreProfileVersion(name: string, version: number, input: ProfileRestoreRequest): Promise<ProfileMutationResult>;
  previewCACeremony(input: CACeremonyStartRequest): Promise<CACeremonyPlanPreview>;
  createCACeremony(input: CACeremonyStartRequest, idempotencyKey?: string): Promise<CAKeyCeremony>;
  approveCACeremony(id: string, options?: SingleOperatorApprovalOptions, idempotencyKey?: string): Promise<CAKeyCeremony>;
  cancelCACeremony(id: string, input: { reason: string }): Promise<CAKeyCeremony>;
  importOfflineRootCA(input: CAImportOfflineRootRequest): Promise<CAAuthority>;
  importExistingCA(input: CAImportExistingRequest): Promise<CAAuthority>;
  createOfflineIntermediateCSR(id: string, input: CACreateOfflineIntermediateCSRRequest): Promise<CAIntermediateCSR>;
  importOfflineIntermediateCA(id: string, input: CAImportOfflineIntermediateRequest): Promise<CAAuthority>;
  previewCAAuthorityRotation(id: string, input: CAAuthorityRotationRequest): Promise<CAAuthorityRotationPlanPreview>;
  rotateCAAuthority(id: string, input: CAAuthorityRotationRequest): Promise<CAAuthorityRotation>;
  rekeyCAAuthority(id: string, input: CAAuthorityRekeyRequest): Promise<CAAuthorityRotation>;
  revokeCAAuthority(id: string, input: CAAuthorityRevokeRequest): Promise<CAAuthorityRevocation>;
  rekeyOfflineRoot(id: string, input: CAOfflineRootRekeyRequest): Promise<CAOfflineRootRekey>;
  getOfflineRootRekeyReceipt(ceremonyID: string): Promise<CAOfflineRootRekey>;
  crossSignCAAuthority(id: string, input: CACrossSignRequest): Promise<CACrossSign>;
  importOfflineRootCrossSign(id: string, input: CAOfflineCrossSignImportRequest): Promise<CACrossSign>;
  getCACrossSignReceipt(ceremonyId: string): Promise<CACrossSign>;
  managedKeyCustody(): Promise<ManagedKeyCustodyPlan>;
  listManagedKeys(options?: { limit?: number; cursor?: string }): Promise<ManagedKeyRecordList>;
  getManagedKey(provider: string, keyId: string): Promise<ManagedKeyRecord>;
  getManagedKeyOperation(operationId: string): Promise<ManagedKeyOperation>;
  verifyManagedKeyCustody(keyId: string, idempotencyKey?: string, provider?: string): Promise<ManagedKey | ManagedKeyOperation>;
  previewManagedKeyGeneration(input: ManagedKeyGenerationPreviewRequest): Promise<ManagedKeyGenerationPreview>;
  generateManagedKey(input: ManagedKeyGenerateRequest): Promise<ManagedKey | ManagedKeyOperation>;
  rotateManagedKey(keyId: string, idempotencyKey?: string, provider?: string): Promise<ManagedKey | ManagedKeyOperation>;
  revokeManagedKey(keyId: string, idempotencyKey?: string, provider?: string): Promise<ManagedKey | ManagedKeyOperation>;
  zeroizeManagedKey(keyId: string, idempotencyKey?: string, provider?: string): Promise<ManagedKey | ManagedKeyOperation>;
  accessRoles(): Promise<RoleList>;
  defineTenantCustomRole(name: string, body: TenantCustomRoleRequest): Promise<Role>;
  deleteTenantCustomRole(name: string): Promise<void>;
  oidcMappingStatus(): Promise<OIDCMappingStatus>;
  members(options?: { limit?: number; cursor?: string; includeOffboarded?: boolean }): Promise<MemberList>;
  upsertMember(subject: string, input: MemberRequest, idempotencyKey?: string): Promise<Member>;
  offboardMember(subject: string, input: OffboardMemberRequest, idempotencyKey?: string): Promise<OffboardMemberResponse>;
  /** Set one's own display name and mail address; roles are not part of it. */
  updateOwnProfile(input: MemberProfileRequest, idempotencyKey?: string): Promise<Member>;
  accessChangeRequests(options?: { limit?: number; cursor?: string }): Promise<AccessChangeRequestList>;
  createAccessChangeRequest(input: AccessChangeRequestCreateRequest): Promise<AccessChangeRequest>;
  getAccessChangeRequest(id: string): Promise<AccessChangeRequest>;
  decideAccessChangeRequest(id: string, input: AccessChangeDecisionRequest): Promise<AccessChangeRequest>;
  nhiReviewCampaigns(options?: { limit?: number; cursor?: string }): Promise<NHIReviewCampaignList>;
  startNHIReviewCampaign(input: NHIReviewCampaignStartRequest): Promise<NHIReviewCampaign>;
  getNHIReviewCampaign(id: string): Promise<NHIReviewCampaign>;
  decideNHIReviewItem(campaignId: string, itemId: string, input: NHIReviewDecisionRequest): Promise<NHIReviewCampaign>;
  retryNHIReviewRevocation(campaignId: string, itemId: string, input: NHIReviewRevocationRetryRequest, idempotencyKey?: string): Promise<NHIReviewCampaign>;
  apiTokens(options?: { limit?: number; cursor?: string; subject?: string; includeRevoked?: boolean }): Promise<APITokenList>;
  createAPIToken(input: APITokenCreateRequest, idempotencyKey?: string): Promise<APITokenCreateResponse>;
  ownAPIKeys(): Promise<APITokenList>;
  createOwnAPIKey(input: OwnAPIKeyRequest, idempotencyKey?: string): Promise<APITokenCreateResponse>;
  revokeOwnAPIKey(id: string): Promise<void>;
  personalKeys(): Promise<PersonalKeySetting>;
  setPersonalKeys(input: PersonalKeySetting, idempotencyKey?: string): Promise<PersonalKeySetting>;
  brokerAgents(cursor?: string): Promise<BrokerAgentList>;
  registerBrokerAgent(agentID: string, input: BrokerAgentRegistrationRequest, idempotencyKey: string): Promise<BrokerAgentResult>;
  releaseBrokerAgent(agentID: string, reason: string, idempotencyKey: string): Promise<BrokerAgentResult>;
  previewBrokerAgentWithdrawal(agentID: string, requester?: string): Promise<BrokerAgentWithdrawalPreview>;
  withdrawBrokerAgent(agentID: string, input: { reason: string; also_agent_ids?: string[] }, idempotencyKey: string): Promise<BrokerAgentWithdrawal>;
  previewWorkloadRevocation(spiffeID: string): Promise<WorkloadRevocationPlan>;
  revokeWorkloadIdentity(spiffeID: string, reason: string, idempotencyKey: string): Promise<WorkloadRevocationPlan>;
  releaseWorkloadIdentity(spiffeID: string, reason: string, idempotencyKey: string): Promise<void>;
  revokeAPIToken(id: string): Promise<void>;
  erasePrivacySubject(input: PrivacySubjectErasureRequest): Promise<PrivacySubjectErasure>;
  previewPrivacySubjectErasure(input: PrivacySubjectErasureRequest): Promise<PrivacySubjectErasurePreview>;
  privacySubjectErasures(options?: { limit?: number; cursor?: string }): Promise<PrivacySubjectErasureList>;
  exportPrivacySubject(input: PrivacySubjectExportRequest): Promise<PrivacySubjectExport>;
  enforcePrivacyRetention(): Promise<PrivacyRetentionRun>;
  previewPrivacyRetention(): Promise<PrivacyRetentionPreview>;
  privacyRetentionRuns(options?: { limit?: number; cursor?: string }): Promise<PrivacyRetentionRunList>;
  privacyCatalog(): Promise<PrivacyCatalog>;
  eventProtectionStatus(): Promise<EventProtectionStatus>;
  previewEventProtection(input: EventProtectionRequest): Promise<EventProtectionPlan>;
  enableEventProtection(input: EventProtectionRequest): Promise<EventProtectionAccepted>;
  auditEvents(options?: AuditQuery, signal?: AbortSignal): Promise<AuditEvent[]>;
  auditWindow(options?: AuditQuery, signal?: AbortSignal): Promise<AuditWindow>;
  exportAudit(options?: AuditQuery, signal?: AbortSignal): Promise<AuditBundle>;
  auditArchives(): Promise<AuditArchiveSegmentList>;
  downloadAuditArchive(id: string): Promise<AuditArchiveDownload>;
  auditFeeds(): Promise<AuditFeedList>;
  auditAnchors(): Promise<AuditAnchoringStatus>;
  tsaCertificates(): Promise<TSACertificateList>;
  rotateTSACertificate(revokePreviousReason?: string): Promise<TSARotation>;
  revokeTSACertificate(serial: string, reason: string): Promise<TSACertificate>;
  previewAuditFeed(id: string, input: AuditFeedRequest): Promise<AuditFeedPreview>;
  putAuditFeed(id: string, input: AuditFeedRequest): Promise<AuditFeed>;
  // J1: download a record stream (ndjson/csv/splunk-hec/sentinel) as a file.
  downloadAuditExport(options: AuditQuery | undefined, format: string, signal?: AbortSignal): Promise<string>;
  complianceEvidencePack(framework: ComplianceEvidencePack["framework"]): Promise<ComplianceEvidencePack>;
  complianceInventoryReport(): Promise<ComplianceInventoryReport>;
  nhiComplianceReport(): Promise<NHIComplianceReport>;
  complianceReportSchedules(options?: { limit?: number; cursor?: string }): Promise<ComplianceReportScheduleList>;
  previewComplianceReportSchedule(input: ComplianceReportScheduleRequest): Promise<ComplianceReportSchedulePreview>;
  createComplianceReportSchedule(input: ComplianceReportScheduleRequest): Promise<ComplianceReportSchedule>;
  pauseComplianceReportSchedule(id: string): Promise<ComplianceReportSchedule>;
  resumeComplianceReportSchedule(id: string): Promise<ComplianceReportSchedule>;
  complianceReportRuns(id: string, options?: { limit?: number; cursor?: string }): Promise<ComplianceReportRunList>;
  complianceReportRun(id: string): Promise<ComplianceReportRun>;
  requeueComplianceReportRun(id: string): Promise<ComplianceReportRun>;
  placeComplianceReportLegalHold(id: string, body: { reason: string }): Promise<ComplianceReportRun>;
  releaseComplianceReportLegalHold(id: string, reason?: string): Promise<ComplianceReportRun>;
  downloadScheduledReport(id: string): Promise<string>;
  policyVersions(): Promise<PolicyVersionList>;
  policyVersion(id: string): Promise<PolicyVersion>;
  createPolicyVersion(input: PolicyVersionRequest): Promise<PolicyVersion>;
  activatePolicyVersion(id: string, input: PolicyVersionActionRequest): Promise<PolicyVersion>;
  rollbackPolicyVersion(id: string, input: PolicyVersionActionRequest): Promise<PolicyVersion>;
  policyDryRun(input: PolicyDryRunRequest): Promise<PolicyDryRun>;
  graph(): Promise<GraphResponse>;
  graphBlastRadius(id: string): Promise<GraphImpact>;
  // H1: which discovered trust stores carry this CA's anchor, and where.
  graphTrustStores(id: string): Promise<GraphTrustStores>;
  // H2: read-only assessment of a migration plan.
  assessMigration(request: unknown): Promise<MigrationAssessment>;
  // P3-L1: read-only canary-first cohorts from a selector.
  migrationCohortPlan(params: import("./estateApi").MigrationCohortPlanParams): Promise<MigrationCohortPlan>;
  startMigrationRun(request: MigrationRunStartRequest): Promise<MigrationRun | MigrationRunStartPending>;
  migrationRuns(): Promise<MigrationRunList>;
  planChangeSet(set: import("./api-types.gen").ChangeSet): Promise<import("./api-types.gen").ChangePlan>;
  applyChangeSet(request: import("./api-types.gen").ChangeApplyRequest, idempotencyKey?: string): Promise<import("./api-types.gen").ChangeApplication>;
  draftChangeSet(request: import("./api-types.gen").ChangeDraftRequest): Promise<import("./api-types.gen").ChangeDraft>;
  accessBundles: typeof agentAccess.accessBundles;
  accessBundle: typeof agentAccess.accessBundle;
  createAccessBundle: typeof agentAccess.createAccessBundle;
  updateAccessBundle: typeof agentAccess.updateAccessBundle;
  deleteAccessBundle: typeof agentAccess.deleteAccessBundle;
  grantAccessBundle: typeof agentAccess.grantAccessBundle;
  ungrantAccessBundle: typeof agentAccess.ungrantAccessBundle;
  accessBundleStandingApprovals: typeof agentAccess.accessBundleStandingApprovals;
  grantAccessBundleStandingApproval: typeof agentAccess.grantAccessBundleStandingApproval;
  revokeAccessBundleStandingApproval: typeof agentAccess.revokeAccessBundleStandingApproval;
  accessAuthority: typeof agentAccess.accessAuthority;
  issueAccessRun: typeof agentAccess.issueAccessRun;
  accessRuns: typeof agentAccess.accessRuns;
  revokeAccessRun: typeof agentAccess.revokeAccessRun;
  accessActivity: typeof agentAccess.accessActivity;
  exportAccessActivity: typeof agentAccess.exportAccessActivity;
  migrationRun(id: string): Promise<MigrationRun>;
  pauseMigrationRun(id: string, request?: MigrationRunActionRequest): Promise<MigrationRun>;
  resumeMigrationRun(id: string): Promise<MigrationRun>;
  rollbackMigrationRun(id: string, request?: MigrationRunActionRequest): Promise<MigrationRun>;
  /** Ends a halted run with a reason; what it changed on the hosts stays. */
  endMigrationRun(id: string, request: MigrationRunActionRequest): Promise<MigrationRun>;
  // I1: managed identities whose ownership cannot answer an incident question.
  unownedIdentities(page?: { limit: number; cursor?: string }): Promise<UnownedQueue>;
  // H4: what blocks a CA key's destruction.
  caRetirementChecklist(keyId: string): Promise<RetirementChecklist>;
  caRetirementStatement(keyId: string, input: CARetirementStatementRequest, reviewer: Pick<Me, "tenant_id" | "subject">): Promise<CARetirementStatement>;
  retireCAKey(keyId: string, input: CARetirementRequest, key: string, reviewer: Pick<Me, "tenant_id" | "subject">): Promise<CARetirementReceipt>;
  retryCAKeyRetirement(keyId: string, input: CARetirementRetryRequest): Promise<CARetirementRetryReceipt>;
  releaseCAKeyDependent(keyId: string, input: CAKeyDependentReleaseRequest): Promise<CAKeyDependentReleaseReceipt>;
  previewCAKeyReprotectionPlan(keyId: string, input: CAReprotectionSelection): Promise<CAReprotectionPreview>;
  registerCAKeyReprotectionPlan(keyId: string, input: CAReprotectionSelection): Promise<CAReprotectionPlan>;
  caKeyReprotectionPlan(keyId: string, jobId: string): Promise<CAReprotectionPlan>;
  startCAKeyReprotection(keyId: string): Promise<CAReprotectionStartReceipt>;
  graphReachable(id: string): Promise<GraphReachable>;
  graphReachers(id: string, action?: string): Promise<GraphReachers>;
  graphPath(from: string, to: string): Promise<GraphPath>;
  coverageCandidates(): Promise<CoverageCandidates>;
  graphQuery(query: string): Promise<GraphQueryResult>;
  // CLI parity (S3.3): console flows for every remaining core API operation.
  pamSessions(options?: { limit?: number; cursor?: string }): Promise<PAMSessionList>;
  pamAutoApprovalRules(): Promise<PAMAutoApprovalRuleList>;
  savePAMAutoApprovalRule(id: string, input: PAMAutoApprovalRuleRequest, idempotencyKey?: string): Promise<PAMAutoApprovalRule>;
  deletePAMAutoApprovalRule(id: string, revision: number, idempotencyKey?: string): Promise<unknown>;
  pamFolders(): Promise<PAMFolderList>;
  savePAMFolder(name: string, input: PAMFolderRequest, idempotencyKey?: string): Promise<PAMFolder>;
  deletePAMFolder(name: string, revision: number, idempotencyKey?: string): Promise<unknown>;
  setPAMTargetFolder(targetType: string, id: string, folder: string, idempotencyKey?: string): Promise<PAMTarget>;
  pamGatewayPools(): Promise<PAMGatewayPoolList>;
  savePAMGatewayPool(name: string, input: PAMGatewayPoolRequest, idempotencyKey?: string): Promise<PAMGatewayPool>;
  deletePAMGatewayPool(name: string, revision: number, idempotencyKey?: string): Promise<unknown>;
  pamTemplates(): Promise<PAMAccessTemplateList>;
  updatePAMTemplate(id: string, input: PAMAccessTemplateRequest, idempotencyKey?: string): Promise<PAMAccessTemplate>;
  createPAMTemplate(input: PAMAccessTemplateRequest, idempotencyKey?: string): Promise<PAMAccessTemplate>;
  deletePAMTemplate(id: string, idempotencyKey?: string): Promise<unknown>;
  pamTargets(): Promise<PAMTargetList>;
  pamTarget(targetType: string, id: string): Promise<PAMTarget>;
  registerPAMTarget(input: PAMTargetRequest, idempotencyKey?: string): Promise<PAMTarget>;
  disablePAMTarget(targetType: string, id: string, reason: string, idempotencyKey?: string): Promise<PAMTarget>;
  updatePAMTarget(targetType: string, id: string, input: PAMTargetUpdateRequest, idempotencyKey?: string): Promise<PAMTarget>;
  checkPAMTargetHealth(targetType: string, id: string, idempotencyKey?: string): Promise<PAMTarget>;
  pamDiscoverySources(): Promise<PAMDiscoverySourceList>;
  savePAMDiscoverySource(providerID: string, intervalSeconds: number, idempotencyKey?: string): Promise<PAMDiscoverySource>;
  runPAMDiscovery(providerID: string, idempotencyKey?: string): Promise<PAMDiscoveryRun>;
  pamDiscoveredAccounts(options?: { providerID?: string; status?: string }): Promise<PAMDiscoveredAccountList>;
  requestPAMDiscoveryImport(input: PAMDiscoveryImportRequest, idempotencyKey?: string): Promise<PAMDiscoveryImportReview>;
  applyPAMDiscoveryImport(input: PAMDiscoveryImportRequest, idempotencyKey?: string): Promise<PAMImportedAccountList>;
  dismissPAMDiscoveredAccount(id: string, reason: string, idempotencyKey?: string): Promise<PAMDiscoveredAccount>;
  pamImportedAccounts(folder?: string): Promise<PAMImportedAccountList>;
  pamWindowsLocalAccountHosts(after?: string): Promise<PAMWindowsLocalAccountHostList>;
  runPAMWindowsLocalAccountInventory(agentID: string, idempotencyKey?: string): Promise<PAMWindowsLocalAccountScan>;
  pamWindowsLocalAccountScans(agentID: string, after?: string): Promise<PAMWindowsLocalAccountScanList>;
  pamWindowsLocalAccountScan(agentID: string, id: string): Promise<PAMWindowsLocalAccountScan>;
  pamServiceDependentHosts(accountID: string, after?: string): Promise<PAMServiceDependentHostList>;
  savePAMServiceDependentHost(accountID: string, agentID: string, enabled: boolean, idempotencyKey?: string): Promise<PAMServiceDependentHost>;
  runPAMServiceDependentInventory(accountID: string, agentID: string, idempotencyKey?: string): Promise<PAMServiceDependentScan>;
  pamServiceDependentScan(id: string): Promise<PAMServiceDependentScan>;
  previewPAMServiceDependentRotation(
    accountID: string,
    input: PAMServiceDependentRotationPreviewRequest,
    idempotencyKey?: string,
  ): Promise<PAMServiceDependentRotationPreview>;
  queuePAMServiceDependentRotation(
    accountID: string,
    input: PAMServiceDependentRotationRequest,
    idempotencyKey?: string,
  ): Promise<PAMServiceDependentRotationView>;
  requestPAMServiceReconciliationApproval(
    accountID: string,
    input: PAMServiceReconciliationApprovalRequest,
    idempotencyKey?: string,
  ): Promise<PAMServiceReconciliationApproval>;
  pamServiceReconciliationReview(id: string): Promise<PAMServiceReconciliationReview>;
  pamServiceReconciliationReviewPage(id: string, page: number): Promise<PAMServiceDependentReviewPage>;
  pamServiceReconciliationPendingReview(accountID: string, id: string, approvalID: string): Promise<PAMServiceReconciliationPendingReview>;
  openPAMServiceDependentReview(accountID: string, input: PAMServiceDependentReviewOpenRequest, key: string): Promise<PAMServiceDependentReview>;
  pamServiceDependentReview(id: string): Promise<PAMServiceDependentReview>;
  appendPAMServiceDependentReviewPage(
    id: string,
    page: number,
    input: PAMServiceDependentReviewPageRequest,
    key: string,
  ): Promise<PAMServiceDependentReviewPage>;
  pamServiceDependentReviewPage(id: string, page: number): Promise<PAMServiceDependentReviewPage>;
  sealPAMServiceDependentReview(id: string, input: PAMServiceDependentReviewSealRequest, key: string): Promise<PAMServiceDependentReview>;
  previewPAMServiceDependentRecovery(id: string, stepID: string): Promise<PAMServiceDependentRecoveryReview>;
  queuePAMServiceDependentRecovery(id: string, input: PAMServiceDependentRecoveryRequest, key: string): Promise<PAMServiceDependentRecoveryQueued>;
  pamServiceDependentRotation(id: string): Promise<PAMServiceDependentRotationView>;
  pamServiceDependentRotationSteps(id: string, after?: string): Promise<PAMServiceDependentRotationStepList>;

  pamCheckouts(): Promise<PAMCheckoutList>;
  requestPAMCheckout(input: PAMCheckoutRequest, idempotencyKey?: string): Promise<PAMCheckoutReview>;
  revealPAMCheckout(requestID: string, input: PAMCheckoutRevealRequest, idempotencyKey?: string): Promise<PAMCheckoutReveal>;
  checkInPAMCheckout(requestID: string, idempotencyKey?: string): Promise<PAMCheckout>;
  /** A272: release a break-glass account once as a named responder; every approver is notified. */
  openPAMEmergencyCheckout(input: PAMCheckoutRequest, idempotencyKey?: string): Promise<PAMEmergencyCheckout>;
  /** A258/A272: emergency grants, newest first, with their post-incident reviews. */
  pamEmergencyGrants(): Promise<PAMEmergencyGrantList>;
  reviewPAMEmergencyGrant(id: string, input: PAMEmergencyReviewRequest, idempotencyKey?: string): Promise<PAMEmergencyGrant>;
  /** A258: the named responders who may open emergency access. */
  pamEmergencyResponders(): Promise<PAMEmergencyResponders>;
  setPAMEmergencyResponders(input: PAMEmergencyResponders, idempotencyKey?: string): Promise<PAMEmergencyResponders>;
  /** A258: open a session at once as a named responder; every approver is notified. */
  openPAMEmergencySession(input: PAMEmergencySessionRequest, idempotencyKey?: string): Promise<PAMSession>;
  /** A274: the sign-ins bypass detection read for managed accounts, newest first, with what explained each. */
  pamSignIns(options?: { providerId?: string; unexplained?: boolean; limit?: number; signal?: AbortSignal }): Promise<PAMSignInList>;
  /** A276: brokered accounts flagged orphaned or unused, and approved actions on them. */
  pamAccountFlags(status?: "open" | "cleared" | "actioned"): Promise<PAMAccountFlagList>;
  scanPAMAccountFlags(idempotencyKey?: string): Promise<PAMAccountFlagList>;
  requestPAMAccountAction(targetType: string, id: string, input: PAMAccountActionRequest, idempotencyKey?: string): Promise<PAMAccountActionReview>;
  applyPAMAccountAction(targetType: string, id: string, input: PAMAccountActionRequest, idempotencyKey?: string): Promise<PAMAccountFlag>;
  /** A275: search the tenant's session recordings; results are masked and every search is recorded. */
  searchPAMRecordings(options: {
    q: string;
    since?: string;
    until?: string;
    targetType?: string;
    targetID?: string;
    sessions?: number;
    limit?: number;
    signal?: AbortSignal;
  }): Promise<PAMRecordingSearchResult>;
  pamCommandActions(id: string, options?: { cursor?: string; signal?: AbortSignal }): Promise<PAMCommandActionList>;
  pamRecording(id: string): Promise<PAMRecording>;
  pamRecordingVerify(id: string): Promise<PAMRecordingVerification>;
  pamRecordingFrames(id: string, from: number): Promise<PAMRecordingFrames>;
  pamSession(id: string): Promise<PAMSession>;
  requestPAMSession(input: PAMSessionRequest, idempotencyKey?: string): Promise<PAMApprovalRequest>;
  pamRequestProgress(approvalId: string): Promise<PAMRequestProgress>;
  /** The caller's own privileged access requests, newest first. */
  pamOwnRequests(options?: { limit?: number; cursor?: string }): Promise<PAMOwnRequestList>;
  /** Take back one's own request that nobody has used yet. */
  withdrawPAMRequest(approvalId: string, idempotencyKey?: string): Promise<PAMRequestProgress>;
  openPAMSession(input: PAMSessionActivationRequest, idempotencyKey?: string): Promise<PAMSession>;
  revokePAMSession(id: string, reason: string, idempotencyKey?: string): Promise<PAMSession>;
  openPAMTerminal(sessionID: string, request: PAMTerminalRequest, idempotencyKey?: string, signal?: AbortSignal): Promise<PAMTerminal>;
  listPAMSessionPods(sessionID: string, namespace?: string): Promise<PAMSessionPods>;
  readPAMTerminal(sessionID: string, terminalID: string, from: number, waitSeconds: number): Promise<PAMTerminalOutput>;
  writePAMTerminal(sessionID: string, terminalID: string, data: string, idempotencyKey?: string): Promise<PAMTerminal>;
  resizePAMTerminal(sessionID: string, terminalID: string, size: { cols: number; rows: number }, idempotencyKey?: string): Promise<PAMTerminal>;
  closePAMTerminal(sessionID: string, terminalID: string, idempotencyKey?: string): Promise<PAMTerminal>;
  /** The terminals you still have open on a session. */
  pamTerminals(sessionID: string): Promise<PAMTerminalList>;
  runPAMQuery(sessionID: string, query: PAMQueryRequest, idempotencyKey?: string, signal?: AbortSignal): Promise<PAMQueryResult>;
  acmeDNS01ProviderConfig(id: string): Promise<ACMEDNS01ProviderConfig>;
  createACMEDNS01ProviderConfig(input: ACMEDNS01ProviderConfigRequest): Promise<ACMEDNS01ProviderConfig>;
  updateACMEDNS01ProviderConfig(id: string, input: ACMEDNS01ProviderConfigRequest): Promise<ACMEDNS01ProviderConfig>;
  deleteACMEDNS01ProviderConfig(id: string): Promise<void>;
  acmeDNS01Preflight(input: ACMEDNS01PreflightRequest): Promise<ACMEDNS01Preflight>;
  previewACMEDNS01Qualification(id: string, input: ACMEDNS01QualificationRequest): Promise<ACMEDNS01QualificationPreview>;
  runACMEDNS01Qualification(id: string, input: ACMEDNS01QualificationRequest): Promise<ACMEDNS01QualificationRun>;
  acmeDNS01QualificationRuns(id: string): Promise<ACMEDNS01QualificationRunList>;
  retryACMEDNS01QualificationCleanup(id: string): Promise<ACMEDNS01QualificationRun>;
  revokeAgentCert(id: string, input: AgentCertRevocationRequest): Promise<AgentCertRevocation>;
  caCeremony(id: string): Promise<CAKeyCeremony>;
  caCeremonies(status?: "pending" | "completed" | "cancelled"): Promise<CAKeyCeremony[]>;
  caAuthorities(init?: Pick<RequestInit, "headers" | "signal">): Promise<CAAuthorityList>;
  edgeSegmentPolicies(): Promise<EdgeSegmentPolicyList>;
  setEdgeSegmentPolicy(id: string, input: EdgeSegmentPolicyInput, idempotencyKey?: string): Promise<EdgeSegmentPolicy>;
  edgeDelegations(): Promise<EdgeDelegationList>;
  edgeDelegation(id: string): Promise<EdgeDelegationDetail>;
  mintEdgeDelegation(input: EdgeDelegationMintInput, idempotencyKey?: string): Promise<EdgeDelegation>;
  revokeEdgeDelegation(id: string, input: EdgeDelegationRevokeInput, idempotencyKey?: string): Promise<EdgeDelegation>;
  reconcileEdgeDelegation(id: string, input: EdgeReconcileInput, idempotencyKey?: string): Promise<EdgeReconcileResult>;
  /** N5: the tenant's published OpenID issuer that clouds register. */
  oidcIssuer(): Promise<OIDCIssuer>;
  /** N5-L3: the workload JWT signing key's generations, and rotating it. */
  workloadJWTKeys(): Promise<WorkloadJWTKeys>;
  rotateWorkloadJWTKey(input: WorkloadJWTKeyRotateRequest, idempotencyKey?: string): Promise<WorkloadJWTKeys>;
  /** P12-L3: device first-boot batches a factory station issues under an edge delegation. */
  factoryBatches(): Promise<FactoryBatchList>;
  factoryBatch(id: string): Promise<FactoryBatchDetail>;
  createFactoryBatch(input: FactoryBatchRequest, idempotencyKey?: string): Promise<FactoryBatch>;
  factoryBatchManifest(id: string): Promise<FactoryManifest>;
  reconcileFactoryBatch(id: string, input: FactoryReconcileRequest, idempotencyKey?: string): Promise<FactoryReconcileResult>;
  createRootCA(input: CACreateRootRequest, idempotencyKey?: string): Promise<CAAuthority>;
  createIntermediateCA(input: CACreateIntermediateRequest): Promise<CAAuthority>;
  signIntermediateCSR(id: string, input: CAIssueIntermediateRequest): Promise<CAIssuedIntermediate>;
  listCASignedIntermediates(id: string, cursor?: string): Promise<CASignedIntermediateList>;
  listUpstreamStandingApprovals(id: string): Promise<CAUpstreamStandingApproval[]>;
  grantUpstreamStandingApproval(id: string, input: CAUpstreamStandingApprovalGrantRequest): Promise<CAUpstreamStandingApproval>;
  revokeUpstreamStandingApproval(id: string, approvalID: string, reason: string): Promise<CAUpstreamStandingApproval>;
  issueLeafFromCA(id: string, input: CAIssueLeafRequest): Promise<CAIssuedLeaf>;
  /** Gives a certificate the inventory lacks its row, from its public PEM. `source` names where it was issued. */
  recoverCertificateFromPEM(source: "managed_ca" | "pki_secret", pem: string, idempotencyKey: string): Promise<PKISecretLeafRecoveryResult>;
  takeBackCertificates(input: CertificateTakeBackRequest, idempotencyKey: string): Promise<CertificateTakeBackResult>;
  revokeCASerial(caID: string, input: CASerialRevocationRequest, idempotencyKey: string): Promise<CASerialRevocation>;
  /** Asks the CA whether it would issue, by the checks issuance makes, without signing or recording anything. */
  evaluateLeafFromCA(id: string, input: CAIssueLeafRequest): Promise<CALeafEvaluation>;
  bulkRevokeCertificates(input: BulkRevokeRequest, idempotencyKey?: string): Promise<BulkRevokeResult>;
  bulkRevokeIdentities(input: BulkRevokeRequest, idempotencyKey?: string): Promise<BulkRevokeResult>;
  /** Takes sites out of service; with `preview` it only says what would happen. */
  closeIdentities(input: IdentityCloseRequest, idempotencyKey?: string): Promise<IdentityCloseResult>;
  handOverIdentities(input: IdentityHandOverRequest, idempotencyKey?: string): Promise<IdentityHandOverResult>;
  takeBackIdentities(input: IdentityTakeBackRequest, idempotencyKey?: string): Promise<IdentityTakeBackResult>;
  handedOverIdentities(): Promise<HandedOverList>;
  changeIdentityProfile(id: string, input: IdentityProfileRequest, idempotencyKey?: string): Promise<IdentityProfileResult>;
  connectorTarget(id: string): Promise<DeploymentTarget>;
  connectorTargetImpact(id: string): Promise<ChangeImpact>;
  profileImpact(name: string): Promise<ChangeImpact>;
  updateConnectorTarget(id: string, input: DeploymentTargetRequest): Promise<DeploymentTarget>;
  deleteConnectorTarget(id: string): Promise<void>;
  outboxCircuits(): Promise<OutboxCircuitList>;
  agentJobPosture(): Promise<AgentJobPosture>;
  bulkheadStats(): Promise<BulkheadStats>;
  renewalSLO(): Promise<RenewalSLO>;
  operationLedger(params?: { limit?: number; cursor?: string; state?: string; credential_type?: string }): Promise<OperationLedgerPage>;
  identityRevocationReport(id: string): Promise<IdentityRevocationReport>;
  operationLedgerItem(id: string): Promise<OperationLedgerDetail>;
  operationsDashboard(): Promise<OperationsDashboard>;
  connectorDelivery(id: string): Promise<ConnectorDelivery>;
  retryHostDelivery(id: string, input: HostDeliveryRetry, idempotencyKey?: string): Promise<HostDeliveryRetryAccepted>;
  previewEphemeralCredential(input: EphemeralCredentialRequest): Promise<EphemeralCredentialPreview>;
  requestEphemeralCredential(input: EphemeralCredentialRequest): Promise<EphemeralCredential>;
  approveEphemeralCredential(id: string, input: EphemeralApprovalRequest): Promise<EphemeralApproval>;
  issuer(id: string): Promise<Issuer>;
  rotationRun(id: string): Promise<RotationRun>;
  mdmSCEPPolicy(id: string): Promise<MDMSCEPPolicy>;
  previewMDMSCEPPolicy(input: MDMSCEPPolicyRequest): Promise<MDMSCEPPolicyPreview>;
  previewMDMSCEPPolicyUpdate(id: string, input: MDMSCEPPolicyRequest): Promise<MDMSCEPPolicyPreview>;
  createMDMSCEPPolicy(input: MDMSCEPPolicyRequest): Promise<MDMSCEPPolicy>;
  updateMDMSCEPPolicy(id: string, input: MDMSCEPPolicyRequest): Promise<MDMSCEPPolicy>;
  deleteMDMSCEPPolicy(id: string): Promise<void>;
  previewMDMSCEPChallengeRotation(id: string): Promise<MDMSCEPChallengeRotationPreview>;
  rotateMDMSCEPChallenge(id: string): Promise<MDMSCEPChallengeRotated>;
  notification(id: string, options?: { include_renewal_path?: boolean }): Promise<Notification>;
  owner(id: string, signal?: AbortSignal): Promise<Owner>;
  updateOwner(id: string, input: OwnerRequest, idempotencyKey?: string, expectedPrincipal?: Pick<Me, "tenant_id" | "subject">): Promise<Owner>;
  deleteOwner(id: string): Promise<void>;
  platformDistribution(): Promise<PlatformDistributionStatus>;
  privacyArchiveAttestations(options?: { limit?: number; cursor?: string; subjectRef?: string }): Promise<PrivacyArchiveErasureAttestationList>;
  recordPrivacyArchiveAttestation(input: PrivacyArchiveErasureAttestationRequest): Promise<PrivacyArchiveErasureAttestation>;
  remediationOwnerActions(ownerId?: string): Promise<OwnerRemediationQueue>;
  previewSecretRotation(input: SecretRotationRequest): Promise<SecretRotationPreview>;
  runSecretRotation(input: SecretRotationRequest, idempotencyKey?: string): Promise<SecretRotation>;
  secretRotations(options?: { limit?: number; cursor?: string }): Promise<SecretStaticRotationList>;
  secretRotation(id: string): Promise<SecretStaticRotation>;
  retrySecretRotationRetirement(id: string, idempotencyKey: string): Promise<SecretStaticRotation>;
  createSecretRotationSchedule(input: SecretRotationScheduleRequest): Promise<SecretRotationSchedule>;
  secretRotationSchedules(options?: { limit?: number; cursor?: string }): Promise<SecretRotationScheduleList>;
  getSecretRotationSchedule(id: string): Promise<SecretRotationSchedule>;
  pauseSecretRotationSchedule(id: string): Promise<SecretRotationSchedule>;
  resumeSecretRotationSchedule(id: string): Promise<SecretRotationSchedule>;
  retireSecretRotationSchedule(id: string): Promise<SecretRotationSchedule>;
  runDueSecretRotations(): Promise<SecretRotationDueRun>;
  aiStatus(): Promise<AIStatus>;
  aiQuery(input: AIQueryRequest): Promise<AIAnswer>;
  aiRCA(input: RCARequest): Promise<AIAnswer>;
  mcpTools(): Promise<MCPToolList>;
  callMCPTool(tool: string, input: MCPToolCall): Promise<MCPToolResult>;
  listCBOMAssets(certificateCursor?: string): Promise<CBOMInventory>;
  /** X6-L4: import a CycloneDX CBOM file exactly as it is (its bytes are its identity). */
  importCBOM(source: string, document: string, idempotencyKey?: string): Promise<CBOMImport>;
  getApplicationEstate(applicationID: string, signal?: AbortSignal, reviewID?: string): Promise<ApplicationEstate>;
  exportApplicationCoverage(
    applicationID: string,
    reviewID: string,
    signal?: AbortSignal,
    version?: CBOMCycloneDXExport["spec_version"],
  ): Promise<CBOMCycloneDXExport>;
  syncApplicationTicket(input: ApplicationTicketSelection, key: string): Promise<ApplicationTicketStatus>;
  getApplicationTicketSync(id: string, signal?: AbortSignal): Promise<ApplicationTicketStatus>;
  reviewApplicationCatalog(catalogJSON: string, digest: string, previous: string, idempotencyKey: string): Promise<ApplicationCatalogReview>;
  compareApplicationEstate(catalogJSON: string, signal?: AbortSignal): Promise<ApplicationEstate>;
  exportCBOMCycloneDX(version?: CBOMCycloneDXExport["spec_version"]): Promise<CBOMCycloneDXExport>;
  previewCBOMScan(input: CBOMScanRequest): Promise<CBOMScanPreview>;
  startCBOMScan(input: CBOMScanRequest): Promise<CBOMScan>;
  pqcCampaigns(options?: { limit?: number; cursor?: string }): Promise<PQCMigrationCampaignList>;
  pqcCampaign(id: string): Promise<PQCMigrationCampaign>;
  createPQCCampaign(input: PQCMigrationCampaignStartRequest): Promise<PQCMigrationCampaign>;
  createCryptoReadinessAction(input: PQCMigrationCampaignStartRequest): Promise<PQCMigrationCampaign>;
  updatePQCCampaign(id: string, input: PQCMigrationCampaignUpdateRequest): Promise<PQCMigrationCampaign>;
  setPQCCampaignReadiness(id: string, input: PQCMigrationCampaignReadinessRequest): Promise<PQCMigrationCampaign>;
  dispositionPQCCampaignFinding(id: string, findingId: string, input: PQCMigrationFindingDispositionRequest): Promise<PQCMigrationCampaign>;
  closePQCCampaign(id: string, input?: PQCMigrationCampaignCloseRequest): Promise<PQCMigrationCampaign>;
  pqcCampaignEvidence(id: string): Promise<PQCMigrationCampaignClosure>;
  pqcPilots(options?: { limit?: number; cursor?: string }): Promise<PQCPilotList>;
  pqcPilot(id: string): Promise<PQCPilot>;
  startPQCPilot(input: PQCPilotStartRequest): Promise<PQCPilot>;
  planPQCMigration(input: PQCMigrationRequest): Promise<PQCMigrationPlan>;
  startPQCMigration(input: PQCMigrationRequest): Promise<PQCMigrationRun>;
  getPQCMigrationProgress(runId: string): Promise<PQCMigrationProgress>;
  rollbackPQCMigration(runId: string, assetIds: string[], reason: string): Promise<PQCMigrationRollback>;
  previewBrokerAgentIdentity(input: BrokerAgentIdentityRequest): Promise<BrokerAgentIdentityPreview>;
  issueBrokerAgentIdentity(input: BrokerAgentIdentityRequest, idempotencyKey?: string): Promise<BrokerAgentIdentity>;
  brokerAgentIdentities(options?: BrokerHistoryQuery, signal?: AbortSignal): Promise<BrokerAgentIdentityHistoryList>;
  brokerAgentIdentity(id: string, signal?: AbortSignal): Promise<BrokerAgentIdentityHistory>;
  revokeBrokerAgentIdentity(id: string, input: BrokerAgentIdentityRevokeRequest, idempotencyKey?: string): Promise<BulkRevokeResult>;
  generateNHIReviewCampaign: typeof accessReview.generateNHIReviewCampaign;
  nhiReviewResult: typeof accessReview.nhiReviewResult;
  governance(): Promise<Governance>;
  tryPolicyOnPastRequests(input: PolicyTryRequest): Promise<PolicyTry>;
  workloadAttesterTrustSources(): Promise<WorkloadAttesterTrustSourceList>;
  createWorkloadAttesterTrustSource(input: WorkloadAttesterTrustSourceRequest): Promise<WorkloadAttesterTrustSource>;
  testWorkloadAttesterTrustSource(id: string, input: WorkloadAttesterTrustSourceTestRequest): Promise<WorkloadAttesterTrustSourceTestResult>;
  updateWorkloadAttesterTrustSource(id: string, input: WorkloadAttesterTrustSourceRequest): Promise<WorkloadAttesterTrustSource>;
  rotateWorkloadAttesterTrustSource(id: string, input: WorkloadAttesterTrustSourceRotateRequest): Promise<WorkloadAttesterTrustSourceRotated>;
  revokeWorkloadAttesterTrustSource(id: string, input: WorkloadAttesterTrustSourceRevokeRequest): Promise<WorkloadAttesterTrustSourceRevoked>;
  deleteWorkloadAttesterTrustSource(id: string): Promise<void>;
  previewAttestedSVID(input: AttestedSVIDRequest): Promise<AttestedSVIDPreview>;
  issueAttestedSVID(input: AttestedSVIDRequest, idempotencyKey?: string): Promise<AttestedSVID>;
  sshStatus(): Promise<SSHStatus>;
  sshFleet(): Promise<SSHFleetInventory>;
  sshKRLFleet(): Promise<SSHKRLFleet>;
  previewSSHTrustFleet(input: SSHTrustFleetPreviewInput): Promise<SSHTrustFleetPreview>;
  requestSSHTrustFleetApproval(input: SSHTrustFleetPlanInput, key?: string): Promise<SSHTrustFleetApproval>;
  startSSHTrustFleet(input: SSHTrustFleetStartInput, key?: string): Promise<SSHTrustFleetRollout>;
  sshTrustFleetRollouts(options?: { limit?: number; cursor?: string }): Promise<SSHTrustFleetList>;
  sshTrustFleetRollout(id: string): Promise<SSHTrustFleetRollout>;
  recordSSHTrustRollout(input: SSHTrustRolloutRequest): Promise<SSHTrustRollout>;
  previewSSHCertificate(input: SSHCertificateRequest): Promise<SSHCertificatePreview>;
  issueSSHCertificate(input: SSHCertificateRequest): Promise<SSHCertificate>;
  previewAttestedSSHUserCert(input: SSHAttestedUserCertRequest): Promise<SSHAttestedUserCertPreview>;
  issueAttestedSSHUserCert(input: SSHAttestedUserCertRequest, idempotencyKey?: string): Promise<SSHAttestedUserCert>;
  revokeSSHCertificate(input: SSHRevokeCertificateRequest, idempotencyKey?: string): Promise<SSHStatus>;
  retireSSHHost(input: SSHHostRetireRequest): Promise<SSHHostRetirement>;
  protocolStatuses(): Promise<ProtocolRuntimeStatusList>;
  /** F22: effect-free, credential-free proof of the public EST CA, CSR-rules, and authentication surfaces. */
  estQualification(): Promise<ESTQualificationResult>;
  /** F23: effect-free proof of public SCEP capabilities, CA material, and the empty-message refusal wall. */
  scepQualification(): Promise<SCEPQualificationResult>;
  /** Which CA answers SCEP clients, and why the built-in one does when a managed CA was wanted. */
  scepIssuer(): Promise<SCEPIssuer>;
  /** F55: server-owned, tenant-scoped CMP gate qualification with no PKIMessage, signer call, external call, or write. */
  cmpQualification(): Promise<CMPQualification>;
  /** F51: server-owned, tenant-scoped TSA readiness with no TimeStampReq, signer call, filesystem read, or write. */
  tsaQualification(): Promise<TSAQualification>;
  /** F24: server-owned SPIFFE UDS posture without dialing the socket, requesting an SVID, calling the signer, or writing. */
  spiffeQualification(): Promise<SPIFFEQualification>;
  spiffeHosts(): Promise<Pick<SPIFFEQualification, "host_agents_serving" | "host_entries">>;
  mdmSCEPStatus(): Promise<MDMSCEPStatus>;
  mdmSCEPPolicies(): Promise<MDMSCEPPolicyList>;
  secretPage(options?: { limit?: number; cursor?: string; query?: string }): Promise<SecretMetaList>;
  secretDeliveries(name: string, signal?: AbortSignal): Promise<SecretDeliveries>;
  previewSecretAccess(input: SecretAccessPreviewRequest): Promise<SecretAccessPreview>;
  previewSecretCreate(input: SecretCreateRequest): Promise<SecretStoreCreatePreview>;
  createSecret(input: SecretCreateRequest): Promise<SecretMeta>;
  importSecrets(input: SecretImportRequest, idempotencyKey: string): Promise<SecretImportResponse>;
  getSecret(name: string, options?: { resolve?: boolean }): Promise<SecretValue>;
  /** Read one secret as the granted workload credential, without falling back
   * to the browser's human session cookie. The caller must discard the value. */
  getSecretWithToken(name: string, token: string): Promise<SecretValue>;
  getSecretVersion(name: string, version: number): Promise<SecretValue>;
  /** Every stored version with when it was written, by whom and by what; no values. */
  secretHistory(name: string): Promise<SecretHistory>;
  recoverSecret(name: string, input: SecretRecoverRequest): Promise<SecretMeta>;
  rotateSecret(name: string, input: SecretRotateRequest, idempotencyKey?: string): Promise<SecretMeta>;
  deleteSecret(name: string, idempotencyKey?: string): Promise<void>;
  /** A236-L4: deleted secrets kept for restore until the retention window ends (no values). */
  listDeletedSecrets(): Promise<import("./api-types.gen").DeletedSecretList>;
  /** A236-L4: restore a deleted secret at the version it had, with its history. */
  restoreDeletedSecret(name: string, idempotencyKey?: string): Promise<SecretMeta>;
  /** A236-L4: purge a deleted secret and its history now. */
  purgeDeletedSecret(name: string, idempotencyKey?: string): Promise<void>;
  approveSecretChange(name: string, input: SecretApprovalRequest): Promise<SecretApproval>;
  secretRepositoryScanning(): Promise<SecretRepositoryScanPosture>;
  receiveSecretRepositoryWebhook(provider: string, input: SecretRepositoryWebhookRequest): Promise<SecretRepositoryWebhookReceipt>;
  thirdPartySecretScanning(): Promise<ThirdPartySecretScanPosture>;
  ingestThirdPartySecretScan(provider: string, input: ThirdPartySecretScanIngestRequest): Promise<ThirdPartySecretScanReceipt>;
  previewSecretScan(input: SecretScanRequest): Promise<SecretScanPreview>;
  scanSecrets(input: SecretScanRequest, idempotencyKey?: string): Promise<SecretScan>;
  previewSecretSync(input: SecretSyncRequest): Promise<SecretSyncPreview>;
  syncSecret(input: SecretSyncRequest, idempotencyKey?: string): Promise<SecretSync>;
  secretSyncJob(id: string): Promise<SecretSyncJob>;
  reconcileSecretSync(id: string, input: SecretSyncReconcileRequest, idempotencyKey: string): Promise<SecretSyncReconcileResult>;
  cloudSecretManagers(): Promise<CloudSecretManagerIntegration>;
  secretSyncTargets(): Promise<SecretSyncTargetCatalog>;
  secretSyncWorkloadIdentitySources(): Promise<SecretSyncWorkloadIdentitySourceList>;
  createSecretSyncWorkloadIdentitySource(input: SecretSyncWorkloadIdentitySourceRequest): Promise<SecretSyncWorkloadIdentitySource>;
  updateSecretSyncWorkloadIdentitySource(id: string, input: SecretSyncWorkloadIdentitySourceRequest): Promise<SecretSyncWorkloadIdentitySource>;
  deleteSecretSyncWorkloadIdentitySource(id: string): Promise<void>;
  kubernetesCSRSupport(): Promise<KubernetesCSRSupport>;
  kubernetesCertManagerRequests(): Promise<KubernetesCertManagerRequests>;
  kubernetesCertificates(): Promise<KubernetesCertManagerRequests>;
  kubernetesTrustBundles(): Promise<KubernetesTrustBundleDistribution>;
  kubernetesTrustRollouts(): Promise<KubernetesTrustRolloutList>;
  startKubernetesTrustRollout(input: KubernetesTrustRolloutRequest): Promise<KubernetesTrustRollout>;
  pauseKubernetesTrustRollout(id: string): Promise<KubernetesTrustRollout>;
  resumeKubernetesTrustRollout(id: string): Promise<KubernetesTrustRollout>;
  kubernetesSecretOperator(): Promise<KubernetesSecretOperator>;
  secretWorkloadInjection(): Promise<SecretWorkloadInjection>;
  unvaultedSecrets(): Promise<UnvaultedSecretPosture>;
  dynamicSecretProviders(): Promise<DynamicSecretProviderCatalog>;
  previewDynamicLease(input: DynamicLeaseRequest): Promise<DynamicLeasePreview>;
  issueDynamicLease(input: DynamicLeaseRequest, idempotencyKey?: string): Promise<DynamicLease>;
  myDynamicLeases(cursor?: string, signal?: AbortSignal): Promise<DynamicLeaseHistory>;
  getDynamicLease(leaseId: string, signal?: AbortSignal): Promise<DynamicLease>;
  renewDynamicLease(leaseId: string, input: DynamicLeaseRenewRequest): Promise<DynamicLease>;
  revokeDynamicLease(leaseId: string): Promise<DynamicLease>;
  createHoneyToken(input: HoneyTokenCreateRequest, idempotencyKey?: string): Promise<HoneyTokenCreateResponse>;
  listHoneyTokens(cursor?: string): Promise<HoneyTokenList>;
  listAWSHoneyAccounts(): Promise<AWSHoneyAccountCatalog>;
  previewAWSHoneyToken(input: AWSHoneyTokenCreateRequest): Promise<AWSHoneyTokenPreview>;
  createAWSHoneyToken(input: AWSHoneyTokenCreateRequest, idempotencyKey?: string): Promise<AWSHoneyTokenCreateResponse>;
  listAWSHoneyTokens(cursor?: string): Promise<AWSHoneyTokenList>;
  getAWSHoneyToken(id: string): Promise<AWSHoneyTokenDetail>;
  retireAWSHoneyToken(id: string): Promise<AWSHoneyTokenDetail>;
  rearmAWSHoneyToken(id: string): Promise<AWSHoneyTokenDetail>;
  getHoneyToken(id: string): Promise<HoneyToken>;
  revokeHoneyToken(id: string): Promise<HoneyToken>;
  registerDecoySecret(input: DecoySecretRegisterRequest, idempotencyKey?: string): Promise<DecoySecret>;
  getPublicBrand(): Promise<Brand>;
  getSlackApp(): Promise<SlackApp>;
  startSlackInstall(idempotencyKey?: string): Promise<SlackInstallStart>;
  listSlackChannels(): Promise<SlackChannelList>;
  setSlackApprovalChannel(input: SlackApprovalChannel, idempotencyKey?: string): Promise<SlackApp>;
  createSlackLinkCode(idempotencyKey?: string): Promise<SlackLinkCode>;
  listSlackLinks(): Promise<SlackLinkList>;
  removeSlackLink(slackUserId: string, idempotencyKey?: string): Promise<void>;
  uninstallSlackApp(idempotencyKey?: string): Promise<void>;
  listSecretProjects(): Promise<SecretProjectList>;
  getSecretProject(project: string): Promise<SecretProject>;
  createSecretProject(input: SecretProjectCreateRequest, idempotencyKey?: string): Promise<SecretProject>;
  addSecretProjectEnvironment(project: string, input: SecretProjectEnvironmentRequest, idempotencyKey?: string): Promise<SecretProject>;
  putSecretProjectMember(project: string, subject: string, input: SecretProjectMemberRequest, idempotencyKey?: string): Promise<SecretProject>;
  deleteSecretProjectMember(project: string, subject: string, reason?: string): Promise<SecretProject>;
  explainSecretProjectMemberAccess(project: string, subject: string, secret: string, action: "read" | "write"): Promise<SecretAccessExplain>;
  renameSecretProject(project: string, input: SecretProjectRenameRequest, idempotencyKey?: string): Promise<SecretProject>;
  renameSecretProjectEnvironment(project: string, environment: string, input: SecretProjectRenameRequest, idempotencyKey?: string): Promise<SecretProject>;
  previewSecretPromotion(project: string, input: SecretPromotionRequest): Promise<SecretPromotionPlan>;
  applySecretPromotion(project: string, input: SecretPromotionRequest, idempotencyKey?: string): Promise<SecretVersionBatchReceipt>;
  previewSecretRestore(project: string, input: SecretRestoreRequest): Promise<SecretRestorePlan>;
  applySecretRestore(project: string, input: SecretRestoreRequest, idempotencyKey?: string): Promise<SecretVersionBatchReceipt>;
  listSecretMigrations(): Promise<SecretMigrationList>;
  getSecretMigration(id: string): Promise<SecretMigration>;
  assessSecretMigration(input: SecretMigrationRequest, idempotencyKey?: string): Promise<SecretMigration>;
  stageSecretMigration(id: string, input: SecretMigrationRequest, idempotencyKey?: string): Promise<SecretMigration>;
  applySecretMigrationPermissions(id: string, planDigest: string, idempotencyKey?: string): Promise<SecretMigration>;
  cutOverSecretMigration(id: string, noConsumers: boolean, idempotencyKey?: string): Promise<SecretMigration>;
  reissueSecretMigrationCredentials(id: string, names: string[], idempotencyKey?: string): Promise<SecretMigration>;
  rollBackSecretMigration(id: string, idempotencyKey?: string): Promise<SecretMigration>;
  listSecretScopedSyncs(): Promise<SecretScopedSyncList>;
  getSecretScopedSync(id: string): Promise<SecretScopedSync>;
  defineSecretScopedSync(input: SecretScopedSyncRequest, idempotencyKey?: string): Promise<SecretScopedSync>;
  setSecretScopedSyncMode(id: string, input: SecretScopedSyncModeRequest, idempotencyKey?: string): Promise<SecretScopedSync>;
  replaceSecretScopedSync(id: string, input: SecretScopedSyncRequest, idempotencyKey?: string): Promise<SecretScopedSync>;
  previewSecretScopedSync(id: string): Promise<SecretScopedSyncPlan>;
  applySecretScopedSync(id: string, input: SecretScopedSyncApplyRequest, idempotencyKey?: string): Promise<SecretScopedSyncReceipt>;
  listDecoySecrets(cursor?: string): Promise<DecoySecretList>;
  retireDecoySecret(id: string): Promise<DecoySecret>;
  createDatabaseDecoy(input: DatabaseDecoyCreateRequest, idempotencyKey?: string): Promise<DatabaseDecoyCreateResponse>;
  listDatabaseDecoys(): Promise<DatabaseDecoyList>;
  retireDatabaseDecoy(id: string): Promise<DatabaseDecoy>;
  listDecoyFiles(cursor?: string): Promise<DecoyFileList>;
  retireDecoyFile(id: string): Promise<DecoyFile>;
  registerKubernetesDecoy(input: KubernetesDecoyRegisterRequest, idempotencyKey?: string): Promise<KubernetesDecoyRegistration>;
  listKubernetesDecoys(cursor?: string): Promise<KubernetesDecoyList>;
  retireKubernetesDecoy(id: string): Promise<KubernetesDecoy>;
  previewEphemeralAPIKey(input: EphemeralAPIKeyRequest): Promise<EphemeralAPIKeyPreview>;
  issueEphemeralAPIKey(input: EphemeralAPIKeyRequest, idempotencyKey?: string): Promise<EphemeralAPIKey>;
  /** Prove the reveal-once bearer works on one access:read route without using
   * or falling back to the browser's human session cookie. The response body
   * is deliberately discarded; the console retains only pass/fail evidence. */
  verifyEphemeralAPIKey(token: string): Promise<boolean>;
  previewPKISecret(input: PKISecretRequest): Promise<PKISecretPreview>;
  issuePKISecret(input: PKISecretRequest): Promise<PKISecret>;
  previewMachineLogin(input: MachineLoginPreviewRequest): Promise<MachineLoginPreview>;
  machineLogin(input: MachineLoginRequest): Promise<MachineLoginResponse>;
  /** C-S2 (DA-02): secret-free projection of the configured machine-auth methods. */
  machineAuthMethods(): Promise<MachineAuthMethodList>;
  /** C-S3 (DA-02): the event-sourced issued-session ledger. */
  machineSessions(options?: { limit?: number }): Promise<MachineSessionList>;
  revokeMachineSession(id: string): Promise<MachineSession>;
  replaceTOTPProviderSeed(provider: string, input: { seed: string; code: string }): Promise<SecretMeta>;
  disableMachineAuthMethod(name: string): Promise<MachineAuthMethodOverride>;
  enableMachineAuthMethod(name: string): Promise<MachineAuthMethodOverride>;
  previewShare(input: SharePreviewRequest): Promise<SharePreview>;
  createShare(input: ShareRequest, idempotencyKey?: string): Promise<ShareToken>;
  redeemShare(input: ShareRedeemRequest, idempotencyKey?: string): Promise<ShareValue>;
  transitKeys(): Promise<TransitKeyList>;
  transitKeyVersions(name: string): Promise<TransitKeyVersionList>;
  transitPosture(): Promise<TransitPosture>;
  createTransitKey(input: TransitKeyRequest): Promise<TransitKey>;
  kmipClients(): Promise<KMIPClientList>;
  registerKMIPClient(input: KMIPClientRegisterRequest): Promise<KMIPClientEnrollment>;
  issueKMIPClientEnrollment(id: string): Promise<KMIPClientEnrollment>;
  removeKMIPClient(id: string): Promise<void>;
  rotateTransitKey(input: TransitRotateRequest): Promise<TransitKey>;
  encryptTransit(input: TransitEncryptRequest): Promise<TransitCiphertext>;
  decryptTransit(input: TransitDecryptRequest): Promise<TransitPlaintext>;
  hmacTransit(input: TransitHMACRequest): Promise<TransitHMAC>;
  rewrapTransit(input: TransitRewrapRequest): Promise<TransitCiphertext>;
  signTransit(input: TransitSignRequest): Promise<TransitSignature>;
  verifyTransit(input: TransitVerifyRequest): Promise<TransitVerify>;
  notifications(options?: {
    limit?: number;
    cursor?: string;
    status?: Notification["status"];
    order?: "asc" | "desc";
    includeNextReply?: boolean;
    expiryCase?: string;
  }): Promise<NotificationList>;
  notificationChannels(): Promise<NotificationChannelList>;
  createNotificationChannel(input: NotificationChannelRequest): Promise<NotificationChannel>;
  getNotificationChannel(id: string): Promise<NotificationChannel>;
  updateNotificationChannel(id: string, input: NotificationChannelRequest): Promise<NotificationChannel>;
  deleteNotificationChannel(id: string): Promise<void>;
  notificationRoutingPolicies(): Promise<NotificationRoutingPolicyList>;
  previewNotificationRoutingPolicy(input: NotificationRoutingPolicyRequest): Promise<NotificationRoutingPolicyPreview>;
  notificationRoutingPreview(options: {
    workspace?: string;
    owner_ref?: string;
    asset_ref?: string;
    severity?: "low" | "informational" | "warning" | "critical";
  }): Promise<NotificationRoutingPreview>;
  createNotificationRoutingPolicy(input: NotificationRoutingPolicyRequest): Promise<NotificationRoutingPolicy>;
  updateNotificationRoutingPolicy(id: string, input: NotificationRoutingPolicyRequest): Promise<NotificationRoutingPolicy>;
  deleteNotificationRoutingPolicy(id: string): Promise<void>;
  testNotificationChannel(id: string, input: NotificationChannelTestRequest): Promise<NotificationChannelTest>;
  resolveExpiryNotice(id: string, input: ExpiryResolutionRequest): Promise<Notification>;
  acceptExpiryNotice(id: string): Promise<Notification>;
  handOffExpiryNotice(id: string): Promise<Notification>;
  markNotificationRead(id: string): Promise<Notification>;
  requeueNotification(id: string): Promise<Notification>;
}

async function allPendingApprovalRequests(): Promise<PendingApprovalRequest[]> {
  const items: PendingApprovalRequest[] = [];
  const seen = new Set<string>();
  let cursor = "";
  do {
    const query = new URLSearchParams();
    query.set("status", "pending");
    query.set("limit", "100");
    if (cursor) query.set("cursor", cursor);
    const page = await req<PendingApprovalRequestList>(`/api/v1/approval-requests?${query.toString()}`);
    items.push(...(page.items ?? []));
    const next = page.next_cursor ?? "";
    if (next && seen.has(next)) throw new Error("approval queue returned a repeated cursor");
    if (next) seen.add(next);
    cursor = next;
  } while (cursor);
  return items;
}

// Pickers, counts and lookups by ID need the whole list. One GET returns 20 rows, and
// what came after them was missing without a word: an owner that nobody could edit, an
// agent fleet of 20, a certificate without its Renew button.
async function wholeList<T>(path: string, init?: RequestInit): Promise<T[]> {
  const rows: T[] = [];
  const seen = new Set<string>();
  let cursor = "";
  do {
    const query = new URLSearchParams({ limit: "1000" });
    if (cursor) query.set("cursor", cursor);
    const page = await req<{ items?: T[]; agents?: T[]; next_cursor?: string }>(`${path}?${query.toString()}`, init);
    rows.push(...(page.items ?? page.agents ?? []));
    const next = page.next_cursor ?? "";
    if (next && seen.has(next)) throw new Error("the server returned the same page twice");
    if (next) seen.add(next);
    cursor = next;
  } while (cursor);
  return rows;
}

// A199: the key's provider rides along so a handle that exists under two
// providers still names exactly one key.
function managedKeyAction(
  action: "rotate" | "revoke" | "zeroize" | "verify-custody",
  keyId: string,
  idempotencyKey?: string,
  provider?: string,
): Promise<ManagedKey | ManagedKeyOperation> {
  return mutate("POST", `/api/v1/managed-keys/${action}`, provider ? { key_id: keyId, provider } : { key_id: keyId }, idempotencyKey);
}

const liveApi: Omit<Api, keyof BootstrapApi> = {
  enterpriseSupportStatus: () => req<EnterpriseSupportStatus>("/api/v1/support/enterprise"),
  managedOfferingStatus: () => req<ManagedOfferingStatus>("/api/v1/managed-offering/status"),
  scaleOrchestration: () => req<ScaleOrchestrationPlan>("/api/v1/scale/orchestration"),
  platformSystem: () => req<SystemReadout>("/api/v1/platform/system"),
  // J2: when the backup was last VERIFIED by re-hashing its artifacts, and what
  // the last restore drill established. Both, because they answer different
  // questions: verification says the bytes still match, a drill says they
  // reproduce state.
  drPosture: () => reqReceived<DRPosture>("/api/v1/platform/dr-posture"),
  restoreNotice: () => req<RestoreNotice>("/api/v1/platform/restore-notice"),
  acknowledgeRestoreNotice: (idempotencyKey) => mutate<RestoreNotice>("POST", "/api/v1/platform/restore-notice/acknowledge", {}, idempotencyKey),
  // A246-L1: the upgrade preflight against this deployment's database.
  upgradePreflight: () => req<UpgradePreflight>("/api/v1/platform/upgrade-preflight"),
  authorityAgreement: () => req<AuthorityAgreementReport>("/api/v1/reconcile/agreement"),
  // No customer_id: the route serves the caller's own tenancy and refuses a
  // query naming anyone else, so sending one could only ever be a 403.
  usageEvidence: (periodStart, periodEnd) =>
    req<UsageEvidence>(`/api/v1/provider/usage-evidence?period_start=${encodeURIComponent(periodStart)}&period_end=${encodeURIComponent(periodEnd)}`),
  misuseFindings: (options) => {
    const qs = new URLSearchParams();
    if (options?.rule) qs.set("rule", options.rule);
    if (options?.credentialId) qs.set("credential_id", options.credentialId);
    if (options?.cursor) qs.set("cursor", options.cursor);
    if (options?.limit != null) qs.set("limit", String(options.limit));
    const suffix = qs.toString();
    return req<MisuseFindingList>(`/api/v1/misuse/findings${suffix ? `?${suffix}` : ""}`);
  },
  misusePolicy: () => req<MisusePolicy>("/api/v1/misuse/policy"),
  setMisusePolicy: (input, idempotencyKey = newIdempotencyKey()) => mutate<MisusePolicy>("PUT", "/api/v1/misuse/policy", input, idempotencyKey),
  misuseIncidents: (status) => req<MisuseIncidentList>(`/api/v1/misuse/incidents${status ? `?status=${status}` : ""}`),
  closeMisuseIncident: (id, input, idempotencyKey = newIdempotencyKey()) =>
    mutate<MisuseIncident>("POST", `/api/v1/misuse/incidents/${encodeURIComponent(id)}/close`, input, idempotencyKey),
  cryptoReadiness: () => req<CryptoReadiness>("/api/v1/graph/crypto-readiness"),
  cryptoReadinessExport: () => reqReceived<CryptoReadinessExport>("/api/v1/graph/crypto-readiness/export"),
  ownershipConflicts: (page) => req<OwnershipConflictList>("/api/v1/owners/ownership-conflicts" + pageQueryString(page)),
  importOwnership: (csv, idempotencyKey) =>
    req<OwnershipImportResult>("/api/v1/owners/import", {
      method: "POST",
      headers: { "Content-Type": "text/csv", "Idempotency-Key": idempotencyKey },
      body: csv,
    }),
  // Through mutate(), not a hand-rolled req(): mutate is what attaches the
  // Idempotency-Key (AN-5). Rolling the request by hand skipped it, and a
  // retried resolve would have been a second decision on the same conflict
  // rather than a replay of the first.
  resolveOwnershipConflict: (id: string, resolution: string) =>
    mutate<unknown>("POST", `/api/v1/owners/ownership-conflicts/${encodeURIComponent(id)}/resolve`, {
      resolution,
    }),
  controlPlaneKeygen: () => req<ControlPlaneKeygen>("/api/v1/tenant/key-generation"),
  putControlPlaneKeygen: (input, idempotencyKey) => mutate<ControlPlaneKeygen>("PUT", "/api/v1/tenant/key-generation", input, idempotencyKey),
  tenantSetupChecklist: () => req<TenantSetupChecklist>("/api/v1/setup/checklist"),
  renameTenant: (name, idempotencyKey, edit_revision) => mutate<TenantSetupChecklist>("PUT", "/api/v1/tenant/name", { name, edit_revision }, idempotencyKey),
  setSetupGuideCompletion: (completed, idempotencyKey) =>
    mutate<TenantSetupChecklist>("PUT", "/api/v1/setup/checklist/completion", { completed }, idempotencyKey),
  selectSetupIssuer: (input, idempotencyKey) => mutate<TenantSetupChecklist>("PUT", "/api/v1/setup/checklist/issuer", input, idempotencyKey),
  confirmSetupKeyBackup: (idempotencyKey) => mutate<TenantSetupChecklist>("POST", "/api/v1/setup/key-backup/confirm", { confirmed: true }, idempotencyKey),
  tenantLocalSignin: () => req<TenantLocalSigninPolicy>("/api/v1/tenant/local-signin"),
  setTenantLocalSignin: (enabled, idempotencyKey, edit_revision) =>
    mutate<TenantLocalSigninPolicy>("PUT", "/api/v1/tenant/local-signin", { enabled, edit_revision }, idempotencyKey),
  singleOperator: () => req<SingleOperator>("/api/v1/tenant/single-operator"),
  governance: () => req<Governance>("/api/v1/tenant/governance"),
  tryPolicyOnPastRequests: (input) => postRead<PolicyTry>("/api/v1/policy/try-past", input),
  putSingleOperator: (input, idempotencyKey) => mutate<SingleOperator>("PUT", "/api/v1/tenant/single-operator", input, idempotencyKey),
  uncertainDeliveries: () => req<UncertainDeliveryList>("/api/v1/uncertain-deliveries?limit=100"),
  releaseUncertainDelivery: (ref, input, idempotencyKey) =>
    mutate<UncertainDeliveryRelease>("POST", `/api/v1/uncertain-deliveries/${encodeURIComponent(String(ref))}/release`, input, idempotencyKey),
  providerAccessPolicy: () => req<ProviderAccessPolicy>("/api/v1/provider-access/policy", { cache: "no-store", mode: "same-origin", redirect: "error" }),
  putProviderAccessPolicy: (input, idempotencyKey, expectedPrincipal) =>
    mutate<ProviderAccessPolicy>("PUT", "/api/v1/provider-access/policy", input, idempotencyKey, expectedPrincipal),
  providerAccessRequests: async () => {
    const out = await req<{ items: ProviderAccessRequest[] | null }>("/api/v1/provider-access/requests", {
      cache: "no-store",
      mode: "same-origin",
      redirect: "error",
    });
    if (!Array.isArray(out.items)) throw new Error("Missing provider access records");
    return out.items;
  },
  providerAccessConsents: async (grantId) => {
    const out = await req<{ items: ProviderAccessConsent[] | null }>(`/api/v1/provider-access/consents/${encodeURIComponent(grantId)}`, {
      cache: "no-store",
      mode: "same-origin",
      redirect: "error",
    });
    if (!Array.isArray(out.items)) throw new Error("Missing provider access records");
    return out.items;
  },
  consentProviderAccess: (grantId, input, idempotencyKey, expectedPrincipal) =>
    mutate<ProviderAccessConsent>("POST", `/api/v1/provider-access/consents/${encodeURIComponent(grantId)}`, input, idempotencyKey, expectedPrincipal),
  cmdbSchedule: () => req<CMDBReconcileSchedule>("/api/v1/owners/cmdb-schedule"),
  putCMDBSchedule: (input, idempotencyKey) => mutate<CMDBReconcileSchedule>("PUT", "/api/v1/owners/cmdb-schedule", input, idempotencyKey),
  runCMDBScheduleNow: (idempotencyKey) => mutate<CMDBReconcileRunNow>("POST", "/api/v1/owners/cmdb-schedule/run", undefined, idempotencyKey),
  issuanceRequests: () => req<IssuanceRequestList>("/api/v1/issuance-requests"),
  issuanceRequest: (id) => req<IssuanceRequest>(`/api/v1/issuance-requests/${encodeURIComponent(id)}`),
  retryFirstIssuance: (id, input, key, reviewedBy) =>
    mutate<FirstIssuanceRetry>("POST", `/api/v1/identities/${encodeURIComponent(id)}/issuance-retry`, input, key, reviewedBy),
  identityIssuanceResult: (id, requestKey) =>
    req<IdentityIssuanceResult>(`/api/v1/identities/${encodeURIComponent(id)}/issuance-result?request_key=${encodeURIComponent(requestKey)}`),
  issuanceRequestIssuers: () => req<IssuanceRequestIssuerList>("/api/v1/issuance-requests/issuers"),
  previewIssuanceRequest: (input) => postRead<IssuanceRequestPreview>("/api/v1/issuance-requests/preview", input),
  createIssuanceRequest: (input) => mutate<IssuanceRequest>("POST", "/api/v1/issuance-requests", input),
  approveIssuanceRequest: (id, options) =>
    mutate<IssuanceRequest>(
      "POST",
      `/api/v1/issuance-requests/${encodeURIComponent(id)}/approve`,
      options?.singleOperator ? { single_operator: true } : undefined,
    ),
  denyIssuanceRequest: (id, reason) => mutate<IssuanceRequest>("POST", `/api/v1/issuance-requests/${encodeURIComponent(id)}/deny`, { reason }),
  cancelIssuanceRequest: (id) => mutate<IssuanceRequest>("POST", `/api/v1/issuance-requests/${encodeURIComponent(id)}/cancel`),
  prepareIssuanceRequest: (id) =>
    mutate<IssuanceRequestPreparation>("POST", `/api/v1/issuance-requests/${encodeURIComponent(id)}/prepare`, undefined, `issuance-request-prepare:${id}`),
  completeIssuanceRequest: (id) =>
    mutate<IssuanceRequest>("POST", `/api/v1/issuance-requests/${encodeURIComponent(id)}/complete`, undefined, `issuance-request-complete:${id}`),
  ticketIntakeSchedule: (system = "servicenow", name = "default") =>
    req<TicketIntakeSchedule>(`/api/v1/issuance-requests/intake-schedule?system=${encodeURIComponent(system)}&name=${encodeURIComponent(name)}`),
  ticketIntakeSchedules: () => req<TicketIntakeScheduleList>("/api/v1/issuance-requests/intake-schedules"),
  deleteTicketIntakeSchedule: (system, name, key) =>
    mutate<void>("DELETE", `/api/v1/issuance-requests/intake-schedule?system=${encodeURIComponent(system)}&name=${encodeURIComponent(name)}`, undefined, key),
  putTicketIntakeSchedule: (input, idempotencyKey) => mutate<TicketIntakeSchedule>("PUT", "/api/v1/issuance-requests/intake-schedule", input, idempotencyKey),
  mdmDevices: () => req<MDMDeviceList>("/api/v1/mdm/devices"),
  requestMDMCheckInWaveApproval: (mdm, input) =>
    mutate<MDMCheckInWaveApproval>("POST", `/api/v1/mdm/${encodeURIComponent(mdm)}/check-in-waves/approval-requests`, input),
  executeMDMCheckInWave: (mdm, input) => mutate<MDMCheckInWave>("POST", `/api/v1/mdm/${encodeURIComponent(mdm)}/check-in-waves`, input),
  mdmCheckInWaves: (mdm) => req<MDMCheckInWaveList>(`/api/v1/mdm/${encodeURIComponent(mdm)}/check-in-waves`).then((r) => r.items ?? []),
  mdmPollSchedules: () => req<MDMPollScheduleList>("/api/v1/mdm/poll-schedule"),
  putMDMPollSchedule: (input) => mutate<MDMPollSchedule>("PUT", "/api/v1/mdm/poll-schedule", input),
  mdmDeviceTrace: (mdm, id) => req<MDMDeviceTrace>(`/api/v1/mdm/${encodeURIComponent(mdm)}/devices/${encodeURIComponent(id)}/trace`),
  agentUpgradeCampaign: (page) =>
    req<AgentUpgradeCampaign>(
      "/api/v1/agents/upgrade-campaign" +
        (page
          ? "?" +
            new URLSearchParams(
              Object.entries(page)
                .filter(([, value]) => value !== undefined && value !== "")
                .map(([name, value]) => [name, String(value)]),
            ).toString()
          : ""),
    ),
  openAgentUpgradeCampaign: (input, key, account, signal) =>
    mutate<AgentUpgradeCampaign>("POST", "/api/v1/agents/upgrade-campaign", input, key, account, signal),
  pauseAgentUpgradeCampaign: (revision, key, account, signal) =>
    mutate<AgentUpgradeCampaign>(
      "POST",
      "/api/v1/agents/upgrade-campaign/pause?expected_revision=" + encodeURIComponent(revision),
      undefined,
      key,
      account,
      signal,
    ),
  resumeAgentUpgradeCampaign: (revision, key, account, signal) =>
    mutate<AgentUpgradeCampaign>(
      "POST",
      "/api/v1/agents/upgrade-campaign/resume?expected_revision=" + encodeURIComponent(revision),
      undefined,
      key,
      account,
      signal,
    ),
  cancelAgentUpgradeCampaign: (revision, key, account, signal) =>
    mutate<AgentUpgradeCampaign>(
      "POST",
      "/api/v1/agents/upgrade-campaign/cancel?expected_revision=" + encodeURIComponent(revision),
      undefined,
      key,
      account,
      signal,
    ),
  assignAgentUpgradeRing: (input, key, account, signal) => mutate<AgentRingInput>("POST", "/api/v1/agents/upgrade-ring", input, key, account, signal),
  autoAssignAgentUpgradeRings: (input, key, account, signal) =>
    mutate<AgentRingAutoAssignment>("POST", "/api/v1/agents/upgrade-rings/auto-assign", input, key, account, signal),
  tenantKeyDomain: () => req<TenantKeyDomainStatus>("/api/v1/platform/tenant-key-domain"),
  migrateTenantKeyDomain: (input) => mutate<TenantKeyDomainStatus>("POST", "/api/v1/platform/tenant-key-domain/migrate", input),
  sealTenantKeyDomain: () => mutate<TenantKeyDomainSealReceipt>("POST", "/api/v1/platform/tenant-key-domain/seal"),
  unsealTenantKeyDomain: () => mutate<TenantKeyDomainStatus>("POST", "/api/v1/platform/tenant-key-domain/unseal"),
  rotateTenantKeyDomain: (input) => mutate<TenantKeyDomainStatus>("POST", "/api/v1/platform/tenant-key-domain/rotate", input ?? {}),
  deploymentKEK: () => req<DeploymentKEKStatus>("/api/v1/platform/deployment-kek"),
  rotateDeploymentKEK: (input) => mutate<DeploymentKEKStatus>("POST", "/api/v1/platform/deployment-kek/rotate", input),
  activeActiveIssuance: () => req<ActiveActiveIssuancePlan>("/api/v1/scale/ha-issuance"),
  provisionManagedTenant: (input, idempotencyKey, expectedPrincipal) =>
    mutate<ManagedTenant>("POST", "/api/v1/managed-offering/tenants", input, idempotencyKey, expectedPrincipal),
  certificatePage: (options) => {
    const qs = new URLSearchParams();
    if (options?.limit != null) qs.set("limit", String(options.limit));
    if (options?.cursor) qs.set("cursor", options.cursor);
    if (options?.expiringBefore) qs.set("expiring_before", options.expiringBefore);
    if (options?.expiringFrom) qs.set("expiring_from", options.expiringFrom);
    if (options?.order) qs.set("order", options.order);
    if (options?.query) qs.set("q", options.query);
    if (options?.status) qs.set("status", options.status);
    if (options?.needsAction) qs.set("needs_action", "true");
    const suffix = qs.toString();
    return req<CertificatePage>(`/api/v1/certificates${suffix ? `?${suffix}` : ""}`, {
      signal: options?.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000),
    });
  },
  certificateHealth: (signal) =>
    req<CertificateHealthDashboard>("/api/v1/certificates/health", {
      signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000),
    }),
  crlDistributions: () => req<CRLDistributionList>("/api/v1/revocation/crls"),
  revocationCaches: () => req<RevocationCachePosture>("/api/v1/revocation/caches"),
  revocationHealth: () => req<RevocationHealth>("/api/v1/revocation/health"),
  probeRevocationHealth: (idempotencyKey) => mutate<RevocationProbeNow>("POST", "/api/v1/revocation/health/probe", {}, idempotencyKey),
  revocationRelayWaits: () => req<RevocationRelayWaits>("/api/v1/revocation/relay-waits"),
  rogueCertificates: () => req<RogueCertificatePosture>("/api/v1/revocation/rogue-certificates"),
  takedownRogueCertificate: (input, key) => mutate<ConnectorDelivery>("POST", "/api/v1/revocation/rogue-certificates/takedown", input, key),
  revokeRogueCertificateAtIssuer: (input, key) => mutate<RogueIssuerRevocation>("POST", "/api/v1/revocation/rogue-certificates/revoke", input, key),
  submitCertificateTransparency: (input) => mutate<CTSubmission>("POST", "/api/v1/revocation/ct-submissions", input),
  ctMonitoring: (options) => req<CTMonitoring>(`/api/v1/discovery/ct-monitoring${discoveryDashboardQuery(options)}`),
  updateCTMonitoring: (input) => mutate<CTMonitoring>("PUT", "/api/v1/discovery/ct-monitoring", input),
  acmeARIPosture: (options) => {
    const qs = new URLSearchParams();
    if (options?.limit != null) qs.set("limit", String(options.limit));
    if (options?.cursor) qs.set("cursor", options.cursor);
    const suffix = qs.toString();
    return req<ACMEARIPosture>(`/api/v1/acme/ari/posture${suffix ? `?${suffix}` : ""}`);
  },
  acmeOperatorPlan: () => req<ACMEOperatorPlan>("/api/v1/acme/operator-plan"),
  acmeAccounts: () => req<ACMEAccountList>("/api/v1/acme/accounts"),
  acmeAccountOrders: (accountID) => req<ACMEOrderList>(`/api/v1/acme/accounts/${encodeURIComponent(accountID)}/orders`),
  refreshACMEARI: (certificateID) =>
    mutate<{ certificate_id: string }>("POST", `/api/v1/acme/ari/certificates/${encodeURIComponent(certificateID)}/refresh`, {}),
  deactivateACMEAccount: (accountID) => mutate<ACMEAccount>("POST", `/api/v1/acme/accounts/${encodeURIComponent(accountID)}/deactivate`, {}),
  acmeEABCredentials: () => req<ACMEEABPosture>("/api/v1/acme/eab-credentials"),
  setACMEEABCredentialDisabled: (kid, disabled) =>
    mutate<ACMEEABCredential>("POST", `/api/v1/acme/eab-credentials/${encodeURIComponent(kid)}/${disabled ? "disable" : "enable"}`, {}),
  updateACMEEABPolicy: (kid, update) => mutate<ACMEEABCredential>("PUT", `/api/v1/acme/eab-credentials/${encodeURIComponent(kid)}/policy`, update),
  rotateACMEEABCredential: (kid, input) => mutate<ACMEEABCredential>("POST", `/api/v1/acme/eab-credentials/${encodeURIComponent(kid)}/rotate`, input),
  acmeDNS01Providers: () => req<ACMEDNS01ProviderCatalog>("/api/v1/acme/dns-01/providers"),
  acmeDNS01ProviderConfigs: () => req<ACMEDNS01ProviderConfigList>("/api/v1/acme/dns-01/provider-configs"),
  acmeUpstreamAuthorizations: () => req<ACMEUpstreamAuthorizationList>("/api/v1/acme/dns-01/upstream-authorizations"),
  endpointVerifications: () => req<EndpointVerificationList>("/api/v1/endpoints/verifications"),
  endpointKeyCustody: () => req<EndpointKeyCustodyList>("/api/v1/endpoints/key-custody"),
  enrollmentDiagnostics: () => req<EnrollmentDiagnosticList>("/api/v1/enrollment/diagnostics"),
  proveEnrollmentDiagnosticFixed: (id) =>
    mutate<EnrollmentDiagnosticVerification>("POST", `/api/v1/enrollment/diagnostics/${encodeURIComponent(id)}/prove-fixed`, {}),
  mdmSCEPStatus: () => req<MDMSCEPStatus>("/api/v1/mdm/scep/status"),
  mdmSCEPPolicies: () => req<MDMSCEPPolicyList>("/api/v1/mdm/scep/policies"),
  getCertificate: (id, options) =>
    req<Certificate>(`/api/v1/certificates/${encodeURIComponent(id)}${options?.includePublicChain ? "?include_public_chain=true" : ""}`, {
      signal: options?.signal,
      ...(options?.review ? ({ cache: "no-store", mode: "same-origin", redirect: "error" } as const) : {}),
    }),
  getCertificateByFingerprint: (sha256) => req<Certificate>(`/api/v1/certificates/by-fingerprint?sha256=${encodeURIComponent(sha256)}`),
  ...certificateImports,
  recoverCertificateDER: certificateBytes.recoverCertificateDER,
  certificateKeyAttestation: (id) => reqReceived<CertificateKeyAttestation>(`/api/v1/certificates/${encodeURIComponent(id)}/key-attestation`),
  certificateAssuranceRecord: (id) => reqReceived<CertificateAssuranceRecord>(`/api/v1/certificates/${encodeURIComponent(id)}/assurance-record`),
  ingestCertificate: (input) => mutate<Certificate>("POST", "/api/v1/certificates", input),
  owners: (init) => wholeList<Owner>("/api/v1/owners", init),
  createOwner: (input, idempotencyKey, expectedPrincipal) => mutate<Owner>("POST", "/api/v1/owners", input, idempotencyKey, expectedPrincipal),
  expiryCoverage: (init) => req<ExpiryCoverage>("/api/v1/ownership/expiry-coverage", init),
  changeExpiryCoverage: (input, key, expected) => mutate<ExpiryCoverage>("PUT", "/api/v1/ownership/expiry-coverage", input, key, expected),
  assignOwnership: (input, idempotencyKey, expectedPrincipal) =>
    mutate<OwnershipAssignmentResult>("POST", "/api/v1/ownership/assignments", input, idempotencyKey, expectedPrincipal),
  ownerResponsibility: (id, signal) =>
    req<OwnerResponsibility>(`/api/v1/owners/${encodeURIComponent(id)}/responsibility`, { signal, cache: "no-store", mode: "same-origin", redirect: "error" }),
  answerOwnerRole: (id, input, idempotencyKey) =>
    mutate<OwnerRoleAnswerResult>("POST", `/api/v1/owners/${encodeURIComponent(id)}/responsibility/answer`, input, idempotencyKey),
  askOwnerRoles: (ownerId, idempotencyKey) =>
    mutate<OwnerRoleAskResult>("POST", "/api/v1/ownership/responsibility/ask", ownerId ? { owner_id: ownerId } : {}, idempotencyKey),
  ownerRoleRequests: (signal) =>
    req<OwnerRoleRequestList>("/api/v1/ownership/responsibility/requests", { signal, cache: "no-store", mode: "same-origin", redirect: "error" }),
  attestOwner: (id, idempotencyKey, expectedPrincipal) =>
    mutate<Owner>("POST", `/api/v1/owners/${encodeURIComponent(id)}/attest`, {}, idempotencyKey, expectedPrincipal),
  ownershipExceptions: (identityId) =>
    req<OwnershipExceptionList>(`/api/v1/identities/${encodeURIComponent(identityId)}/ownership-exceptions`).then((result) => result.items ?? []),
  grantOwnershipException: (identityId, input) =>
    mutate<OwnershipException>("POST", `/api/v1/identities/${encodeURIComponent(identityId)}/ownership-exceptions`, input),
  revokeOwnershipException: (identityId, exceptionId, input) =>
    mutate<OwnershipException>(
      "POST",
      `/api/v1/identities/${encodeURIComponent(identityId)}/ownership-exceptions/${encodeURIComponent(exceptionId)}/revoke`,
      input,
    ),
  issuers: () => wholeList<Issuer>("/api/v1/issuers"),
  issuerCapabilities: () => req<IssuerCapabilityMatrix>("/api/v1/issuers/capabilities"),
  revocationNotices: () => req<RevocationNotices>("/api/v1/certificates/revocation-notices"),
  createIssuer: (input) => mutate<Issuer>("POST", "/api/v1/issuers", input),
  protocolProfileStatus: () => req<ProtocolProfileStatus>("/api/v1/setup/protocols"),
  activateProtocolProfile: () => mutate<ProtocolProfileStatus>("POST", "/api/v1/setup/protocols/activate"),
  checkExternalCA: (id, key) => mutate<ExternalCACheck>("POST", `/api/v1/external-cas/${encodeURIComponent(id)}/check`, undefined, key),
  externalCAs: (init) => req<ExternalCAList>("/api/v1/external-cas", init).then((r) => r.items ?? []),
  issueExternalCA: (id, input, key) => mutate<ExternalCAIssuedCertificate>("POST", `/api/v1/external-cas/${encodeURIComponent(id)}/issue`, input, key),
  externalCAHeldIssues: (id) => req<ExternalCAHeldIssueList>(`/api/v1/external-cas/${encodeURIComponent(id)}/held-issues`).then((r) => r.items ?? []),
  adcsPendingRequests: (id) => req<ADCSPendingRequests>(`/api/v1/external-cas/${encodeURIComponent(id)}/adcs-requests`),
  resumeExternalCAHeldIssue: (id, requestID) =>
    mutate<ExternalCAHeldIssueResume>("POST", `/api/v1/external-cas/${encodeURIComponent(id)}/held-issues/${encodeURIComponent(String(requestID))}/resume`),
  caDiscoveryInventory: () => req<CADiscovery>("/api/v1/ca/discovery"),
  identities: () => wholeList<Identity>("/api/v1/identities"),
  identityStatusSummary: async () => {
    const page = await req<IdentityList>("/api/v1/identities?limit=1&include_summary=true", { signal: AbortSignal.timeout(15_000) });
    const summary = page.summary;
    if (!summary || !Number.isSafeInteger(summary.total) || summary.total < 0 || !summary.by_status || typeof summary.by_status !== "object") {
      throw new Error("Identity status summary is missing or invalid");
    }
    const byStatus: Record<string, number> = {};
    for (const [status, count] of Object.entries(summary.by_status)) {
      if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) throw new Error("Identity status summary is missing or invalid");
      byStatus[status] = count;
    }
    if (Object.values(byStatus).reduce((total, count) => total + count, 0) !== summary.total) {
      throw new Error("Identity status summary is missing or invalid");
    }
    return { total: summary.total, by_status: byStatus };
  },
  identityPage: (options) =>
    req<IdentityList>(
      `/api/v1/identities${options?.attention ? pageQueryString(options, options.attention, "attention") : pageQueryString(options, options?.agent, "agent")}`,
      {
        signal: options?.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(15_000)]) : AbortSignal.timeout(15_000),
      },
    ),
  approvalRequests: allPendingApprovalRequests,
  approvalsForAdministrators: () =>
    req<PendingApprovalRequestList>("/api/v1/approval-requests?status=pending&limit=1").then((page) => page.awaiting_administrator ?? 0),
  approvalRequestHistory: ({ cursor, limit }) => {
    const query = new URLSearchParams({ limit: String(limit) });
    if (cursor) query.set("cursor", cursor);
    return req<PendingApprovalRequestList>(`/api/v1/approval-requests?${query.toString()}`);
  },
  approveApprovalRequest: (id, intentDigest, options) =>
    mutate<ApprovalRequestDecision>("POST", `/api/v1/approval-requests/${encodeURIComponent(id)}/approvals`, {
      intent_digest: intentDigest,
      ...(options?.singleOperator ? { single_operator: true } : {}),
    }),
  denyApprovalRequest: (id, intentDigest, reason) =>
    mutate<ApprovalRequestDecision>("POST", `/api/v1/approval-requests/${encodeURIComponent(id)}/denials`, {
      intent_digest: intentDigest,
      reason,
    }),
  withdrawApprovalRequest: (id) => mutate<PendingApprovalRequest>("POST", `/api/v1/approval-requests/${encodeURIComponent(id)}/withdrawals`, {}),
  nhiInventory: (options) => req<NHIInventory>(`/api/v1/nhi/inventory${topRowsQueryString(options)}`),
  nhiShadowPosture: () => req<NHIShadowPosture>("/api/v1/nhi/posture/shadow"),
  nhiPolicyCompliance: () => req<NHIPolicyCompliance>("/api/v1/nhi/policy/compliance"),
  nhiOverPrivilegePosture: () => req<NHIOverPrivilegePosture>("/api/v1/nhi/posture/overprivilege"),
  nhiStalePosture: () => req<NHIStalePosture>("/api/v1/nhi/posture/stale"),
  handOffStaleNHIs: (input, idempotencyKey) => mutate<NHIStaleHandoffResult>("POST", "/api/v1/nhi/posture/stale/handoff", input, idempotencyKey),
  nhiStaticPosture: () => req<NHIStaticPosture>("/api/v1/nhi/posture/static-credentials"),
  nhiExposurePosture: () => req<NHIExposurePosture>("/api/v1/nhi/posture/exposure"),
  probeNHIExposure: (input, idempotencyKey) => mutate<NHIExposureProbeResult>("POST", "/api/v1/nhi/posture/exposure/probe", input, idempotencyKey),
  validateNHIAttackPaths: (input, idempotencyKey) => mutate<NHIAttackPathResult>("POST", "/api/v1/nhi/posture/exposure/attack-paths", input, idempotencyKey),
  nhiPostureAutomation: () => req<NHIPostureAutomation>("/api/v1/nhi/posture/automation"),
  decommissionNHI: (input) => mutate<NHIDecommissionResponse>("POST", "/api/v1/nhi/decommission", input),
  ownershipAttribution: (options) => req<OwnershipAttribution>(`/api/v1/ownership/attribution${topRowsQueryString(options)}`),
  getIdentity: (id) => req<Identity>(`/api/v1/identities/${encodeURIComponent(id)}`),
  identityDeploymentEvidence: (id) => req<IdentityDeploymentEvidence>(`/api/v1/identities/${encodeURIComponent(id)}/deployment-evidence`),
  identityApplication: (id, signal) => req<IdentityApplicationView>(`/api/v1/identities/${encodeURIComponent(id)}/application`, { signal }),
  exportApplicationCBOM: (id, version) =>
    reqReceived<CBOMCycloneDXExport>(
      `/api/v1/identities/${encodeURIComponent(id)}/application/cbom` + (version ? "?spec_version=" + encodeURIComponent(version) : ""),
    ),
  verifyApplicationBackends: (id, input, key) =>
    mutate<ApplicationRecheckReceipt>("POST", `/api/v1/identities/${encodeURIComponent(id)}/application/backends/verify`, input, key),
  reviewApplicationBackends: (id, input, key) =>
    mutate<ApplicationBackendReview>("POST", `/api/v1/identities/${encodeURIComponent(id)}/application/backends`, input, key),
  identityApplicationApprovals: (id, cursor) =>
    req<IdentityApplicationApprovalPage>(`/api/v1/identities/${encodeURIComponent(id)}/application/approvals?cursor=${encodeURIComponent(cursor)}`),
  identityApplicationAlerts: (id, cursor) =>
    req<IdentityApplicationAlertPage>(`/api/v1/identities/${encodeURIComponent(id)}/application/alerts?cursor=${encodeURIComponent(cursor)}`),
  createIdentity: (input, idempotencyKey) => mutate<Identity>("POST", "/api/v1/identities", input, idempotencyKey),
  previewSelectedRenewal: (id, certificateID, account, signal) =>
    req<IdentityTransitionPreview>(`/api/v1/identities/${encodeURIComponent(id)}/transitions/preview`, {
      method: "POST",
      signal,
      headers: { "Content-Type": "application/json", "X-Tenant-ID": account.tenant_id, "X-Trstctl-Expected-Subject": encodeURIComponent(account.subject) },
      body: JSON.stringify({ to: "renewing", reason: "renew reviewed inventory certificate", selected_certificate_id: certificateID }),
    }),
  applySelectedRenewal: (plan, account, signal, closedRequestId) => {
    if (!plan.ready || !plan.selected_renewal || !plan.request_fingerprint) throw new Error("A current reviewed certificate renewal is required.");
    return mutate<Identity>(
      "POST",
      `/api/v1/identities/${encodeURIComponent(plan.identity_id)}/transitions`,
      {
        to: "renewing",
        reason: "renew reviewed inventory certificate",
        selected_certificate_id: plan.selected_renewal.certificate_id,
        expected_version: plan.expected_version,
        preview_fingerprint: plan.request_fingerprint,
      },
      lifecycleCommandKey(plan, closedRequestId),
      account,
      signal,
    );
  },
  previewIdentityTransition: (id, to, reason, subjectCSRPEM) =>
    postRead<IdentityTransitionPreview>(`/api/v1/identities/${encodeURIComponent(id)}/transitions/preview`, {
      to,
      reason,
      ...(subjectCSRPEM ? { subject_csr_pem: subjectCSRPEM } : {}),
    }),
  transitionIdentity: (id, to, reason, subjectCSRPEM, idempotencyKey, expectedVersion) =>
    mutate<Identity>(
      "POST",
      `/api/v1/identities/${encodeURIComponent(id)}/transitions`,
      {
        to,
        reason,
        ...(subjectCSRPEM ? { subject_csr_pem: subjectCSRPEM } : {}),
        ...(expectedVersion == null ? {} : { expected_version: expectedVersion }),
      },
      idempotencyKey,
    ),
  previewKeyCompromise: (id, targetID) =>
    req<KeyCompromisePlan>(`/api/v1/identities/${encodeURIComponent(id)}/compromise/preview`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_id: targetID }),
    }),
  executeKeyCompromise: (id, input, idempotencyKey) =>
    mutate<KeyCompromiseResult>("POST", `/api/v1/identities/${encodeURIComponent(id)}/compromise`, input, idempotencyKey),
  readKeyCompromise: (id, requestKey) =>
    req<KeyCompromiseResult>(`/api/v1/identities/${encodeURIComponent(id)}/compromise?request_key=${encodeURIComponent(requestKey)}`),
  retryKeyCompromise: (id, input, idempotencyKey) =>
    mutate<KeyCompromiseResult>("POST", `/api/v1/identities/${encodeURIComponent(id)}/compromise/retry`, input, idempotencyKey),
  approveIdentityAction: (id, input) => mutate<Approval>("POST", `/api/v1/identities/${encodeURIComponent(id)}/approvals`, input),
  issueCertificate: async (input) => {
    const identity = await api.createIdentity(firstCertificateIdentityRequest(input, input.ownerId));
    return api.transitionIdentity(
      identity.id,
      "issued",
      input.subjectCSRPEM ? "first issuance via UI from an operator-supplied CSR" : "first issuance via UI",
      input.subjectCSRPEM,
    );
  },
  agents: (name) =>
    name ? req<{ agents: Agent[] }>(`/api/v1/agents?name=${encodeURIComponent(name)}`).then((r) => r.agents ?? []) : wholeList<Agent>("/api/v1/agents"),
  agentPage: (options) => req<AgentList>(`/api/v1/agents${pageQueryString(options)}`),
  previewEnrollmentPlan: (input) =>
    req<EnrollmentPlanPreview>("/api/v1/agents/enrollment-tokens/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(enrollmentTokenRequest(input) ?? {}),
    }),
  createEnrollmentToken: (input) => mutate<EnrollmentToken>("POST", "/api/v1/agents/enrollment-tokens", enrollmentTokenRequest(input)),
  offboardAgent: (id, input) => mutate<AgentOffboardResponse>("POST", `/api/v1/agents/${encodeURIComponent(id)}/offboard`, input),
  endAgentJob: (id, jobID, input, idempotencyKey) =>
    mutate<AgentJobEndResponse>("POST", `/api/v1/agents/${encodeURIComponent(id)}/jobs/${jobID}/end`, input, idempotencyKey),
  grantAgentRoles: (id, input) => mutate<Agent>("POST", `/api/v1/agents/${encodeURIComponent(id)}/roles`, input),
  discoveryCapabilities: () => req<DiscoveryCapabilityCatalog>("/api/v1/discovery/capabilities"),
  previewDiscoveryPlan: (input) => mutate<DiscoveryPlanPreview>("POST", "/api/v1/discovery/plans/preview", input),
  preflightDiscoverySource: (id) => req<DiscoveryPlanPreview>(`/api/v1/discovery/sources/${encodeURIComponent(id)}/preflight`),
  createDiscoverySegment: (input, idempotencyKey) => mutate<DiscoverySegment>("POST", "/api/v1/discovery/segments", input, idempotencyKey),
  discoverySources: (options) => req<DiscoverySourceList>(`/api/v1/discovery/sources${pageQueryString(options)}`),
  createDiscoverySource: (input) => mutate<DiscoverySource>("POST", "/api/v1/discovery/sources", input),
  updateDiscoverySource: (id, input) => mutate<DiscoverySource>("PUT", `/api/v1/discovery/sources/${encodeURIComponent(id)}`, input),
  discoverySchedules: (options) => req<DiscoveryScheduleList>(`/api/v1/discovery/schedules${pageQueryString(options)}`),
  createDiscoverySchedule: (input) => mutate<DiscoverySchedule>("POST", "/api/v1/discovery/schedules", input),
  getDiscoverySchedule: (id) => req<DiscoverySchedule>(`/api/v1/discovery/schedules/${encodeURIComponent(id)}`),
  pauseDiscoverySchedule: (id) => mutate<DiscoverySchedule>("POST", `/api/v1/discovery/schedules/${encodeURIComponent(id)}/pause`),
  resumeDiscoverySchedule: (id) => mutate<DiscoverySchedule>("POST", `/api/v1/discovery/schedules/${encodeURIComponent(id)}/resume`),
  retireDiscoverySchedule: (id) => mutate<DiscoverySchedule>("POST", `/api/v1/discovery/schedules/${encodeURIComponent(id)}/retire`),
  discoveryRuns: (options) => req<DiscoveryRunList>(`/api/v1/discovery/runs${pageQueryString(options)}`),
  getDiscoveryRun: (id, accountChangesAfter, init) =>
    req<DiscoveryRun>(
      `/api/v1/discovery/runs/${encodeURIComponent(id)}${accountChangesAfter === undefined ? "" : `?account_changes_after=${encodeURIComponent(accountChangesAfter)}`}`,
      init,
    ),
  startDiscoveryRun: (input) => mutate<DiscoveryRun>("POST", "/api/v1/discovery/runs", input),
  retryDiscoveryRun: (id) => mutate<DiscoveryRun>("POST", `/api/v1/discovery/runs/${encodeURIComponent(id)}/retry`),
  runWeakKeyAudit: () => mutate<DiscoveryRun>("POST", "/api/v1/discovery/weak-key-audit/runs"),
  discoveryMonitoring: (options) => req<DiscoveryMonitoring>(`/api/v1/discovery/monitoring${pageQueryString(options)}`),
  adcsPosture: () => req<ADCSPosture>("/api/v1/posture/adcs"),
  adcsDrift: () => req<ADCSDriftHistory>("/api/v1/posture/adcs/drift"),
  adcsIssuerHealth: () => req<ADCSIssuerHealthList>("/api/v1/adcs/issuers/health"),
  previewADCSModernize: (input) => postRead<ADCSModernizePlan>("/api/v1/posture/adcs/templates/modernize/preview", input),
  modernizeADCSTemplate: (input) => mutate<ADCSModernizeResult>("POST", "/api/v1/posture/adcs/templates/modernize", input),
  adcsDatabases: () => req<ADCSDatabaseList>("/api/v1/adcs/ca-database"),
  collectADCSDatabase: (input) => mutate<ADCSDatabaseCollection>("POST", "/api/v1/adcs/ca-database/collect", input),
  discoveryCoverage: (options) => {
    const qs = new URLSearchParams();
    if (options?.class) qs.set("class", options.class);
    if (options?.sourceKind) qs.set("source_kind", options.sourceKind);
    const suffix = qs.toString();
    return req<DiscoveryCoverage>(`/api/v1/discovery/coverage${suffix ? `?${suffix}` : ""}`);
  },
  driftRemediation: (options) => req<DriftRemediation>(`/api/v1/discovery/drift-remediation${discoveryDashboardQuery(options)}`),
  decideDriftRemediation: (id, input) =>
    mutate<DriftRemediationDecision>("POST", `/api/v1/discovery/drift-remediation/${encodeURIComponent(id)}/decision`, input),
  discoveryFindings: (options) => {
    const qs = new URLSearchParams();
    if (options?.id) qs.set("id", options.id);
    if (options?.order) qs.set("order", options.order);
    if (options?.limit != null) qs.set("limit", String(options.limit));
    if (options?.cursor) qs.set("cursor", options.cursor);
    if (options?.runId) qs.set("run_id", options.runId);
    if (options?.sourceKind) qs.set("source_kind", options.sourceKind);
    if (options?.kind) qs.set("kind", options.kind);
    if (options?.excludeKind) qs.set("exclude_kind", options.excludeKind);
    if (options?.state) qs.set("state", options.state);
    if (options?.triageStatus) qs.set("triage_status", options.triageStatus);
    if (options?.fingerprint) qs.set("fingerprint", options.fingerprint);
    if (options?.query) qs.set("q", options.query);
    if (options?.totals) qs.set("totals", "true");
    const suffix = qs.toString();
    return req<DiscoveryFindingList>(`/api/v1/discovery/findings${suffix ? `?${suffix}` : ""}`);
  },
  claimDiscoveryFinding: (id, input, key, reviewedBy) =>
    mutate<DiscoveryFinding>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/claim`, input, key, reviewedBy),
  dismissDiscoveryFinding: (id, input) => mutate<DiscoveryFinding>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/dismiss`, input),
  resolveDiscoveryFinding: (id, input) => mutate<DiscoveryFinding>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/resolution`, input),
  removeDistrustedRoot: (id, input) => mutate<ConnectorDelivery>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/remove-distrusted-root`, input),
  annotateFindingAtProvider: (id, input) => mutate<FindingAnnotationResult>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/annotate`, input),
  revokeOAuthGrantAtProvider: (id, input) =>
    mutate<OAuthProviderActionResult>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/oauth-grant/revoke`, input),
  blockOAuthAppAtProvider: (id, input) =>
    mutate<OAuthProviderActionResult>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/oauth-grant/block`, input),
  unblockOAuthAppAtProvider: (id, input) =>
    mutate<OAuthProviderActionResult>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/oauth-grant/unblock`, input),
  replaceCloudAccessKey: (id, input) => mutate<CloudKeyActionResult>("POST", `/api/v1/discovery/findings/${encodeURIComponent(id)}/cloud-key/replace`, input),
  connectorCatalog: (options) => req<ConnectorCatalog>("/api/v1/connectors/catalog" + pageQueryString(options)),
  connectorTargets: (init) => req<DeploymentTargetList>("/api/v1/connectors/targets", init),
  createConnectorTarget: (input, key) => mutate<DeploymentTarget>("POST", "/api/v1/connectors/targets", input, key),
  previewEndpointBinding: (input) => postRead<EndpointBindingPreview>("/api/v1/lifecycle/endpoint-bindings/preview", input),
  createEndpointBinding: (input, key) => mutate<EndpointBinding>("POST", "/api/v1/lifecycle/endpoint-bindings", input, key),
  bindIdentityConnectorTarget: (id, input) => mutate<Identity>("POST", `/api/v1/identities/${encodeURIComponent(id)}/connector-target`, input),
  resumeIdentityRenewal: (id, input) => mutate<Identity>("POST", `/api/v1/identities/${encodeURIComponent(id)}/renewal/resume`, input),
  testConnectorTarget: (id) => mutate<ConnectorDelivery>("POST", `/api/v1/connectors/targets/${encodeURIComponent(id)}/test`),
  deployConnectorTarget: (id, input, key) => mutate<Identity>("POST", `/api/v1/connectors/targets/${encodeURIComponent(id)}/deploy`, input, key),
  rollbackConnectorTarget: (id, input) => mutate<ConnectorDelivery>("POST", `/api/v1/connectors/targets/${encodeURIComponent(id)}/rollback`, input),
  cancelConnectorTargetWork: (id, input, key) =>
    mutate<ConnectorWorkCancellation>("POST", `/api/v1/connectors/targets/${encodeURIComponent(id)}/cancel`, input, key),
  allowSoftwareKey: (id, input) => mutate<DeploymentTarget>("POST", `/api/v1/connectors/targets/${encodeURIComponent(id)}/software-key-permission`, input),
  withdrawSoftwareKey: (id) => mutate<DeploymentTarget>("DELETE", `/api/v1/connectors/targets/${encodeURIComponent(id)}/software-key-permission`),
  previewEndpointContainment: (id) => req<EndpointContainmentPreview>(`/api/v1/connectors/targets/${encodeURIComponent(id)}/contain/preview`),
  containEndpoint: (id, input, key) => mutate<ConnectorDelivery>("POST", `/api/v1/connectors/targets/${encodeURIComponent(id)}/contain`, input, key),
  requestEndpointRecoveryCheck: endpointRecovery.requestEndpointRecoveryCheck,
  getEndpointRecoveryCheck: endpointRecovery.getEndpointRecoveryCheck,
  previewInstallationCheck: installationChecks.previewInstallationCheck,
  requestInstallationCheck: installationChecks.requestInstallationCheck,
  getInstallationCheck: installationChecks.getInstallationCheck,
  verificationSuggestions: verificationAddress.verificationSuggestions,
  confirmVerificationAddress: verificationAddress.confirmVerificationAddress,
  previewEndpointPurge: (id) => req<EndpointContainmentPreview>(`/api/v1/connectors/targets/${encodeURIComponent(id)}/purge/preview`),
  purgeEndpoint: (id, input, key) => mutate<ConnectorDelivery>("POST", `/api/v1/connectors/targets/${encodeURIComponent(id)}/purge`, input, key),
  connectorDeliveries: (options) => {
    const query = new URLSearchParams(pageQueryString(options, options?.identityId));
    if (options?.idempotencyKey) query.set("idempotency_key", options.idempotencyKey);
    if (options?.attention) query.set("attention", "true");
    return req<ConnectorDeliveryList>(`/api/v1/connectors/deliveries${query.size ? `?${query}` : ""}`);
  },
  lifecycleAutomationPlan: () => req<LifecycleAutomationPlan>("/api/v1/lifecycle/automation-plan"),
  validityReadiness: () => req<ValidityReadinessReport>("/api/v1/certificates/validity-readiness"),
  validityReadinessExport: () => req<ValidityReadinessExport>("/api/v1/certificates/validity-readiness/export"),
  rotationRuns: (options) => {
    const query = pageQueryString(options, options?.identityId);
    return req<RotationRunList>(`/api/v1/lifecycle/rotation-runs${options?.attention ? `${query ? `${query}&` : "?"}attention=true` : query}`);
  },
  executeIncident: (input) => mutate<IncidentExecution>("POST", "/api/v1/incidents/executions", input),
  dispatchResponseIntegrations: (input) => mutate<ResponseIntegrationDispatch>("POST", "/api/v1/incidents/response-integrations/dispatch", input),
  createServiceNowTicket: (input) => mutate<ITSMTicket>("POST", "/api/v1/itsm/servicenow/tickets", input),
  incidentExecutions: (options) => req<IncidentExecutionList>(`/api/v1/incidents/executions${pageQueryString(options, options?.identityId)}`),
  outboxReconciliationConflicts: () => req<OutboxReconciliationConflictList>("/api/v1/incidents/outbox-reconciliation-conflicts"),
  getIncidentExecution: (id) => req<IncidentExecution>(`/api/v1/incidents/executions/${encodeURIComponent(id)}`),
  remediationPlaybooks: () => req<RemediationPlaybookCatalog>("/api/v1/remediation/playbooks"),
  runRemediationPlaybook: (id, input) => mutate<RemediationPlaybookRun>("POST", `/api/v1/remediation/playbooks/${encodeURIComponent(id)}/runs`, input),
  remediationPlaybookRuns: (options) =>
    req<RemediationPlaybookRunList>(`/api/v1/remediation/playbook-runs${pageQueryString(options, options?.playbookId, "playbook_id")}`),
  getRemediationPlaybookRun: (id) => req<RemediationPlaybookRun>(`/api/v1/remediation/playbook-runs/${encodeURIComponent(id)}`),
  ownerRemediationActions: (options) =>
    req<OwnerRemediationQueue>(`/api/v1/remediation/owner-actions${options?.ownerId ? `?owner_id=${encodeURIComponent(options.ownerId)}` : ""}`),
  acceptOwnerRemediationAction: (id, input) => mutate<OwnerRemediationRun>("POST", `/api/v1/remediation/owner-actions/${encodeURIComponent(id)}/accept`, input),
  previewFleetReissuance: (input) => postRead<FleetReissuancePreview>("/api/v1/incidents/fleet-reissuance-runs/preview", input),
  startFleetReissuance: (input) => mutate<FleetReissuanceRun>("POST", "/api/v1/incidents/fleet-reissuance-runs", input),
  fleetReissuanceRuns: (options) =>
    req<FleetReissuanceRunList>(`/api/v1/incidents/fleet-reissuance-runs${pageQueryString(options, options?.issuerId, "issuer_id")}`),
  getFleetReissuanceRun: (id) => req<FleetReissuanceRun>(`/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}`),
  incidentEvidenceReport: (from) => req<EvidenceReport>(`/api/v1/reports/evidence/incident_response_evidence?from=${encodeURIComponent(from)}`),
  pauseFleetReissuance: (id, input) => mutate<FleetReissuanceRun>("POST", `/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}/pause`, input),
  resumeFleetReissuance: (id, input) => mutate<FleetReissuanceRun>("POST", `/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}/resume`, input),
  rollbackFleetReissuance: (id, input) =>
    mutate<FleetReissuanceRun>("POST", `/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}/rollback`, input),
  takeBackFleetReissuance: (id, input) =>
    mutate<FleetReissuanceRun>("POST", `/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}/take-back`, input),
  revokeReplacedFleetReissuance: (id, input) =>
    mutate<FleetReissuanceRun>("POST", `/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}/revoke-replaced`, input),
  removeFleetReissuanceAnchors: (id, input) =>
    mutate<FleetReissuanceRun>("POST", `/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}/remove-anchors`, input),
  followFleetReissuanceRun: (id) => req<FleetReissuanceRun>(`/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}?estate=false`),
  exportFleetReissuanceEvidence: (id) => reqReceived<FleetReissuanceEvidence>(`/api/v1/incidents/fleet-reissuance-runs/${encodeURIComponent(id)}/evidence`),
  previewBreakglassIssue: (input) => postRead<BreakglassIssuePlanPreview>("/api/v1/breakglass/issue-ceremonies/preview", input),
  startBreakglassIssueCeremony: (input) => mutate<BreakglassCeremony>("POST", "/api/v1/breakglass/issue-ceremonies", input),
  breakglassIssue: (input) => mutate<BreakglassIssueResponse>("POST", "/api/v1/breakglass/issue", input),
  breakglassIssues: (options) => req<BreakglassIssueReceiptList>(`/api/v1/breakglass/issues${pageQueryString(options)}`),
  getBreakglassIssue: (ceremonyId) => reqReceived<BreakglassIssueReceipt>(`/api/v1/breakglass/issues/${encodeURIComponent(ceremonyId)}`),
  startBreakglassRotationCeremony: (input) => mutate<BreakglassCeremony>("POST", "/api/v1/breakglass/rotation-ceremonies", input),
  rotateBreakglass: (input) => mutate<BreakglassRotation>("POST", "/api/v1/breakglass/rotate", input),
  startBreakglassCrossSignCeremony: (input) => mutate<BreakglassCeremony>("POST", "/api/v1/breakglass/cross-sign-ceremonies", input),
  crossSignBreakglass: (input) => mutate<BreakglassCrossSign>("POST", "/api/v1/breakglass/cross-sign", input),
  breakglassAuthorityReceipts: (options) => req<BreakglassAuthorityReceiptList>(`/api/v1/breakglass/authority-receipts${pageQueryString(options)}`),
  getBreakglassAuthorityReceipt: (ceremonyId) =>
    reqReceived<BreakglassAuthorityReceipt>(`/api/v1/breakglass/authority-receipts/${encodeURIComponent(ceremonyId)}`),
  breakglassReconcile: (input) => mutate<BreakglassReconcileResponse>("POST", "/api/v1/breakglass/reconcile", input),
  previewCode: (input) => postRead<CodeSigningPreview>("/api/v1/code-signing/preview", input),
  previewCodeKeyless: (input) => postRead<CodeSigningPreview>("/api/v1/code-signing/keyless/preview", input),
  signCode: (input, idempotencyKey) => mutate<CodeSigningSignature>("POST", "/api/v1/code-signing/sign", input, idempotencyKey),
  signCodeKeyless: (input, idempotencyKey) => mutate<CodeSigningSignature>("POST", "/api/v1/code-signing/keyless", input, idempotencyKey),
  codeSigningIdentities: () => req<CodeSigningIdentityList>("/api/v1/code-signing/identities"),
  codeSigningKeyCertificate: (keyID) => req<CodeSigningKeyCertificate>(`/api/v1/code-signing/keys/${encodeURIComponent(String(keyID))}/certificate`),
  attachCodeSigningKeyCertificate: (keyID, chainPEM, idempotencyKey) =>
    mutate<CodeSigningKeyCertificate>(
      "PUT",
      `/api/v1/code-signing/keys/${encodeURIComponent(String(keyID))}/certificate`,
      { chain_pem: chainPEM },
      idempotencyKey,
    ),
  risk: (options) => api.riskRanking(options).then((r) => r.credentials ?? []),
  riskRanking: (options) => req<CredentialRiskList>(`/api/v1/risk/credentials${riskQueryString(options)}`),
  contextualRiskPriorities: (options) => req<ContextualRiskPriorities>(`/api/v1/risk/contextual-priorities${topRowsQueryString(options)}`),
  profiles: (init) => req<{ items: Profile[] }>("/api/v1/profiles", init).then((r) => r.items ?? []),
  profileEditApprovals: () => req<ProfileEditApprovalList>("/api/v1/profiles/approvals"),
  getProfileEditApproval: (id) => req<ProfileEditApprovalRecord>(`/api/v1/profiles/approvals/${encodeURIComponent(id)}`),
  approveProfileEditApproval: (id, options) =>
    mutate<ProfileEditApprovalRecord>(
      "POST",
      `/api/v1/profiles/approvals/${encodeURIComponent(id)}/approvals`,
      options?.singleOperator ? { single_operator: true } : {},
    ),
  denyProfileEditApproval: (id, reason) =>
    mutate<ProfileEditApprovalRecord>("POST", `/api/v1/profiles/approvals/${encodeURIComponent(id)}/denials`, { reason }),
  getProfileVersion: (name, version) => req<Profile>(`/api/v1/profiles/${encodeURIComponent(name)}/versions/${version}`),
  createProfile: (input) => mutate<ProfileMutationResult>("POST", "/api/v1/profiles", input),
  previewProfileRestore: (name, version, input) =>
    postRead<ProfileRestorePreview>(`/api/v1/profiles/${encodeURIComponent(name)}/versions/${version}/restore/preview`, input),
  restoreProfileVersion: (name, version, input) =>
    mutate<ProfileMutationResult>("POST", `/api/v1/profiles/${encodeURIComponent(name)}/versions/${version}/restore`, input),
  previewCACeremony: (input) => postRead<CACeremonyPlanPreview>("/api/v1/ca/ceremonies/preview", input),
  createCACeremony: (input, key) => mutate<CAKeyCeremony>("POST", "/api/v1/ca/ceremonies", input, key),
  approveCACeremony: (id, options, key) =>
    mutate<CAKeyCeremony>(
      "POST",
      `/api/v1/ca/ceremonies/${encodeURIComponent(id)}/approvals`,
      options?.singleOperator ? { single_operator: true } : undefined,
      key,
    ),
  cancelCACeremony: (id, input) => mutate<CAKeyCeremony>("POST", `/api/v1/ca/ceremonies/${encodeURIComponent(id)}/cancel`, input),
  importOfflineRootCA: (input) => mutate<CAAuthority>("POST", "/api/v1/ca/authorities/offline-roots", input),
  importExistingCA: (input) => mutate<CAAuthority>("POST", "/api/v1/ca/authorities/imported", input),
  createOfflineIntermediateCSR: (id, input) =>
    mutate<CAIntermediateCSR>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/offline-intermediates/csr`, input),
  importOfflineIntermediateCA: (id, input) => mutate<CAAuthority>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/offline-intermediates`, input),
  previewCAAuthorityRotation: (id, input) => postRead<CAAuthorityRotationPlanPreview>(`/api/v1/ca/authorities/${encodeURIComponent(id)}/rotate/preview`, input),
  rotateCAAuthority: (id, input) => mutate<CAAuthorityRotation>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/rotate`, input),
  rekeyCAAuthority: (id, input) => mutate<CAAuthorityRotation>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/rekey`, input),
  revokeCAAuthority: (id, input) => mutate<CAAuthorityRevocation>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/revoke`, input),
  rekeyOfflineRoot: (id, input) => mutate<CAOfflineRootRekey>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/offline-rekey`, input),
  getOfflineRootRekeyReceipt: (ceremonyID) => req<CAOfflineRootRekey>(`/api/v1/ca/offline-rekeys/${encodeURIComponent(ceremonyID)}`),
  crossSignCAAuthority: (id, input) => mutate<CACrossSign>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/cross-sign`, input),
  importOfflineRootCrossSign: (id, input) => mutate<CACrossSign>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/offline-cross-signs`, input),
  getCACrossSignReceipt: (ceremonyId) => req<CACrossSign>(`/api/v1/ca/cross-signs/${encodeURIComponent(ceremonyId)}`),
  managedKeyCustody: () => req<ManagedKeyCustodyPlan>("/api/v1/managed-keys/custody"),
  listManagedKeys: (options) => {
    const query = new URLSearchParams();
    if (options?.limit) query.set("limit", String(options.limit));
    if (options?.cursor) query.set("cursor", options.cursor);
    return req<ManagedKeyRecordList>(`/api/v1/managed-keys${query.size ? `?${query}` : ""}`);
  },
  getManagedKey: (provider, keyId) => req<ManagedKeyRecord>(`/api/v1/managed-keys/${encodeURIComponent(provider)}/${encodeURIComponent(keyId)}`),
  getManagedKeyOperation: (operationId) => req<ManagedKeyOperation>(`/api/v1/managed-keys/operations/${encodeURIComponent(operationId)}`),
  verifyManagedKeyCustody: (keyId, idempotencyKey, provider) => managedKeyAction("verify-custody", keyId, idempotencyKey, provider),
  previewManagedKeyGeneration: (input) => postRead<ManagedKeyGenerationPreview>("/api/v1/managed-keys/preview", input),
  generateManagedKey: (input) => mutate<ManagedKey | ManagedKeyOperation>("POST", "/api/v1/managed-keys", input),
  rotateManagedKey: (keyId, idempotencyKey, provider) => managedKeyAction("rotate", keyId, idempotencyKey, provider),
  revokeManagedKey: (keyId, idempotencyKey, provider) => managedKeyAction("revoke", keyId, idempotencyKey, provider),
  zeroizeManagedKey: (keyId, idempotencyKey, provider) => managedKeyAction("zeroize", keyId, idempotencyKey, provider),
  accessRoles: () => req<RoleList>("/api/v1/access/roles"),
  defineTenantCustomRole: (name, body) => mutate<Role>("PUT", `/api/v1/access/roles/${encodeURIComponent(name)}`, body),
  deleteTenantCustomRole: (name) => mutate<void>("DELETE", `/api/v1/access/roles/${encodeURIComponent(name)}`),
  oidcMappingStatus: () => req<OIDCMappingStatus>("/api/v1/access/oidc-mapping"),
  members: (options) => req<MemberList>(`/api/v1/access/members${accessMembersQueryString(options)}`),
  upsertMember: (subject, input, idempotencyKey) => mutate<Member>("PUT", `/api/v1/access/members/${encodeURIComponent(subject)}`, input, idempotencyKey),
  offboardMember: (subject, input, idempotencyKey) =>
    mutate<OffboardMemberResponse>("POST", `/api/v1/access/members/${encodeURIComponent(subject)}/offboard`, input, idempotencyKey),
  accessChangeRequests: (options) => req<AccessChangeRequestList>(`/api/v1/access/requests${pageQueryString(options)}`),
  createAccessChangeRequest: (input) => mutate<AccessChangeRequest>("POST", "/api/v1/access/requests", input),
  getAccessChangeRequest: (id) => req<AccessChangeRequest>(`/api/v1/access/requests/${encodeURIComponent(id)}`),
  decideAccessChangeRequest: (id, input) => mutate<AccessChangeRequest>("POST", `/api/v1/access/requests/${encodeURIComponent(id)}/decisions`, input),
  nhiReviewCampaigns: (options) => req<NHIReviewCampaignList>(`/api/v1/access/reviews${pageQueryString(options)}`),
  startNHIReviewCampaign: (input) => mutate<NHIReviewCampaign>("POST", "/api/v1/access/reviews", input),
  getNHIReviewCampaign: (id) => req<NHIReviewCampaign>(`/api/v1/access/reviews/${encodeURIComponent(id)}`),
  decideNHIReviewItem: (campaignId, itemId, input) =>
    mutate<NHIReviewCampaign>("POST", `/api/v1/access/reviews/${encodeURIComponent(campaignId)}/items/${encodeURIComponent(itemId)}/decision`, input),
  retryNHIReviewRevocation: (campaignId, itemId, input, idempotencyKey) =>
    mutate<NHIReviewCampaign>(
      "POST",
      `/api/v1/access/reviews/${encodeURIComponent(campaignId)}/items/${encodeURIComponent(itemId)}/revocation-retry`,
      input,
      idempotencyKey,
    ),
  apiTokens: (options) => req<APITokenList>(`/api/v1/access/api-tokens${apiTokensQueryString(options)}`),
  updateOwnProfile: (input, idempotencyKey) => mutate<Member>("PUT", "/api/v1/access/profile", input, idempotencyKey),
  createAPIToken: (input, idempotencyKey) => mutate<APITokenCreateResponse>("POST", "/api/v1/access/api-tokens", input, idempotencyKey),
  ownAPIKeys: () => req<APITokenList>("/api/v1/access/own-api-keys"),
  createOwnAPIKey: (input, idempotencyKey) => mutate<APITokenCreateResponse>("POST", "/api/v1/access/own-api-keys", input, idempotencyKey),
  revokeOwnAPIKey: (id) => mutate<void>("DELETE", `/api/v1/access/own-api-keys/${encodeURIComponent(id)}`),
  personalKeys: () => req<PersonalKeySetting>("/api/v1/access/personal-keys"),
  setPersonalKeys: (input, idempotencyKey) => mutate<PersonalKeySetting>("PUT", "/api/v1/access/personal-keys", input, idempotencyKey),
  brokerAgents: (cursor) => req<BrokerAgentList>(`/api/v1/broker/agents${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`),
  registerBrokerAgent: (agentID, input, idempotencyKey) =>
    mutate<BrokerAgentResult>("PUT", `/api/v1/broker/agents/${encodeURIComponent(agentID)}`, input, idempotencyKey),
  releaseBrokerAgent: (agentID, reason, idempotencyKey) =>
    mutate<BrokerAgentResult>("POST", `/api/v1/broker/agents/${encodeURIComponent(agentID)}/release`, { reason }, idempotencyKey),
  previewBrokerAgentWithdrawal: (agentID, requester) =>
    req<BrokerAgentWithdrawalPreview>(
      `/api/v1/broker/agents/${encodeURIComponent(agentID)}/withdrawal${requester ? `?requester=${encodeURIComponent(requester)}` : ""}`,
    ),
  withdrawBrokerAgent: (agentID, input, idempotencyKey) =>
    mutate<BrokerAgentWithdrawal>("POST", `/api/v1/broker/agents/${encodeURIComponent(agentID)}/withdraw`, input, idempotencyKey),
  previewWorkloadRevocation: (spiffeID) => postRead<WorkloadRevocationPlan>("/api/v1/workloads/identities/revocation-preview", { spiffe_id: spiffeID }),
  revokeWorkloadIdentity: (spiffeID, reason, idempotencyKey) =>
    mutate<WorkloadRevocationPlan>("POST", "/api/v1/workloads/identities/revoke", { spiffe_id: spiffeID, reason }, idempotencyKey),
  releaseWorkloadIdentity: (spiffeID, reason, idempotencyKey) =>
    mutate<void>("POST", "/api/v1/workloads/identities/release", { spiffe_id: spiffeID, reason }, idempotencyKey),
  revokeAPIToken: (id) => mutate<void>("DELETE", `/api/v1/access/api-tokens/${encodeURIComponent(id)}`),
  erasePrivacySubject: (input) => mutate<PrivacySubjectErasure>("POST", "/api/v1/privacy/subject-erasures", input),
  previewPrivacySubjectErasure: (input) => postRead<PrivacySubjectErasurePreview>("/api/v1/privacy/subject-erasures/preview", input),
  privacySubjectErasures: (options) => req<PrivacySubjectErasureList>(`/api/v1/privacy/subject-erasures${pageQueryString(options)}`),
  exportPrivacySubject: (input) => postRead<PrivacySubjectExport>("/api/v1/privacy/subject-exports", input, reqReceived),
  enforcePrivacyRetention: () => mutate<PrivacyRetentionRun>("POST", "/api/v1/privacy/retention-runs"),
  previewPrivacyRetention: () => postRead<PrivacyRetentionPreview>("/api/v1/privacy/retention-runs/preview"),
  privacyRetentionRuns: (options) => req<PrivacyRetentionRunList>(`/api/v1/privacy/retention-runs${pageQueryString(options)}`),
  privacyCatalog: () => req<PrivacyCatalog>("/api/v1/privacy/catalog"),
  eventProtectionStatus: () => req<EventProtectionStatus>("/api/v1/privacy/event-protection"),
  previewEventProtection: (input) => postRead<EventProtectionPlan>("/api/v1/privacy/event-protection/preview", input),
  enableEventProtection: (input) => mutate<EventProtectionAccepted>("POST", "/api/v1/privacy/event-protection", input),
  auditEvents: (options, signal) =>
    req<{ events: AuditEvent[] }>(`/api/v1/audit/events${auditQueryString(options)}`, { signal: auditReadSignal(signal) }).then((r) => r.events ?? []),
  auditWindow: (options, signal) => req<AuditWindow>(`/api/v1/audit/events${auditQueryString(options)}`, { signal: auditReadSignal(signal) }),
  auditArchives: () => req<AuditArchiveSegmentList>("/api/v1/audit/archives"),
  downloadAuditArchive: (id) => req<AuditArchiveDownload>(`/api/v1/audit/archives/${encodeURIComponent(id)}`),
  exportAudit: (options, signal) => reqReceived<AuditBundle>(`/api/v1/audit/export${auditQueryString(options)}`, { signal: auditReadSignal(signal) }),
  auditFeeds: () => req<AuditFeedList>("/api/v1/audit/feeds"),
  auditAnchors: () => req<AuditAnchoringStatus>("/api/v1/audit/anchors"),
  tsaCertificates: () => req<TSACertificateList>("/api/v1/protocols/tsa/certificates"),
  rotateTSACertificate: (revokePreviousReason) =>
    mutate<TSARotation>("POST", "/api/v1/protocols/tsa/certificates/rotate", revokePreviousReason ? { revoke_previous_reason: revokePreviousReason } : {}),
  revokeTSACertificate: (serial, reason) =>
    mutate<TSACertificate>("POST", `/api/v1/protocols/tsa/certificates/${encodeURIComponent(serial)}/revoke`, { reason }),
  previewAuditFeed: (id, input) => postRead<AuditFeedPreview>(`/api/v1/audit/feeds/${encodeURIComponent(id)}/preview`, input),
  putAuditFeed: (id, input) => mutate<AuditFeed>("PUT", `/api/v1/audit/feeds/${encodeURIComponent(id)}`, input),
  downloadAuditExport: (options, format, signal) => downloadAuditExportImpl(options, format, signal),
  complianceEvidencePack: (framework) => reqReceived<ComplianceEvidencePack>(`/api/v1/compliance/evidence-packs/${encodeURIComponent(framework)}`),
  complianceInventoryReport: () => req<ComplianceInventoryReport>("/api/v1/compliance/inventory-report"),
  nhiComplianceReport: () => req<NHIComplianceReport>("/api/v1/compliance/nhi-report"),
  complianceReportSchedules: (options) => req<ComplianceReportScheduleList>(`/api/v1/compliance/report-schedules${pageQueryString(options)}`),
  previewComplianceReportSchedule: (input) => postRead<ComplianceReportSchedulePreview>("/api/v1/compliance/report-schedules/preview", input),
  createComplianceReportSchedule: (input) => mutate<ComplianceReportSchedule>("POST", "/api/v1/compliance/report-schedules", input),
  pauseComplianceReportSchedule: (id) => mutate<ComplianceReportSchedule>("POST", `/api/v1/compliance/report-schedules/${encodeURIComponent(id)}/pause`),
  resumeComplianceReportSchedule: (id) => mutate<ComplianceReportSchedule>("POST", `/api/v1/compliance/report-schedules/${encodeURIComponent(id)}/resume`),
  complianceReportRuns: (id, options) =>
    req<ComplianceReportRunList>(`/api/v1/compliance/report-schedules/${encodeURIComponent(id)}/runs${pageQueryString(options)}`),
  complianceReportRun: (id) => req<ComplianceReportRun>(`/api/v1/compliance/report-runs/${encodeURIComponent(id)}`),
  requeueComplianceReportRun: (id) => mutate<ComplianceReportRun>("POST", `/api/v1/compliance/report-runs/${encodeURIComponent(id)}/requeue`),
  placeComplianceReportLegalHold: (id, body) =>
    mutate<ComplianceReportRun>("POST", `/api/v1/compliance/report-runs/${encodeURIComponent(id)}/legal-hold`, body),
  releaseComplianceReportLegalHold: (id, reason) =>
    mutate<ComplianceReportRun>(
      "DELETE",
      `/api/v1/compliance/report-runs/${encodeURIComponent(id)}/legal-hold${reason ? `?reason=${encodeURIComponent(reason)}` : ""}`,
    ),
  downloadScheduledReport: (id) => downloadSameOriginFile(`/api/v1/compliance/report-runs/${encodeURIComponent(id)}/artifact`, `trstctl-report-${id}.json`),
  policyVersions: () => req<PolicyVersionList>("/api/v1/policy/versions"),
  policyVersion: (id) => req<PolicyVersion>(`/api/v1/policy/versions/${encodeURIComponent(id)}`),
  createPolicyVersion: (input) => mutate<PolicyVersion>("POST", "/api/v1/policy/versions", input),
  activatePolicyVersion: (id, input) => mutate<PolicyVersion>("POST", `/api/v1/policy/versions/${encodeURIComponent(id)}/activate`, input),
  rollbackPolicyVersion: (id, input) => mutate<PolicyVersion>("POST", `/api/v1/policy/versions/${encodeURIComponent(id)}/rollback`, input),
  policyDryRun: (input) => mutate<PolicyDryRun>("POST", "/api/v1/policy/dry-run", input),
  graph: () => req<GraphResponse>("/api/v1/graph"),
  graphReachable: estate.graphReachable,
  graphReachers: estate.graphReachers,
  graphPath: estate.graphPath,
  coverageCandidates: estate.coverageCandidates,
  graphBlastRadius: estate.graphBlastRadius,
  graphTrustStores: estate.graphTrustStores,
  unownedIdentities: (page) => estate.unownedIdentities(pageQueryString(page)),
  caRetirementChecklist: estate.caRetirementChecklist,
  caRetirementStatement: estate.caRetirementStatement,
  retireCAKey: estate.retireCAKey,
  retryCAKeyRetirement: estate.retryCAKeyRetirement,
  releaseCAKeyDependent: estate.releaseCAKeyDependent,
  previewCAKeyReprotectionPlan: estate.previewCAKeyReprotectionPlan,
  registerCAKeyReprotectionPlan: estate.registerCAKeyReprotectionPlan,
  caKeyReprotectionPlan: estate.caKeyReprotectionPlan,
  startCAKeyReprotection: estate.startCAKeyReprotection,
  assessMigration: estate.assessMigration,
  migrationCohortPlan: estate.migrationCohortPlan,
  startMigrationRun: estate.startMigrationRun,
  migrationRuns: estate.migrationRuns,
  planChangeSet: changeSets.planChangeSet,
  applyChangeSet: changeSets.applyChangeSet,
  draftChangeSet: changeSets.draftChangeSet,
  accessBundles: agentAccess.accessBundles,
  accessBundle: agentAccess.accessBundle,
  createAccessBundle: agentAccess.createAccessBundle,
  updateAccessBundle: agentAccess.updateAccessBundle,
  deleteAccessBundle: agentAccess.deleteAccessBundle,
  grantAccessBundle: agentAccess.grantAccessBundle,
  ungrantAccessBundle: agentAccess.ungrantAccessBundle,
  accessBundleStandingApprovals: agentAccess.accessBundleStandingApprovals,
  grantAccessBundleStandingApproval: agentAccess.grantAccessBundleStandingApproval,
  revokeAccessBundleStandingApproval: agentAccess.revokeAccessBundleStandingApproval,
  accessAuthority: agentAccess.accessAuthority,
  issueAccessRun: agentAccess.issueAccessRun,
  accessRuns: agentAccess.accessRuns,
  revokeAccessRun: agentAccess.revokeAccessRun,
  accessActivity: agentAccess.accessActivity,
  exportAccessActivity: agentAccess.exportAccessActivity,
  migrationRun: estate.migrationRun,
  pauseMigrationRun: estate.pauseMigrationRun,
  resumeMigrationRun: estate.resumeMigrationRun,
  rollbackMigrationRun: estate.rollbackMigrationRun,
  endMigrationRun: estate.endMigrationRun,
  graphQuery: (query) => postRead<GraphQueryResult>("/api/v1/graph/query", { query }),
  // CLI parity (S3.3): console flows for every remaining core API operation.
  pamSessions: (options) => req<PAMSessionList>(`/api/v1/access/sessions${pageQueryString(options)}`),
  pamAutoApprovalRules: () => req<PAMAutoApprovalRuleList>("/api/v1/access/auto-approval-rules"),
  savePAMAutoApprovalRule: (id, input, idempotencyKey) =>
    mutate<PAMAutoApprovalRule>("PUT", `/api/v1/access/auto-approval-rules/${encodeURIComponent(id)}`, input, idempotencyKey),
  deletePAMAutoApprovalRule: (id, revision, idempotencyKey) =>
    mutate("DELETE", `/api/v1/access/auto-approval-rules/${encodeURIComponent(id)}?revision=${revision}`, undefined, idempotencyKey),
  pamFolders: () => req<PAMFolderList>("/api/v1/access/folders"),
  savePAMFolder: (name, input, idempotencyKey) => mutate<PAMFolder>("PUT", `/api/v1/access/folders/${encodeURIComponent(name)}`, input, idempotencyKey),
  deletePAMFolder: (name, revision, idempotencyKey) =>
    mutate("DELETE", `/api/v1/access/folders/${encodeURIComponent(name)}?revision=${revision}`, undefined, idempotencyKey),
  setPAMTargetFolder: (targetType, id, folder, idempotencyKey) =>
    mutate<PAMTarget>("POST", `/api/v1/access/targets/${encodeURIComponent(targetType)}/${encodeURIComponent(id)}/folder`, { folder }, idempotencyKey),
  pamGatewayPools: () => req<PAMGatewayPoolList>("/api/v1/access/gateway-pools"),
  savePAMGatewayPool: (name, input, idempotencyKey) =>
    mutate<PAMGatewayPool>("PUT", `/api/v1/access/gateway-pools/${encodeURIComponent(name)}`, input, idempotencyKey),
  deletePAMGatewayPool: (name, revision, idempotencyKey) =>
    mutate("DELETE", `/api/v1/access/gateway-pools/${encodeURIComponent(name)}?revision=${revision}`, undefined, idempotencyKey),
  pamTemplates: () => req<PAMAccessTemplateList>("/api/v1/access/templates"),
  createPAMTemplate: (input, idempotencyKey) => mutate<PAMAccessTemplate>("POST", "/api/v1/access/templates", input, idempotencyKey),
  deletePAMTemplate: (id, idempotencyKey) => mutate("DELETE", `/api/v1/access/templates/${encodeURIComponent(id)}`, undefined, idempotencyKey),
  updatePAMTemplate: (id, input, idempotencyKey) =>
    mutate<PAMAccessTemplate>("PUT", `/api/v1/access/templates/${encodeURIComponent(id)}`, input, idempotencyKey),
  pamTargets: () => req<PAMTargetList>("/api/v1/access/targets"),
  pamTarget: (targetType, id) => req<PAMTarget>(`/api/v1/access/targets/${encodeURIComponent(targetType)}/${encodeURIComponent(id)}`),
  registerPAMTarget: (input, idempotencyKey) => mutate<PAMTarget>("POST", "/api/v1/access/targets", input, idempotencyKey),
  updatePAMTarget: (targetType, id, input, idempotencyKey) =>
    mutate<PAMTarget>("PUT", `/api/v1/access/targets/${encodeURIComponent(targetType)}/${encodeURIComponent(id)}`, input, idempotencyKey),
  disablePAMTarget: (targetType, id, reason, idempotencyKey) =>
    mutate<PAMTarget>("POST", `/api/v1/access/targets/${encodeURIComponent(targetType)}/${encodeURIComponent(id)}/disable`, { reason }, idempotencyKey),
  checkPAMTargetHealth: (targetType, id, idempotencyKey) =>
    mutate<PAMTarget>("POST", `/api/v1/access/targets/${encodeURIComponent(targetType)}/${encodeURIComponent(id)}/health-check`, undefined, idempotencyKey),
  pamDiscoverySources: () => req<PAMDiscoverySourceList>("/api/v1/access/discovery/sources"),
  savePAMDiscoverySource: (providerID, intervalSeconds, idempotencyKey) =>
    mutate<PAMDiscoverySource>(
      "PUT",
      `/api/v1/access/discovery/sources/${encodeURIComponent(providerID)}`,
      { interval_seconds: intervalSeconds },
      idempotencyKey,
    ),
  runPAMDiscovery: (providerID, idempotencyKey) =>
    mutate<PAMDiscoveryRun>("POST", `/api/v1/access/discovery/sources/${encodeURIComponent(providerID)}/runs`, undefined, idempotencyKey),
  pamDiscoveredAccounts: (options) => {
    const query = new URLSearchParams();
    if (options?.providerID) query.set("provider_id", options.providerID);
    if (options?.status) query.set("status", options.status);
    const qs = query.toString();
    return req<PAMDiscoveredAccountList>(`/api/v1/access/discovery/accounts${qs ? `?${qs}` : ""}`);
  },
  requestPAMDiscoveryImport: (input, idempotencyKey) => mutate<PAMDiscoveryImportReview>("POST", "/api/v1/access/discovery/imports", input, idempotencyKey),
  applyPAMDiscoveryImport: (input, idempotencyKey) =>
    mutate<PAMImportedAccountList>("POST", `/api/v1/access/discovery/imports/${encodeURIComponent(input.request_id)}/apply`, input, idempotencyKey),
  dismissPAMDiscoveredAccount: (id, reason, idempotencyKey) =>
    mutate<PAMDiscoveredAccount>("POST", `/api/v1/access/discovery/accounts/${encodeURIComponent(id)}/dismiss`, { reason }, idempotencyKey),
  pamWindowsLocalAccountHosts: (after) =>
    req<PAMWindowsLocalAccountHostList>("/api/v1/access/discovery/windows-hosts" + (after ? "?after=" + encodeURIComponent(after) : "")),
  runPAMWindowsLocalAccountInventory: (agentID, key) =>
    mutate<PAMWindowsLocalAccountScan>(
      "POST",
      "/api/v1/access/discovery/windows-hosts/" + encodeURIComponent(agentID) + "/local-administrators/runs",
      undefined,
      key,
    ),
  pamWindowsLocalAccountScans: (agentID, after) =>
    req<PAMWindowsLocalAccountScanList>(
      "/api/v1/access/discovery/windows-hosts/" +
        encodeURIComponent(agentID) +
        "/local-administrators/runs" +
        (after ? "?after=" + encodeURIComponent(after) : ""),
    ),
  pamWindowsLocalAccountScan: (agentID, id) =>
    req<PAMWindowsLocalAccountScan>(
      "/api/v1/access/discovery/windows-hosts/" + encodeURIComponent(agentID) + "/local-administrators/runs/" + encodeURIComponent(id),
    ),
  pamServiceDependentHosts: (accountID, after) =>
    req<PAMServiceDependentHostList>(
      "/api/v1/access/discovery/accounts/" + encodeURIComponent(accountID) + "/dependents" + (after ? "?after=" + encodeURIComponent(after) : ""),
    ),
  savePAMServiceDependentHost: (accountID, agentID, enabled, key) =>
    mutate<PAMServiceDependentHost>(
      "PUT",
      "/api/v1/access/discovery/accounts/" + encodeURIComponent(accountID) + "/dependents/" + encodeURIComponent(agentID),
      { enabled },
      key,
    ),
  runPAMServiceDependentInventory: (accountID, agentID, key) =>
    mutate<PAMServiceDependentScan>(
      "POST",
      "/api/v1/access/discovery/accounts/" + encodeURIComponent(accountID) + "/dependents/" + encodeURIComponent(agentID) + "/runs",
      undefined,
      key,
    ),
  pamServiceDependentScan: (id) => req<PAMServiceDependentScan>("/api/v1/access/discovery/dependent-runs/" + encodeURIComponent(id)),
  previewPAMServiceDependentRotation: (accountID, input, key) =>
    mutate<PAMServiceDependentRotationPreview>(
      "POST",
      "/api/v1/access/discovery/accounts/" + encodeURIComponent(accountID) + "/dependents/rotations/preview",
      input,
      key,
    ),
  queuePAMServiceDependentRotation: (accountID, input, key) =>
    mutate<PAMServiceDependentRotationView>("POST", "/api/v1/access/discovery/accounts/" + encodeURIComponent(accountID) + "/dependents/rotations", input, key),
  requestPAMServiceReconciliationApproval: (accountID, input, key) =>
    mutate<PAMServiceReconciliationApproval>(
      "POST",
      "/api/v1/access/discovery/accounts/" + encodeURIComponent(accountID) + "/dependents/rotations/approval",
      input,
      key,
    ),
  pamServiceReconciliationReview: (id) => req<PAMServiceReconciliationReview>("/api/v1/access/discovery/reconciliation-reviews/" + encodeURIComponent(id)),
  pamServiceReconciliationReviewPage: (id, page) =>
    req<PAMServiceDependentReviewPage>("/api/v1/access/discovery/reconciliation-reviews/" + encodeURIComponent(id) + "/pages/" + encodeURIComponent(page)),
  pamServiceReconciliationPendingReview: (accountID, id, approvalID) =>
    req<PAMServiceReconciliationPendingReview>(
      "/api/v1/access/discovery/accounts/" +
        encodeURIComponent(accountID) +
        "/dependents/rotations/reviews/" +
        encodeURIComponent(id) +
        "?approval_request_id=" +
        encodeURIComponent(approvalID),
    ),
  openPAMServiceDependentReview: (accountID, input, key) =>
    mutate<PAMServiceDependentReview>("POST", "/api/v1/access/discovery/accounts/" + encodeURIComponent(accountID) + "/dependents/reviews", input, key),
  pamServiceDependentReview: (id) => req<PAMServiceDependentReview>("/api/v1/access/discovery/dependent-reviews/" + encodeURIComponent(id)),
  appendPAMServiceDependentReviewPage: (id, page, input, key) =>
    mutate<PAMServiceDependentReviewPage>(
      "PUT",
      "/api/v1/access/discovery/dependent-reviews/" + encodeURIComponent(id) + "/pages/" + encodeURIComponent(page),
      input,
      key,
    ),
  pamServiceDependentReviewPage: (id, page) =>
    req<PAMServiceDependentReviewPage>("/api/v1/access/discovery/dependent-reviews/" + encodeURIComponent(id) + "/pages/" + encodeURIComponent(page)),
  sealPAMServiceDependentReview: (id, input, key) =>
    mutate<PAMServiceDependentReview>("POST", "/api/v1/access/discovery/dependent-reviews/" + encodeURIComponent(id) + "/seal", input, key),
  previewPAMServiceDependentRecovery: (id, stepID) =>
    req<PAMServiceDependentRecoveryReview>(
      "/api/v1/access/discovery/dependent-rotations/" + encodeURIComponent(id) + "/recoveries/preview?step_id=" + encodeURIComponent(stepID),
    ),
  queuePAMServiceDependentRecovery: (id, input, key) =>
    mutate<PAMServiceDependentRecoveryQueued>("POST", "/api/v1/access/discovery/dependent-rotations/" + encodeURIComponent(id) + "/recoveries", input, key),
  pamServiceDependentRotation: (id) => req<PAMServiceDependentRotationView>("/api/v1/access/discovery/dependent-rotations/" + encodeURIComponent(id)),
  pamServiceDependentRotationSteps: (id, after) =>
    req<PAMServiceDependentRotationStepList>(
      "/api/v1/access/discovery/dependent-rotations/" + encodeURIComponent(id) + "/steps" + (after ? "?after=" + encodeURIComponent(after) : ""),
    ),

  pamImportedAccounts: (folder) => req<PAMImportedAccountList>(`/api/v1/access/accounts${folder ? `?folder=${encodeURIComponent(folder)}` : ""}`),
  pamCheckouts: () => req<PAMCheckoutList>("/api/v1/access/checkouts"),
  requestPAMCheckout: (input, idempotencyKey) => mutate<PAMCheckoutReview>("POST", "/api/v1/access/checkouts", input, idempotencyKey),
  revealPAMCheckout: (requestID, input, idempotencyKey) =>
    mutate<PAMCheckoutReveal>("POST", `/api/v1/access/checkouts/${encodeURIComponent(requestID)}/reveal`, input, idempotencyKey),
  checkInPAMCheckout: (requestID, idempotencyKey) =>
    mutate<PAMCheckout>("POST", `/api/v1/access/checkouts/${encodeURIComponent(requestID)}/checkin`, undefined, idempotencyKey),
  openPAMEmergencyCheckout: (input, idempotencyKey) => mutate<PAMEmergencyCheckout>("POST", "/api/v1/access/emergency-checkouts", input, idempotencyKey),
  pamEmergencyGrants: () => req<PAMEmergencyGrantList>("/api/v1/access/emergency-sessions"),
  reviewPAMEmergencyGrant: (id, input, idempotencyKey) =>
    mutate<PAMEmergencyGrant>("POST", `/api/v1/access/emergency-sessions/${encodeURIComponent(id)}/review`, input, idempotencyKey),
  pamEmergencyResponders: () => req<PAMEmergencyResponders>("/api/v1/access/emergency/responders"),
  setPAMEmergencyResponders: (input, idempotencyKey) => mutate<PAMEmergencyResponders>("PUT", "/api/v1/access/emergency/responders", input, idempotencyKey),
  openPAMEmergencySession: (input, idempotencyKey) => mutate<PAMSession>("POST", "/api/v1/access/emergency-sessions", input, idempotencyKey),
  pamAccountFlags: (status) => req<PAMAccountFlagList>(`/api/v1/access/account-flags${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  scanPAMAccountFlags: (idempotencyKey) => mutate<PAMAccountFlagList>("POST", "/api/v1/access/account-flags/scan", undefined, idempotencyKey),
  requestPAMAccountAction: (targetType, id, input, idempotencyKey) =>
    mutate<PAMAccountActionReview>(
      "POST",
      `/api/v1/access/account-flags/${encodeURIComponent(targetType)}/${encodeURIComponent(id)}/actions`,
      input,
      idempotencyKey,
    ),
  applyPAMAccountAction: (targetType, id, input, idempotencyKey) =>
    mutate<PAMAccountFlag>(
      "POST",
      `/api/v1/access/account-flags/${encodeURIComponent(targetType)}/${encodeURIComponent(id)}/actions/apply`,
      input,
      idempotencyKey,
    ),
  searchPAMRecordings: (options) => {
    const query = new URLSearchParams({ q: options.q });
    if (options.since) query.set("since", options.since);
    if (options.until) query.set("until", options.until);
    if (options.targetType) query.set("target_type", options.targetType);
    if (options.targetID) query.set("target_id", options.targetID);
    if (options.sessions) query.set("sessions", String(options.sessions));
    if (options.limit) query.set("limit", String(options.limit));
    return req<PAMRecordingSearchResult>(`/api/v1/access/recordings/search?${query.toString()}`, { signal: options.signal });
  },
  pamSignIns: (options) => {
    const query = new URLSearchParams({ limit: String(options?.limit ?? 200) });
    if (options?.providerId) query.set("provider_id", options.providerId);
    if (options?.unexplained) query.set("unexplained", "true");
    return req<PAMSignInList>(`/api/v1/access/signins?${query.toString()}`, { signal: options?.signal });
  },
  pamCommandActions: (id, options) =>
    req<PAMCommandActionList>(
      `/api/v1/access/sessions/${encodeURIComponent(id)}/actions?limit=50${options?.cursor ? `&cursor=${encodeURIComponent(options.cursor)}` : ""}`,
      { signal: options?.signal },
    ),
  pamRecording: (id) => req<PAMRecording>(`/api/v1/access/sessions/${encodeURIComponent(id)}/recording`),
  pamRecordingVerify: (id) => req<PAMRecordingVerification>(`/api/v1/access/sessions/${encodeURIComponent(id)}/recording/verify`),
  pamRecordingFrames: (id, from) => req<PAMRecordingFrames>(`/api/v1/access/sessions/${encodeURIComponent(id)}/recording/watch?from=${from}&limit=1000`),
  pamSession: (id) => req<PAMSession>(`/api/v1/access/sessions/${encodeURIComponent(id)}`),
  requestPAMSession: (input, idempotencyKey) => mutate<PAMApprovalRequest>("POST", "/api/v1/access/session-requests", input, idempotencyKey),
  pamRequestProgress: (approvalId) => req<PAMRequestProgress>(`/api/v1/access/session-requests/${encodeURIComponent(approvalId)}`),
  pamOwnRequests: (options) => req<PAMOwnRequestList>(`/api/v1/access/session-requests${pageQueryString(options)}`),
  withdrawPAMRequest: (approvalId, idempotencyKey) =>
    mutate<PAMRequestProgress>("POST", `/api/v1/access/session-requests/${encodeURIComponent(approvalId)}/withdrawals`, undefined, idempotencyKey),
  openPAMSession: (input, idempotencyKey) => mutate<PAMSession>("POST", "/api/v1/access/sessions", input, idempotencyKey),
  revokePAMSession: (id, reason, idempotencyKey) =>
    mutate<PAMSession>("POST", `/api/v1/access/sessions/${encodeURIComponent(id)}/revoke`, { reason }, idempotencyKey),
  openPAMTerminal: (sessionID, request, idempotencyKey = newIdempotencyKey(), signal) =>
    req<PAMTerminal>(`/api/v1/access/sessions/${encodeURIComponent(sessionID)}/terminals`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": idempotencyKey },
      body: JSON.stringify(request),
      signal,
    }),
  listPAMSessionPods: (sessionID, namespace) =>
    req<PAMSessionPods>(`/api/v1/access/sessions/${encodeURIComponent(sessionID)}/pods${namespace ? `?namespace=${encodeURIComponent(namespace)}` : ""}`),
  readPAMTerminal: (sessionID, terminalID, from, waitSeconds) =>
    req<PAMTerminalOutput>(
      `/api/v1/access/sessions/${encodeURIComponent(sessionID)}/terminals/${encodeURIComponent(terminalID)}/output?from=${from}&wait=${waitSeconds}`,
    ),
  writePAMTerminal: (sessionID, terminalID, data, idempotencyKey) =>
    mutate<PAMTerminal>(
      "POST",
      `/api/v1/access/sessions/${encodeURIComponent(sessionID)}/terminals/${encodeURIComponent(terminalID)}/input`,
      { data },
      idempotencyKey,
    ),
  resizePAMTerminal: (sessionID, terminalID, size, idempotencyKey) =>
    mutate<PAMTerminal>(
      "POST",
      `/api/v1/access/sessions/${encodeURIComponent(sessionID)}/terminals/${encodeURIComponent(terminalID)}/resize`,
      size,
      idempotencyKey,
    ),
  runPAMQuery: (sessionID, query, idempotencyKey = newIdempotencyKey(), signal) =>
    req<PAMQueryResult>(`/api/v1/access/sessions/${encodeURIComponent(sessionID)}/queries`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": idempotencyKey },
      body: JSON.stringify(query),
      signal,
    }),
  pamTerminals: (sessionID) => req<PAMTerminalList>(`/api/v1/access/sessions/${encodeURIComponent(sessionID)}/terminals`),
  closePAMTerminal: (sessionID, terminalID, idempotencyKey) =>
    mutate<PAMTerminal>(
      "DELETE",
      `/api/v1/access/sessions/${encodeURIComponent(sessionID)}/terminals/${encodeURIComponent(terminalID)}`,
      undefined,
      idempotencyKey,
    ),
  acmeDNS01ProviderConfig: (id) => req<ACMEDNS01ProviderConfig>(`/api/v1/acme/dns-01/provider-configs/${encodeURIComponent(id)}`),
  createACMEDNS01ProviderConfig: (input) => mutate<ACMEDNS01ProviderConfig>("POST", "/api/v1/acme/dns-01/provider-configs", input),
  updateACMEDNS01ProviderConfig: (id, input) => mutate<ACMEDNS01ProviderConfig>("PUT", `/api/v1/acme/dns-01/provider-configs/${encodeURIComponent(id)}`, input),
  deleteACMEDNS01ProviderConfig: (id) => mutate<void>("DELETE", `/api/v1/acme/dns-01/provider-configs/${encodeURIComponent(id)}`),
  acmeDNS01Preflight: (input) => mutate<ACMEDNS01Preflight>("POST", "/api/v1/acme/dns-01/preflight", input),
  previewACMEDNS01Qualification: (id, input) =>
    postRead<ACMEDNS01QualificationPreview>(`/api/v1/acme/dns-01/provider-configs/${encodeURIComponent(id)}/qualification/preview`, input),
  runACMEDNS01Qualification: (id, input) =>
    mutate<ACMEDNS01QualificationRun>("POST", `/api/v1/acme/dns-01/provider-configs/${encodeURIComponent(id)}/qualification-runs`, input),
  acmeDNS01QualificationRuns: (id) => req<ACMEDNS01QualificationRunList>(`/api/v1/acme/dns-01/provider-configs/${encodeURIComponent(id)}/qualification-runs`),
  retryACMEDNS01QualificationCleanup: (id) =>
    mutate<ACMEDNS01QualificationRun>("POST", `/api/v1/acme/dns-01/qualification-runs/${encodeURIComponent(id)}/retry-cleanup`),
  revokeAgentCert: (id, input) => mutate<AgentCertRevocation>("POST", `/api/v1/agents/${encodeURIComponent(id)}/cert-revocations`, input),
  caCeremonies: (status) => req<{ items: CAKeyCeremony[] }>(`/api/v1/ca/ceremonies${status ? `?status=${status}` : ""}`).then((answer) => answer.items ?? []),
  caCeremony: (id) => req<CAKeyCeremony>(`/api/v1/ca/ceremonies/${encodeURIComponent(id)}`),
  caAuthorities: (init) => req<CAAuthorityList>("/api/v1/ca/authorities", init),
  edgeSegmentPolicies: () => req<EdgeSegmentPolicyList>("/api/v1/edge/segments"),
  setEdgeSegmentPolicy: (id, input, idempotencyKey) =>
    mutate<EdgeSegmentPolicy>("PUT", `/api/v1/edge/segments/${encodeURIComponent(id)}`, input, idempotencyKey),
  edgeDelegations: () => req<EdgeDelegationList>("/api/v1/edge/delegations"),
  oidcIssuer: () => req<OIDCIssuer>("/api/v1/workloads/oidc-issuer"),
  workloadJWTKeys: () => req<WorkloadJWTKeys>("/api/v1/workloads/jwt-keys"),
  rotateWorkloadJWTKey: (input, idempotencyKey) => mutate<WorkloadJWTKeys>("POST", "/api/v1/workloads/jwt-keys/rotate", input, idempotencyKey),
  factoryBatches: () => req<FactoryBatchList>("/api/v1/edge/factory-batches"),
  factoryBatch: (id) => req<FactoryBatchDetail>(`/api/v1/edge/factory-batches/${encodeURIComponent(id)}`),
  createFactoryBatch: (input, idempotencyKey) => mutate<FactoryBatch>("POST", "/api/v1/edge/factory-batches", input, idempotencyKey),
  factoryBatchManifest: (id) => req<FactoryManifest>(`/api/v1/edge/factory-batches/${encodeURIComponent(id)}/manifest`),
  reconcileFactoryBatch: (id, input, idempotencyKey) =>
    mutate<FactoryReconcileResult>("POST", `/api/v1/edge/factory-batches/${encodeURIComponent(id)}/reconcile`, input, idempotencyKey),
  edgeDelegation: (id) => req<EdgeDelegationDetail>(`/api/v1/edge/delegations/${encodeURIComponent(id)}`),
  mintEdgeDelegation: (input, idempotencyKey) => mutate<EdgeDelegation>("POST", "/api/v1/edge/delegations", input, idempotencyKey),
  revokeEdgeDelegation: (id, input, idempotencyKey) =>
    mutate<EdgeDelegation>("POST", `/api/v1/edge/delegations/${encodeURIComponent(id)}/revoke`, input, idempotencyKey),
  reconcileEdgeDelegation: (id, input, idempotencyKey) =>
    mutate<EdgeReconcileResult>("POST", `/api/v1/edge/delegations/${encodeURIComponent(id)}/reconcile`, input, idempotencyKey),
  createRootCA: (input, key) => mutate<CAAuthority>("POST", "/api/v1/ca/authorities/roots", input, key),
  createIntermediateCA: (input) => mutate<CAAuthority>("POST", "/api/v1/ca/authorities/intermediates", input),
  signIntermediateCSR: (id, input) => mutate<CAIssuedIntermediate>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/intermediates/csr`, input),
  listCASignedIntermediates: (id, cursor) =>
    req<CASignedIntermediateList>(
      `/api/v1/ca/authorities/${encodeURIComponent(id)}/signed-intermediates?limit=50${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
    ),
  listUpstreamStandingApprovals: async (id) =>
    (await req<{ items: CAUpstreamStandingApproval[] }>(`/api/v1/ca/authorities/${encodeURIComponent(id)}/upstream-standing-approvals`)).items ?? [],
  grantUpstreamStandingApproval: (id, input) =>
    mutate<CAUpstreamStandingApproval>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/upstream-standing-approvals`, input),
  revokeUpstreamStandingApproval: (id, approvalID, reason) =>
    mutate<CAUpstreamStandingApproval>(
      "POST",
      `/api/v1/ca/authorities/${encodeURIComponent(id)}/upstream-standing-approvals/${encodeURIComponent(approvalID)}/revoke`,
      { reason },
    ),
  recoverCertificateFromPEM: (source, pem, idempotencyKey) =>
    req<PKISecretLeafRecoveryResult>(`/api/v1/certificates/${source === "managed_ca" ? "managed-ca-recoveries" : "pki-secret-recoveries"}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-pem-file", "Idempotency-Key": idempotencyKey },
      body: pem,
    }),
  takeBackCertificates: (input, idempotencyKey) => mutate<CertificateTakeBackResult>("POST", "/api/v1/certificates/take-back", input, idempotencyKey),
  revokeCASerial: (caID, input, idempotencyKey) =>
    mutate<CASerialRevocation>("POST", `/api/v1/ca/authorities/${encodeURIComponent(caID)}/serial-revocations`, input, idempotencyKey),
  evaluateLeafFromCA: (id, input) => postRead<CALeafEvaluation>(`/api/v1/ca/authorities/${encodeURIComponent(id)}/issue/evaluate`, input),
  issueLeafFromCA: (id, input) => mutate<CAIssuedLeaf>("POST", `/api/v1/ca/authorities/${encodeURIComponent(id)}/issue`, input),
  bulkRevokeCertificates: (input, idempotencyKey) => mutate<BulkRevokeResult>("POST", "/api/v1/certificates/bulk-revoke", input, idempotencyKey),
  bulkRevokeIdentities: (input, idempotencyKey) => mutate<BulkRevokeResult>("POST", "/api/v1/identities/bulk-revoke", input, idempotencyKey),
  closeIdentities: (input, idempotencyKey) => mutate<IdentityCloseResult>("POST", "/api/v1/identities/close", input, idempotencyKey),
  handOverIdentities: (input, idempotencyKey) => mutate<IdentityHandOverResult>("POST", "/api/v1/identities/hand-over", input, idempotencyKey),
  takeBackIdentities: (input, idempotencyKey) => mutate<IdentityTakeBackResult>("POST", "/api/v1/identities/take-back", input, idempotencyKey),
  handedOverIdentities: () => req<HandedOverList>("/api/v1/identities/handed-over"),
  changeIdentityProfile: (id, input, idempotencyKey) =>
    mutate<IdentityProfileResult>("POST", `/api/v1/identities/${encodeURIComponent(id)}/profile`, input, idempotencyKey),
  connectorTarget: (id) => req<DeploymentTarget>(`/api/v1/connectors/targets/${encodeURIComponent(id)}`),
  connectorTargetImpact: (id) => req<ChangeImpact>(`/api/v1/connectors/targets/${encodeURIComponent(id)}/impact`),
  profileImpact: (name) => req<ChangeImpact>(`/api/v1/profiles/impact/${encodeURIComponent(name)}`),
  updateConnectorTarget: (id, input) => mutate<DeploymentTarget>("PUT", `/api/v1/connectors/targets/${encodeURIComponent(id)}`, input),
  deleteConnectorTarget: (id) => mutate<void>("DELETE", `/api/v1/connectors/targets/${encodeURIComponent(id)}`),
  outboxCircuits: () => req<OutboxCircuitList>("/api/v1/connectors/outbox-circuits"),
  agentJobPosture: () => req<AgentJobPosture>("/api/v1/operations/jobs"),
  bulkheadStats: () => req<BulkheadStats>("/api/v1/operations/bulkheads"),
  renewalSLO: () => req<RenewalSLO>("/api/v1/operations/renewal-slo"),
  operationsDashboard: () => req<OperationsDashboard>("/api/v1/operations/dashboard"),
  operationLedgerItem: (id) => req<OperationLedgerDetail>(`/api/v1/operations/ledger/${encodeURIComponent(id)}`),
  identityRevocationReport: (id) => req<IdentityRevocationReport>(`/api/v1/identities/${encodeURIComponent(id)}/revocation-report`),
  operationLedger: (params = {}) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== "") query.set(key, String(value));
    const suffix = query.toString();
    return req<OperationLedgerPage>(`/api/v1/operations/ledger${suffix ? `?${suffix}` : ""}`);
  },
  retryHostDelivery: (id, input, key) => mutate<HostDeliveryRetryAccepted>("POST", `/api/v1/connectors/deliveries/${encodeURIComponent(id)}/retry`, input, key),
  connectorDelivery: (id) => req<ConnectorDelivery>(`/api/v1/connectors/deliveries/${encodeURIComponent(id)}`),
  previewEphemeralCredential: (input) => postRead<EphemeralCredentialPreview>("/api/v1/ephemeral/preview", input),
  requestEphemeralCredential: (input) => mutate<EphemeralCredential>("POST", "/api/v1/ephemeral", input),
  approveEphemeralCredential: (id, input) => mutate<EphemeralApproval>("POST", `/api/v1/ephemeral/${encodeURIComponent(id)}/approvals`, input),
  issuer: (id) => req<Issuer>(`/api/v1/issuers/${encodeURIComponent(id)}`),
  rotationRun: (id) => req<RotationRun>(`/api/v1/lifecycle/rotation-runs/${encodeURIComponent(id)}`),
  mdmSCEPPolicy: (id) => req<MDMSCEPPolicy>(`/api/v1/mdm/scep/policies/${encodeURIComponent(id)}`),
  previewMDMSCEPPolicy: (input) => postRead<MDMSCEPPolicyPreview>("/api/v1/mdm/scep/policies/preview", input),
  previewMDMSCEPPolicyUpdate: (id, input) => postRead<MDMSCEPPolicyPreview>(`/api/v1/mdm/scep/policies/${encodeURIComponent(id)}/preview`, input),
  createMDMSCEPPolicy: (input) => mutate<MDMSCEPPolicy>("POST", "/api/v1/mdm/scep/policies", input),
  updateMDMSCEPPolicy: (id, input) => mutate<MDMSCEPPolicy>("PUT", `/api/v1/mdm/scep/policies/${encodeURIComponent(id)}`, input),
  deleteMDMSCEPPolicy: (id) => mutate<void>("DELETE", `/api/v1/mdm/scep/policies/${encodeURIComponent(id)}`),
  previewMDMSCEPChallengeRotation: (id) =>
    postRead<MDMSCEPChallengeRotationPreview>(`/api/v1/mdm/scep/policies/${encodeURIComponent(id)}/rotate-challenge/preview`),
  rotateMDMSCEPChallenge: (id) => mutate<MDMSCEPChallengeRotated>("POST", `/api/v1/mdm/scep/policies/${encodeURIComponent(id)}/rotate-challenge`),
  notification: (id, options) =>
    req<Notification>(`/api/v1/notifications/${encodeURIComponent(id)}${options?.include_renewal_path ? "?include_renewal_path=true" : ""}`),
  owner: (id, signal) => req<Owner>(`/api/v1/owners/${encodeURIComponent(id)}`, { signal, cache: "no-store", mode: "same-origin", redirect: "error" }),
  updateOwner: (id, input, idempotencyKey, expectedPrincipal) =>
    mutate<Owner>("PUT", `/api/v1/owners/${encodeURIComponent(id)}`, input, idempotencyKey, expectedPrincipal),
  deleteOwner: (id) => mutate<void>("DELETE", `/api/v1/owners/${encodeURIComponent(id)}`),
  platformDistribution: () => req<PlatformDistributionStatus>("/api/v1/platform/distribution"),
  privacyArchiveAttestations: (options) =>
    req<PrivacyArchiveErasureAttestationList>(`/api/v1/privacy/archive-erasure-attestations${pageQueryString(options, options?.subjectRef, "subject_ref")}`),
  recordPrivacyArchiveAttestation: (input) => mutate<PrivacyArchiveErasureAttestation>("POST", "/api/v1/privacy/archive-erasure-attestations", input),
  remediationOwnerActions: (ownerId) =>
    req<OwnerRemediationQueue>(`/api/v1/remediation/owner-actions${ownerId ? `?owner_id=${encodeURIComponent(ownerId)}` : ""}`),
  previewSecretRotation: (input) => postRead<SecretRotationPreview>("/api/v1/secrets/rotations/preview", input),
  runSecretRotation: (input, idempotencyKey) => mutate<SecretRotation>("POST", "/api/v1/secrets/rotations", input, idempotencyKey),
  secretRotations: (options) => req<SecretStaticRotationList>(`/api/v1/secrets/rotations${pageQueryString(options)}`, { cache: "no-store" }),
  secretRotation: (id) => req<SecretStaticRotation>(`/api/v1/secrets/rotations/${encodeURIComponent(id)}`, { cache: "no-store" }),
  retrySecretRotationRetirement: (id, idempotencyKey) =>
    mutate<SecretStaticRotation>("POST", `/api/v1/secrets/rotations/${encodeURIComponent(id)}/retire`, undefined, idempotencyKey),
  createSecretRotationSchedule: (input) => mutate<SecretRotationSchedule>("POST", "/api/v1/secrets/rotation-schedules", input),
  secretRotationSchedules: (options) => req<SecretRotationScheduleList>(`/api/v1/secrets/rotation-schedules${pageQueryString(options)}`),
  getSecretRotationSchedule: (id) => req<SecretRotationSchedule>(`/api/v1/secrets/rotation-schedules/${encodeURIComponent(id)}`),
  pauseSecretRotationSchedule: (id) => mutate<SecretRotationSchedule>("POST", `/api/v1/secrets/rotation-schedules/${encodeURIComponent(id)}/pause`),
  resumeSecretRotationSchedule: (id) => mutate<SecretRotationSchedule>("POST", `/api/v1/secrets/rotation-schedules/${encodeURIComponent(id)}/resume`),
  retireSecretRotationSchedule: (id) => mutate<SecretRotationSchedule>("POST", `/api/v1/secrets/rotation-schedules/${encodeURIComponent(id)}/retire`),
  runDueSecretRotations: () => mutate<SecretRotationDueRun>("POST", "/api/v1/secrets/rotation-schedules/run-due"),
  aiStatus: () => req<AIStatus>("/api/v1/ai/status"),
  aiQuery: (input) => postRead<AIAnswer>("/api/v1/ai/query", input),
  aiRCA: (input) => postRead<AIAnswer>("/api/v1/ai/rca", input),
  mcpTools: () => req<MCPToolList>("/api/v1/mcp/tools"),
  callMCPTool: (tool, input) => postRead<MCPToolResult>(`/api/v1/mcp/tools/${encodeURIComponent(tool)}`, input),
  listCBOMAssets: (cursor) => req<CBOMInventory>(cursor ? `/api/v1/cbom/assets?cursor=${encodeURIComponent(cursor)}` : "/api/v1/cbom/assets"),
  importCBOM: (source, document, idempotencyKey = newIdempotencyKey()) =>
    req<CBOMImport>(`/api/v1/cbom/imports?source=${encodeURIComponent(source)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": idempotencyKey },
      body: document,
    }),
  getApplicationEstate: (applicationID, signal, reviewID) =>
    reqReceived<ApplicationEstate>(
      "/api/v1/cbom/application?application_id=" + encodeURIComponent(applicationID) + (reviewID ? "&review_id=" + encodeURIComponent(reviewID) : ""),
      { signal },
    ),
  exportApplicationCoverage: (applicationID, reviewID, signal, version) =>
    reqReceived<CBOMCycloneDXExport>(
      "/api/v1/cbom/application/export?application_id=" +
        encodeURIComponent(applicationID) +
        "&review_id=" +
        encodeURIComponent(reviewID) +
        (version ? "&spec_version=" + encodeURIComponent(version) : ""),
      { signal },
    ),
  syncApplicationTicket: (input, key) => mutate<ApplicationTicketStatus>("POST", "/api/v1/cbom/application/tickets", input, key),
  getApplicationTicketSync: (id, signal) => req<ApplicationTicketStatus>("/api/v1/cbom/application/tickets?request_id=" + encodeURIComponent(id), { signal }),
  reviewApplicationCatalog: (catalogJSON, digest, previous, key) =>
    req<ApplicationCatalogReview>(
      "/api/v1/cbom/application/reviews?catalog_sha256=" + encodeURIComponent(digest) + (previous ? "&previous_review_id=" + encodeURIComponent(previous) : ""),
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": key },
        body: catalogJSON,
      },
    ),
  // Send the original JSON. Re-encoding in the browser would silently collapse repeated fields.
  compareApplicationEstate: (catalogJSON, signal) =>
    reqReceived<ApplicationEstate>("/api/v1/cbom/application/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: catalogJSON,
      signal,
    }),
  exportCBOMCycloneDX: (version) =>
    reqReceived<CBOMCycloneDXExport>("/api/v1/cbom/export/cyclonedx" + (version ? "?spec_version=" + encodeURIComponent(version) : "")),
  previewCBOMScan: (input) => postRead<CBOMScanPreview>("/api/v1/cbom/scans/preview", input),
  startCBOMScan: (input) => mutate<CBOMScan>("POST", "/api/v1/cbom/scans", input),
  pqcCampaigns: (options) => req<PQCMigrationCampaignList>(`/api/v1/pqc/campaigns${pageQueryString(options)}`),
  pqcCampaign: (id) => req<PQCMigrationCampaign>(`/api/v1/pqc/campaigns/${encodeURIComponent(id)}`),
  createPQCCampaign: (input) => mutate<PQCMigrationCampaign>("POST", "/api/v1/pqc/campaigns", input),
  createCryptoReadinessAction: (input) => mutate<PQCMigrationCampaign>("POST", "/api/v1/graph/crypto-readiness/actions", input),
  updatePQCCampaign: (id, input) => mutate<PQCMigrationCampaign>("PUT", `/api/v1/pqc/campaigns/${encodeURIComponent(id)}`, input),
  setPQCCampaignReadiness: (id, input) => mutate<PQCMigrationCampaign>("POST", `/api/v1/pqc/campaigns/${encodeURIComponent(id)}/readiness`, input),
  dispositionPQCCampaignFinding: (id, findingId, input) =>
    mutate<PQCMigrationCampaign>("POST", `/api/v1/pqc/campaigns/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}/disposition`, input),
  closePQCCampaign: (id, input) => mutate<PQCMigrationCampaign>("POST", `/api/v1/pqc/campaigns/${encodeURIComponent(id)}/close`, input),
  pqcCampaignEvidence: (id) => req<PQCMigrationCampaignClosure>(`/api/v1/pqc/campaigns/${encodeURIComponent(id)}/evidence`),
  pqcPilots: (options) => req<PQCPilotList>(`/api/v1/pqc/pilots${pageQueryString(options)}`),
  pqcPilot: (id) => reqReceived<PQCPilot>(`/api/v1/pqc/pilots/${encodeURIComponent(id)}`),
  startPQCPilot: (input) => mutate<PQCPilot>("POST", "/api/v1/pqc/pilots", input),
  planPQCMigration: (input) => postRead<PQCMigrationPlan>("/api/v1/pqc/migrations/plan", input),
  startPQCMigration: (input) => mutate<PQCMigrationRun>("POST", "/api/v1/pqc/migrations", input),
  getPQCMigrationProgress: (runId) => req<PQCMigrationProgress>(`/api/v1/pqc/migrations/${encodeURIComponent(runId)}`),
  rollbackPQCMigration: (runId, assetIds, reason) =>
    mutate<PQCMigrationRollback>("POST", `/api/v1/pqc/migrations/${encodeURIComponent(runId)}/rollback`, {
      asset_ids: assetIds,
      reason,
    }),
  previewBrokerAgentIdentity: (input) => postRead<BrokerAgentIdentityPreview>("/api/v1/broker/agent-identities/preview", input),
  issueBrokerAgentIdentity: (input, idempotencyKey) => mutate<BrokerAgentIdentity>("POST", "/api/v1/broker/agent-identities", input, idempotencyKey),
  brokerAgentIdentities: (options, signal) =>
    req<BrokerAgentIdentityHistoryList>(`/api/v1/broker/agent-identities${brokerHistoryQueryString(options)}`, { signal }),
  brokerAgentIdentity: (id, signal) => req<BrokerAgentIdentityHistory>(`/api/v1/broker/agent-identities/${encodeURIComponent(id)}`, { signal }),
  revokeBrokerAgentIdentity: agentIdentity.revokeBrokerAgentIdentity,
  generateNHIReviewCampaign: accessReview.generateNHIReviewCampaign,
  nhiReviewResult: accessReview.nhiReviewResult,
  workloadAttesterTrustSources: () => req<WorkloadAttesterTrustSourceList>("/api/v1/workloads/attester-trust-sources"),
  createWorkloadAttesterTrustSource: (input) => mutate<WorkloadAttesterTrustSource>("POST", "/api/v1/workloads/attester-trust-sources", input),
  testWorkloadAttesterTrustSource: (id, input) =>
    postRead<WorkloadAttesterTrustSourceTestResult>(`/api/v1/workloads/attester-trust-sources/${encodeURIComponent(id)}/test`, input),
  updateWorkloadAttesterTrustSource: (id, input) =>
    mutate<WorkloadAttesterTrustSource>("PUT", `/api/v1/workloads/attester-trust-sources/${encodeURIComponent(id)}`, input),
  rotateWorkloadAttesterTrustSource: (id, input) =>
    mutate<WorkloadAttesterTrustSourceRotated>("POST", `/api/v1/workloads/attester-trust-sources/${encodeURIComponent(id)}/rotate`, input),
  revokeWorkloadAttesterTrustSource: (id, input) =>
    mutate<WorkloadAttesterTrustSourceRevoked>("POST", `/api/v1/workloads/attester-trust-sources/${encodeURIComponent(id)}/revoke`, input),
  deleteWorkloadAttesterTrustSource: (id) => mutate<void>("DELETE", `/api/v1/workloads/attester-trust-sources/${encodeURIComponent(id)}`),
  previewAttestedSVID: (input) => postRead<AttestedSVIDPreview>("/api/v1/workloads/attested-issuance/preview", input),
  issueAttestedSVID: (input, idempotencyKey) => mutate<AttestedSVID>("POST", "/api/v1/workloads/attested-issuance", input, idempotencyKey),
  sshStatus: () => req<SSHStatus>("/api/v1/ssh/status"),
  sshFleet: () => req<SSHFleetInventory>("/api/v1/ssh/fleet"),
  sshKRLFleet: () => req<SSHKRLFleet>("/api/v1/ssh/krl/receipts"),
  previewSSHTrustFleet: (input) => postRead<SSHTrustFleetPreview>("/api/v1/ssh/trust-fleet/preview", input),
  requestSSHTrustFleetApproval: (input, key) => mutate<SSHTrustFleetApproval>("POST", "/api/v1/ssh/trust-fleet/approvals", input, key),
  startSSHTrustFleet: (input, key) => mutate<SSHTrustFleetRollout>("POST", "/api/v1/ssh/trust-fleet/rollouts", input, key),
  sshTrustFleetRollouts: (options) => req<SSHTrustFleetList>(`/api/v1/ssh/trust-fleet/rollouts${pageQueryString(options)}`),
  sshTrustFleetRollout: (id) => req<SSHTrustFleetRollout>(`/api/v1/ssh/trust-fleet/rollouts/${encodeURIComponent(id)}`),
  recordSSHTrustRollout: (input) => mutate<SSHTrustRollout>("POST", "/api/v1/ssh/trust-rollouts", input),
  previewSSHCertificate: (input) => postRead<SSHCertificatePreview>("/api/v1/ssh/certificates/preview", input),
  issueSSHCertificate: (input) => mutate<SSHCertificate>("POST", "/api/v1/ssh/certificates", input),
  previewAttestedSSHUserCert: (input) => postRead<SSHAttestedUserCertPreview>("/api/v1/ssh/attested-user-certs/preview", input),
  issueAttestedSSHUserCert: (input, idempotencyKey) => mutate<SSHAttestedUserCert>("POST", "/api/v1/ssh/attested-user-certs", input, idempotencyKey),
  revokeSSHCertificate: (input, idempotencyKey) => mutate<SSHStatus>("POST", "/api/v1/ssh/certificates/revoke", input, idempotencyKey),
  retireSSHHost: (input) => mutate<SSHHostRetirement>("POST", "/api/v1/ssh/hosts/retire", input),
  // Browser protocol probes are feature work. Keep their parsers and probe
  // tables out of login and the shell; preview isolation is still enforced by
  // this stable API wrapper and again inside the loaded implementation.
  protocolStatuses: () => import("./protocolProbes").then((module) => module.protocolStatuses()),
  estQualification: () => import("./protocolProbes").then((module) => module.estQualification()),
  scepQualification: () => import("./protocolProbes").then((module) => module.scepQualification()),
  scepIssuer: () => req<SCEPIssuer>("/api/v1/protocols/scep/issuer"),
  cmpQualification: () => postRead<CMPQualification>("/api/v1/protocols/cmp/qualification"),
  tsaQualification: () => postRead<TSAQualification>("/api/v1/protocols/tsa/qualification"),
  spiffeQualification: () => postRead<SPIFFEQualification>("/api/v1/protocols/spiffe/qualification"),
  spiffeHosts: () => req("/api/v1/protocols/spiffe/hosts"),
  secretPage: (options) => {
    const qs = new URLSearchParams();
    if (options?.limit != null) qs.set("limit", String(options.limit));
    if (options?.cursor) qs.set("cursor", options.cursor);
    if (options?.query) qs.set("q", options.query);
    const suffix = qs.toString();
    return req<SecretMetaList>(`/api/v1/secrets/store${suffix ? `?${suffix}` : ""}`);
  },
  secretDeliveries: (name, signal) => req<SecretDeliveries>(`/api/v1/secrets/deliveries?${new URLSearchParams({ name })}`, { signal }),
  previewSecretAccess: (input) => postRead<SecretAccessPreview>("/api/v1/secrets/access/preview", input),
  previewSecretCreate: (input) => postRead<SecretStoreCreatePreview>("/api/v1/secrets/store/preview", input),
  createSecret: (input) => mutate<SecretMeta>("POST", "/api/v1/secrets/store", input),
  importSecrets: (input, idempotencyKey) => mutate<SecretImportResponse>("POST", "/api/v1/secrets/store/import", input, idempotencyKey),
  getSecret: (name, options) => {
    const qs = new URLSearchParams();
    if (options?.resolve) qs.set("resolve", "true");
    const suffix = qs.toString();
    return req<SecretValue>(`/api/v1/secrets/store/${encodeURIComponent(name)}${suffix ? `?${suffix}` : ""}`);
  },
  getSecretWithToken: (name, token) =>
    req<SecretValue>(`/api/v1/secrets/store/${encodeURIComponent(name)}`, {
      credentials: "omit",
      headers: { Authorization: `Bearer ${token}` },
    }),
  getSecretVersion: (name, version) =>
    req<SecretValue>(`/api/v1/secrets/store/history/${encodeURIComponent(name)}?version=${encodeURIComponent(String(version))}`),
  secretHistory: (name) => req<SecretHistory>(`/api/v1/secrets/store/history/${encodeURIComponent(name)}`),
  recoverSecret: (name, input) => mutate<SecretMeta>("POST", `/api/v1/secrets/store/recover/${encodeURIComponent(name)}`, input),
  rotateSecret: (name, input, idempotencyKey) => mutate<SecretMeta>("PUT", `/api/v1/secrets/store/${encodeURIComponent(name)}`, input, idempotencyKey),
  deleteSecret: (name, idempotencyKey) => mutate<void>("DELETE", `/api/v1/secrets/store/${encodeURIComponent(name)}`, undefined, idempotencyKey),
  listDeletedSecrets: () => req<import("./api-types.gen").DeletedSecretList>("/api/v1/secrets/deleted?limit=100"),
  restoreDeletedSecret: (name, idempotencyKey) => mutate<SecretMeta>("POST", `/api/v1/secrets/deleted/${encodeURIComponent(name)}`, undefined, idempotencyKey),
  purgeDeletedSecret: (name, idempotencyKey) => mutate<void>("DELETE", `/api/v1/secrets/deleted/${encodeURIComponent(name)}`, undefined, idempotencyKey),
  approveSecretChange: (name, input) => mutate<SecretApproval>("POST", `/api/v1/secrets/store/approvals/${encodeURIComponent(name)}`, input),
  secretRepositoryScanning: () => req<SecretRepositoryScanPosture>("/api/v1/secrets/scans/repositories"),
  receiveSecretRepositoryWebhook: (provider, input) =>
    mutate<SecretRepositoryWebhookReceipt>("POST", `/api/v1/secrets/scans/repositories/${encodeURIComponent(provider)}/webhook`, input),
  thirdPartySecretScanning: () => req<ThirdPartySecretScanPosture>("/api/v1/secrets/scans/third-party"),
  ingestThirdPartySecretScan: (provider, input) =>
    mutate<ThirdPartySecretScanReceipt>("POST", `/api/v1/secrets/scans/third-party/${encodeURIComponent(provider)}/ingest`, input),
  previewSecretScan: (input) => postRead<SecretScanPreview>("/api/v1/secrets/scans/preview", input),
  scanSecrets: (input, idempotencyKey) => mutate<SecretScan>("POST", "/api/v1/secrets/scans", input, idempotencyKey),
  previewSecretSync: (input) => postRead<SecretSyncPreview>("/api/v1/secrets/syncs/preview", input),
  syncSecret: (input, idempotencyKey) => mutate<SecretSync>("POST", "/api/v1/secrets/syncs", input, idempotencyKey),
  secretSyncJob: (id) => req<SecretSyncJob>(`/api/v1/secrets/syncs/${encodeURIComponent(id)}`),
  reconcileSecretSync: (id, input, idempotencyKey) =>
    mutate<SecretSyncReconcileResult>("POST", `/api/v1/secrets/syncs/${encodeURIComponent(id)}/reconcile`, input, idempotencyKey),
  cloudSecretManagers: () => req<CloudSecretManagerIntegration>("/api/v1/secrets/cloud-secret-managers"),
  secretSyncTargets: () => req<SecretSyncTargetCatalog>("/api/v1/secrets/syncs/targets"),
  secretSyncWorkloadIdentitySources: () => req<SecretSyncWorkloadIdentitySourceList>("/api/v1/secrets/syncs/workload-identity-sources"),
  createSecretSyncWorkloadIdentitySource: (input) => mutate<SecretSyncWorkloadIdentitySource>("POST", "/api/v1/secrets/syncs/workload-identity-sources", input),
  updateSecretSyncWorkloadIdentitySource: (id, input) =>
    mutate<SecretSyncWorkloadIdentitySource>("PUT", `/api/v1/secrets/syncs/workload-identity-sources/${encodeURIComponent(id)}`, input),
  deleteSecretSyncWorkloadIdentitySource: (id) => mutate<void>("DELETE", `/api/v1/secrets/syncs/workload-identity-sources/${encodeURIComponent(id)}`),
  kubernetesCSRSupport: () => req<KubernetesCSRSupport>("/api/v1/kubernetes/certificate-signing-requests"),
  kubernetesCertManagerRequests: () => req<KubernetesCertManagerRequests>("/api/v1/kubernetes/cert-manager-certificate-requests"),
  kubernetesCertificates: () => req<KubernetesCertManagerRequests>("/api/v1/kubernetes/certificates"),
  kubernetesTrustBundles: () => req<KubernetesTrustBundleDistribution>("/api/v1/kubernetes/trust-bundles"),
  kubernetesTrustRollouts: () => req<KubernetesTrustRolloutList>("/api/v1/kubernetes/trust-rollouts"),
  startKubernetesTrustRollout: (input) => mutate<KubernetesTrustRollout>("POST", "/api/v1/kubernetes/trust-rollouts", input),
  pauseKubernetesTrustRollout: (id) => mutate<KubernetesTrustRollout>("POST", `/api/v1/kubernetes/trust-rollouts/${encodeURIComponent(id)}/pause`),
  resumeKubernetesTrustRollout: (id) => mutate<KubernetesTrustRollout>("POST", `/api/v1/kubernetes/trust-rollouts/${encodeURIComponent(id)}/resume`),
  kubernetesSecretOperator: () => req<KubernetesSecretOperator>("/api/v1/secrets/kubernetes-operator"),
  secretWorkloadInjection: () => req<SecretWorkloadInjection>("/api/v1/secrets/workload-injection"),
  unvaultedSecrets: () => req<UnvaultedSecretPosture>("/api/v1/secrets/unvaulted"),
  dynamicSecretProviders: () => req<DynamicSecretProviderCatalog>("/api/v1/secrets/leases/providers"),
  previewDynamicLease: (input) => postRead<DynamicLeasePreview>("/api/v1/secrets/leases/preview", input),
  issueDynamicLease: (input, idempotencyKey) => mutate<DynamicLease>("POST", "/api/v1/secrets/leases", input, idempotencyKey),
  myDynamicLeases: (cursor, signal) =>
    req<DynamicLeaseHistory>(`/api/v1/secrets/leases?limit=10${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`, { signal }),
  getDynamicLease: (leaseId, signal) => req<DynamicLease>(`/api/v1/secrets/leases/${encodeURIComponent(leaseId)}`, { signal }),
  renewDynamicLease: (leaseId, input) => mutate<DynamicLease>("POST", `/api/v1/secrets/leases/${encodeURIComponent(leaseId)}/renew`, input),
  revokeDynamicLease: (leaseId) => mutate<DynamicLease>("POST", `/api/v1/secrets/leases/${encodeURIComponent(leaseId)}/revoke`),
  createHoneyToken: (input, idempotencyKey) => mutate<HoneyTokenCreateResponse>("POST", "/api/v1/secrets/honeytokens", input, idempotencyKey),
  listHoneyTokens: (cursor) => req<HoneyTokenList>(`/api/v1/secrets/honeytokens${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`),
  getHoneyToken: (id) => req<HoneyToken>(`/api/v1/secrets/honeytokens/${encodeURIComponent(id)}`),
  revokeHoneyToken: (id) => mutate<HoneyToken>("POST", `/api/v1/secrets/honeytokens/${encodeURIComponent(id)}/revoke`),
  registerDecoySecret: decoy.registerDecoySecret,
  getSlackApp: slack.getSlackApp,
  startSlackInstall: slack.startSlackInstall,
  listSlackChannels: slack.listSlackChannels,
  setSlackApprovalChannel: slack.setSlackApprovalChannel,
  createSlackLinkCode: slack.createSlackLinkCode,
  listSlackLinks: slack.listSlackLinks,
  removeSlackLink: slack.removeSlackLink,
  uninstallSlackApp: slack.uninstallSlackApp,
  listSecretProjects: secretProjects.listSecretProjects,
  getSecretProject: secretProjects.getSecretProject,
  createSecretProject: secretProjects.createSecretProject,
  addSecretProjectEnvironment: secretProjects.addSecretProjectEnvironment,
  putSecretProjectMember: secretProjects.putSecretProjectMember,
  deleteSecretProjectMember: secretProjects.deleteSecretProjectMember,
  explainSecretProjectMemberAccess: secretProjects.explainSecretProjectMemberAccess,
  renameSecretProject: secretProjects.renameSecretProject,
  renameSecretProjectEnvironment: secretProjects.renameSecretProjectEnvironment,
  previewSecretPromotion: (project, input) =>
    postRead<SecretPromotionPlan>(`/api/v1/secrets/projects/${encodeURIComponent(project)}/promotions/preview`, input),
  applySecretPromotion: secretProjects.applySecretPromotion,
  previewSecretRestore: (project, input) => postRead<SecretRestorePlan>(`/api/v1/secrets/projects/${encodeURIComponent(project)}/restores/preview`, input),
  applySecretRestore: secretProjects.applySecretRestore,
  listSecretMigrations: secretMigrations.listSecretMigrations,
  getSecretMigration: secretMigrations.getSecretMigration,
  assessSecretMigration: secretMigrations.assessSecretMigration,
  stageSecretMigration: secretMigrations.stageSecretMigration,
  applySecretMigrationPermissions: secretMigrations.applySecretMigrationPermissions,
  cutOverSecretMigration: secretMigrations.cutOverSecretMigration,
  reissueSecretMigrationCredentials: secretMigrations.reissueSecretMigrationCredentials,
  rollBackSecretMigration: secretMigrations.rollBackSecretMigration,
  listSecretScopedSyncs: scopedSyncs.listSecretScopedSyncs,
  getSecretScopedSync: scopedSyncs.getSecretScopedSync,
  defineSecretScopedSync: scopedSyncs.defineSecretScopedSync,
  setSecretScopedSyncMode: scopedSyncs.setSecretScopedSyncMode,
  replaceSecretScopedSync: scopedSyncs.replaceSecretScopedSync,
  previewSecretScopedSync: (id) => postRead<SecretScopedSyncPlan>(`/api/v1/secrets/scoped-syncs/${encodeURIComponent(id)}/preview`),
  applySecretScopedSync: scopedSyncs.applySecretScopedSync,
  listDecoySecrets: decoy.listDecoySecrets,
  deleteDiscoverySource: cloud.deleteDiscoverySource,
  cloudFootprint: cloud.cloudFootprint,
  previewCloudRemoval: cloud.previewCloudRemoval,
  removeCloudCopy: cloud.removeCloudCopy,
  retireDecoySecret: decoy.retireDecoySecret,
  createDatabaseDecoy: decoy.createDatabaseDecoy,
  listDatabaseDecoys: decoy.listDatabaseDecoys,
  retireDatabaseDecoy: decoy.retireDatabaseDecoy,
  listDecoyFiles: decoy.listDecoyFiles,
  retireDecoyFile: decoy.retireDecoyFile,
  registerKubernetesDecoy: decoy.registerKubernetesDecoy,
  listKubernetesDecoys: decoy.listKubernetesDecoys,
  retireKubernetesDecoy: decoy.retireKubernetesDecoy,
  listAWSHoneyAccounts: () => req<AWSHoneyAccountCatalog>("/api/v1/secrets/honeytokens/aws/accounts"),
  previewAWSHoneyToken: (input) => postRead<AWSHoneyTokenPreview>("/api/v1/secrets/honeytokens/aws/preview", input),
  createAWSHoneyToken: (input, idempotencyKey) => mutate<AWSHoneyTokenCreateResponse>("POST", "/api/v1/secrets/honeytokens/aws", input, idempotencyKey),
  listAWSHoneyTokens: (cursor) => req<AWSHoneyTokenList>(`/api/v1/secrets/honeytokens/aws${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`),
  getAWSHoneyToken: (id) => req<AWSHoneyTokenDetail>(`/api/v1/secrets/honeytokens/aws/${encodeURIComponent(id)}`),
  retireAWSHoneyToken: (id) => mutate<AWSHoneyTokenDetail>("POST", `/api/v1/secrets/honeytokens/aws/${encodeURIComponent(id)}/retire`),
  rearmAWSHoneyToken: (id) => mutate<AWSHoneyTokenDetail>("POST", `/api/v1/secrets/honeytokens/aws/${encodeURIComponent(id)}/rearm`),
  previewEphemeralAPIKey: (input) => postRead<EphemeralAPIKeyPreview>("/api/v1/ephemeral/api-keys/preview", input),
  issueEphemeralAPIKey: (input, idempotencyKey) => mutate<EphemeralAPIKey>("POST", "/api/v1/ephemeral/api-keys", input, idempotencyKey),
  verifyEphemeralAPIKey: async (token) => {
    await req<unknown>("/api/v1/access/roles", {
      credentials: "omit",
      headers: { Authorization: `Bearer ${token}` },
    });
    return true;
  },
  previewPKISecret: (input) =>
    req<PKISecretPreview>("/api/v1/secrets/pki/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    }),
  issuePKISecret: (input) => mutate<PKISecret>("POST", "/api/v1/secrets/pki", input),
  previewMachineLogin: (input) => postRead<MachineLoginPreview>("/api/v1/secrets/login/preview", input),
  machineLogin: (input) => mutateForAuthenticatedBrowserTenant<MachineLoginResponse>("/api/v1/secrets/login", input),
  machineAuthMethods: () => req<MachineAuthMethodList>("/api/v1/secrets/auth-methods"),
  machineSessions: (options) => req<MachineSessionList>(`/api/v1/secrets/sessions${options?.limit ? `?limit=${options.limit}` : ""}`),
  revokeMachineSession: (id) => mutate<MachineSession>("POST", `/api/v1/secrets/sessions/${encodeURIComponent(id)}/revoke`),
  replaceTOTPProviderSeed: (provider, input) => mutate<SecretMeta>("POST", `/api/v1/secrets/leases/providers/${encodeURIComponent(provider)}/totp-seed`, input),
  disableMachineAuthMethod: (name) => mutate<MachineAuthMethodOverride>("POST", `/api/v1/secrets/auth-methods/${encodeURIComponent(name)}/disable`),
  enableMachineAuthMethod: (name) => mutate<MachineAuthMethodOverride>("POST", `/api/v1/secrets/auth-methods/${encodeURIComponent(name)}/enable`),
  previewShare: (input) => postRead<SharePreview>("/api/v1/secrets/shares/preview", input),
  createShare: (input, idempotencyKey) => mutate<ShareToken>("POST", "/api/v1/secrets/shares", input, idempotencyKey),
  redeemShare: (input, idempotencyKey) => mutate<ShareValue>("POST", "/api/v1/secrets/shares/redeem", input, idempotencyKey),
  transitKeys: () => req<TransitKeyList>("/api/v1/transit/keys"),
  transitKeyVersions: (name) => req<TransitKeyVersionList>(`/api/v1/transit/keys/${encodeURIComponent(name)}/versions`),
  transitPosture: () => req<TransitPosture>("/api/v1/transit/status"),
  createTransitKey: (input) => mutate<TransitKey>("POST", "/api/v1/transit/keys", input),
  kmipClients: () => req<KMIPClientList>("/api/v1/kmip/clients"),
  registerKMIPClient: (input) => mutate<KMIPClientEnrollment>("POST", "/api/v1/kmip/clients", input),
  issueKMIPClientEnrollment: (id) => mutate<KMIPClientEnrollment>("POST", `/api/v1/kmip/clients/${encodeURIComponent(id)}/enrollment`),
  removeKMIPClient: (id) => mutate<void>("DELETE", `/api/v1/kmip/clients/${encodeURIComponent(id)}`),
  rotateTransitKey: (input) => mutate<TransitKey>("POST", "/api/v1/transit/keys/rotate", input),
  encryptTransit: (input) => mutate<TransitCiphertext>("POST", "/api/v1/transit/encrypt", input),
  decryptTransit: (input) => mutate<TransitPlaintext>("POST", "/api/v1/transit/decrypt", input),
  hmacTransit: (input) => mutate<TransitHMAC>("POST", "/api/v1/transit/hmac", input),
  rewrapTransit: (input) => mutate<TransitCiphertext>("POST", "/api/v1/transit/rewrap", input),
  signTransit: (input) => mutate<TransitSignature>("POST", "/api/v1/transit/sign", input),
  verifyTransit: (input) => mutate<TransitVerify>("POST", "/api/v1/transit/verify", input),
  notificationChannels: () => req<NotificationChannelList>("/api/v1/notification-channels"),
  homeAttention: () => req<HomeAttention>("/api/v1/home/attention"),
  createNotificationChannel: (input) => mutate<NotificationChannel>("POST", "/api/v1/notification-channels", input),
  getNotificationChannel: (id) => req<NotificationChannel>(`/api/v1/notification-channels/${encodeURIComponent(id)}`),
  updateNotificationChannel: (id, input) => mutate<NotificationChannel>("PUT", `/api/v1/notification-channels/${encodeURIComponent(id)}`, input),
  deleteNotificationChannel: (id) => mutate<void>("DELETE", `/api/v1/notification-channels/${encodeURIComponent(id)}`),
  notificationRoutingPolicies: () => req<NotificationRoutingPolicyList>("/api/v1/notification-routing-policies"),
  previewNotificationRoutingPolicy: (input) =>
    req<NotificationRoutingPolicyPreview>("/api/v1/notification-routing-policies/preview", { method: "POST", body: JSON.stringify(input) }),
  notificationRoutingPreview: (options) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(options)) if (value) query.set(key, value);
    return req<NotificationRoutingPreview>(`/api/v1/notification-routing-preview?${query.toString()}`);
  },
  createNotificationRoutingPolicy: (input) => mutate<NotificationRoutingPolicy>("POST", "/api/v1/notification-routing-policies", input),
  updateNotificationRoutingPolicy: (id, input) =>
    mutate<NotificationRoutingPolicy>("PUT", `/api/v1/notification-routing-policies/${encodeURIComponent(id)}`, input),
  deleteNotificationRoutingPolicy: (id) => mutate<void>("DELETE", `/api/v1/notification-routing-policies/${encodeURIComponent(id)}`),
  testNotificationChannel: (id, input) => mutate<NotificationChannelTest>("POST", `/api/v1/notification-channels/${encodeURIComponent(id)}/test`, input),
  resolveExpiryNotice: (id, input) => mutate<Notification>("POST", `/api/v1/notifications/${encodeURIComponent(id)}/resolve`, input),
  acceptExpiryNotice: (id) => mutate<Notification>("POST", `/api/v1/notifications/${encodeURIComponent(id)}/accept`),
  handOffExpiryNotice: (id) => mutate<Notification>("POST", `/api/v1/notifications/${encodeURIComponent(id)}/handoff`),
  markNotificationRead: (id) => mutate<Notification>("POST", `/api/v1/notifications/${encodeURIComponent(id)}/read`),
  requeueNotification: (id) => mutate<Notification>("POST", `/api/v1/notifications/${encodeURIComponent(id)}/requeue`),
};

export const api: Api = { ...createPreviewAwareApi(liveApi), ...bootstrapApi };

function auditQueryString(options?: AuditQuery): string {
  return `?${auditQueryParams(options).toString()}`;
}

function topRowsQueryString(options?: { limit?: number; match?: string[] }): string {
  const qs = new URLSearchParams();
  if (options?.limit != null) qs.set("limit", String(options.limit));
  for (const name of options?.match ?? []) qs.append("match", name);
  const suffix = qs.toString();
  return suffix ? `?${suffix}` : "";
}

function riskQueryString(options?: RiskQuery): string {
  const qs = new URLSearchParams();
  if (options?.sort) qs.set("sort", options.sort);
  if (options?.minScore != null) qs.set("min_score", String(options.minScore));
  if (options?.privilege) qs.set("privilege", options.privilege);
  if (options?.owner) qs.set("owner", options.owner);
  if (options?.limit != null) qs.set("limit", String(options.limit));
  const suffix = qs.toString();
  return suffix ? `?${suffix}` : "";
}

function accessMembersQueryString(options?: { limit?: number; cursor?: string; includeOffboarded?: boolean }): string {
  const qs = new URLSearchParams();
  if (options?.limit != null) qs.set("limit", String(options.limit));
  if (options?.cursor) qs.set("cursor", options.cursor);
  if (options?.includeOffboarded) qs.set("include_offboarded", "true");
  const suffix = qs.toString();
  return suffix ? `?${suffix}` : "";
}

function apiTokensQueryString(options?: { limit?: number; cursor?: string; subject?: string; includeRevoked?: boolean }): string {
  const qs = new URLSearchParams();
  if (options?.limit != null) qs.set("limit", String(options.limit));
  if (options?.cursor) qs.set("cursor", options.cursor);
  if (options?.subject) qs.set("subject", options.subject);
  if (options?.includeRevoked) qs.set("include_revoked", "true");
  const suffix = qs.toString();
  return suffix ? `?${suffix}` : "";
}

function brokerHistoryQueryString(options?: BrokerHistoryQuery): string {
  const query = new URLSearchParams();
  if (options?.limit !== undefined) query.set("limit", String(options.limit));
  for (const key of ["cursor", "q", "method", "state"] as const) {
    if (options?.[key]) query.set(key, options[key]);
  }
  return query.size ? `?${query}` : "";
}

function discoveryDashboardQuery(options?: DiscoveryDashboardPageOptions): string {
  const qs = new URLSearchParams();
  if (options?.limit != null) qs.set("limit", String(options.limit));
  if (options?.cursor) qs.set("cursor", options.cursor);
  if (options?.triageStatus) qs.set("triage_status", options.triageStatus);
  const suffix = qs.toString();
  return suffix ? `?${suffix}` : "";
}

function pageQueryString(
  options?: { limit?: number; cursor?: string; order?: "id" | "recent"; query?: string; kind?: string },
  scopedId?: string,
  scopedKey = "identity_id",
): string {
  const qs = new URLSearchParams();
  if (options?.limit != null) qs.set("limit", String(options.limit));
  if (options?.cursor) qs.set("cursor", options.cursor);
  if (options?.order) qs.set("order", options.order);
  if (options?.query) qs.set("q", options.query);
  if (options?.kind) qs.set("kind", options.kind);
  if (scopedId) qs.set(scopedKey, scopedId);
  const suffix = qs.toString();
  return suffix ? `?${suffix}` : "";
}

/** identityState returns the credential's lifecycle state. The served contract
 * (OpenAPI Identity) names this field `status`; this helper keeps the call sites
 * decoupled from the field name so a future contract change is a one-line edit here. */
export function identityState(i: Identity): string {
  if (i.terminal_pending) return i.terminal_target_state === "retired" ? "retirement_pending" : "revocation_pending";
  return i.status ?? "";
}

export type { PAMFolder, PAMFolderList, PAMFolderRequest, PAMAccessTemplate, PAMAccessTemplateList, PAMAccessTemplateRequest } from "./api-types.gen";
export type { PAMGatewayMember, PAMGatewayPool, PAMGatewayPoolList, PAMGatewayPoolRequest } from "./api-types.gen";

export type { PAMAutoApprovalRule, PAMAutoApprovalRuleRequest, PAMAutoApprovalRuleList } from "./api-types.gen";
