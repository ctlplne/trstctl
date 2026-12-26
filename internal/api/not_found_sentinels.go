// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"strings"

	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// notFoundSentinels is every "no such record" sentinel a store, orchestrator or
// api seam returns for a record the caller named. writeError answers each as a
// 404 that names the missing record, so a handler that returns the error
// unmapped gets the same answer as one that maps it. A sentinel missing here
// answers 500; TestNotFoundSentinelsAreRegistered fails when a new one is
// declared without an entry (or a reason in notFoundSentinelExempt).
var notFoundSentinels = []struct {
	name string
	err  error
}{
	{"store.ErrADCSDecisionNotFound", store.ErrADCSDecisionNotFound},
	{"store.ErrServiceDependentRotationNotFound", store.ErrServiceDependentRotationNotFound},
	{"store.ErrServiceDependentStepNotFound", store.ErrServiceDependentStepNotFound},
	{"store.ErrPAMGatewayPoolNotFound", store.ErrPAMGatewayPoolNotFound},
	{"store.ErrCAUpstreamStandingApprovalNotFound", store.ErrCAUpstreamStandingApprovalNotFound},
	{"store.ErrSecretNotFound", store.ErrSecretNotFound},
	{"store.ErrSecretShareNotFound", store.ErrSecretShareNotFound},
	{"store.ErrPAMCommandActionNotFound", store.ErrPAMCommandActionNotFound},
	{"store.ErrPAMFolderNotFound", store.ErrPAMFolderNotFound},
	{"store.ErrCertificateKeyAttestationNotFound", store.ErrCertificateKeyAttestationNotFound},
	{"store.ErrPAMRecordingUploadNotFound", store.ErrPAMRecordingUploadNotFound},
	{"store.ErrExternalCAHeldIssueNotFound", store.ErrExternalCAHeldIssueNotFound},
	{"store.ErrWorkloadAttesterTrustSourceNotFound", store.ErrWorkloadAttesterTrustSourceNotFound},
	{"store.ErrFactoryBatchNotFound", store.ErrFactoryBatchNotFound},
	{"store.ErrPAMAutoApprovalRuleNotFound", store.ErrPAMAutoApprovalRuleNotFound},
	{"store.ErrServiceDependentManifestNotFound", store.ErrServiceDependentManifestNotFound},
	{"store.ErrPAMDiscoverySourceNotFound", store.ErrPAMDiscoverySourceNotFound},
	{"store.ErrPAMDiscoveryRunNotFound", store.ErrPAMDiscoveryRunNotFound},
	{"store.ErrPAMDiscoveredAccountNotFound", store.ErrPAMDiscoveredAccountNotFound},
	{"store.ErrMDMSCEPPolicyNotFound", store.ErrMDMSCEPPolicyNotFound},
	{"store.ErrPAMCheckoutNotFound", store.ErrPAMCheckoutNotFound},
	{"store.ErrWindowsLocalRotationNotFound", store.ErrWindowsLocalRotationNotFound},
	{"store.ErrPAMRecordingNotFound", store.ErrPAMRecordingNotFound},
	{"store.ErrACMEDNS01ProviderConfigNotFound", store.ErrACMEDNS01ProviderConfigNotFound},
	{"store.ErrSecretSyncWorkloadIdentitySourceNotFound", store.ErrSecretSyncWorkloadIdentitySourceNotFound},
	{"store.ErrMDMCheckInNotFound", store.ErrMDMCheckInNotFound},
	{"store.ErrApprovalRequestNotFound", store.ErrApprovalRequestNotFound},
	{"store.ErrAccessBundleStandingApprovalNotFound", store.ErrAccessBundleStandingApprovalNotFound},
	{"store.ErrAccessBundleNotFound", store.ErrAccessBundleNotFound},
	{"store.ErrWindowsLocalAccountScanNotFound", store.ErrWindowsLocalAccountScanNotFound},
	{"store.ErrSwitchingWaveNotFound", store.ErrSwitchingWaveNotFound},
	{"store.ErrIssuerMoveNotFound", store.ErrIssuerMoveNotFound},
	{"store.ErrSecretScopedSyncNotFound", store.ErrSecretScopedSyncNotFound},
	{"store.ErrProfileEditApprovalNotFound", store.ErrProfileEditApprovalNotFound},
	{"store.ErrIssuanceRequestNotFound", store.ErrIssuanceRequestNotFound},
	{"store.ErrMDMCheckInWaveNotFound", store.ErrMDMCheckInWaveNotFound},
	{"store.ErrPAMTargetNotFound", store.ErrPAMTargetNotFound},
	{"store.ErrVaultCubbyholeNotFound", store.ErrVaultCubbyholeNotFound},
	{"store.ErrServiceDependentHostNotFound", store.ErrServiceDependentHostNotFound},
	{"store.ErrServiceDependentScanNotFound", store.ErrServiceDependentScanNotFound},
	{"store.ErrSSHTrustFleetNotFound", store.ErrSSHTrustFleetNotFound},
	{"store.ErrSwitchingImportNotFound", store.ErrSwitchingImportNotFound},
	{"store.ErrPAMAccountFlagNotFound", store.ErrPAMAccountFlagNotFound},
	{"store.ErrPAMTemplateNotFound", store.ErrPAMTemplateNotFound},
	{"store.ErrPAMEmergencyGrantNotFound", store.ErrPAMEmergencyGrantNotFound},
	{"store.ErrSecretStaticRotationCommandNotFound", store.ErrSecretStaticRotationCommandNotFound},
	{"store.ErrCredentialNotFound", store.ErrCredentialNotFound},
	{"store.ErrKubernetesTrustRolloutNotFound", store.ErrKubernetesTrustRolloutNotFound},
	{"store.ErrSecretProjectNotFound", store.ErrSecretProjectNotFound},
	{"store.ErrRehearsalNotFound", store.ErrRehearsalNotFound},
	{"orchestrator.ErrAgentUpgradeRingUnknownAgent", orchestrator.ErrAgentUpgradeRingUnknownAgent},
	{"orchestrator.ErrSPIFFEUpstreamJWTKeyNotFound", orchestrator.ErrSPIFFEUpstreamJWTKeyNotFound},
	{"orchestrator.ErrProfileEditApprovalUnknown", orchestrator.ErrProfileEditApprovalUnknown},
	{"orchestrator.ErrKMIPClientNotFound", orchestrator.ErrKMIPClientNotFound},
	{"api.ErrExternalCANotFound", ErrExternalCANotFound},
	{"api.ErrCAUpstreamStandingApprovalNotFound", ErrCAUpstreamStandingApprovalNotFound},
	{"api.ErrCodeSigningKeyNotFound", ErrCodeSigningKeyNotFound},
	{"api.ErrExternalCAHeldIssueNotFound", ErrExternalCAHeldIssueNotFound},
	{"api.ErrFactoryBatchNotFound", ErrFactoryBatchNotFound},
	{"api.ErrACMEDNS01QualificationRunNotFound", ErrACMEDNS01QualificationRunNotFound},
	{"api.ErrManagedKeyUnknown", ErrManagedKeyUnknown},
	{"api.ErrEdgeDelegationNotFound", ErrEdgeDelegationNotFound},
	{"api.ErrUnknownSecretScanHook", ErrUnknownSecretScanHook},
	{"api.ErrAuditArchiveNotFound", ErrAuditArchiveNotFound},
	{"api.ErrSlackLinkNotFound", ErrSlackLinkNotFound},
	{"api.ErrSSHWorkflowNotFound", ErrSSHWorkflowNotFound},
	{"api.ErrACMEAccountNotFound", ErrACMEAccountNotFound},
	{"dynsecret.ErrLeaseNotFound", dynsecret.ErrLeaseNotFound},
}

// notFoundSentinelExempt lists the not-found-shaped sentinels that are
// deliberately not a 404 here, each with the reason.
var notFoundSentinelExempt = map[string]string{
	"orchestrator.ErrIdempotencyNotFound":   "an internal replay-bookkeeping condition, never a client's missing record",
	"orchestrator.ErrRMMDeviceUnknown":      "names a device in the customer's RMM inventory; the RMM action handlers classify it",
	"orchestrator.ErrADCSDatabaseCAUnknown": "names a CA the directory read does not know; the AD CS handlers classify it",
	"api.ErrKeyVaultDisableNotKeyVault":     "a refusal (wrong certificate kind), not a missing record",
	"store.ErrOIDCPreLoginNotFound":         "a sign-in that this browser did not start or already finished; the sign-in callback refuses it and starts again",
	"store.ErrTenantKeyDomainNotFound":      "mapTenantKeyDomainError answers it as a 409 precondition: migrate the tenant first",
}

// notFoundSentinel reports the registered sentinel err wraps, if any.
func notFoundSentinel(err error) (error, bool) {
	for _, s := range notFoundSentinels {
		if errors.Is(err, s.err) {
			return s.err, true
		}
	}
	return nil, false
}

// notFoundDetail is the sentinel's own text without its package prefix, which
// is the record that is missing, plus any context its wrapper added after it.
func notFoundDetail(sentinel, err error) string {
	msg := sentinel.Error()
	full := err.Error()
	if strings.HasPrefix(full, msg+": ") {
		msg = full
	}
	for _, prefix := range []string{"store: ", "orchestrator: ", "api: ", "dynsecret: ", "codesign: ", "managedkeys: ", "pcas api: "} {
		if strings.HasPrefix(msg, prefix) {
			msg = strings.TrimPrefix(msg, prefix)
			break
		}
	}
	return msg
}

func notFoundSentinelMatches(err error) bool {
	_, ok := notFoundSentinel(err)
	return ok
}
