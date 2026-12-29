// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
)

// hostTokenRouteRefusals names, by operation, what a token of the deployment
// host cannot do in a provider's customer that its own people hold, besides the
// settings that hostTokenGuarded already lists: give a decision on a request,
// change who gets in, or make another credential. Every operation that records
// an approval is refused too.
var hostTokenRouteRefusals = map[string]string{ // #nosec G101 -- names of operations and plain words, no credential (CWE-798)
	"upsertMember":                      "who is a member",
	"offboardMember":                    "who is a member",
	"erasePrivacySubject":               "who is a member and what the history says of them",
	"defineTenantCustomRole":            "what a role allows",
	"deleteTenantCustomRole":            "what a role allows",
	"createAccessBundle":                "what an access bundle grants",
	"updateAccessBundle":                "what an access bundle grants",
	"grantAccessBundle":                 "who holds an access bundle",
	"grantAccessBundleStandingApproval": "a standing approval",
	"grantCAUpstreamStandingApproval":   "a standing approval",
	"savePAMAutoApprovalRule":           "what is approved automatically",
	"setPAMEmergencyResponders":         "who answers emergency access",
	"reviewPAMEmergencyGrant":           "the review of an emergency session",
	"createSlackLinkCode":               "who can approve from chat",
	"setSlackApprovalChannel":           "where approvals are asked for",
	"executeADCSDecision":               "a decision on a certificate request",
	"decideDriftRemediation":            "a decision on a drift repair",
	"setTenantLocalSignin":              "how people sign in",
	"setSignInChecks":                   "how people sign in",
	"testSignInCheck":                   "how people sign in",
	"createAPIToken":                    "another access key",
	"issueEphemeralAPIKey":              "another access key",
	"createOwnAPIKey":                   "another access key",
	"setPersonalAccessKeys":             "who may make an access key",
	"issueAccessRun":                    "another access key",

	"putSecretProjectMember":    "who reads a secret project",
	"deleteSecretProjectMember": "who reads a secret project",
	"deleteAccessBundle":        "what an access bundle grants",
	"ungrantAccessBundle":       "who holds an access bundle",
	"deletePAMAutoApprovalRule": "what is approved automatically",
	"createEnrollmentToken":     "which agents may enroll",
	"registerBrokerAgent":       "which workload an agent ID belongs to",
	"releaseBrokerAgent":        "which workload an agent ID belongs to",

	"createSecretProject":             "a secret project and who reads it",
	"renameSecretProject":             "a secret project and who reads it",
	"addSecretProjectEnvironment":     "a secret project and who reads it",
	"renameSecretProjectEnvironment":  "a secret project and who reads it",
	"createPolicyVersion":             "the policy",
	"activatePolicyVersion":           "the policy",
	"rollbackPolicyVersion":           "the policy",
	"grantAgentRoles":                 "what an agent may do",
	"executeCloudMachineChange":       "what a cloud machine may do",
	"putControlPlaneKeygen":           "where keys are generated",
	"applySecretMigrationPermissions": "who reads a secret project",
	"startSSHTrustFleet":              "which authorities your hosts trust",
	"recordSSHTrustRollout":           "which authorities your hosts trust",

	// What lets somebody sign in, or obtain certificates, after the one who set it up has left.
	"createWorkloadAttesterTrustSource": "who may sign in as a workload",
	"updateWorkloadAttesterTrustSource": "who may sign in as a workload",
	"rotateWorkloadAttesterTrustSource": "who may sign in as a workload",
	"releaseWorkloadIdentity":           "which workload an identity belongs to",
	"enableMachineAuthMethod":           "how machines sign in",
	"registerKMIPClient":                "which KMIP clients get in",
	"issueKMIPClientEnrollment":         "which KMIP clients get in",
	"rotateACMEEABCredential":           "who may order certificates",
	"enableACMEEABCredential":           "who may order certificates",
	"updateACMEEABPolicy":               "who may order certificates",
	"createMDMSCEPPolicy":               "which devices may enroll",
	"updateMDMSCEPPolicy":               "which devices may enroll",
	"rotateMDMSCEPChallenge":            "which devices may enroll",
	"mintEdgeDelegation":                "which edge issuers can sign",
	"startSlackInstall":                 "who can approve from chat",

	// What a privileged access asks before it opens, and whether it is recorded.
	"createPAMTemplate":  "how privileged access is approved and recorded",
	"updatePAMTemplate":  "how privileged access is approved and recorded",
	"deletePAMTemplate":  "how privileged access is approved and recorded",
	"savePAMFolder":      "how privileged access is approved and recorded",
	"deletePAMFolder":    "how privileged access is approved and recorded",
	"setPAMTargetFolder": "how privileged access is approved and recorded",
}

// refuseHostTokenRoute applies hostTokenRouteRefusals to one route. approval
// marks a route that records a decision.
func (a *API) refuseHostTokenRoute(opID string, approval bool, next http.HandlerFunc) http.HandlerFunc {
	what, listed := hostTokenRouteRefusals[opID]
	if !listed {
		if _, guarded := hostTokenGuarded[opID]; !approval || guarded {
			return next
		}
		what = "a decision on a request"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		principal, err := requestAuthzPrincipal(r.Context())
		if err == nil && principal.HostOrigin {
			customer, err := a.store.ProviderCustomer(r.Context(), principal.TenantID)
			if err == nil && customer {
				err = a.refuseHostTokenOnClaimedTenant(r.Context(), principal.TenantID, what)
			}
			if err != nil {
				a.writeError(w, err)
				return
			}
		}
		next(w, r)
	}
}

// refuseHostTokenOnClaimedTenant stops a token minted on the deployment host
// (`trstctl token create`, or a token minted by one) from changing a setting
// that belongs to the tenant's own people. Until the tenant has a member the
// provider is still setting it up and the host token is the only credential
// there is, so nothing is refused. From the tenant's first active member on,
// these settings (what the provider may do, whether one operator approves
// their own requests, and the customer's consent to provider emergency access)
// answer only to a credential the tenant minted. what names the setting in the
// refusal.
func (a *API) refuseHostTokenOnClaimedTenant(ctx context.Context, tenantID, what string) error {
	principal, err := requestAuthzPrincipal(ctx)
	if err != nil || !principal.HostOrigin {
		return nil
	}
	claimed, err := a.store.TenantClaimed(ctx, tenantID)
	if err != nil {
		return err
	}
	if !claimed {
		return nil
	}
	return errStatus(http.StatusForbidden, "this token was minted on the deployment host (origin host_cli), and this tenant's own people now hold it: "+
		what+" can be changed only with a credential this tenant minted: an access key that a tenant administrator makes in the console (Operations, People and roles, Sessions and access keys), "+
		"or a token from trstctl-cli access tokens create, run with that administrator's credential. "+
		"A provider that needs to act asks the tenant for consent or for emergency access")
}

// barProviderWrites makes the writes of a provider's work session and of a token of the
// deployment host answer to the same rule as the guarded routes, whichever route reaches
// them: a change set, a baseline or an assistant's call writes members and policy as the
// direct routes do.
func (a *API) barProviderWrites(ctx context.Context, principal authz.Principal) context.Context {
	// Who may change and who may decide are asked at the same places.
	ctx = a.barDecisions(ctx, principal)
	if principal.ProviderWork {
		return authz.WithWriteBar(ctx, func(_ context.Context, _, what string) error {
			return errStatus(http.StatusForbidden, "a provider's work session cannot change "+what+"; ask one of the customer's administrators")
		})
	}
	if !principal.HostOrigin {
		return ctx
	}
	return authz.WithWriteBar(ctx, func(ctx context.Context, tenantID, what string) error {
		customer, err := a.store.ProviderCustomer(ctx, tenantID)
		if err != nil || !customer {
			return err
		}
		return a.refuseHostTokenOnClaimedTenant(ctx, tenantID, what)
	})
}

// hostTokenGuarded names, by operation, what each operation that
// refuseHostTokenOnClaimedTenant guards changes. The check before an
// assistant's proposal reads it, so nobody approves a call that a token of the
// deployment host cannot finish.
var hostTokenGuarded = map[string]string{
	"selectSetupIssuer":        "the setup certificate authority",
	"renameTenant":             "the organization name",
	"setSetupGuideCompletion":  "setup guide completion",
	"confirmSetupKeyBackup":    "key backup confirmation",
	"putSingleOperator":        "whether the only operator may approve their own requests",
	"releaseUncertainDelivery": "the release of an uncertain delivery",
	"putProviderAccessPolicy":  "the rule for provider emergency access",
	"consentProviderAccess":    "this tenant's consent to provider emergency access",
	"putProviderPermissions":   "what a provider may do to this tenant",
}
