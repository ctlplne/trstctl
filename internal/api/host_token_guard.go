// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
)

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
	return errStatus(http.StatusForbidden, "this token was minted on the deployment host (origin host_cli), and this tenant now has members: "+
		what+" can be changed only with a credential this tenant minted: an access key that a tenant administrator makes in the console (Operations, People and roles, Sessions and access keys), "+
		"or a token from trstctl-cli access tokens create, run with that administrator's credential")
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
