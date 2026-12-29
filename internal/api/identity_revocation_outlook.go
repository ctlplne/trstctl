// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"strings"
)

// maxOutlookTargets bounds how many sites a revocation review names.
const maxOutlookTargets = 10

// revocationOutlook says before a revocation what it leaves behind: the sites
// that keep serving the certificate, whether a new one follows, and who is
// told. It reads only and returns sentences for the review.
func (a *API) revocationOutlook(ctx context.Context, tenantID, identityID string) (sentences []string, noChannel bool, err error) {
	targets, err := a.store.IdentityServingTargets(ctx, tenantID, identityID, maxOutlookTargets+1)
	if err != nil {
		return nil, false, err
	}
	var out []string
	switch {
	case len(targets) == 0:
		out = append(out, "No site that trstctl deploys to serves this certificate. Copies placed by other means keep working until you remove them.")
	default:
		more := ""
		if len(targets) > maxOutlookTargets {
			targets, more = targets[:maxOutlookTargets], " and more"
		}
		out = append(out, "These sites keep serving the revoked certificate until a new one is installed: "+strings.Join(targets, ", ")+more+
			". Revoking an identity starts no replacement. Authorize a new certificate for the identity afterwards.")
	}
	told, noChannel, err := a.revocationNotice(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	return append(out, told), noChannel, nil
}

// revocationNotice says who hears of a revocation and how.
func (a *API) revocationNotice(ctx context.Context, tenantID string) (string, bool, error) {
	channels, err := a.notificationChannelsForTenant(ctx, tenantID)
	if err != nil {
		return "", false, err
	}
	var names []string
	for _, channel := range channels {
		if channel.Configured && channel.Enabled {
			names = append(names, channel.Label)
		}
	}
	if len(names) == 0 {
		return "No one is told outside the console: this installation has no notification channel. Set one up under Notifications.", true, nil
	}
	return "The owner and the people on the notification route are told through " + strings.Join(names, ", ") + " when a site still serves the revoked certificate.", false, nil
}
