// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"log/slog"
	"time"

	"trstctl.com/trstctl/internal/notify"
)

// awsSecretEventSources are the targets whose writes an account's CloudTrail records.
var awsSecretEventSources = map[string]string{
	"aws-secrets-manager": "secretsmanager.amazonaws.com",
	"aws-parameter-store": "ssm.amazonaws.com",
}

// whoChangedSecret reads the trail of the AWS accounts that the tenant configured for it,
// and says who last wrote the key, or "" when no trail says.
func whoChangedSecret(targets SecretSyncTargetRegistry, accounts AWSHoneyAccountRegistry) func(context.Context, string, string, string, time.Time) string {
	return func(ctx context.Context, tenantID, targetID, remoteKey string, since time.Time) string {
		if targets == nil || accounts == nil {
			return ""
		}
		target := targets.ForTenant(tenantID)[targetID]
		if target == nil || awsSecretEventSources[target.ProviderID()] == "" {
			return ""
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		for _, public := range accounts.PublicForTenant(tenantID) {
			account := accounts.Account(tenantID, public.ID)
			if account == nil {
				continue
			}
			for _, region := range account.cfg.Regions {
				client, err := account.openCloudTrail(ctx, region)
				if err != nil {
					slog.Debug("who changed a secret: the trail could not be opened", "account", public.ID, "error", err)
					continue
				}
				change, found, err := client.LastSecretChange(ctx, awsSecretEventSources[target.ProviderID()], remoteKey,
					since.Add(-time.Minute), time.Now().UTC())
				client.Close()
				if err != nil {
					slog.Debug("who changed a secret: the trail could not be read", "account", public.ID, "error", err)
					continue
				}
				if found {
					return "Changed by " + change.Actor + " with " + change.EventName + " from " + change.SourceIPAddress +
						" at " + notify.TimeText(change.At) + "."
				}
			}
		}
		return ""
	}
}
