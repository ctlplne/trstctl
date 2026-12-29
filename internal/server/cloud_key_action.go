// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/discovery/cloudkeys"
	"trstctl.com/trstctl/internal/discovery/cloudkeys/awsiamkeys"
	"trstctl.com/trstctl/internal/orchestrator"
)

// The control-plane executor of a cloud key replacement (M3-L4): it reopens
// the finding's source connection for the key's provider, sets the key
// Inactive at IAM, and records what IAM confirmed; a confirmed or already-gone
// key marks the finding remediated with its replacement. IAM out of reach,
// throttling or failing on its side leaves the row to retry; any other
// refusal is recorded as failed with IAM's status, because it would fail the
// same way every time.
func (d *issuanceDispatcher) handleCloudKeyAction(ctx context.Context, m orchestrator.Message) error {
	if d.store == nil || d.orch == nil {
		return errors.New("server: cloud key actions are not configured")
	}
	var in orchestrator.CloudKeyActionIntent
	if err := json.Unmarshal(m.Payload, &in); err != nil || strings.TrimSpace(in.RequestID) == "" || strings.TrimSpace(in.SourceID) == "" {
		return orchestrator.DefiniteNoEffect(errors.New("server: cloud key action row is malformed"))
	}
	now := time.Now().UTC()
	fail := func(detail string) error {
		if err := d.orch.RecordCloudKeyAction(ctx, m.TenantID, in, orchestrator.OAuthActionFailed, detail, now); err != nil {
			return err
		}
		return orchestrator.DefiniteNoEffect(errors.New("server: cloud key action failed: " + detail))
	}
	if in.Provider != cloudkeys.ProviderAWSIAM || in.Action != orchestrator.CloudKeyActionDeactivate {
		return fail("only an aws-iam key can be deactivated")
	}
	source, err := d.store.GetDiscoverySource(ctx, m.TenantID, in.SourceID)
	if err != nil {
		return fail("the discovery source that found the key is gone")
	}
	var cfg cloudCertificateDiscoveryConfig
	if err := json.Unmarshal(source.Config, &cfg); err != nil {
		return fail("the discovery source's configuration cannot be read")
	}
	// A source may read more than one AWS account at the same IAM host; a key
	// ID belongs to one account, and the others answer NoSuchEntity (404).
	matched := 0
	for _, provider := range cfg.Providers {
		if strings.TrimSpace(provider.Provider) != cloudkeys.ProviderAWSIAM {
			continue
		}
		if _, host, err := awsIAMEndpoint(provider); err != nil || host != in.Host {
			continue
		}
		matched++
		// CR-008: the source's credentials resolve only for this tenant's
		// cloud_access_key source, toward the origins the operator bound them to.
		// The source was admitted under the operator's private-egress ceiling;
		// the connection is held to the same ceiling here as in the run.
		scope := context.WithValue(d.outboundCredentialScope(ctx, m.TenantID, source.Kind),
			discoveryTenantPrivateEgressCeilingKey{}, d.tenantPrivateEgressCeiling)
		reader, _, err := awsIAMReader(scope, provider, d.egress)
		if err != nil {
			return fail("open the IAM connection: " + err.Error())
		}
		err = reader.DeactivateKey(ctx, in.User, in.AccessKeyID)
		var status *awsiamkeys.StatusError
		switch {
		case err == nil:
			return d.orch.RecordCloudKeyAction(ctx, m.TenantID, in, orchestrator.OAuthActionConfirmed,
				"IAM set the key Inactive; replaced by short-lived credentials from "+in.Replacement(), now)
		case errors.As(err, &status) && status.Status == http.StatusNotFound:
			continue // not this account's key
		case errors.As(err, &status) && status.Status == http.StatusForbidden:
			// A right can be granted, so the key stays queued for retirement.
			return d.waitForKeyRight(ctx, m, in, status, now)
		case errors.As(err, &status) && status.Status != http.StatusTooManyRequests && status.Status < 500:
			return fail("IAM refused UpdateAccessKey: " + status.ProviderReason())
		default:
			return err // IAM out of reach, throttling or failing: retry
		}
	}
	if matched == 0 {
		return fail("the discovery source no longer has an aws-iam connection at " + in.Host)
	}
	return d.orch.RecordCloudKeyAction(ctx, m.TenantID, in, orchestrator.OAuthActionAlreadyAbsent,
		"IAM no longer has the key or its user", now)
}

// waitForKeyRight keeps a refused retirement queued, records what IAM said and when the
// next try is on the finding, and tells the people who watch at the third refusal.
func (d *issuanceDispatcher) waitForKeyRight(ctx context.Context, m orchestrator.Message, in orchestrator.CloudKeyActionIntent, cause *awsiamkeys.StatusError, now time.Time) error {
	next := now.Add(deliveryPause(m.Attempts, time.Time{}, now))
	detail := "IAM refused UpdateAccessKey: " + cause.ProviderReason() + ". trstctl tries again at " + next.Format(time.RFC3339) + "."
	if err := d.orch.RecordCloudKeyWait(ctx, m.TenantID, in, m.Attempts, detail); err != nil {
		return err
	}
	return refusedByTarget(ctx, d.store, m, "deactivating the access key "+in.AccessKeyID+" of "+in.User,
		orchestrator.WaitForTarget(cause, next))
}
