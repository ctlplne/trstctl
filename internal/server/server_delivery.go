// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A delivery that the control plane makes itself stays owed for as long as its certificate is
// wanted at its target. A site on a host is tried again by its agent; a cloud certificate store
// or an appliance has only this.

const (
	firstDeliveryPause = 10 * time.Second
	maxDeliveryPause   = 5 * time.Minute
	endedDeliveryPause = 30 * time.Second
)

// deliveryPause grows with the attempts and shrinks as the certificate in service runs out: a
// tenth of the time left, and half a minute once it has ended.
func deliveryPause(attempts int, end, now time.Time) time.Duration {
	pause := firstDeliveryPause << min(max(attempts-1, 0), 5)
	limit := maxDeliveryPause
	if !end.IsZero() {
		limit = endedDeliveryPause
		if left := end.Sub(now); left > 0 {
			limit = min(max(left/10, firstDeliveryPause), maxDeliveryPause)
		}
	}
	return min(pause, limit)
}

// trackedDelivery reports a delivery of an identity's certificate to a saved target, which is
// kept until it succeeds or is no longer wanted. A migration member keeps its own gate.
func trackedDelivery(p connector.DeployPayload, identityID *string) bool {
	return identityID != nil && p.TargetID != "" && p.MigrationRunID == ""
}

// redeliveryStep looks at a delivery before it is tried again. handled ends the attempt with
// err; a nil err then retires the command.
func (d *issuanceDispatcher) redeliveryStep(ctx context.Context, m orchestrator.Message, p *connector.DeployPayload, receipt connectorDeliveryEvidence, safety connector.ReplaySafety) (handled bool, err error) {
	ident, err := d.store.GetIdentity(ctx, m.TenantID, *receipt.IdentityID)
	if err != nil {
		return true, err
	}
	if deploymentTargetID(ident.Attributes) != p.TargetID {
		return true, nil
	}
	cert, err := d.store.GetCertificateByFingerprint(ctx, m.TenantID, p.Fingerprint)
	if err != nil && !store.IsNotFound(err) {
		return true, err
	}
	// A successor has its own delivery, and an ended certificate is renewed instead: no target
	// should be given either.
	if err == nil && (cert.Status != "active" || cert.NotAfter != nil && !cert.NotAfter.After(time.Now())) {
		return true, nil
	}
	target, err := d.store.GetDeploymentTarget(ctx, m.TenantID, p.TargetID)
	if err != nil {
		return true, err
	}
	if !target.Enabled {
		return true, orchestrator.WaitForTarget(orchestrator.NoRequestSent(errors.New("server: the deployment target is turned off")),
			time.Now().Add(maxDeliveryPause))
	}
	if target.RevisionID != p.TargetRevision {
		return true, d.redeliverWithSavedTarget(ctx, m.TenantID, ident.ID, target, *p)
	}
	return d.settleFromTarget(ctx, m, p, receipt, safety)
}

// redeliverWithSavedTarget replaces a waiting command by one with the target's saved settings,
// so that a corrected setting takes effect on the certificate that is waiting.
func (d *issuanceDispatcher) redeliverWithSavedTarget(ctx context.Context, tenantID, identityID string, target store.DeploymentTarget, p connector.DeployPayload) error {
	if err := enforceExecutorParity(target.Type, target.Config, p.KeyPEM); err != nil {
		return err
	}
	payload, err := connector.EncodeTargetIdentityDeploy(target.Type, identityID, target.ID, target.RevisionID, target.Config,
		connector.Deployment{Target: p.Target, CertPEM: p.CertPEM, KeyPEM: p.KeyPEM, Fingerprint: p.Fingerprint})
	if err != nil {
		return err
	}
	defer secret.Wipe(payload)
	return d.enqueueCredentialDeployKeyed(ctx, tenantID, identityID,
		"credential-deploy:"+identityID+":"+p.Fingerprint+":"+target.RevisionID, payload)
}

// settleFromTarget reads the target before a repeated attempt. An earlier attempt whose outcome
// is unknown may have arrived: then nothing is written again. A connector that must not repeat
// a write blindly writes again only after the target showed that it lacks the certificate.
func (d *issuanceDispatcher) settleFromTarget(ctx context.Context, m orchestrator.Message, p *connector.DeployPayload, receipt connectorDeliveryEvidence, safety connector.ReplaySafety) (bool, error) {
	installed, err := d.connectorRegistry.Readback(ctx, connector.DeployPayload{
		TenantID: m.TenantID, TargetID: p.TargetID, TargetRevision: p.TargetRevision,
		Connector: p.Connector, Target: p.Target, TargetConfig: p.TargetConfig,
	})
	if err != nil {
		// Not readable now, or not at all: the attempt itself says what the target answers.
		return false, nil
	}
	if installed.Bound && strings.EqualFold(installed.Fingerprint, p.Fingerprint) {
		receipt.Detail = "the target already has this certificate, read back from it"
		receipt.RollbackRef = "restore previous certificate for " + p.Target
		if err := d.recordConnectorDelivery(ctx, m.TenantID, receipt, "delivered", "native_delivered"); err != nil {
			return true, err
		}
		return true, followDelivery(ctx, d.orch, d.store, d.outbox, m.TenantID,
			deliveryOutcome{identityID: *receipt.IdentityID, fingerprint: receipt.Fingerprint, delivered: true})
	}
	if safety == connector.ReplaySafetyAtMostOnce {
		if err := d.idem.ReleaseSettledEffect(ctx, m.TenantID, "deploy:"+m.IdempotencyKey); err != nil {
			return true, err
		}
	}
	return false, nil
}

// holdDelivery keeps a failed delivery queued and tells the responsible people once.
func (d *issuanceDispatcher) holdDelivery(ctx context.Context, m orchestrator.Message, p connector.DeployPayload, receipt connectorDeliveryEvidence, why string, cause error) error {
	now := time.Now().UTC()
	served, err := d.certificateInService(ctx, m.TenantID, *receipt.IdentityID, p.Fingerprint)
	if err != nil {
		return errors.Join(cause, err)
	}
	var end time.Time
	if served.NotAfter != nil {
		end = *served.NotAfter
	}
	if err := d.noticeWaitingDelivery(ctx, m.TenantID, *receipt.IdentityID, p, served, why); err != nil {
		return errors.Join(cause, err)
	}
	return orchestrator.WaitForTarget(cause, now.Add(deliveryPause(m.Attempts, end, now)))
}

// certificateInService is what the target served last, or the waiting certificate itself for a
// target that has not served any.
func (d *issuanceDispatcher) certificateInService(ctx context.Context, tenantID, identityID, waiting string) (store.Certificate, error) {
	receipt, found, err := d.store.LatestServedCertificateReceipt(ctx, tenantID, identityID)
	if err != nil {
		return store.Certificate{}, err
	}
	fingerprint := waiting
	if found {
		fingerprint = receipt.Fingerprint
	}
	cert, err := d.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
	if store.IsNotFound(err) {
		return store.Certificate{}, nil
	}
	return cert, err
}

func (d *issuanceDispatcher) noticeWaitingDelivery(ctx context.Context, tenantID, identityID string, p connector.DeployPayload, served store.Certificate, why string) error {
	if d.outbox == nil {
		return nil
	}
	ident, err := d.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	if orchestrator.State(ident.Status) == orchestrator.StateRenewalFailed {
		return nil // the notice of the failed renewal says it
	}
	target, err := d.store.GetDeploymentTarget(ctx, tenantID, p.TargetID)
	if err != nil {
		return err
	}
	key := "delivery-waiting:" + identityID + ":" + p.Fingerprint
	alert := notify.Alert{
		Kind: notify.KindRenewalFailed, TenantID: tenantID, OperationID: key, IdentityID: identityID, Subject: ident.Name,
		OwnerID: ident.OwnerID, CertificateFingerprint: p.Fingerprint, Severity: notify.AlertSeverityWarning,
		Detail: "The new certificate for " + ident.Name + " did not reach " + target.Name + " (" + p.Connector + "): " + why,
	}
	if served.NotAfter != nil {
		alert.NotAfter = *served.NotAfter
		alert.Detail += " The certificate in service there ends at " + notify.TimeText(*served.NotAfter) + "."
	}
	alert.Detail += " trstctl tries again by itself; Retry delivery on /identities?identity=" + identityID + " tries now."
	if owner, err := d.store.GetOwner(ctx, tenantID, ident.OwnerID); err == nil {
		alert.OwnerName, alert.OwnerEmail = owner.Name, owner.Email
	} else if !store.IsNotFound(err) {
		return err
	}
	payload, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("server: encode delivery notice: %w", err)
	}
	return d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		done, err := d.store.OutboxKeyQueuedTx(ctx, tx, tenantID, key)
		if err != nil || done {
			return err
		}
		_, err = d.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: notify.DestinationRenewalFailure, IdempotencyKey: key, Payload: payload,
		})
		return err
	})
}
