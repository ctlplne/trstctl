// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/discovery/k8stls"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// refusalNeedsPerson reports whether another try alone is unlikely to end a
// failed installation. A signature that did not arrive is the control plane's
// own delay, not the host's answer.
func refusalNeedsPerson(detail string) bool {
	_, reported, _ := strings.Cut(detail, "; delivery is not confirmed: ")
	phrase, _ := transport.SplitHostDetail(reported)
	return phrase != k8stls.SigningResultUnavailable && phrase != "the control plane did not sign this host's request"
}

// noticeRefusedInstallation tells the responsible people, once for each job, that
// an agent refused an installation and that it takes a person. A single attempt says too little,
// and a notice for each attempt is not read.
func (a *agentService) noticeRefusedInstallation(ctx context.Context, tenantID, identityID, target string, jobID int64, detail string) error {
	if a.outbox == nil || a.store == nil {
		return nil
	}
	ident, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	_, installed, err := a.store.LatestServedCertificateReceipt(ctx, tenantID, identityID)
	if err != nil {
		return err
	}
	what := ident.Name + " is not installed on " + target + " yet"
	if installed {
		what = "The renewed certificate for " + ident.Name + " is not installed on " + target
	}
	key := "install-refused:" + identityID + ":" + strconv.FormatInt(jobID, 10)
	alert := notify.Alert{
		Kind: notify.KindRenewalFailed, TenantID: tenantID, OperationID: key, IdentityID: identityID, Subject: ident.Name,
		OwnerID: ident.OwnerID, Severity: notify.AlertSeverityWarning,
		Detail: what + ": the host refused it. It said: " + store.HostSaid(detail) +
			". " + refusalNextStep(detail) + " See /identities?identity=" + identityID + ".",
	}
	if owner, err := a.store.GetOwner(ctx, tenantID, ident.OwnerID); err == nil {
		alert.OwnerName, alert.OwnerEmail = owner.Name, owner.Email
	} else if !store.IsNotFound(err) {
		return err
	}
	payload, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	return a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		done, err := a.store.OutboxKeyQueuedTx(ctx, tx, tenantID, key)
		if err != nil || done {
			return err
		}
		_, err = a.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: notify.DestinationRenewalFailure, IdempotencyKey: key, Payload: payload})
		return err
	})
}

// refusalIsDue reports whether this failed attempt is the one to tell people about:
// the second that needs a person. It is read before the attempt is recorded. A
// refusal that ends the job has no second attempt, so it counts at once for a first
// installation; a renewal that ends tells its owners through its own failure.
func (a *agentService) refusalIsDue(ctx context.Context, tenantID, identityID, kind string, req *transport.ReportJobResultRequest) (bool, error) {
	phrase, _ := transport.SplitHostDetail(req.Detail)
	if kind == agentJobKindEndpointRenew && transport.HostRefusalAdvice(strings.TrimSpace(phrase)) != "" {
		_, installed, err := a.store.LatestServedCertificateReceipt(ctx, tenantID, identityID)
		return err == nil && !installed, err
	}
	if kind == "connector.deploy" {
		// A renewal whose certificate does not arrive tells its owners as a failed renewal.
		identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
		if err != nil {
			return false, err
		}
		if state := orchestrator.State(identity.Status); state == orchestrator.StateRenewing || state == orchestrator.StateRenewalFailed {
			return false, nil
		}
	}
	prior, err := a.store.GetConnectorDeliveryReceiptForOutbox(ctx, tenantID, req.JobID)
	if store.IsNotFound(err) {
		return false, nil
	}
	return err == nil && prior.Reason == store.AgentFailureReported && refusalNeedsPerson(prior.Detail), err
}

func (a *agentService) warnRefusedInstallation(ctx context.Context, tenantID, identityID, target string, jobID int64, detail string) {
	if err := a.noticeRefusedInstallation(ctx, tenantID, identityID, target, jobID, detail); err != nil && a.logger != nil {
		a.logger.Warn("the notice of a refused installation could not be queued",
			slog.String("tenant_id", tenantID), slog.String("identity_id", identityID), slog.String("error", err.Error()))
	}
}

// refusalNextStep says in the notice what a person does about the refusal.
func refusalNextStep(detail string) string {
	if strings.HasPrefix(store.HostSaid(detail), transport.HeldKeyUnvouchedReason) {
		return "If your team made that certificate, choose Try again on the installation and confirm that it is yours; if nobody did, treat this as an incident."
	}
	return "Repair that on the host, then open the installation: it says whether it is tried again by itself or waits for Try again."
}
