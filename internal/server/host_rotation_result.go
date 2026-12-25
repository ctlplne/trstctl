// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// recordHostRotationResult derives completion only after the exact host claim
// has been retired. Both the request path and crash recovery use retained,
// per-attempt events, never a mutable latest-delivery row or a new observation time.
// hostRotationEndedBeforeDelivery is a failed run's error when its host job
// ended before it delivered a certificate.
const hostRotationEndedBeforeDelivery = "the host renewal job ended before it delivered a certificate"

func (a *agentService) recordHostRotationResult(ctx context.Context, tenantID string, jobID int64) error {
	if a.store == nil {
		return errors.New("host rotation store is not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return a.store.WithHostRotationResultLock(ctx, tenantID, jobID, func(lockCtx context.Context) error {
		if a.log == nil {
			return a.recordHostRotationResultLocked(lockCtx, tenantID, jobID)
		}
		return a.log.WithHistoryRead(lockCtx, func(readCtx context.Context) error { return a.recordHostRotationResultLocked(readCtx, tenantID, jobID) })
	})
}

func (a *agentService) recordHostRotationResultLocked(ctx context.Context, tenantID string, jobID int64) error {
	if a.store == nil {
		return errors.New("host rotation store is not configured")
	}
	job, err := a.store.GetHostRotationJob(ctx, tenantID, jobID)
	if err != nil {
		return err
	}
	if job.Destination != agentJobKindEndpointRenew {
		return nil
	}
	var intent RelayDeployIntent
	if json.Unmarshal(job.Payload, &intent) != nil || intent.RotationRunID == "" {
		// First issuance and legacy jobs have no run binding. Never guess one.
		return nil
	}
	if job.Status == "cancelled" {
		return a.endCancelledHostRotation(ctx, tenantID, job, intent)
	}
	if job.CompletedAt == nil || (job.Status != "delivered" && job.Status != "failed") {
		// A failed attempt returned to the queue is still ongoing work.
		return nil
	}
	if a.orch == nil || a.log == nil {
		return errors.New("host rotation result receiver is not configured")
	}
	run, err := a.store.GetRotationRun(ctx, tenantID, intent.RotationRunID)
	if err != nil {
		return err
	}
	if run.IdentityID != intent.IdentityID || job.IdempotencyKey != "host-renew:renew:"+run.IdempotencyKey {
		return errors.New("host rotation differs from its queued run binding")
	}
	predecessor, err := a.store.GetCertificate(ctx, tenantID, intent.PredecessorCertificateID)
	if err != nil || predecessor.Fingerprint != run.PredecessorFingerprint {
		return errors.New("host rotation differs from its queued predecessor")
	}
	evidence, err := a.hostRotationEvidence(ctx, tenantID, job, run)
	if err != nil {
		return err
	}
	eventKey := fmt.Sprintf("%s:attempt:%d", job.IdempotencyKey, job.Attempt)
	if evidence.NoDelivery {
		// Nothing reached the host's service, so the run ends without a
		// successor and the predecessor stays the served certificate. A
		// recorded delivery must be the job's failure, never an installation.
		if evidence.Delivery.ID != "" {
			var failure projections.ConnectorDeliveryRecorded
			if evidence.Delivery.Type != projections.EventConnectorDeliveryRecorded || json.Unmarshal(evidence.Delivery.Data, &failure) != nil ||
				strings.HasPrefix(failure.Reason, "agent_delivered") {
				return errors.New("retired host rotation delivery has no custody receipt")
			}
		}
		run.Status, run.Error = "failed", hostRotationEndedBeforeDelivery
		run.SuccessorFingerprint, run.RollbackRef = "", ""
		run.CompletedAt = job.CompletedAt
		eventID := evidenceID("host-rotation-result", tenantID, eventKey, job.ID)
		if evidence.Terminal != nil {
			eventID = evidence.Terminal.ID
		}
		return a.orch.RecordRotationResultWithEventID(ctx, tenantID, eventID, run, evidence.Terminal)
	}
	event := evidence.Delivery
	// Evidence an older replica retained carries the ID derived from the row ID.
	if (event.ID != evidenceID("connector-delivery-agent-event", tenantID, eventKey, job.ID) &&
		event.ID != legacyEvidenceID("connector-delivery-agent-event", tenantID, eventKey, job.ID)) ||
		event.Type != projections.EventConnectorDeliveryRecorded {
		return errors.New("retained delivery event identity differs")
	}
	var delivery projections.ConnectorDeliveryRecorded
	if err := json.Unmarshal(event.Data, &delivery); err != nil {
		return err
	}
	deliveryRow, deliveryRowOK := int64(0), false
	if delivery.OutboxRef != nil {
		deliveryRow, deliveryRowOK = projections.OutboxRowID(tenantID, *delivery.OutboxRef)
	}
	if !deliveryRowOK || deliveryRow != job.ID || delivery.Attempts != job.Attempt ||
		delivery.IdentityID == nil || *delivery.IdentityID != run.IdentityID || delivery.IdempotencyKey != job.IdempotencyKey ||
		delivery.Connector != intent.Connector || delivery.Target != intent.Target || delivery.Fingerprint == "" {
		return errors.New("retained delivery differs from the retired host rotation")
	}
	cert, err := a.store.GetCertificateByFingerprint(ctx, tenantID, delivery.Fingerprint)
	if err != nil || cert.ReplacesID == nil || *cert.ReplacesID != predecessor.ID ||
		!hostCSRKeyMatchesClaim(tenantID, cert.IssuanceIdempotencyKey, job.ID, job.Attempt) {
		return errors.New("host rotation successor was not issued for this job and predecessor")
	}
	// C0543: a receipt an older replica retained carries the raw-row ID form.
	custodyID := orchestrator.CertificateCustodyAttestationEventIDRef(tenantID, delivery.Fingerprint, job.ID, job.Attempt)
	legacyCustodyID := orchestrator.CertificateCustodyAttestationEventID(tenantID, delivery.Fingerprint, job.ID, job.Attempt)
	signed := evidence.Custody
	if (signed.ID != custodyID && signed.ID != legacyCustodyID) || signed.Type != projections.EventCertificateCustodyAttested {
		return errors.New("retained custody event identity differs")
	}
	var custody projections.CertificateCustodyAttested
	if err := json.Unmarshal(signed.Data, &custody); err != nil {
		return err
	}
	if !sameRetainedCustodyJob(tenantID, custody, signed.SchemaVersion, job.ID) || custody.Attempt != job.Attempt || custody.Fingerprint != delivery.Fingerprint ||
		custody.ReceiptSignature == "" || custody.ReceiptSignerFingerprint == "" || custody.Agent == "" {
		return errors.New("retained custody receipt differs from the retired host rotation")
	}
	// This canonical statement was verified before AttestCertificateCustody was
	// appended. Match its signed authority and outcome to the same retained event.
	fields := map[string]string{"tenant": tenantID, "job": fmt.Sprint(agentWireJobID(tenantID, job.ID)), "attempt": fmt.Sprint(job.Attempt),
		"agent": custody.Agent, "credential_fingerprint": delivery.Fingerprint}
	for key, value := range fields {
		if !strings.Contains(custody.ReceiptStatement, "\n"+key+"="+value+"\n") {
			return errors.New("retained signed statement differs from the retired host rotation")
		}
	}
	outcome := ""
	for _, value := range []string{transport.JobOutcomeExecuted, transport.JobOutcomeVerified, transport.JobOutcomeVerifyFailed} {
		if strings.Contains(custody.ReceiptStatement, "\noutcome="+value+"\n") {
			outcome = value
		}
	}
	expectedReason := map[string]string{transport.JobOutcomeExecuted: "agent_delivered", transport.JobOutcomeVerified: "agent_delivered_and_verified", transport.JobOutcomeVerifyFailed: "agent_delivered_verification_failed"}[outcome]
	if expectedReason == "" || delivery.Reason != expectedReason {
		return errors.New("retained signed outcome differs from the delivery event")
	}
	run.Status, run.Error = "succeeded", ""
	run.SuccessorFingerprint = delivery.Fingerprint
	run.RollbackRef = "restore certificate fingerprint " + predecessor.Fingerprint + " for " + intent.Target
	if outcome == transport.JobOutcomeVerifyFailed || (intent.VerifyAddress != "" && outcome != transport.JobOutcomeVerified) {
		run.Status, run.Error = "failed", "host renewal did not verify the configured endpoint"
	}
	if job.Status == "failed" {
		run.Status, run.Error = "failed", "host deployment completed but its lifecycle transition was refused"
	}
	run.CompletedAt = job.CompletedAt
	eventID := evidenceID("host-rotation-result", tenantID, eventKey, job.ID)
	if evidence.Terminal != nil {
		// A retained result keeps the ID it was written under, which is the
		// row-ID form when an older replica wrote it.
		eventID = evidence.Terminal.ID
	}
	return a.orch.RecordRotationResultWithEventID(ctx, tenantID, eventID, run, evidence.Terminal)
}

// endCancelledHostRotation ends the run of a host job that the queue cancelled: a retry
// replaced it, or an operator cancelled it. No agent will report on it, so without this
// the run reads "running" for ever. The run ends with the cause and no successor.
func (a *agentService) endCancelledHostRotation(ctx context.Context, tenantID string, job store.HostRotationJob, intent RelayDeployIntent) error {
	if a.orch == nil {
		return errors.New("host rotation result receiver is not configured")
	}
	run, err := a.store.GetRotationRun(ctx, tenantID, intent.RotationRunID)
	if err != nil {
		return err
	}
	if run.Status != "running" {
		return nil
	}
	if run.IdentityID != intent.IdentityID || job.IdempotencyKey != "host-renew:renew:"+run.IdempotencyKey {
		return errors.New("host rotation differs from its queued run binding")
	}
	run.Status, run.Error = "failed", hostRotationCancelledError(job.LastError)
	run.SuccessorFingerprint, run.RollbackRef = "", ""
	// The run's own last change is the one time that a repeat of this call reproduces.
	ended := run.UpdatedAt.UTC()
	run.CompletedAt = &ended
	return a.orch.RecordRotationResultWithEventID(ctx, tenantID,
		evidenceID("host-rotation-cancelled", tenantID, job.IdempotencyKey, job.ID), run, nil)
}

func hostRotationCancelledError(lastError string) string {
	if lastError == store.OutboxLastErrorSupersededByRetry {
		return "a newer renewal replaced this host renewal before it delivered a certificate"
	}
	return "this host renewal was cancelled before it delivered a certificate"
}
