// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/heldkey"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// checkHeldKey signs nothing for a job that asks its host to prove a key until it has. It
// returns what vouched for the authority that the old certificate was checked against.
func (a *agentService) checkHeldKey(ctx context.Context, info mtls.PeerCertInfo, job store.AgentJobForRedemption,
	req *transport.SignJobCSRRequest, wireJobID int64, dnsNames, ipAddresses []string) (string, error) {
	var intent RelayDeployIntent
	if err := json.Unmarshal(job.Payload, &intent); err != nil {
		return "", status.Error(codes.Internal, "decode renewal job payload")
	}
	if intent.HeldKey == nil {
		return "", nil
	}
	demand := *intent.HeldKey
	// Who has to answer comes from the authenticated connection, never from the job.
	demand.Organization, demand.Agent = info.TenantID, agentRowID(info.TenantID, info.CommonName)
	reliedOn, err := heldkey.Check(ctx, a.store, info.TenantID, a.platformCADER, demand, req.HeldKeyProof, heldkey.Request{
		JobID: wireJobID, Attempt: req.Attempt, CSRDER: req.CSRDER, DNSNames: dnsNames, IPAddresses: ipAddresses,
	})
	var refusal *heldkey.Refusal
	if errors.As(err, &refusal) {
		if err := a.store.NoteAgentJobRefusal(ctx, info.TenantID, req.JobID, refusal.Reason); err != nil {
			return "", status.Error(codes.Unavailable, "the refusal could not be recorded; retry later")
		}
		a.reportUnprovenKey(ctx, info, req.JobID, intent, refusal.Reason)
		return "", transport.HeldKeyRefusedError("no certificate was signed: " + refusal.Reason)
	}
	if err != nil {
		return "", status.Error(codes.Unavailable, "the proof that the host holds the key could not be checked; retry later")
	}
	return reliedOn, nil
}

// reportUnprovenKey records that a host claimed a certificate it could not prove and tells
// the people who look after security, once for each job.
func (a *agentService) reportUnprovenKey(ctx context.Context, info mtls.PeerCertInfo, jobID int64, intent RelayDeployIntent, reason string) {
	var fingerprint string
	if intent.HeldKey != nil {
		fingerprint = intent.HeldKey.CertificateSHA256
	}
	a.recordAgentJobEvent(ctx, info.TenantID, "agent.jobs.key_proof_refused", map[string]any{
		"agent": info.CommonName, "job_id": jobID, "identity_id": intent.IdentityID, "fingerprint": fingerprint, "reason": reason,
	})
	if a.outbox == nil || a.store == nil {
		return
	}
	key := "held-key:" + strconv.FormatInt(jobID, 10)
	severity, next := notify.AlertSeverityCritical, "Treat this as a security incident until you know why the host reported that certificate."
	if (&heldkey.Refusal{Reason: reason}).Question() {
		severity, next = notify.AlertSeverityWarning, "If your team made that certificate, for example a placeholder, choose Try again on the installation and confirm that it is yours. If nobody on your team made it, treat this as an incident."
	}
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindHeldKeyNotProven, TenantID: info.TenantID, OperationID: key, Subject: info.CommonName,
		Severity: severity,
		Detail: "Agent " + info.CommonName + " was asked to prove that it holds the key of a certificate that it reported: " + reason +
			". No certificate was signed for it. " + next,
	})
	if err == nil {
		err = a.store.WithTenant(ctx, info.TenantID, func(tx pgx.Tx) error {
			_, err := a.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: info.TenantID, Destination: notify.DestinationAgentJob, IdempotencyKey: key, Payload: payload})
			return err
		})
	}
	if err != nil && a.logger != nil {
		a.logger.Warn("the alert for a host that did not prove a key could not be queued",
			slog.String("tenant_id", info.TenantID), slog.String("agent", info.CommonName), slog.String("error", err.Error()))
	}
}

// reportHeldKeyFailure raises the same alert for a host that found by itself that its key
// file is not the reported certificate's and so never asked for a signature.
func (a *agentService) reportHeldKeyFailure(ctx context.Context, info mtls.PeerCertInfo, claim store.AgentJobResultClaim, jobID int64, detail string) {
	if claim.Destination != agentJobKindEndpointRenew || detail != transport.HostHeldKeyNotHeldDetail {
		return
	}
	var intent RelayDeployIntent
	if json.Unmarshal(claim.Payload, &intent) != nil || intent.HeldKey == nil {
		return
	}
	a.reportUnprovenKey(ctx, info, jobID, intent, "it does not hold the key of the certificate that it reported")
}
