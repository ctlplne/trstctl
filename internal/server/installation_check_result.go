// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// installationCheckFor loads the queued check a host job answers and confirms
// the job is the exact request that was reviewed.
func (a *agentService) installationCheckFor(ctx context.Context, tenantID string, intent relay.InstallationCheckIntent) (store.InstallationCheck, error) {
	check, found, err := a.store.InstallationCheckByID(ctx, tenantID, intent.CheckID)
	if err != nil {
		return store.InstallationCheck{}, err
	}
	if !found || check.AgentID != intent.RequiredAgentID || check.TargetID != intent.TargetID ||
		check.RequestSHA256 != intent.RequestDigest() || check.Fingerprint != intent.Fingerprint {
		return store.InstallationCheck{}, errors.New("installation check result names no queued check for this job")
	}
	return check, nil
}

// recordInstallationCheckResult projects a host's signed observation onto
// the request it answers. A verified host_generated choice then lets the
// issued certificate enter managed renewal on that destination.
func (a *agentService) recordInstallationCheckResult(ctx context.Context, info mtls.PeerCertInfo,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) error {
	if a.orch == nil || a.store == nil {
		return errors.New("installation check receiver is unavailable")
	}
	if req.Outcome != transport.JobOutcomeExecuted {
		return errors.New("installation check result needs a terminal executed report")
	}
	var intent relay.InstallationCheckIntent
	var result relay.InstallationCheckReport
	if err := decodeStrictJSON(claim.Payload, &intent); err != nil {
		return err
	}
	if err := decodeStrictJSON([]byte(req.Detail), &result); err != nil {
		return err
	}
	if err := relay.ValidateInstallationCheckReport(intent, result, req.EvidenceDigest); err != nil {
		return err
	}
	check, err := a.installationCheckFor(ctx, info.TenantID, intent)
	if err != nil {
		return err
	}
	observed := int64(0)
	for _, probe := range result.Probes {
		if probe.ObservedAtUnix > observed {
			observed = probe.ObservedAtUnix
		}
	}
	eventID, err := a.retainedEvidenceID(ctx, "endpoint-installation-check-result", info.TenantID,
		fmt.Sprintf("%s:attempt:%d", claim.IdempotencyKey, req.Attempt), req.JobID)
	if err != nil {
		return err
	}
	if err := a.orch.RecordInstallationCheckAnswer(ctx, info.TenantID, eventID, projections.InstallationCheckAnswered{
		CheckID: check.CheckID, IdentityID: check.IdentityID, AgentID: check.AgentID, RequestSHA256: check.RequestSHA256,
		JobRef: projections.EventOutboxRef(info.TenantID, req.JobID), Attempt: req.Attempt,
		ObservedAtUnix: observed, EvidenceDigest: req.EvidenceDigest,
		ReceiptStatement:  string(jobReceiptStatement(info, req).Canonical()),
		ReceiptSignature:  base64.StdEncoding.EncodeToString(req.Signature),
		SignerFingerprint: info.FingerprintSHA256, Agent: info.CommonName,
	}); err != nil {
		return err
	}
	return a.adoptVerifiedInstallation(ctx, info.TenantID, check)
}

// adoptVerifiedInstallation moves an issued certificate to deployed only when
// the operator chose a host-generated renewal key. A changed certificate,
// destination or choice leaves the signed answer in history and changes
// nothing else; a transient failure is returned so the host retries.
func (a *agentService) adoptVerifiedInstallation(ctx context.Context, tenantID string, check store.InstallationCheck) error {
	if check.RenewalKey != store.InstallationRenewalKeyHostGenerated {
		return nil
	}
	err := a.orch.TransitionAfterVerifiedInstallation(ctx, tenantID, check.IdentityID, check.CheckID)
	var refused *orchestrator.TransitionError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, orchestrator.ErrInstallationProofChanged), errors.As(err, &refused):
		if a.logger != nil {
			a.logger.Warn("verified installation did not change the lifecycle",
				slog.String("tenant_id", tenantID), slog.String("identity_id", check.IdentityID),
				slog.String("check_id", check.CheckID), slog.String("reason", err.Error()))
		}
		return nil
	default:
		return err
	}
}

// recordInstallationCheckFailure records a host's signed refusal with a
// closed failure code; no agent-supplied text reaches the event log.
func (a *agentService) recordInstallationCheckFailure(ctx context.Context, info mtls.PeerCertInfo,
	claim store.AgentJobResultClaim, req *transport.ReportJobResultRequest) error {
	if a.orch == nil || a.store == nil {
		return errors.New("installation check receiver is unavailable")
	}
	var intent relay.InstallationCheckIntent
	if err := json.Unmarshal(claim.Payload, &intent); err != nil || intent.CheckID == "" {
		return errors.New("installation check failure has no queued check")
	}
	check, err := a.installationCheckFor(ctx, info.TenantID, intent)
	if err != nil {
		return err
	}
	eventID, err := a.retainedEvidenceID(ctx, "endpoint-installation-check-failure", info.TenantID,
		fmt.Sprintf("%s:attempt:%d", claim.IdempotencyKey, req.Attempt), req.JobID)
	if err != nil {
		return err
	}
	return a.orch.RecordInstallationCheckAnswer(ctx, info.TenantID, eventID, projections.InstallationCheckAnswered{
		CheckID: check.CheckID, IdentityID: check.IdentityID, AgentID: check.AgentID, RequestSHA256: check.RequestSHA256,
		JobRef: projections.EventOutboxRef(info.TenantID, req.JobID), Attempt: req.Attempt,
		FailureCode:       relay.InstallationFailureCode(req.Detail),
		ReceiptSignature:  base64.StdEncoding.EncodeToString(req.Signature),
		SignerFingerprint: info.FingerprintSHA256, Agent: info.CommonName,
	})
}
