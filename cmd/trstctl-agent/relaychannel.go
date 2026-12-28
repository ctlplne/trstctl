// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/reportstate"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// relayChannel adapts the transport client to the relay runtime's Channel
// (epic A3). It is the only place the two meet: internal/agent/relay holds an
// interface so it can be exercised without a gRPC server, and this binary owns
// the translation — the same shape channelAdapter uses for the heartbeat and
// renewal loops.
type relayChannel struct {
	c *transport.AgentClient
	// id yields the identity that signs job receipts, read fresh on each report
	// rather than captured. It is the SAME identity behind the channel
	// certificate, which is what makes the signature checkable: the server
	// verifies against the certificate the connection presented, so a receipt
	// signed by any other key is refused (epic A1). A renewal swaps the
	// identity mid-flight, which is why this is a function and not a value.
	id func() *mtls.AgentIdentity
	// now is injectable so the receipt's issued-at can be exercised.
	now          func() time.Time
	leaseSeconds int
	pending      *reportstate.Store
	// setAside receives the notice that a refused report was set aside, for the heartbeat.
	setAside          *atomic.Pointer[transport.ReportSetAside]
	hostRollback      *relay.HostRollbackStore
	connectorPrepared <-chan struct{}
	// caBundle is the --ca-bundle file, which another agent's offer must chain to.
	caBundle string
}

// RolloutIdentity is the identity that signs this agent's offer of a one-time key.
func (r relayChannel) RolloutIdentity() *mtls.AgentIdentity {
	if r.id == nil {
		return nil
	}
	return r.id()
}

// AgentCABundle reads the CA bundle that the operator gave this agent.
func (r relayChannel) AgentCABundle() ([]byte, error) {
	if r.caBundle == "" {
		return nil, errors.New("trstctl-agent: no --ca-bundle")
	}
	return os.ReadFile(r.caBundle) // #nosec G304 -- operator-configured CA bundle (CWE-22)
}

var _ relay.RolloutChannel = relayChannel{}

// SignJobCSRWithKeyCopies sends a CSR with the new private key sealed for each
// receiver that the job names.
func (r relayChannel) SignJobCSRWithKeyCopies(ctx context.Context, jobID int64, attempt int, csrDER []byte, copies []transport.SealedKeyCopy, proof *transport.HeldKeyProof) ([]byte, []byte, string, error) {
	resp, err := r.c.SignJobCSR(ctx, &transport.SignJobCSRRequest{
		JobID: jobID, Attempt: attempt, CSRDER: csrDER, KeyCopies: copies, HeldKeyProof: proof,
	})
	if err != nil {
		return nil, nil, "", err
	}
	noteSignedLifetime(resp.CertificatePEM, r.clock())
	return resp.CertificatePEM, resp.ChainPEM, resp.Fingerprint, nil
}

var _ relay.KeyCopyCSRSigner = relayChannel{}

func (r relayChannel) ExtendJobClaim(ctx context.Context, jobID int64, attempt int) (time.Time, error) {
	lease := r.leaseSeconds
	if lease <= 0 {
		lease = int(relayMinLease.Seconds())
	}
	resp, err := r.c.ReportJobResult(ctx, &transport.ReportJobResultRequest{
		JobID: jobID, Attempt: attempt, Outcome: transport.JobOutcomeExtend, LeaseSeconds: lease,
	})
	if err != nil {
		return time.Time{}, err
	}
	// A227-L1: the lease is the server's remaining time on this host's
	// monotonic clock, not the server's wall-clock expiry on ours.
	received := time.Now()
	until := relay.LocalLeaseDeadline(received, resp.LeaseExpiresUnix, resp.LeaseRemainingMillis)
	if !resp.Accepted || !until.After(received) {
		return time.Time{}, relay.ErrJobClaimLost
	}
	return until, nil
}

var _ relay.JobLeaseMaintainer = relayChannel{}

// RecordJobApplianceReference keeps an appliance's own reference for this
// attempt's key request on the control plane (A122).
func (r relayChannel) RecordJobApplianceReference(ctx context.Context, jobID int64, attempt int, reference string) error {
	resp, err := r.c.ReportJobResult(ctx, &transport.ReportJobResultRequest{
		JobID: jobID, Attempt: attempt, Outcome: transport.JobOutcomeRecordReference, ApplianceReference: reference,
	})
	if err != nil {
		return err
	}
	if !resp.Accepted {
		return relay.ErrJobClaimLost
	}
	return nil
}

var _ relay.ApplianceReferenceRecorder = relayChannel{}

// RecoverPendingReport sends a report that the control plane has not taken yet.
func (r relayChannel) RecoverPendingReport(ctx context.Context) error {
	return r.recoverPendingReport(ctx)
}

func (r relayChannel) ClaimJobs(ctx context.Context, kinds []string, limit, leaseSeconds int) ([]relay.Job, error) {
	if err := r.recoverPendingReport(ctx); err != nil {
		return nil, err
	}
	filtered, paused, err := r.dependentTaskClaimKinds(ctx, kinds)
	if err != nil {
		return nil, err
	}
	if paused && len(filtered) == 0 {
		return nil, nil
	}
	kinds = filtered
	if r.connectorPrepared != nil {
		select {
		case <-r.connectorPrepared:
		default:
			// Do not consume a connector attempt or generate its key while
			// the first-party module is still compiling. Other work can run.
			ready := make([]string, 0, len(kinds))
			for _, kind := range kinds {
				switch kind {
				case orderedrollout.JobStep, "connector.deploy", relay.KindConnectorTest, relay.KindConnectorRollback, relay.KindEndpointRenew, relay.KindConnectorTakedown, connector.ApplianceHSMRemoveKind:
				default:
					ready = append(ready, kind)
				}
			}
			if len(ready) == 0 {
				// The server interprets an empty filter as all job kinds.
				return nil, nil
			}
			kinds = ready
		}
	}
	resp, err := r.c.ClaimJobs(ctx, &transport.ClaimJobsRequest{
		Kinds: kinds, Limit: limit, LeaseSeconds: leaseSeconds,
	})
	if err != nil {
		return nil, err
	}
	received := time.Now()
	out := make([]relay.Job, 0, len(resp.Jobs))
	for _, job := range resp.Jobs {
		out = append(out, relay.Job{
			JobID: job.JobID, Kind: job.Kind, Attempt: job.Attempt, Payload: job.Payload,
			ApplianceReference: job.ApplianceReference, LeaseExpiresUnix: job.LeaseExpiresUnix,
			LeaseDeadline: relay.LocalLeaseDeadline(received, job.LeaseExpiresUnix, job.LeaseRemainingMillis),
		})
	}
	return out, nil
}

func (r relayChannel) RedeemJobCredential(ctx context.Context, jobID int64, attempt int) (map[string][]byte, error) {
	resp, err := r.c.RedeemJobCredential(ctx, &transport.RedeemJobCredentialRequest{
		JobID: jobID, Attempt: attempt,
	})
	if err != nil {
		if resp != nil {
			wipeRedeemedItems(resp.Items)
		}
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("agent: empty credential redemption response")
	}
	// The unique values pass straight to locked adoption; no overwritten wire
	// buffer can escape the caller's wipe ownership.
	return redeemedItemMap(resp.Items)
}

func (r relayChannel) ReportJobResult(ctx context.Context, jobID int64, attempt int, outcome, detail, evidenceDigest string) (bool, error) {
	if terminalReport(outcome) {
		value := reportstate.Observation{JobID: jobID, Attempt: attempt, Outcome: outcome, Detail: []byte(detail), EvidenceDigest: evidenceDigest}
		defer value.Destroy()
		return r.retainAndSendReport(ctx, value)
	}
	req, err := r.signedReport(jobID, attempt, outcome, detail, evidenceDigest)
	if err != nil {
		return false, err
	}
	accepted, _, err := r.sendSignedReport(ctx, req)
	return accepted, err
}

// signedReport signs a report in the name that the agent's OWN certificate
// carries, not the one in its config: the server rebuilds the signed statement
// from the certificate it verified, so anything else would produce a receipt
// that cannot verify — and an agent signing for a tenant it was not issued for.
func (r relayChannel) signedReport(jobID int64, attempt int, outcome, detail, evidenceDigest string) (*transport.ReportJobResultRequest, error) {
	id := r.id()
	if id == nil {
		return nil, errors.New("trstctl-agent: cannot sign a job receipt before enrollment")
	}
	return transport.SignedReport(id, id.TenantID(), id.CommonName(),
		jobID, attempt, outcome, detail, evidenceDigest, r.clock().Unix())
}

// ReportHandOver sends the report that hands an upgrade over, without keeping
// it for later.
func (r relayChannel) ReportHandOver(ctx context.Context, jobID int64, attempt int, detail string) (bool, error) {
	req, err := r.signedReport(jobID, attempt, transport.JobOutcomeExecuted, detail, "")
	if err != nil {
		return false, err
	}
	accepted, _, err := r.sendSignedReport(ctx, req)
	return accepted, err
}

var _ relay.HandOverReporter = relayChannel{}

func (r relayChannel) ReportJobResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidenceDigest, credentialFingerprint string, record custody.Record) (bool, error) {
	id := r.id()
	if id == nil {
		return false, errors.New("trstctl-agent: cannot sign a job receipt before enrollment")
	}
	if (record.Origin == custody.OriginHostAgent || record.Origin == custody.OriginAppliance) && record.GeneratedBy == "" {
		record.GeneratedBy = id.CommonName()
	}
	if terminalReport(outcome) {
		value := reportstate.Observation{JobID: jobID, Attempt: attempt, Outcome: outcome, Detail: []byte(detail), EvidenceDigest: evidenceDigest, CredentialFingerprint: credentialFingerprint, Custody: &record}
		defer value.Destroy()
		return r.retainAndSendReport(ctx, value)
	}
	req, err := transport.SignedReportWithCustody(id, id.TenantID(), id.CommonName(),
		jobID, attempt, outcome, detail, evidenceDigest, credentialFingerprint, record, r.clock().Unix())
	if err != nil {
		return false, err
	}
	accepted, _, err := r.sendSignedReport(ctx, req)
	return accepted, err
}

func (r relayChannel) ReportHostRenewResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidenceDigest, credentialFingerprint string, record custody.Record,
	connectorName, targetID, payloadBinding string) (bool, error) {
	if outcome != transport.JobOutcomeVerified && outcome != transport.JobOutcomeExecuted {
		return r.ReportJobResultWithCustody(ctx, jobID, attempt, outcome, detail, evidenceDigest, credentialFingerprint, record)
	}
	id := r.id()
	if id == nil || r.pending == nil || r.hostRollback == nil {
		return false, errors.New("trstctl-agent: host renewal requires durable report and rollback stores")
	}
	if (record.Origin == custody.OriginHostAgent || record.Origin == custody.OriginAppliance) && record.GeneratedBy == "" {
		record.GeneratedBy = id.CommonName()
	}
	value := reportstate.Observation{
		JobID: jobID, Attempt: attempt, Outcome: outcome, Detail: []byte(detail),
		EvidenceDigest: evidenceDigest, CredentialFingerprint: credentialFingerprint, Custody: &record,
		HostRenew: &reportstate.HostRenewCleanup{Connector: connectorName, TargetID: targetID, Binding: payloadBinding},
	}
	defer value.Destroy()
	return r.retainAndSendReport(ctx, value)
}

// ReportHostRenewResultWithAdoption is ReportHostRenewResultWithCustody plus
// the pre-trstctl predecessor the first deploy adopted (A45). The adopted
// fingerprint is signed with the rest of the receipt and the observation is
// retained so recovery re-sends the same facts.
func (r relayChannel) ReportHostRenewResultWithAdoption(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidenceDigest, credentialFingerprint string, record custody.Record,
	connectorName, targetID, payloadBinding, adoptedFingerprint string, adoptedPEM []byte) (bool, error) {
	if adoptedFingerprint == "" || (outcome != transport.JobOutcomeVerified && outcome != transport.JobOutcomeExecuted) {
		return r.ReportHostRenewResultWithCustody(ctx, jobID, attempt, outcome, detail, evidenceDigest, credentialFingerprint, record, connectorName, targetID, payloadBinding)
	}
	id := r.id()
	if id == nil || r.pending == nil || r.hostRollback == nil {
		return false, errors.New("trstctl-agent: host renewal requires durable report and rollback stores")
	}
	if (record.Origin == custody.OriginHostAgent || record.Origin == custody.OriginAppliance) && record.GeneratedBy == "" {
		record.GeneratedBy = id.CommonName()
	}
	value := reportstate.Observation{
		JobID: jobID, Attempt: attempt, Outcome: outcome, Detail: []byte(detail),
		EvidenceDigest: evidenceDigest, CredentialFingerprint: credentialFingerprint, Custody: &record,
		HostRenew:                     &reportstate.HostRenewCleanup{Connector: connectorName, TargetID: targetID, Binding: payloadBinding},
		AdoptedPredecessorFingerprint: adoptedFingerprint, AdoptedPredecessorPEM: append([]byte(nil), adoptedPEM...),
	}
	defer value.Destroy()
	return r.retainAndSendReport(ctx, value)
}

// ReportJobResultWithAdoption is the v1 terminal report for a control-plane
// issued host deploy plus the adopted predecessor (A45).
func (r relayChannel) ReportJobResultWithAdoption(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidenceDigest, adoptedFingerprint string, adoptedPEM []byte) (bool, error) {
	if adoptedFingerprint == "" || !terminalReport(outcome) {
		return r.ReportJobResult(ctx, jobID, attempt, outcome, detail, evidenceDigest)
	}
	id := r.id()
	if id == nil {
		return false, errors.New("trstctl-agent: cannot sign a job receipt before enrollment")
	}
	value := reportstate.Observation{JobID: jobID, Attempt: attempt, Outcome: outcome, Detail: []byte(detail), EvidenceDigest: evidenceDigest,
		AdoptedPredecessorFingerprint: adoptedFingerprint, AdoptedPredecessorPEM: append([]byte(nil), adoptedPEM...)}
	defer value.Destroy()
	return r.retainAndSendReport(ctx, value)
}

var _ relay.HostRenewReceiptChannel = relayChannel{}

var _ relay.HostRenewAdoptionReceiptChannel = relayChannel{}

var _ relay.AdoptionReceiptChannel = relayChannel{}

var _ relay.CustodyReceiptChannel = relayChannel{}

// sendSignedReport retries only terminal observations, never permission to do
// more work. Every attempt sends the same signed bytes and original claim
// generation. A temporary reporting failure must not rerun the external effect.
// The caller persists terminal observations before sending. This inner loop
// retains identical signed bytes; later recovery freshly attests the stored facts.
//
// accepted is true only when the claim still held; recorded is true when the
// control plane kept a terminal observation for a claim it no longer holds
// (a late receipt). A recorded receipt settles the durable report, but it is
// not acceptance: the job may be re-offered as a new attempt, which needs
// whatever the original kept for it (B4-O1).
func (r relayChannel) sendSignedReport(ctx context.Context, req *transport.ReportJobResultRequest) (accepted, recorded bool, err error) {
	switch req.Outcome {
	case transport.JobOutcomeExecuted, transport.JobOutcomeVerified,
		transport.JobOutcomeVerifyFailed, transport.JobOutcomeFailed:
	default:
		resp, err := r.c.ReportJobResult(ctx, req)
		if err != nil {
			return false, false, err
		}
		return resp.Accepted, false, nil
	}

	// Bound each RPC as well as the whole reporting window so a stuck channel
	// cannot occupy an agent worker indefinitely. Backoff includes jitter to
	// avoid synchronized retries when many agents lose the same control plane.
	reportCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	delay := 250 * time.Millisecond
	for attempt := 0; ; attempt++ {
		if err := reportCtx.Err(); err != nil {
			return false, false, err
		}
		callCtx, endCall := context.WithTimeout(reportCtx, 10*time.Second)
		resp, err := r.c.ReportJobResult(callCtx, req)
		endCall()
		if err == nil {
			return resp.Accepted, resp.ReceiptRecorded, nil
		}
		if ctxErr := reportCtx.Err(); ctxErr != nil {
			return false, false, ctxErr
		}
		switch status.Code(err) {
		case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted:
		default:
			return false, false, err
		}
		if attempt == 5 {
			return false, false, err
		}
		jitter, err := crypto.RandomBytes(1)
		if err != nil {
			return false, false, err
		}
		timer := time.NewTimer(delay/2 + time.Duration(jitter[0])*(delay/2)/256)
		select {
		case <-reportCtx.Done():
			timer.Stop()
			return false, false, reportCtx.Err()
		case <-timer.C:
		}
		delay = min(2*delay, 4*time.Second)
	}
}

func (r relayChannel) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now().UTC()
}

// SignJobCSR sends a locally generated CSR up for signing (epic B2).
//
// This method is what makes relayChannel satisfy relay.CSRSigner, and its
// absence would be silent: the renewal executor checks for the interface and
// refuses the work when it is missing, so a build without this method would
// claim renewal jobs and fail every one of them with a message about the build
// rather than about the estate. That is the D2 defect class — a capability
// shipped and never reachable — which is exactly what this epic's sibling fix
// went and repaired one layer up.
func (r relayChannel) SignJobCSR(ctx context.Context, jobID int64, attempt int, csrDER []byte) ([]byte, []byte, string, error) {
	resp, err := r.c.SignJobCSR(ctx, &transport.SignJobCSRRequest{
		JobID: jobID, Attempt: attempt, CSRDER: csrDER,
	})
	if err != nil {
		return nil, nil, "", err
	}
	noteSignedLifetime(resp.CertificatePEM, r.clock())
	return resp.CertificatePEM, resp.ChainPEM, resp.Fingerprint, nil
}

// SignJobCSRWithKeyAttestation sends a CSR whose key the host's TPM holds
// with the TPM's attestation of that key (TPM-O1); the control plane verifies
// it under the profile's roots before signing.
func (r relayChannel) SignJobCSRWithKeyAttestation(ctx context.Context, jobID int64, attempt int, csrDER, keyAttestation []byte) ([]byte, []byte, string, error) {
	resp, err := r.c.SignJobCSR(ctx, &transport.SignJobCSRRequest{
		JobID: jobID, Attempt: attempt, CSRDER: csrDER, KeyAttestation: keyAttestation,
	})
	if err != nil {
		return nil, nil, "", err
	}
	noteSignedLifetime(resp.CertificatePEM, r.clock())
	return resp.CertificatePEM, resp.ChainPEM, resp.Fingerprint, nil
}

var _ relay.AttestedCSRSigner = relayChannel{}

// SignJobCSRWithHeldKeyProof sends a CSR with this host's proof that it holds the key of
// the certificate it reported.
func (r relayChannel) SignJobCSRWithHeldKeyProof(ctx context.Context, jobID int64, attempt int, csrDER, keyAttestation []byte, proof transport.HeldKeyProof) ([]byte, []byte, string, error) {
	resp, err := r.c.SignJobCSR(ctx, &transport.SignJobCSRRequest{
		JobID: jobID, Attempt: attempt, CSRDER: csrDER, KeyAttestation: keyAttestation, HeldKeyProof: &proof,
	})
	if err != nil {
		return nil, nil, "", err
	}
	noteSignedLifetime(resp.CertificatePEM, r.clock())
	return resp.CertificatePEM, resp.ChainPEM, resp.Fingerprint, nil
}

var _ relay.HeldKeyCSRSigner = relayChannel{}

// RecoverJobCertificate asks for the certificate the control plane already
// signed for a job whose appliance installed it and kept no request to sign
// again, naming the installed certificate (PANOS-O1).
func (r relayChannel) RecoverJobCertificate(ctx context.Context, jobID int64, attempt int, installedDER []byte) ([]byte, []byte, string, error) {
	resp, err := r.c.SignJobCSR(ctx, &transport.SignJobCSRRequest{
		JobID: jobID, Attempt: attempt, InstalledCertificateDER: installedDER,
	})
	if err != nil {
		return nil, nil, "", err
	}
	return resp.CertificatePEM, resp.ChainPEM, resp.Fingerprint, nil
}

var _ relay.JobCertificateRecoverer = relayChannel{}

// SignJobSSHKey has the control plane certify an access gateway session's
// per-session SSH key for the job attempt the gateway holds (A254). Without
// it the gateway refuses SSH sessions rather than serving them uncertified.
func (r relayChannel) SignJobSSHKey(ctx context.Context, jobID int64, attempt int, publicKey []byte) ([]byte, error) {
	resp, err := r.c.SignJobSSHKey(ctx, &transport.SignJobSSHKeyRequest{JobID: jobID, Attempt: attempt, PublicKey: publicKey})
	if err != nil {
		return nil, err
	}
	return resp.Certificate, nil
}

var _ accessgateway.SSHKeySigner = relayChannel{}

// UploadSessionRecording sends one chunk of a held session's recording
// (A255). A refusal the control plane will repeat (the recording is sealed,
// the job is not this gateway's, the chunk does not fit) stops the recording
// rather than holding the session on retries.
func (r relayChannel) UploadSessionRecording(ctx context.Context, jobID int64, attempt, seq int, chunk []byte, final bool) error {
	resp, err := r.c.UploadSessionRecording(ctx, &transport.UploadSessionRecordingRequest{JobID: jobID, Attempt: attempt, Seq: seq, Chunk: chunk, Final: final})
	if err != nil {
		switch status.Code(err) {
		case codes.FailedPrecondition, codes.PermissionDenied, codes.InvalidArgument, codes.Unimplemented:
			return accessgateway.ErrRecordingStopped
		}
		return err
	}
	if resp.Stopped || !resp.Accepted {
		return accessgateway.ErrRecordingStopped
	}
	return nil
}

var _ accessgateway.RecordingUploader = relayChannel{}
