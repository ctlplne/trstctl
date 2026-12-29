// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// maxSealedKeyCopy bounds one sealed private key that a key home sends.
const maxSealedKeyCopy = 16 << 10

func orderedRolloutCopyAAD(tenantID, runID, destinationID string) []byte {
	return []byte("ordered-rollout-copy-v1\x00" + tenantID + "\x00" + runID + "\x00" + destinationID)
}

func (s *Server) issuanceDispatch() (*issuanceDispatcher, error) {
	d, ok := s.obHandler.(*issuanceDispatcher)
	if !ok || d == nil {
		return nil, errors.New("server: ordered rollouts need the issuance worker")
	}
	return d, nil
}

// preparedKeyHomeRenewal is the renewal job of a key home as it was prepared
// when its run started.
type preparedKeyHomeRenewal struct {
	Key    string            `json:"key"`
	Intent RelayDeployIntent `json:"intent"`
}

func keyHomeRenewal(run orderedrollout.Run) (preparedKeyHomeRenewal, error) {
	var out preparedKeyHomeRenewal
	if err := json.Unmarshal(run.Renewal, &out); err != nil || out.Key == "" {
		return out, fmt.Errorf("server: the prepared renewal of run %s cannot be read", run.ID)
	}
	return out, nil
}

func (s *Server) releaseKeyHomeJob(ctx context.Context, tenantID string, run orderedrollout.Run) (bool, error) {
	prepared, err := keyHomeRenewal(run)
	if err != nil {
		return false, err
	}
	return s.store.ReleaseParkedAgentJob(ctx, tenantID, prepared.Key)
}

func (s *Server) doOrderedRolloutWork(ctx context.Context, tenantID string, plan orderedrollout.Plan, runID string, w orderedrollout.Work) error {
	// Read again: an earlier piece of work of this sweep may have moved the run.
	_, run, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil {
		return err
	}
	if !slices.Contains(orderedrollout.Wanted(plan, run, time.Now().UTC()), w) {
		return nil
	}
	apply := func(in orderedrollout.Input) error {
		_, err := s.orch.ApplyOrderedRollout(ctx, tenantID, runID, "", in)
		return err
	}
	sent := orderedrollout.Input{Kind: orderedrollout.InputSent, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation}
	ref := orderedrollout.JobRef{RolloutID: run.RolloutID, RunID: run.ID, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation}
	// Nothing is queued for an agent that would never take it.
	if agentID, kind, needed := rolloutWorkAgent(plan, w); needed {
		gap, err := s.OrderedRolloutAgentGap(ctx, tenantID, agentID, kind)
		if err != nil {
			return err
		}
		if gap != "" {
			job := orderedrollout.Outstanding{DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation,
				KeyHome: w.Kind == orderedrollout.WorkRenew || w.Kind == orderedrollout.WorkRelease}
			return apply(lostRolloutJob(job, gap, true))
		}
	}
	switch w.Kind {
	case orderedrollout.WorkStep, orderedrollout.WorkOffer, orderedrollout.WorkRenew, orderedrollout.WorkRelease:
		off, err := s.orderedRolloutDestinationOff(ctx, tenantID, plan, w.DestinationID, w.Phase)
		if err != nil {
			return err
		}
		if off != "" {
			job := orderedrollout.Outstanding{DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation,
				KeyHome: w.Kind == orderedrollout.WorkRenew || w.Kind == orderedrollout.WorkRelease}
			return apply(lostRolloutJob(job, off, true))
		}
	}
	switch w.Kind {
	case orderedrollout.WorkRevoke:
		if err := s.revokeOrderedRolloutPredecessor(ctx, tenantID, run); err != nil {
			return err
		}
		return apply(orderedrollout.Input{Kind: orderedrollout.InputRevoked})
	case orderedrollout.WorkClose:
		return apply(orderedrollout.Input{Kind: orderedrollout.InputClosed})
	case orderedrollout.WorkCleaned:
		if err := s.store.DeleteOrderedRolloutSealedCopies(ctx, tenantID, run.ID, ""); err != nil {
			return err
		}
		// A key home that never got to the switch keeps no job.
		held := ""
		if prepared, err := keyHomeRenewal(run); err == nil && run.Step != orderedrollout.StepDone {
			held = prepared.Key
		}
		if err := s.store.CancelRunJobs(ctx, tenantID, run.ID, held); err != nil {
			return err
		}
		return apply(orderedrollout.Input{Kind: orderedrollout.InputCleaned})
	case orderedrollout.WorkRelease:
		found, err := s.releaseKeyHomeJob(ctx, tenantID, run)
		if err != nil {
			return err
		}
		if !found {
			return apply(orderedrollout.Input{Kind: orderedrollout.InputKeyFailed, Reason: "the renewal job of the key home is gone"})
		}
		return apply(sent)
	case orderedrollout.WorkRenew:
		// A change since the start is found before a key is made.
		if run.Step == orderedrollout.StepKey {
			// A destination that a person left out gets nothing, so it may be off.
			for _, d := range plan.Destinations() {
				if run.LeftOutWhole(d.TargetID) {
					continue
				}
				off, err := s.orderedRolloutDestinationOff(ctx, tenantID, plan, d.TargetID, orderedrollout.PhaseSwitch)
				if err != nil {
					return err
				}
				if off != "" {
					return apply(orderedrollout.Input{Kind: orderedrollout.InputKeyFailed, Reason: off})
				}
			}
		}
		// After a retry the job that the agent holds its key for is offered again.
		found, err := s.releaseKeyHomeJob(ctx, tenantID, run)
		if err != nil {
			return err
		}
		if !found {
			queued, err := s.queueKeyHomeRenewal(ctx, tenantID, plan, run, w)
			if err != nil {
				return err
			}
			if !queued {
				return apply(orderedrollout.Input{Kind: orderedrollout.InputKeyFailed, Reason: "the renewal job of the key home has ended"})
			}
		}
		return apply(sent)
	case orderedrollout.WorkObserve:
		if plan.Observe == nil || run.New == nil {
			return apply(orderedrollout.Input{Kind: orderedrollout.InputJobFailed, Phase: w.Phase, Generation: w.Generation, Reason: "no place to look from is configured"})
		}
		ref.Phase = w.Phase
		if err := s.queueRolloutJob(ctx, tenantID, run.ID, w, orderedrollout.JobObserve, plan.Observe.AgentID, plan.Observe.AgentRole,
			orderedrollout.ObservePayload{Ref: ref, Address: plan.Observe.Address, ServerName: plan.Observe.ServerName, Expect: run.New.Fingerprint}); err != nil {
			return err
		}
		return apply(sent)
	}
	destination, mode, ok := plan.Destination(w.DestinationID)
	if !ok {
		return fmt.Errorf("server: run %s wants work at a destination that its order does not name", run.ID)
	}
	target := orderedrollout.JobTarget{TargetID: destination.TargetID, TargetName: destination.TargetName,
		TargetRevision: destination.TargetRevision, Connector: destination.Connector, Config: destination.Config,
		CredentialRefs: collectSecretRefs(destination.Config), VerifyAddress: destination.VerifyAddress, VerifyName: destination.VerifyName}
	switch w.Kind {
	case orderedrollout.WorkOffer:
		ref.Phase = w.Phase
		if err := s.queueRolloutJob(ctx, tenantID, run.ID, w, orderedrollout.JobOffer, destination.AgentID, destination.AgentRole,
			orderedrollout.OfferPayload{Ref: ref, Target: target}); err != nil {
			return err
		}
		return apply(sent)
	case orderedrollout.WorkForget:
		ref.Phase = ""
		return s.queueRolloutJob(ctx, tenantID, run.ID, w, orderedrollout.JobOffer, destination.AgentID, destination.AgentRole,
			orderedrollout.OfferPayload{Ref: ref, Target: target, Forget: true})
	}
	payload := orderedrollout.StepPayload{Ref: ref, Target: target, Request: orderedRolloutRequest(plan, run, destination, mode, w.Phase)}
	if w.Phase == orderedrollout.PhaseCheck && destination.TargetID == plan.KeyHome {
		for _, receiver := range run.Copies(plan) {
			named := orderedrollout.Recipient{DestinationID: receiver.TargetID, AgentID: receiver.AgentID}
			if agent, err := s.store.GetAgent(ctx, tenantID, receiver.AgentID); err == nil {
				named.AgentName = agent.Name
			}
			// An address that cannot be read is left out; the offer of the
			// receiver refuses it with the reason.
			named.Device, _ = orderedrollout.CopyDevice(receiver.Connector, receiver.Config, receiver.VerifyAddress)
			payload.Recipients = append(payload.Recipients, named)
		}
	}
	if destination.Copy && (w.Phase == orderedrollout.PhaseAdd || w.Phase == orderedrollout.PhaseSwitch) {
		// The copy is added when the agent takes the job: the queue, which
		// backups hold, keeps none.
		_, err := s.openSealedCopy(ctx, tenantID, run.ID, destination.TargetID)
		if store.IsNotFound(err) {
			return apply(orderedrollout.Input{Kind: orderedrollout.InputKeyLost, DestinationID: w.DestinationID, Phase: w.Phase, Generation: w.Generation})
		}
		if err != nil {
			return err
		}
		payload.SealedCopy = true
	}
	if err := s.queueRolloutJob(ctx, tenantID, run.ID, w, orderedrollout.JobStep, destination.AgentID, destination.AgentRole, payload); err != nil {
		return err
	}
	return apply(sent)
}

// orderedRolloutRequest is the contract's request for one phase at one destination.
func orderedRolloutRequest(plan orderedrollout.Plan, run orderedrollout.Run, destination orderedrollout.Target,
	mode orderedrollout.Mode, phase orderedrollout.Phase,
) orderedrollout.Request {
	request := orderedrollout.Request{RolloutID: run.RolloutID, RunID: run.ID, Phase: phase, TargetID: destination.TargetID,
		TargetRevision: destination.TargetRevision, Config: destination.Config, Old: run.Old, New: run.New,
		WindowOpen: destination.WindowAllowed}
	left := run.LeftOutUnits(destination.TargetID)
	if check := run.Jobs[orderedrollout.JobKey(destination.TargetID, orderedrollout.PhaseCheck)]; check != nil {
		for _, u := range check.Units {
			if !slices.Contains(left, u.ID) {
				request.Units = append(request.Units, u.ID)
			}
		}
	}
	// Only a destination's first check does not know its units yet.
	request.AllUnits = phase == orderedrollout.PhaseCheck && len(request.Units) == 0
	if job := run.Jobs[orderedrollout.JobKey(destination.TargetID, phase)]; job != nil {
		for _, u := range job.Units {
			if u.State != orderedrollout.UnitDone {
				request.Only = append(request.Only, u.ID)
			}
		}
	}
	if phase == orderedrollout.PhaseObserve && mode == orderedrollout.ModeBeside && run.Probe != nil {
		request.Probes = []orderedrollout.Probe{*run.Probe}
	}
	return request
}

// queueRolloutJob puts one job on the queue for the agent that the approval names.
func (s *Server) queueRolloutJob(ctx context.Context, tenantID, runID string, w orderedrollout.Work, kind, agentID, role string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: kind, IdempotencyKey: w.Key(runID),
			Payload: raw, EffectLane: kind + ":" + runID + ":" + w.DestinationID, RequiredAgentRole: role, RequiredAgentID: agentID})
		return err
	})
}

// queueKeyHomeRenewal queues the renewal of the key home with the receivers of
// the copies and their one-time keys. It reports false when a job under this
// renewal's key has ended already.
func (s *Server) queueKeyHomeRenewal(ctx context.Context, tenantID string, plan orderedrollout.Plan, run orderedrollout.Run, w orderedrollout.Work) (bool, error) {
	d, err := s.issuanceDispatch()
	if err != nil {
		return false, err
	}
	prepared, err := keyHomeRenewal(run)
	if err != nil {
		return false, err
	}
	home, _, ok := plan.Destination(plan.KeyHome)
	if !ok {
		return false, errors.New("server: the order names no key home")
	}
	queued, err := s.store.OrderedRolloutQueuedJobs(ctx, tenantID, []string{prepared.Key}, time.Now())
	if err != nil {
		return false, err
	}
	if row, found := queued[prepared.Key]; found && !row.Open {
		// The job ended for good: nothing holds its key any more, so a new job
		// makes a new one.
		if prepared, err = s.replaceKeyHomeRenewal(ctx, d, tenantID, run, prepared, w.Generation); err != nil {
			return false, err
		}
	}
	block := &orderedrollout.RenewBlock{Ref: orderedrollout.JobRef{RolloutID: run.RolloutID, RunID: run.ID, DestinationID: plan.KeyHome, Generation: w.Generation}}
	for _, receiver := range run.Copies(plan) {
		block.Recipients = append(block.Recipients, orderedrollout.Recipient{DestinationID: receiver.TargetID, AgentID: receiver.AgentID, Offer: run.Offers[receiver.TargetID]})
	}
	prepared.Intent.Rollout = block
	if err := d.queueHostRenewal(ctx, tenantID, prepared.Intent, home.AgentRole, home.AgentID, prepared.Key); err != nil {
		return false, err
	}
	return s.store.ReleaseParkedAgentJob(ctx, tenantID, prepared.Key)
}

// replaceKeyHomeRenewal records a further attempt of a renewal whose job ended,
// with its own job name, and makes it the run's renewal.
func (s *Server) replaceKeyHomeRenewal(ctx context.Context, d *issuanceDispatcher, tenantID string, run orderedrollout.Run,
	prepared preparedKeyHomeRenewal, generation int,
) (preparedKeyHomeRenewal, error) {
	old, err := s.store.GetRotationRun(ctx, tenantID, prepared.Intent.RotationRunID)
	if err != nil {
		return prepared, err
	}
	first, _, _ := strings.Cut(old.IdempotencyKey, ":again:")
	key := fmt.Sprintf("%s:again:%d", first, generation)
	attempt := rotationRunEvidence{ID: evidenceID("rotation", tenantID, key, 0), IdentityID: old.IdentityID, Trigger: old.Trigger,
		Reason: old.Reason, PredecessorFingerprint: old.PredecessorFingerprint, IdempotencyKey: key}
	if err := d.recordRotationRun(ctx, tenantID, attempt, "running", ""); err != nil {
		return prepared, err
	}
	// The name that a host renewal of this attempt has, so that its result
	// closes the attempt.
	prepared.Key, prepared.Intent.RotationRunID = "host-renew:renew:"+key, attempt.ID
	raw, err := json.Marshal(prepared)
	if err != nil {
		return prepared, err
	}
	_, err = s.orch.ApplyOrderedRollout(ctx, tenantID, run.ID, "", orderedrollout.Input{Kind: orderedrollout.InputRenewal, Renewal: raw})
	return prepared, err
}

func (s *Server) openSealedCopy(ctx context.Context, tenantID, runID, destinationID string) (json.RawMessage, error) {
	d, err := s.issuanceDispatch()
	if err != nil {
		return nil, err
	}
	kept, err := s.store.OrderedRolloutSealedCopy(ctx, tenantID, runID, destinationID)
	if err != nil {
		return nil, err
	}
	return openTenantValue(ctx, d.tenantCrypto, d.connectorPayloadKey, tenantID, kept, orderedRolloutCopyAAD(tenantID, runID, destinationID))
}

// handOutSealedCopy adds the sealed copy of the key to a step as its agent takes
// it. A copy that is no longer kept ends or stops the run.
func (s *Server) handOutSealedCopy(ctx context.Context, tenantID string, payload []byte) ([]byte, error) {
	var step orderedrollout.StepPayload
	if err := json.Unmarshal(payload, &step); err != nil {
		return nil, err
	}
	if !step.SealedCopy {
		return payload, nil
	}
	sealed, err := s.openSealedCopy(ctx, tenantID, step.Ref.RunID, step.Ref.DestinationID)
	if store.IsNotFound(err) {
		if _, applied := s.orch.ApplyOrderedRollout(ctx, tenantID, step.Ref.RunID, "",
			orderedrollout.Input{Kind: orderedrollout.InputKeyLost, DestinationID: step.Ref.DestinationID,
				Phase: step.Ref.Phase, Generation: step.Ref.Generation}); applied != nil {
			return nil, applied
		}
	}
	if err != nil {
		return nil, err
	}
	step.SealedCopy, step.SealedKey = false, sealed
	return json.Marshal(step)
}

// keyHomeSigned takes in the certificate that was signed for the key home of a
// run. It keeps the sealed copies, records each, and answers that the
// certificate is held until the run reaches the switch.
func (s *Server) keyHomeSigned(ctx context.Context, tenantID string, payload []byte, copies []transport.SealedKeyCopy,
	response *transport.SignJobCSRResponse,
) error {
	var intent RelayDeployIntent
	if json.Unmarshal(payload, &intent) != nil || intent.Rollout == nil {
		return nil
	}
	plan, run, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, intent.Rollout.Ref.RunID)
	if err != nil {
		return status.Error(codes.Unavailable, "the ordered rollout of this renewal cannot be read")
	}
	if !run.KeyHomeMayWork() {
		return status.Error(codes.FailedPrecondition, "the ordered rollout of this renewal has ended")
	}
	if run.Jobs[orderedrollout.JobKey(plan.KeyHome, orderedrollout.PhaseSwitch)] != nil {
		return nil // the switch: hand the certificate over
	}
	if run.Step == orderedrollout.StepKey {
		copied, err := s.keepKeyCopies(ctx, tenantID, run, intent.Rollout.Recipients, copies, response.Fingerprint)
		if err != nil {
			return err
		}
		chain := append(append([]byte(nil), response.CertificatePEM...), response.ChainPEM...)
		der, err := crypto.NormalizeCertificateDER(response.CertificatePEM)
		if err != nil {
			return status.Error(codes.Internal, "the signed certificate cannot be read")
		}
		end, err := signedLeafEnd(der)
		if err != nil {
			return status.Error(codes.Internal, "the signed certificate cannot be read")
		}
		if _, err := s.orch.ApplyOrderedRollout(ctx, tenantID, run.ID, "", orderedrollout.Input{Kind: orderedrollout.InputIssued,
			Certificate: &orderedrollout.Certificate{Fingerprint: response.Fingerprint, ChainPEM: chain, NotAfter: end}, Copied: copied}); err != nil {
			return status.Error(codes.Unavailable, "the ordered rollout could not take the certificate; send the same request again")
		}
	}
	prepared, err := keyHomeRenewal(run)
	if err != nil {
		return status.Error(codes.Internal, "the renewal of this run cannot be read")
	}
	if err := s.store.ParkAgentJob(ctx, tenantID, prepared.Key); err != nil {
		return status.Error(codes.Unavailable, "the job could not be set aside; send the same request again")
	}
	return transport.RolloutHeldError()
}

// keepKeyCopies keeps one sealed copy for every receiver that the job named, and
// records each by its digests. The bytes are in no event.
func (s *Server) keepKeyCopies(ctx context.Context, tenantID string, run orderedrollout.Run, recipients []orderedrollout.Recipient,
	copies []transport.SealedKeyCopy, fingerprint string,
) ([]string, error) {
	d, err := s.issuanceDispatch()
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	var kept []string
	for _, receiver := range recipients {
		at := slices.IndexFunc(copies, func(c transport.SealedKeyCopy) bool {
			return c.DestinationID == receiver.DestinationID && c.AgentID == receiver.AgentID
		})
		if at < 0 || len(copies[at].Sealed) == 0 || len(copies[at].Sealed) > maxSealedKeyCopy || !json.Valid(copies[at].Sealed) {
			return nil, status.Error(codes.InvalidArgument, "send one sealed copy of the key for each receiver that the job names")
		}
		bytes := []byte(copies[at].Sealed)
		sealed, err := sealTenantValue(ctx, d.tenantCrypto, d.connectorPayloadKey, tenantID, bytes, orderedRolloutCopyAAD(tenantID, run.ID, receiver.DestinationID))
		if err != nil {
			return nil, status.Error(codes.Unavailable, "the sealed copy could not be kept; send the same request again")
		}
		err = s.store.PutOrderedRolloutSealedCopy(ctx, tenantID, run.ID, receiver.DestinationID, sealed)
		secret.Wipe(sealed)
		if err != nil {
			return nil, status.Error(codes.Unavailable, "the sealed copy could not be kept; send the same request again")
		}
		if err := s.orch.RecordOrderedRolloutKeyCopy(ctx, tenantID, projections.OrderedRolloutKeyCopyRecorded{RunID: run.ID,
			RolloutID: run.RolloutID, DestinationID: receiver.DestinationID, AgentID: receiver.AgentID, Fingerprint: fingerprint,
			OfferSHA256: crypto.SHA256Hex(receiver.Offer), SealedSHA256: crypto.SHA256Hex(bytes)}); err != nil {
			return nil, status.Error(codes.Unavailable, "the copy of the key could not be recorded; send the same request again")
		}
		kept = append(kept, receiver.DestinationID)
	}
	return kept, nil
}

// keyHomeReported moves a run by what the key home said about its renewal job. It
// answers with the outcome that the lifecycle of the identity should see, or ""
// when the run stays open and the identity goes on renewing.
func (s *Server) keyHomeReported(ctx context.Context, tenantID string, intent RelayDeployIntent, outcome string) (string, error) {
	plan, run, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, intent.Rollout.Ref.RunID)
	if store.IsNotFound(err) {
		return outcome, nil
	}
	if err != nil {
		return "", err
	}
	in := orderedrollout.Input{Kind: orderedrollout.InputKeyInstalled}
	switch {
	case outcome == transport.JobOutcomeExecuted || outcome == transport.JobOutcomeVerified:
	case outcome == transport.JobOutcomeVerifyFailed && plan.Observe != nil:
		// Installed; the fresh connection from the clients' side is the judge.
		outcome = transport.JobOutcomeExecuted
	default:
		in = orderedrollout.Input{Kind: orderedrollout.InputKeyFailed, Reason: "the key home could not renew or install"}
		outcome = ""
	}
	if _, err := s.orch.ApplyOrderedRollout(ctx, tenantID, run.ID, "", in); err != nil {
		return "", err
	}
	if run.Jobs[orderedrollout.JobKey(plan.KeyHome, orderedrollout.PhaseSwitch)] == nil && in.Kind == orderedrollout.InputKeyInstalled {
		return "", nil // a report from before the switch changes nothing
	}
	s.releaseEndedSwitch(ctx, tenantID, run.ID)
	return outcome, nil
}

// keyHomeFailed stops the run of a failed renewal of a key home with the reason
// that its agent gave.
func (s *Server) keyHomeFailed(ctx context.Context, tenantID string, payload []byte, reason string) error {
	var intent RelayDeployIntent
	if json.Unmarshal(payload, &intent) != nil || intent.Rollout == nil {
		return nil
	}
	_, err := s.orch.ApplyOrderedRollout(ctx, tenantID, intent.Rollout.Ref.RunID, "",
		orderedrollout.Input{Kind: orderedrollout.InputKeyFailed, Reason: "the key home could not renew or install: " + reason})
	if store.IsNotFound(err) {
		return nil
	}
	return err
}

// releaseEndedSwitch drops the sealed copies that a finished phase no longer needs.
func (s *Server) releaseEndedSwitch(ctx context.Context, tenantID, runID string) {
	_, run, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil {
		return
	}
	for _, job := range run.Jobs {
		if job.State == orderedrollout.JobDone && (job.Phase == orderedrollout.PhaseAdd || job.Phase == orderedrollout.PhaseSwitch) {
			_ = s.store.DeleteOrderedRolloutSealedCopies(ctx, tenantID, runID, job.DestinationID)
		}
	}
}

// parkKeyHomeJob keeps a failed job of a key home open for a retry by a person,
// instead of letting it be tried again and again.
func (s *Server) parkKeyHomeJob(ctx context.Context, tenantID, idempotencyKey string, payload []byte) {
	var intent RelayDeployIntent
	if json.Unmarshal(payload, &intent) != nil || intent.Rollout == nil {
		return
	}
	if err := s.store.ParkAgentJob(ctx, tenantID, idempotencyKey); err != nil && s.logger != nil {
		s.logger.Warn("a failed renewal of an ordered rollout could not be set aside", "tenant_id", tenantID, "error", err.Error())
	}
}

func isRolloutJob(kind string) bool {
	return kind == orderedrollout.JobOffer || kind == orderedrollout.JobStep || kind == orderedrollout.JobObserve
}

// rolloutJobReport takes the answer of an offer, step or observe job into its
// run. failed says that the agent could not do the job at all.
func (s *Server) rolloutJobReport(ctx context.Context, tenantID, kind string, payload []byte, detail string, failed bool) error {
	var queued struct {
		Ref    orderedrollout.JobRef `json:"ref"`
		Forget bool                  `json:"forget"`
	}
	if err := json.Unmarshal(payload, &queued); err != nil {
		return fmt.Errorf("server: decode a %s job: %w", kind, err)
	}
	if queued.Forget {
		return nil
	}
	in := orderedrollout.Input{Kind: orderedrollout.InputAnswer, DestinationID: queued.Ref.DestinationID,
		Phase: queued.Ref.Phase, Generation: queued.Ref.Generation}
	if kind == orderedrollout.JobObserve {
		in.DestinationID = ""
	}
	if failed {
		in.Kind, in.Reason = orderedrollout.InputJobFailed, "the agent could not do the job"
		if reported, _ := transport.SplitHostDetail(detail); strings.TrimSpace(reported) != "" {
			in.Reason = strings.TrimSpace(reported)
		}
	} else {
		var report orderedrollout.Report
		if json.Unmarshal([]byte(detail), &report) != nil || report.Ref != queued.Ref {
			report = orderedrollout.Report{Error: "the agent's answer does not fit the job"}
		}
		in.Report = &report
	}
	if _, err := s.orch.ApplyOrderedRollout(ctx, tenantID, queued.Ref.RunID, "", in); err != nil && !store.IsNotFound(err) {
		return err
	}
	s.releaseEndedSwitch(ctx, tenantID, queued.Ref.RunID)
	return nil
}

// revokeOrderedRolloutPredecessor revokes the old certificate of a run, as the
// rollout or a compromise asks.
func (s *Server) revokeOrderedRolloutPredecessor(ctx context.Context, tenantID string, run orderedrollout.Run) error {
	if run.Old == nil {
		return nil
	}
	certificate, err := s.store.GetCertificateByFingerprint(ctx, tenantID, run.Old.Fingerprint)
	if store.IsNotFound(err) || (err == nil && certificate.Status == "revoked") {
		return nil
	}
	if err != nil {
		return err
	}
	reason := "superseded"
	if run.Compromise {
		reason = string(crypto.RevocationReasonKeyCompromise)
	}
	_, err = s.orch.BulkRevokeCertificates(ctx, tenantID, "ordered-rollout:"+run.ID,
		crypto.SHA256Hex([]byte("ordered-rollout-revocation\x00"+tenantID+"\x00"+run.ID+"\x00"+certificate.ID+"\x00"+reason)),
		[]string{certificate.ID}, reason, orchestrator.CertificateRevocationChecks{
			Authority: s.certificateRevocationAuthority,
			// The approval of the rollout covers this revocation.
			Authorize: func(context.Context, store.Certificate) error { return nil },
		})
	return err
}
