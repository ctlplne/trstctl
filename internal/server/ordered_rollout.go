// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// The worker side of ordered rollouts: a renewal of a certificate that has one
// starts a run instead of renewing a single destination, and the run's state
// says which work is wanted. Work goes through the outbox under keys made from
// the run, so a control plane that stops anywhere, or two that run at once, queue
// each job once.

const (
	orderedRolloutSweep = 2 * time.Second
	orderedRolloutBatch = 200
	// A run that waits for its rollout's approved destinations to come back
	// is moved at most this many times in one sweep.
	orderedRolloutMoves = 32
)

var errOrderedRolloutRunOpen = errors.New("server: a run of the ordered rollout is already under way")

// startOrderedRollout hands a renewal to the ordered rollout of the identity, if
// it has one, and reports whether it took the work. Every renewal of an identity
// passes here, whatever asked for it: there is no other way past the order.
func (d *issuanceDispatcher) startOrderedRollout(ctx context.Context, tenantID string, ident store.Identity,
	predecessor store.Certificate, run rotationRunEvidence, binding *store.OperationApprovalIssuanceBinding, idemKey string,
) (bool, error) {
	saved, found, err := d.store.OrderedRolloutForIdentity(ctx, tenantID, ident.ID)
	if err != nil || !found {
		return false, err
	}
	refuse := func(cause error) (bool, error) {
		_ = d.recordRotationRun(ctx, tenantID, run, "failed", cause.Error())
		err := d.orch.Transition(ctx, tenantID, ident.ID, orchestrator.StateRenewalFailed, cause.Error())
		if err != nil && !errors.Is(err, orchestrator.ErrInvalidTransition) {
			return true, err
		}
		return true, nil
	}
	var plan orderedrollout.Plan
	if err := json.Unmarshal(saved.Plan, &plan); err != nil {
		return true, fmt.Errorf("server: decode ordered rollout %s: %w", saved.ID, err)
	}
	runID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("ordered-rollout-run\x00"+tenantID+"\x00"+saved.ID+"\x00"+run.ID)).String()
	if _, err := d.store.GetOrderedRolloutRun(ctx, tenantID, runID); err == nil {
		return true, nil // a redelivery of the renewal that started this run
	} else if !store.IsNotFound(err) {
		return true, err
	}
	compromise := predecessor.Status == "revoked" && predecessor.RevocationReason == string(crypto.RevocationReasonKeyCompromise)
	open, err := d.store.ListOrderedRolloutRuns(ctx, tenantID, saved.ID, true, 20)
	if err != nil {
		return true, err
	}
	for _, row := range open {
		if orderedrollout.Step(row.Step).Over() {
			continue
		}
		if compromise {
			if _, err := d.orch.ApplyOrderedRollout(ctx, tenantID, row.ID, "", orderedrollout.Input{Kind: orderedrollout.InputCompromise}); err != nil {
				return true, err
			}
		}
		next, err := d.orch.ApplyOrderedRollout(ctx, tenantID, row.ID, "", orderedrollout.Input{Kind: orderedrollout.InputOvertaken})
		if err != nil {
			return true, err
		}
		if !next.Step.Over() {
			return refuse(errOrderedRolloutRunOpen)
		}
	}
	// What the person approved must still be there before anything is made.
	if why, err := orderedRolloutChanged(ctx, d.store, tenantID, ident, plan); err != nil {
		return true, err
	} else if why != "" {
		return refuse(fmt.Errorf("server: the ordered rollout %q needs a new approval: %s", saved.Name, why))
	}
	dnsNames, ipAddresses, emailAddresses, uris, renewable := hostRenewalSubject(predecessor)
	if !renewable {
		return refuse(errors.New("server: the names of this certificate cannot be given to a new one"))
	}
	target, err := d.store.GetDeploymentTarget(ctx, tenantID, plan.KeyHome)
	if err != nil {
		return true, err
	}
	intent, _, _, err := d.hostRenewalIntent(ctx, tenantID, ident, target,
		hostRenewalCommonName(dnsNames, ipAddresses, emailAddresses, uris), dnsNames, ipAddresses, emailAddresses, uris,
		predecessor.ID, run.ID, false, binding)
	if err != nil {
		return refuse(err)
	}
	// The job keeps the key that a host renewal of this command has, so that
	// its result closes the same rotation run.
	prepared, err := json.Marshal(preparedKeyHomeRenewal{Key: "host-renew:" + idemKey, Intent: intent})
	if err != nil {
		return true, err
	}
	old := orderedrollout.Certificate{Fingerprint: predecessor.Fingerprint, ChainPEM: crypto.EncodeCertificatePEM(predecessor.CertificateDER)}
	if predecessor.NotAfter != nil {
		old.NotAfter = *predecessor.NotAfter
	}
	started := orderedrollout.Start(plan, runID, run.Trigger, old, compromise, time.Now().UTC().Truncate(time.Microsecond))
	if err := d.takeOverLeftOut(ctx, tenantID, saved.ID, &started); err != nil {
		return true, err
	}
	started.Renewal = prepared
	if err := d.orch.StartOrderedRolloutRun(ctx, tenantID, plan, started, ""); err != nil {
		return true, err
	}
	if saved.HeldWhy != "" {
		if err := d.orch.HoldOrderedRollout(ctx, tenantID, saved.ID, ""); err != nil {
			return true, err
		}
	}
	d.recordAgentRenewalDispatch(ctx, tenantID, ident, target, dnsNames, ipAddresses, emailAddresses, uris)
	return true, nil
}

// takeOverLeftOut keeps what people left out of the last run when that run
// ended without them: its key was gone, or a newer renewal took its place.
func (d *issuanceDispatcher) takeOverLeftOut(ctx context.Context, tenantID, rolloutID string, started *orderedrollout.Run) error {
	rows, err := d.store.ListOrderedRolloutRuns(ctx, tenantID, rolloutID, false, 1)
	if err != nil || len(rows) == 0 || orderedrollout.Step(rows[0].Step) != orderedrollout.StepEnded {
		return err
	}
	_, before, _, err := d.orch.LoadOrderedRolloutRun(ctx, tenantID, rows[0].ID)
	if err != nil {
		return err
	}
	if before.Why == orderedrollout.WhyKeyLost || before.Why == orderedrollout.WhyOvertaken {
		started.TakeOver(before)
	}
	return nil
}

// orderedRolloutChanged says what differs today from what was approved, or "".
func orderedRolloutChanged(ctx context.Context, st *store.Store, tenantID string, ident store.Identity, plan orderedrollout.Plan) (string, error) {
	if deploymentTargetID(ident.Attributes) != plan.KeyHome {
		return "the certificate is now installed at another destination than the one that makes the key", nil
	}
	for _, approved := range plan.Destinations() {
		now, err := st.GetDeploymentTarget(ctx, tenantID, approved.TargetID)
		if store.IsNotFound(err) {
			return "the destination " + approved.TargetName + " is gone", nil
		}
		if err != nil {
			return "", err
		}
		if !now.Enabled {
			return "the destination " + approved.TargetName + " is switched off", nil
		}
		if now.RevisionID != approved.TargetRevision {
			return "the settings of the destination " + approved.TargetName + " changed", nil
		}
		agentID, _, err := orderedRolloutExecutor(ctx, st, tenantID, now)
		if err != nil || agentID != approved.AgentID {
			return "another agent now serves the destination " + approved.TargetName, nil
		}
	}
	return "", nil
}

// orderedRolloutExecutor is the agent that works at a destination, and its role.
func orderedRolloutExecutor(ctx context.Context, st *store.Store, tenantID string, target store.DeploymentTarget) (string, string, error) {
	if !custody.TargetGeneratesKeyOnAppliance(target.Type, target.Config) {
		if id, err := st.ValidateHostTargetAssignment(ctx, tenantID, target.Type, target.Config); err == nil && id != "" {
			return id, "host", nil
		}
	}
	id, err := st.ValidateRelayTargetAssignment(ctx, tenantID, target.Type, target.Config)
	if err == nil && id == "" {
		err = fmt.Errorf("server: no agent is named for destination %s", target.Name)
	}
	return id, "network", err
}

// RunOrderedRollouts is the leader's worker that moves runs forward.
func (s *Server) RunOrderedRollouts(ctx context.Context) {
	if s.store == nil || s.orch == nil || s.outbox == nil {
		return
	}
	ticker := time.NewTicker(orderedRolloutSweep)
	defer ticker.Stop()
	for {
		if err := s.RunOrderedRolloutsOnce(ctx); err != nil && ctx.Err() == nil {
			s.logger.Warn("ordered rollout sweep failed", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RunOrderedRolloutsOnce moves every open run as far as it can go now.
func (s *Server) RunOrderedRolloutsOnce(ctx context.Context) error {
	tenants, err := s.store.OpenOrderedRolloutTenants(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, tenantID := range tenants {
		if ready, err := s.lifecycleTenantReady(ctx, tenantID, "ordered rollout"); err != nil || !ready {
			failures = append(failures, err)
			continue
		}
		runs, err := s.store.ListOrderedRolloutRuns(ctx, tenantID, "", true, orderedRolloutBatch)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, row := range runs {
			if err := s.advanceOrderedRollout(ctx, tenantID, row.ID); err != nil {
				failures = append(failures, fmt.Errorf("run %s: %w", row.ID, err))
			}
		}
	}
	return errors.Join(failures...)
}

func (s *Server) advanceOrderedRollout(ctx context.Context, tenantID, runID string) error {
	_, run, row, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil {
		return err
	}
	apply := func(in orderedrollout.Input) error {
		next, err := s.orch.ApplyOrderedRollout(ctx, tenantID, runID, "", in)
		run = next
		return err
	}
	ident, err := s.store.GetIdentity(ctx, tenantID, row.IdentityID)
	if err != nil {
		return err
	}
	if !run.Step.Over() {
		switch orchestrator.State(ident.Status) {
		case orchestrator.StateRevoked, orchestrator.StateRetired, orchestrator.StateHandedOver:
			err = apply(orderedrollout.Input{Kind: orderedrollout.InputEnd})
		default:
			err = apply(orderedrollout.Input{Kind: orderedrollout.InputTick})
		}
		if err != nil {
			return err
		}
	}
	if !run.Step.Over() && !run.Compromise && run.Old != nil {
		old, err := s.store.GetCertificateByFingerprint(ctx, tenantID, run.Old.Fingerprint)
		if err == nil && old.Status == "revoked" && old.RevocationReason == string(crypto.RevocationReasonKeyCompromise) {
			if err := apply(orderedrollout.Input{Kind: orderedrollout.InputCompromise}); err != nil {
				return err
			}
		}
	}
	if !run.Step.Over() {
		if err := s.reconcileOrderedRolloutJobs(ctx, tenantID, runID); err != nil {
			return err
		}
	}
	for range orderedRolloutMoves {
		plan, current, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
		if err != nil {
			return err
		}
		run = current
		// Before the work of this turn: an ended run is cleaned up, and then gone from the sweep.
		if err := s.recordRolloutTakeBack(ctx, tenantID, plan, run); err != nil {
			return err
		}
		if err := s.noticeOrderedRollout(ctx, tenantID, plan, run); err != nil {
			return err
		}
		work := orderedrollout.Wanted(plan, run, time.Now().UTC())
		for _, w := range work {
			if err := s.doOrderedRolloutWork(ctx, tenantID, plan, runID, w); err != nil {
				return err
			}
		}
		_, after, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
		if err != nil {
			return err
		}
		run = after
		if after.Sequence == current.Sequence {
			break
		}
	}
	if err := s.settleOrderedRolloutIdentity(ctx, tenantID, run); err != nil || run.Step.Over() {
		return err
	}
	return s.noteClosedKeyJob(ctx, tenantID, runID)
}

// settleOrderedRolloutIdentity ends the renewal of an identity whose run ended
// without a certificate in service.
func (s *Server) settleOrderedRolloutIdentity(ctx context.Context, tenantID string, run orderedrollout.Run) error {
	if run.Step != orderedrollout.StepUndone && run.Step != orderedrollout.StepEnded {
		return nil
	}
	state, err := s.orch.State(ctx, tenantID, run.IdentityID)
	if err != nil || state != orchestrator.StateRenewing {
		return err
	}
	// A newer run of the same certificate keeps it renewing.
	rows, err := s.store.ListOrderedRolloutRuns(ctx, tenantID, run.RolloutID, true, 20)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(rows, func(row store.OrderedRolloutRun) bool { return !orderedrollout.Step(row.Step).Over() }) {
		return nil
	}
	err = s.orch.Transition(ctx, tenantID, run.IdentityID, orchestrator.StateRenewalFailed, "the ordered rollout ended: "+run.Why)
	if errors.Is(err, orchestrator.ErrInvalidTransition) {
		return nil
	}
	if err != nil || run.Why != orderedrollout.WhyKeyLost {
		return err
	}
	// Nothing serves the lost key's certificate: renew again by itself.
	return s.orch.Transition(ctx, tenantID, run.IdentityID, orchestrator.StateRenewing,
		"the sealed copies of the key of run "+run.ID+" were gone; renewing again with a new key")
}

// recordKeptCertificate says that the certificate from before a run is still the
// one in service. Signing its successor marked it replaced; without this, the
// next renewal would start from a certificate that no server ever had.
func (s *Server) recordKeptCertificate(ctx context.Context, tenantID string, run orderedrollout.Run) error {
	if run.Old == nil {
		return nil
	}
	old, err := s.store.GetCertificateByFingerprint(ctx, tenantID, run.Old.Fingerprint)
	if store.IsNotFound(err) || (err == nil && old.Status != "superseded") {
		return nil
	}
	if err != nil {
		return err
	}
	plan, _, _, err := s.orch.LoadOrderedRolloutRun(ctx, tenantID, run.ID)
	if err != nil {
		return err
	}
	home, _, ok := plan.Destination(plan.KeyHome)
	if !ok {
		return errors.New("server: the order names no key home")
	}
	key := "ordered-rollout-kept:" + run.ID
	_, err = s.orch.RecordConnectorDeliveryWithEventID(ctx, tenantID, uuid.NewSHA1(uuid.NameSpaceOID, []byte(tenantID+"\x00"+key)).String(),
		store.ConnectorDeliveryReceipt{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(key+"\x00"+tenantID)).String(), IdentityID: &run.IdentityID,
			Destination: orchestrator.DestinationConnectorRollback, Connector: home.Connector, Target: home.TargetName,
			Fingerprint: run.Old.Fingerprint, Status: servedstatus.ConnectorRolledBack, Reason: "ordered_rollout_kept_the_certificate_in_service",
			IdempotencyKey: key})
	if err != nil {
		return err
	}
	return s.orch.RecordInServiceAgain(ctx, tenantID, run.Old.Fingerprint)
}

// signedLeafEnd reads when a signed certificate ends.
func signedLeafEnd(der []byte) (time.Time, error) {
	info, err := certinfo.Inspect(der)
	if err != nil {
		return time.Time{}, err
	}
	return info.NotAfter, nil
}

// orderedRolloutRenewalReason starts the renewal of a certificate with a rollout early
// enough that the run has its overlap and a weekend with a destination that is away.
func orderedRolloutRenewalReason(saved store.OrderedRollout, served store.Certificate, now time.Time) (string, bool, error) {
	var plan orderedrollout.Plan
	if err := json.Unmarshal(saved.Plan, &plan); err != nil {
		return "", false, fmt.Errorf("server: decode ordered rollout %s: %w", saved.ID, err)
	}
	if served.NotBefore == nil || served.NotAfter == nil {
		return "", false, nil
	}
	lead := orderedrollout.RenewalLead(plan.Overlap, served.NotAfter.Sub(*served.NotBefore))
	if now.Before(served.NotAfter.Add(-lead)) {
		return "", false, nil
	}
	return lifecycleFixedRenewalReasonPrefix + served.NotAfter.UTC().Format(time.RFC3339), true, nil
}
