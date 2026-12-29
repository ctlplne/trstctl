// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// What a run did to the records beside itself. A take-back puts the old certificate
// into service again, and the inventory, renewal planning and the expiry alerts read
// that from the delivery receipts, as after any other rollback.

// recordRolloutTakeBack records that the old certificate is in service again where the
// run put it back, and retires the new certificate once nothing is meant to serve it.
func (s *Server) recordRolloutTakeBack(ctx context.Context, tenantID string, plan orderedrollout.Plan, run orderedrollout.Run) error {
	if run.Old == nil {
		return nil
	}
	// The inventory of a certificate is that of its key home, where its renewal job
	// recorded the new one.
	job := run.Jobs[orderedrollout.JobKey(plan.KeyHome, orderedrollout.PhaseUndo)]
	if job != nil && job.State == orderedrollout.JobDone {
		if err := s.recordRolloutRestore(ctx, tenantID, plan, run, job); err != nil {
			return err
		}
	}
	// A run that was taken back, or ended before any server was switched, leaves the
	// certificate from before in service. This runs before the run is cleaned up, so a
	// stop in between is made good by the next turn.
	if run.Step == orderedrollout.StepUndone || run.Step == orderedrollout.StepEnded && len(run.Switched) == 0 {
		if err := s.recordKeptCertificate(ctx, tenantID, run); err != nil {
			return err
		}
	}
	if run.Step != orderedrollout.StepUndone || run.New == nil || leftNewInService(plan, run) {
		return nil
	}
	// The new certificate is not revoked by itself. It is in service nowhere, so its
	// end needs nobody, and it replaces nothing.
	signed, err := s.store.GetCertificateByFingerprint(ctx, tenantID, run.New.Fingerprint)
	if store.IsNotFound(err) || (err == nil && signed.Status != "active") {
		return nil
	}
	if err != nil {
		return err
	}
	return s.orch.SupersedeCertificate(ctx, tenantID, signed.Fingerprint, signed.Serial, "", run.EndedAt)
}

func (s *Server) recordRolloutRestore(ctx context.Context, tenantID string, plan orderedrollout.Plan, run orderedrollout.Run, job *orderedrollout.Job) error {
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("ordered-rollout-restore\x00"+tenantID+"\x00"+run.ID)).String()
	if _, err := s.store.GetConnectorDeliveryReceipt(ctx, tenantID, id); err == nil {
		return nil
	} else if !store.IsNotFound(err) {
		return err
	}
	d, err := s.issuanceDispatch()
	if err != nil {
		return err
	}
	home, _, _ := plan.Destination(plan.KeyHome)
	reason := "rolled_back"
	if slices.ContainsFunc(job.Units, func(u orderedrollout.Unit) bool { return slices.Contains(u.Active, run.Old.Fingerprint) }) {
		reason = "rolled_back_and_reverified"
	}
	identity := run.IdentityID
	payload := projections.ConnectorDeliveryRecorded{ID: id, IdentityID: &identity, Destination: "connector.rollback",
		Connector: home.Connector, Target: home.TargetName, Fingerprint: run.Old.Fingerprint,
		Status: servedstatus.ConnectorRolledBack, Reason: reason, Attempts: 1, IdempotencyKey: "rollout:" + run.ID + ":restore"}
	version, record := payload.AtTarget(plan.KeyHome, run.StartedAt)
	return d.appendProjectedVersion(ctx, tenantID, projections.EventConnectorDeliveryRecorded, version, record)
}

// leftNewInService says that a person left a server out of a take-back, so it may
// still serve the new certificate.
func leftNewInService(plan orderedrollout.Plan, run orderedrollout.Run) bool {
	return slices.ContainsFunc(run.LeftOut, func(l orderedrollout.LeftOutUnit) bool {
		_, mode, _ := plan.Destination(l.DestinationID)
		return mode == orderedrollout.ModeServe && slices.Contains(run.Switched, l.DestinationID)
	})
}
