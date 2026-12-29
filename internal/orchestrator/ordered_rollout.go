// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"

	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/projections"
)

func (o *Orchestrator) emitOrderedRollout(ctx context.Context, tenantID, eventType string, payload any) error {
	if o == nil || o.log == nil || o.store == nil {
		return errors.New("ordered rollouts are not configured")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, eventType, tenantID, data)
	return err
}

// ErrOrderedRolloutChanged refuses a change of the orders of a certificate that
// somebody else changed in the same moment.
var ErrOrderedRolloutChanged = errors.New("somebody else changed the ordered rollout of this certificate in the meantime: read it again")

// SaveOrderedRollout records an order at its next revision. One certificate has
// one order: a second one, or a revision that another person has recorded in the
// meantime, is refused before anything is recorded.
func (o *Orchestrator) SaveOrderedRollout(ctx context.Context, tenantID string, saved projections.OrderedRolloutSaved) error {
	return o.withOrderedRolloutFence(ctx, tenantID, saved.IdentityID, func(ctx context.Context) error {
		now, found, err := o.store.OrderedRolloutForIdentity(ctx, tenantID, saved.IdentityID)
		switch {
		case err != nil:
			return err
		case found && now.ID == saved.ID && now.Revision == saved.Revision-1, !found && saved.Revision == 1:
			return o.emitOrderedRollout(ctx, tenantID, projections.EventOrderedRolloutSaved, saved)
		case found && now.ID == saved.ID && now.Revision == saved.Revision && sameJSON(now.Plan, saved.Plan):
			return nil // the same command again, after its answer was lost
		}
		return ErrOrderedRolloutChanged
	})
}

// HoldOrderedRollout holds automatic runs of an order, or lets them again.
func (o *Orchestrator) HoldOrderedRollout(ctx context.Context, tenantID, id, why string) error {
	return o.emitOrderedRollout(ctx, tenantID, projections.EventOrderedRolloutHeld, projections.OrderedRolloutHeld{ID: id, Why: why})
}

// ErrOrderedRolloutRunning refuses to end an order whose run has changed
// destinations: the others would keep another certificate.
var ErrOrderedRolloutRunning = errors.New("a run has changed destinations already: take it back or let it finish, then end the rollout")

// EndOrderedRollout ends an order and, before anything was changed, its open
// run. No run can start in between.
func (o *Orchestrator) EndOrderedRollout(ctx context.Context, tenantID, identityID string, ended projections.OrderedRolloutEnded) error {
	return o.withOrderedRolloutFence(ctx, tenantID, identityID, func(ctx context.Context) error {
		runs, err := o.store.ListOrderedRolloutRuns(ctx, tenantID, ended.ID, true, 100)
		if err != nil {
			return err
		}
		for _, run := range runs {
			switch step := orderedrollout.Step(run.Step); {
			case step.Over():
			case step != orderedrollout.StepCheck && step != orderedrollout.StepKey:
				return ErrOrderedRolloutRunning
			default:
				if _, err := o.ApplyOrderedRollout(ctx, tenantID, run.ID, ended.By, orderedrollout.Input{Kind: orderedrollout.InputEnd}); err != nil {
					return err
				}
			}
		}
		return o.emitOrderedRollout(ctx, tenantID, projections.EventOrderedRolloutEnded, ended)
	})
}

// RecordOrderedRolloutKeyCopy records that a copy of a key was made, by its digests.
func (o *Orchestrator) RecordOrderedRolloutKeyCopy(ctx context.Context, tenantID string, copied projections.OrderedRolloutKeyCopyRecorded) error {
	return o.emitOrderedRollout(ctx, tenantID, projections.EventOrderedRolloutKeyCopy, copied)
}

// OrderedRolloutChange is what happened to a run, by whom and why.
type OrderedRolloutChange struct {
	Happened, By, Reason string
}

// RecordOrderedRolloutRun records the whole state of a run after a change. The
// reasons that people wrote travel apart from the state, so that they can be erased.
func (o *Orchestrator) RecordOrderedRolloutRun(ctx context.Context, tenantID string, plan json.RawMessage, before, run orderedrollout.Run, change OrderedRolloutChange) error {
	recorded := projections.OrderedRolloutRunRecorded{RunID: run.ID, Happened: change.Happened, By: change.By, Reason: change.Reason, Plan: plan}
	run, recorded.KeptUnits = orderedrollout.SinceLast(before, run)
	for i := range run.LeftOut {
		by := ""
		if change.Happened == string(orderedrollout.InputLeaveOut) && i == len(run.LeftOut)-1 {
			by = change.By
		}
		recorded.LeftOut = append(recorded.LeftOut, projections.OrderedRolloutLeftOut{DestinationID: run.LeftOut[i].DestinationID,
			UnitID: run.LeftOut[i].UnitID, Reason: run.LeftOut[i].Reason, By: by})
		run.LeftOut[i].Reason = ""
	}
	state, err := json.Marshal(run)
	if err != nil {
		return err
	}
	recorded.State = state
	return o.emitOrderedRollout(ctx, tenantID, projections.EventOrderedRolloutRun, recorded)
}
