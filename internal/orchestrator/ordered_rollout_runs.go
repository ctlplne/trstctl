// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// rolloutFenceWait is how long a change of a run waits for another change of the
// same certificate. Most take milliseconds; one that signs takes longer, and then
// the caller hears that the certificate is busy.
const rolloutFenceWait = 5 * time.Second

// withOrderedRolloutFence lets one change of the runs of a certificate happen at
// a time, on the shared side of the tenant's service fence as every change is.
func (o *Orchestrator) withOrderedRolloutFence(ctx context.Context, tenantID, identityID string, fn func(context.Context) error) error {
	if o.store.IdentityIssuanceFenceHeld(ctx, tenantID, identityID) {
		return fn(ctx)
	}
	ctx, release, err := o.store.BeginTenantService(ctx, tenantID)
	if err != nil {
		return err
	}
	defer release()
	for until := time.Now().Add(rolloutFenceWait); ; {
		started := false
		err := o.store.WithIdentityIssuanceFence(ctx, tenantID, identityID, func(ctx context.Context) error {
			started = true
			return fn(ctx)
		})
		if started || !errors.Is(err, store.ErrIdentityIssuanceBusy) || time.Now().After(until) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// LoadOrderedRolloutRun returns a run with the order that it started with.
func (o *Orchestrator) LoadOrderedRolloutRun(ctx context.Context, tenantID, runID string) (orderedrollout.Plan, orderedrollout.Run, store.OrderedRolloutRun, error) {
	row, err := o.store.GetOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil {
		return orderedrollout.Plan{}, orderedrollout.Run{}, row, err
	}
	var plan orderedrollout.Plan
	var run orderedrollout.Run
	if err := json.Unmarshal(row.Plan, &plan); err != nil {
		return plan, run, row, fmt.Errorf("orchestrator: decode the order of run %s: %w", runID, err)
	}
	if err := json.Unmarshal(row.State, &run); err != nil {
		return plan, run, row, fmt.Errorf("orchestrator: decode run %s: %w", runID, err)
	}
	return plan, run, row, nil
}

// StartOrderedRolloutRun records a new run. The same run ID is the same renewal:
// a repeated start changes nothing.
func (o *Orchestrator) StartOrderedRolloutRun(ctx context.Context, tenantID string, plan orderedrollout.Plan, run orderedrollout.Run, by string) error {
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	return o.withOrderedRolloutFence(ctx, tenantID, plan.IdentityID, func(ctx context.Context) error {
		if _, err := o.store.GetOrderedRolloutRun(ctx, tenantID, run.ID); err == nil {
			return nil
		} else if !store.IsNotFound(err) {
			return err
		}
		run.Sequence = 1
		return o.RecordOrderedRolloutRun(ctx, tenantID, raw, orderedrollout.Run{}, run, OrderedRolloutChange{Happened: "started", By: by})
	})
}

// ApplyOrderedRollout moves a run by one thing that happened and records the
// result. Every change of a run goes through here, one at a time for its
// certificate, so two replicas and an agent's report cannot overwrite each other.
func (o *Orchestrator) ApplyOrderedRollout(ctx context.Context, tenantID, runID, by string, in orderedrollout.Input) (orderedrollout.Run, error) {
	row, err := o.store.GetOrderedRolloutRun(ctx, tenantID, runID)
	if err != nil {
		return orderedrollout.Run{}, err
	}
	var out orderedrollout.Run
	err = o.withOrderedRolloutFence(ctx, tenantID, row.IdentityID, func(ctx context.Context) error {
		plan, run, row, err := o.LoadOrderedRolloutRun(ctx, tenantID, runID)
		if err != nil {
			return err
		}
		next, err := orderedrollout.Apply(plan, run, in, time.Now().UTC().Truncate(time.Microsecond))
		if err != nil {
			return err
		}
		out = next
		if next.Sequence == run.Sequence {
			return nil
		}
		reason := in.Reason
		if in.Report != nil {
			reason = ""
		}
		if err := o.RecordOrderedRolloutRun(ctx, tenantID, row.Plan, run, next, OrderedRolloutChange{Happened: string(in.Kind), By: by, Reason: reason}); err != nil {
			return err
		}
		// After a take-back nothing renews by itself until a person starts again.
		if in.Kind == orderedrollout.InputTakeBack {
			return o.HoldOrderedRollout(ctx, tenantID, next.RolloutID, "the last run was taken back; start a run when the cause is corrected")
		}
		return nil
	})
	return out, err
}
