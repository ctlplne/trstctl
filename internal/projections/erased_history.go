// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// WithEventProtectionErasurePlanner supplies current independently verified
// custody to read-model reconstruction. It grants no key creation or removal.
func WithEventProtectionErasurePlanner(planner *eventprivacy.ErasurePlanner) Option {
	return func(p *Projector) { p.eventProtectionErasurePlanner = planner }
}

type projectionErasureKey struct{}
type projectionErasureView struct {
	log  *events.Log
	plan *eventprivacy.ErasurePlan
}

func (p *Projector) withErasedHistory(ctx context.Context, log *events.Log, visit func(context.Context) error) error {
	if p.eventProtectionErasurePlanner == nil {
		return visit(ctx)
	}
	if view, ok := ctx.Value(projectionErasureKey{}).(projectionErasureView); ok {
		if view.log != log {
			return eventprivacy.ErrSource
		}
		return visit(ctx)
	}
	planner := *p.eventProtectionErasurePlanner
	if planner.Policy.Log != log {
		return eventprivacy.ErrSource
	}
	// Building the plan takes each tenant's event-protection lock for a moment.
	// An append or a custody check holding one is waited out, as the tail waits
	// out a busy store step; a busy store is not a reason to stop a tail, a
	// catch-up or a rebuild before it has read anything. Once the visit has
	// started, its error is returned as it is: the visit is not repeated.
	wait := 20 * time.Millisecond
	deadline := time.Now().Add(tailBusyBudget)
	for {
		entered := false
		err := planner.WithPlan(ctx, func(read context.Context, plan *eventprivacy.ErasurePlan) error {
			entered = true
			return visit(context.WithValue(read, projectionErasureKey{}, projectionErasureView{log: log, plan: plan}))
		})
		if err == nil || entered || !errors.Is(err, store.ErrDatastoreBusy) || !time.Now().Before(deadline) {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		wait = min(2*wait, 500*time.Millisecond)
	}
}

func projectionHistoryHead(ctx context.Context, log *events.Log) (uint64, error) {
	if view, ok := ctx.Value(projectionErasureKey{}).(projectionErasureView); ok {
		if view.log != log {
			return 0, eventprivacy.ErrSource
		}
		return view.plan.Head(), nil
	}
	return log.LastSequence(ctx)
}

// Only derived projection callbacks use this adapter. Source policy, audit
// commitments, backup exports and operator source counts retain every record.
func projectionHistoryVisit(ctx context.Context, log *events.Log, visit func(events.Event) error) func(events.Event) error {
	return func(event events.Event) error {
		view, ok := ctx.Value(projectionErasureKey{}).(projectionErasureView)
		if !ok {
			return visit(event)
		}
		if view.log != log {
			return eventprivacy.ErrSource
		}
		return view.plan.WithSource(ctx, event, func(_ context.Context, omit bool) error {
			if omit {
				return ValidateSchemaVersion(event)
			}
			return visit(event)
		})
	}
}

func replayProjectionThrough(ctx context.Context, log *events.Log, from, through uint64, visit func(events.Event) error) error {
	if view, ok := ctx.Value(projectionErasureKey{}).(projectionErasureView); ok && through > view.plan.Head() {
		return eventprivacy.ErrSource
	}
	return log.ReplayThrough(ctx, from, through, projectionHistoryVisit(ctx, log, visit))
}
func replayProjectionTypesThrough(ctx context.Context, log *events.Log, from, through uint64, types []string, visit func(events.Event) error) error {
	if view, ok := ctx.Value(projectionErasureKey{}).(projectionErasureView); ok && through > view.plan.Head() {
		return eventprivacy.ErrSource
	}
	return log.ReplayTypesThrough(ctx, from, through, types, projectionHistoryVisit(ctx, log, visit))
}
func replayProjection(ctx context.Context, log *events.Log, from uint64, visit func(events.Event) error) error {
	head, err := projectionHistoryHead(ctx, log)
	if err != nil {
		return err
	}
	return replayProjectionThrough(ctx, log, from, head, visit)
}

func (p *Projector) rebuildWithPrivacyBarrier(ctx context.Context, log *events.Log) error {
	return p.withErasedHistory(ctx, log, func(read context.Context) error {
		if !p.allowSecretSyncRecoveryBootstrap {
			if err := p.validateSecretSyncRetainedHistory(read, log, false, false); err != nil {
				return err
			}
		}
		if err := p.rebuildFromPlannedHistory(read, log); err != nil {
			return err
		}
		return p.validateSecretSyncRetainedHistory(read, log, true, false)
	})
}

// retainedSourceErased makes only the omission decision under a short-lived
// history/custody check. Normal Apply and checkpoint SQL run after it returns,
// preserving their existing projection lock order. No decision survives a message.
func (p *Projector) retainedSourceErased(ctx context.Context, log *events.Log, event events.Event) (bool, error) {
	planner := p.eventProtectionErasurePlanner
	if planner == nil || planner.Custody == nil {
		return false, nil
	}
	if planner.Policy.Log != log {
		return false, eventprivacy.ErrSource
	}
	var erased bool
	err := planner.WithRetainedSource(ctx, event, func(_ context.Context, omit bool) error {
		if !omit {
			return nil
		}
		if err := ValidateSchemaVersion(event); err != nil {
			return err
		}
		erased = true
		return nil
	})
	return erased, err
}
