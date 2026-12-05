// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

type retainedLifecycleQuarantinePeriod struct {
	tenantID string
	start    uint64
	end      uint64
	failedAt uint64
}

// retainedLifecycleQuarantinePlan names the tenant lifecycle intervals whose
// retained data cannot be projected. Replay records a marker as it enters an
// interval; offboard clears that marker before a new interval starts.
type retainedLifecycleQuarantinePlan struct {
	periods []retainedLifecycleQuarantinePeriod
}

func (p *retainedLifecycleQuarantinePlan) recordForEvent(
	ctx context.Context, tx pgx.Tx, event events.Event, quarantine *tenantPoisonQuarantine,
) error {
	if p == nil || quarantine == nil {
		return nil
	}
	for _, period := range p.periods {
		if period.tenantID != event.TenantID || event.Sequence < period.start || event.Sequence >= period.end {
			continue
		}
		if !quarantine.known[event.TenantID] {
			if err := quarantine.record(ctx, tx, event.TenantID, period.failedAt, "projection_rejected"); err != nil {
				return err
			}
			quarantine.known[event.TenantID] = true
		}
		return nil
	}
	return nil
}

func (p *retainedLifecycleQuarantinePlan) contains(event events.Event) bool {
	if p == nil {
		return false
	}
	for _, period := range p.periods {
		if period.tenantID == event.TenantID && event.Sequence >= period.start && event.Sequence < period.end {
			return true
		}
	}
	return false
}

// classifyRetainedTenantLifecycle classifies a pinned source cut before replay.
// It delays durable quarantine for an old, offboarded lifecycle until replay
// reaches that interval, so warm boot cannot revive the old marker. A current
// lifecycle is recorded immediately, including when SQL has passed the event.
func classifyRetainedTenantLifecycle(
	ctx context.Context, log *events.Log, head uint64,
	quarantine *tenantPoisonQuarantine,
	observe func(events.Event) (bool, error),
) (*retainedLifecycleQuarantinePlan, error) {
	plan := &retainedLifecycleQuarantinePlan{}
	if quarantine == nil {
		err := replayProjectionThrough(ctx, log, 0, head, func(event events.Event) error {
			_, err := observe(event)
			return err
		})
		return plan, err
	}
	if !quarantine.resolutionsLoaded {
		// Every replay classifies lifecycles first, so this one read gives
		// each of them the audited resolutions up to the same cut.
		if err := quarantine.loadResolutions(ctx, log, head); err != nil {
			return nil, err
		}
		quarantine.resolutionsLoaded = true
	}
	blocked := make(map[string]bool)
	seen := make(map[string]bool)
	periodStart := make(map[string]uint64)
	activePeriod := make(map[string]int)
	err := replayProjectionThrough(ctx, log, 0, head, func(event events.Event) error {
		if uuid.Validate(event.TenantID) != nil {
			_, err := observe(event)
			return err
		}
		if quarantine.resolutionSkips(event) {
			return nil
		}
		if !seen[event.TenantID] {
			present, err := quarantine.durablyQuarantined(ctx, nil, event.TenantID)
			if err != nil {
				return err
			}
			blocked[event.TenantID] = present
			if present {
				quarantine.known[event.TenantID] = true
			}
			seen[event.TenantID] = true
		}
		if periodStart[event.TenantID] == 0 {
			periodStart[event.TenantID] = event.Sequence
		}
		if event.Type == EventTenantOffboarded {
			if index, ok := activePeriod[event.TenantID]; ok {
				plan.periods[index].end = event.Sequence
				delete(activePeriod, event.TenantID)
			}
			if _, err := observe(event); err != nil {
				return err
			}
			blocked[event.TenantID] = false
			periodStart[event.TenantID] = 0
			return nil
		}
		if blocked[event.TenantID] {
			return nil
		}
		_, observeErr := observe(event)
		if observeErr == nil {
			return nil
		}
		// The retained lifecycle observers read only this event and their
		// tenant-local in-memory history; they do not access key custody or
		// external services. Classify their rejection at this shared boundary.
		if !tenantConfinedApplyFailure(event, errors.Join(ErrTenantProjectionData, observeErr)) {
			return observeErr
		}
		plan.periods = append(plan.periods, retainedLifecycleQuarantinePeriod{
			tenantID: event.TenantID, start: periodStart[event.TenantID],
			end: math.MaxUint64, failedAt: event.Sequence,
		})
		activePeriod[event.TenantID] = len(plan.periods) - 1
		blocked[event.TenantID] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, period := range plan.periods {
		if period.end != math.MaxUint64 {
			continue
		}
		if err := quarantine.record(ctx, nil, period.tenantID, period.failedAt, "projection_rejected"); err != nil {
			return nil, err
		}
		quarantine.known[period.tenantID] = true
	}
	return plan, nil
}
