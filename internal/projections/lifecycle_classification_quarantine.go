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

// retainedLifecycleClassifier classifies retained history in source order. It
// keeps what it knows about each tenant, so that a later pass goes on with the
// newer events only.
type retainedLifecycleClassifier struct {
	plan         *retainedLifecycleQuarantinePlan
	observe      func(events.Event) (bool, error)
	blocked      map[string]bool
	seen         map[string]bool
	periodStart  map[string]uint64
	activePeriod map[string]int
}

func newRetainedLifecycleClassifier(observe func(events.Event) (bool, error)) *retainedLifecycleClassifier {
	return &retainedLifecycleClassifier{
		plan: &retainedLifecycleQuarantinePlan{}, observe: observe,
		blocked: map[string]bool{}, seen: map[string]bool{},
		periodStart: map[string]uint64{}, activePeriod: map[string]int{},
	}
}

// classifyRetainedTenantLifecycle classifies a pinned source cut before replay.
// It delays durable quarantine for an old, offboarded lifecycle until replay
// reaches that interval, so warm boot cannot revive the old marker. A current
// lifecycle is recorded immediately, including when SQL has passed the event.
func classifyRetainedTenantLifecycle(
	ctx context.Context, log *events.Log, head uint64,
	quarantine *tenantPoisonQuarantine,
	observe func(events.Event) (bool, error),
) (*retainedLifecycleClassifier, error) {
	classifier := newRetainedLifecycleClassifier(observe)
	if quarantine == nil {
		err := replayProjectionThrough(ctx, log, 0, head, func(event events.Event) error {
			_, err := observe(event)
			return err
		})
		return classifier, err
	}
	if !quarantine.resolutionsLoaded {
		// Every replay classifies lifecycles first, so this one read gives
		// each of them the audited resolutions up to the same cut.
		if err := quarantine.loadResolutions(ctx, log, head); err != nil {
			return nil, err
		}
		quarantine.resolutionsLoaded = true
	}
	err := replayProjectionThrough(ctx, log, 0, head, func(event events.Event) error {
		return classifier.visit(ctx, quarantine, event)
	})
	if err != nil {
		return nil, err
	}
	return classifier, classifier.finish(ctx, quarantine)
}

func (c *retainedLifecycleClassifier) visit(ctx context.Context, quarantine *tenantPoisonQuarantine, event events.Event) error {
	if uuid.Validate(event.TenantID) != nil {
		_, err := c.observe(event)
		return err
	}
	if quarantine.resolutionSkips(event) {
		return nil
	}
	if !c.seen[event.TenantID] {
		present, err := quarantine.durablyQuarantined(ctx, nil, event.TenantID)
		if err != nil {
			return err
		}
		c.blocked[event.TenantID] = present
		if present {
			quarantine.known[event.TenantID] = true
		}
		c.seen[event.TenantID] = true
	}
	if c.periodStart[event.TenantID] == 0 {
		c.periodStart[event.TenantID] = event.Sequence
	}
	if event.Type == EventTenantOffboarded {
		if index, ok := c.activePeriod[event.TenantID]; ok {
			c.plan.periods[index].end = event.Sequence
			delete(c.activePeriod, event.TenantID)
		}
		if _, err := c.observe(event); err != nil {
			return err
		}
		c.blocked[event.TenantID] = false
		c.periodStart[event.TenantID] = 0
		return nil
	}
	if c.blocked[event.TenantID] {
		return nil
	}
	_, observeErr := c.observe(event)
	if observeErr == nil {
		return nil
	}
	// The retained lifecycle observers read only this event and their
	// tenant-local in-memory history; they do not access key custody or
	// external services. Classify their rejection at this shared boundary.
	if !tenantConfinedApplyFailure(event, errors.Join(ErrTenantProjectionData, observeErr)) {
		return observeErr
	}
	c.plan.periods = append(c.plan.periods, retainedLifecycleQuarantinePeriod{
		tenantID: event.TenantID, start: c.periodStart[event.TenantID],
		end: math.MaxUint64, failedAt: event.Sequence,
	})
	c.activePeriod[event.TenantID] = len(c.plan.periods) - 1
	c.blocked[event.TenantID] = true
	return nil
}

// finish records the quarantine of every lifecycle that is still open and
// cannot be projected.
func (c *retainedLifecycleClassifier) finish(ctx context.Context, quarantine *tenantPoisonQuarantine) error {
	for _, period := range c.plan.periods {
		if period.end != math.MaxUint64 {
			continue
		}
		if err := quarantine.record(ctx, nil, period.tenantID, period.failedAt, "projection_rejected"); err != nil {
			return err
		}
		quarantine.known[period.tenantID] = true
	}
	return nil
}
