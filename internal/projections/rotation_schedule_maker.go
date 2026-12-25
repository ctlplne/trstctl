// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
)

// eventActorRef refers to the person or token that caused e, or is empty when e names nobody.
func eventActorRef(e events.Event) string {
	if e.Actor == nil || e.Actor.Subject == "" {
		return ""
	}
	return privacy.SubjectRef(e.TenantID, e.Actor.Subject)
}

// completeRotationSchedules records who made the schedules that an earlier version stored
// without it. A schedule is only ever made, never edited, so its row names the one event.
func (p *Projector) completeRotationSchedules(ctx context.Context, log *events.Log) error {
	open, err := p.store.SecretRotationSchedulesWithoutMaker(ctx)
	if err != nil {
		return err
	}
	for _, schedule := range open {
		made, found, err := log.EventAtSequence(ctx, schedule.EventSequence)
		if err != nil {
			return err
		}
		ref := eventActorRef(made)
		if !found || made.TenantID != schedule.TenantID || made.Type != EventSecretRotationScheduleUpserted || ref == "" {
			continue
		}
		if err := p.store.WithTenantProjection(ctx, schedule.TenantID, func(tx pgx.Tx) error {
			return p.store.SetSecretRotationScheduleMakerTx(ctx, tx, schedule, ref)
		}); err != nil {
			return err
		}
	}
	return nil
}
