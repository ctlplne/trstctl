// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// RetryNotification keeps the original receiver command and delivery key.
// The manual request has its own identity so losing the SQL commit after
// publication cannot turn a repeated request into a second delivery cycle.
func (o *Orchestrator) RetryNotification(ctx context.Context, tenant string, id int64, key string) error {
	actor, ok := events.ActorFromContext(ctx)
	if !ok || actor.Subject == "" || key == "" || o.log == nil || o.proj == nil {
		return errors.New("orchestrator: notification retry requires an attributed command and event log")
	}
	eventID := "notification-retry:" + crypto.SHA256Hex([]byte(tenant+"\x00"+key))
	return o.withTenantCommand(ctx, tenant, func(ctx context.Context, tx pgx.Tx) error {
		request, target, eligible, err := o.store.LockNotificationRetryCommandTx(ctx, tx, tenant, id)
		if err != nil || !eligible {
			return err
		}
		e, found, err := o.log.EventByID(ctx, eventID)
		if err != nil {
			return err
		}
		if !found {
			if target.Destination == notify.DestinationApproval {
				if err := notify.CheckApprovalRequest(ctx, o.store, tx, tenant, target.IdempotencyKey, target.Payload); err != nil {
					return err
				}
			}
			payload, err := json.Marshal(request)
			if err != nil {
				return err
			}
			e, err = o.log.Append(ctx, events.Event{TenantID: tenant, Type: projections.EventNotificationRetryRequested, ID: eventID, Data: payload})
			if err != nil {
				return err
			}
		}
		var retained store.NotificationRetry
		if e.ID != eventID || e.Type != projections.EventNotificationRetryRequested || e.TenantID != tenant || e.Actor == nil || e.Actor.Subject != actor.Subject || json.Unmarshal(e.Data, &retained) != nil || retained != request {
			return store.ErrIdempotencyConflict
		}
		return o.proj.ApplyTx(ctx, tx, e)
	})
}
