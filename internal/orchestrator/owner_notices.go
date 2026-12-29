// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
)

// QueuePersonalNotices queues each notice once, under its OperationID, on the way that
// reaches a named person.
func (o *Orchestrator) QueuePersonalNotices(ctx context.Context, tenantID string, alerts []notify.Alert) error {
	return o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for _, alert := range alerts {
			payload, err := json.Marshal(alert)
			if err != nil {
				return err
			}
			if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: notify.DestinationOwnership,
				IdempotencyKey: alert.OperationID, EffectLane: notify.DestinationOwnership + ":" + alert.OperationID, Payload: payload}); err != nil {
				return err
			}
		}
		return nil
	})
}
