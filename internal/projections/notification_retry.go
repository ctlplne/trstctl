// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

const EventNotificationRetryRequested = "notification.retry.requested"

func (p *Projector) applyNotificationRetryTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	var request store.NotificationRetry
	if err := decode(e, &request); err != nil {
		return err
	}
	return p.store.ApplyNotificationRetryTx(ctx, tx, e.TenantID, e.ID, request)
}
