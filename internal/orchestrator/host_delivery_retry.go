// SPDX-License-Identifier: BUSL-1.1
package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

const EventHostDeliveryRetryRequested = "connector.host_retry.requested"

// RetryHostDelivery authorizes one more attempt of a signed, failed handoff.
// The original receipt stays failed until a new signed listener check arrives.
func (o *Orchestrator) RetryHostDelivery(ctx context.Context, tenantID, receiptID string, review store.HostDeliveryRetry) error {
	data, err := json.Marshal(struct {
		ReceiptID string `json:"receipt_id"`
		store.HostDeliveryRetry
	}{receiptID, review})
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		server, err := o.store.RequeueServerDeliveryTx(ctx, tx, tenantID, receiptID, review)
		if err != nil {
			return err
		}
		if !server {
			if err := o.store.RequeueHostDeliveryTx(ctx, tx, tenantID, receiptID, review); err != nil {
				return err
			}
		}
		_, err = o.log.Append(ctx, events.Event{Type: EventHostDeliveryRetryRequested, TenantID: tenantID, Data: data})
		return err
	})
}
