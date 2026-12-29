// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// existingBillingSyncStatus reads a period's state in the command's tenant
// transaction ("" when it was never recorded).
func existingBillingSyncStatus(ctx context.Context, tx pgx.Tx, tenantID, targetID string, periodStart time.Time) (status, reason string, err error) {
	err = tx.QueryRow(ctx, `SELECT status, reason FROM provider_billing_sync_pushes
		WHERE tenant_id = $1 AND target_id = $2 AND period_start = $3`, tenantID, targetID, periodStart.UTC()).Scan(&status, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return status, reason, err
}

// QueueBillingSyncPush records a customer's signable period as queued and
// enqueues its delivery in the same tenant transaction. A period already
// queued, delivered or failed is left alone (false), so a second sweep, a
// restart or a retry can never send it twice; a held period moves to queued.
func (c Commands) QueueBillingSyncPush(ctx context.Context, tenantID string, push projections.BillingSyncPushEvent) (bool, error) {
	if err := projections.ValidateBillingSyncPushEvent(projections.EventBillingSyncQueued, push); err != nil {
		return false, fmt.Errorf("orchestrator: %w", err)
	}
	payload, err := json.Marshal(push)
	if err != nil {
		return false, err
	}
	queued := false
	err = c.TenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		status, _, err := existingBillingSyncStatus(ctx, tx, tenantID, push.TargetID, push.PeriodStart)
		if err != nil {
			return err
		}
		if status != "" && status != store.BillingSyncHeld {
			return nil
		}
		ev, err := c.AppendTx(ctx, tx, events.Event{Type: projections.EventBillingSyncQueued, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
		queued, err = c.EnqueueTx(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: orchestrator.DestinationBillingSync,
			IdempotencyKey: orchestrator.BillingSyncPushKey(push.TargetID, push.PeriodStart), Payload: ev.Data,
		})
		return err
	})
	return queued, err
}

// HoldBillingSyncPush records a customer's period that cannot be signed and
// raises one alert for it; nothing is sent. A period already queued,
// delivered or failed is left alone, and a held period is recorded again
// only when its reason changed.
func (c Commands) HoldBillingSyncPush(ctx context.Context, tenantID string, push projections.BillingSyncPushEvent) (bool, error) {
	push.EvidenceJWS, push.Lines = "", nil
	if err := projections.ValidateBillingSyncPushEvent(projections.EventBillingSyncHeld, push); err != nil {
		return false, fmt.Errorf("orchestrator: %w", err)
	}
	payload, err := json.Marshal(push)
	if err != nil {
		return false, err
	}
	held := false
	err = c.TenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		status, reason, err := existingBillingSyncStatus(ctx, tx, tenantID, push.TargetID, push.PeriodStart)
		if err != nil {
			return err
		}
		if (status != "" && status != store.BillingSyncHeld) || (status == store.BillingSyncHeld && reason == push.Reason) {
			return nil
		}
		_, err = c.AppendTx(ctx, tx, events.Event{Type: projections.EventBillingSyncHeld, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
		held = true
		_, err = c.EnqueueBillingSyncAlertTx(ctx, tx, tenantID, notify.KindBillingSyncHeld, push)
		return err
	})
	return held, err
}

// RecordBillingSyncOutcome records a queued period's delivery or terminal
// failure; a failure raises an alert.
func (c Commands) RecordBillingSyncOutcome(ctx context.Context, tenantID string, push projections.BillingSyncPushEvent, delivered bool) error {
	eventType := projections.EventBillingSyncFailed
	if delivered {
		eventType = projections.EventBillingSyncDelivered
	}
	push.EvidenceJWS, push.Lines = "", nil
	if err := projections.ValidateBillingSyncPushEvent(eventType, push); err != nil {
		return fmt.Errorf("orchestrator: %w", err)
	}
	payload, err := json.Marshal(push)
	if err != nil {
		return err
	}
	return c.TenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		status, _, err := existingBillingSyncStatus(ctx, tx, tenantID, push.TargetID, push.PeriodStart)
		if err != nil {
			return err
		}
		if status != store.BillingSyncQueued {
			return nil
		}
		_, err = c.AppendTx(ctx, tx, events.Event{Type: eventType, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
		if !delivered {
			_, err = c.EnqueueBillingSyncAlertTx(ctx, tx, tenantID, notify.KindBillingSyncFailed, push)
		}
		return err
	})
}
