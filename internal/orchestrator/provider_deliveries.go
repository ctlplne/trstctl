// SPDX-License-Identifier: BUSL-1.1

package orchestrator

// What Core knows of the Provider's deliveries to outside systems: the outbox
// destinations and keys, the payloads of the requests that are not events, and the
// repair of accepted work whose outbox entry was not committed. The work itself is
// ee/providerservices.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// DestinationBillingSync is the outbox destination of a customer's signed
// usage period pushed to a billing target (MSP-2).
const DestinationBillingSync = "provider.billing_sync"

// BillingSyncPushKey is the outbox idempotency key of one customer's period
// for one target: the same period can be queued only once, and the receiver
// sees the same key on every retry.
func BillingSyncPushKey(targetID string, periodStart time.Time) string {
	return "billing-sync:" + targetID + ":" + periodStart.UTC().Format(time.RFC3339)
}

func billingSyncAlertKey(kind, targetID string, periodStart time.Time) string {
	return kind + ":" + targetID + ":" + periodStart.UTC().Format(time.RFC3339)
}

// EnqueueBillingSyncAlertTx records the one alert of a failed or held
// delivery in the command's transaction.
func (o *Orchestrator) EnqueueBillingSyncAlertTx(ctx context.Context, tx pgx.Tx, tenantID, kind string, push projections.BillingSyncPushEvent) (bool, error) {
	if o.outbox == nil {
		return false, errors.New("orchestrator: billing sync alert outbox is unavailable")
	}
	period := push.PeriodStart.UTC().Format("2006-01-02") + " to " + push.PeriodEnd.UTC().Format("2006-01-02")
	detail := "The usage period " + period + " for billing target " + push.TargetID
	switch kind {
	case notify.KindBillingSyncHeld:
		detail += " was not sent because it cannot be signed: " + strings.TrimSpace(push.Reason)
	default:
		detail += " could not be delivered: " + strings.TrimSpace(push.Reason)
	}
	key := billingSyncAlertKey(kind, push.TargetID, push.PeriodStart)
	payload, err := json.Marshal(notify.Alert{
		Kind: kind, TenantID: tenantID, OperationID: key, Severity: notify.AlertSeverityWarning,
		Subject: "billing target " + push.TargetID, Detail: detail,
	})
	if err != nil {
		return false, err
	}
	return o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: notify.DestinationBillingSync, IdempotencyKey: key, Payload: payload})
}

// reconcileBillingSync re-enqueues a queued period's delivery, or a held or
// failed period's alert, whose transaction appended the event but did not
// commit the outbox entry.
func (o *Orchestrator) reconcileBillingSync(ctx context.Context, ev events.Event) (bool, error) {
	var push projections.BillingSyncPushEvent
	if err := json.Unmarshal(ev.Data, &push); err != nil {
		return false, fmt.Errorf("decode retained billing sync push: %w", err)
	}
	if err := projections.ValidateBillingSyncPushEvent(ev.Type, push); err != nil {
		return false, err
	}
	inserted := false
	err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		var err error
		switch ev.Type {
		case projections.EventBillingSyncQueued:
			inserted, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
				TenantID: ev.TenantID, Destination: DestinationBillingSync,
				IdempotencyKey: BillingSyncPushKey(push.TargetID, push.PeriodStart), Payload: ev.Data,
			})
		case projections.EventBillingSyncHeld:
			inserted, err = o.EnqueueBillingSyncAlertTx(ctx, tx, ev.TenantID, notify.KindBillingSyncHeld, push)
		case projections.EventBillingSyncFailed:
			inserted, err = o.EnqueueBillingSyncAlertTx(ctx, tx, ev.TenantID, notify.KindBillingSyncFailed, push)
		}
		return err
	})
	return inserted, err
}

// DestinationPSATicket is the outbox destination of one PSA ticket operation
// (MSP-3): open, add a note, or close a customer's ticket in a PSA target.
const DestinationPSATicket = "provider.psa_ticket"

// PSATicketOpKey is the outbox key of one ticket operation: one open and one
// close per generation, one note per alert.
func PSATicketOpKey(targetID, alertKey string, generation int, op, alertRef string) string {
	key := "psa-ticket:" + targetID + ":" + crypto.SHA256Hex([]byte(alertKey))[:24] + ":" + strconv.Itoa(generation) + ":" + op
	if op == store.PSATicketOpUpdate {
		key += ":" + crypto.SHA256Hex([]byte(alertRef))[:24]
	}
	return key
}

// EnqueuePSATicketAlertTx records the one alert of a failed or held
// delivery in the command's transaction.
func (o *Orchestrator) EnqueuePSATicketAlertTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, outcome projections.PSATicketEvent) (bool, error) {
	key := notify.KindPSATicketFailed + ":" + eventID
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindPSATicketFailed, TenantID: tenantID, OperationID: key, Severity: notify.AlertSeverityWarning,
		Subject: "PSA target " + outcome.TargetID,
		Detail:  "The PSA ticket operation " + outcome.Op + " for " + outcome.AlertKey + " failed: " + strings.TrimSpace(outcome.Reason),
	})
	if err != nil {
		return false, err
	}
	return o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: notify.DestinationBillingSync, IdempotencyKey: key, Payload: payload})
}

// reconcilePSATicket re-enqueues an operation still in flight, or a failed
// operation's alert, whose transaction appended the event but did not commit
// the outbox entry.
func (o *Orchestrator) reconcilePSATicket(ctx context.Context, ev events.Event) (bool, error) {
	var t projections.PSATicketEvent
	if err := json.Unmarshal(ev.Data, &t); err != nil {
		return false, fmt.Errorf("decode retained PSA ticket event: %w", err)
	}
	if err := projections.ValidatePSATicketEvent(ev.Type, t); err != nil {
		return false, err
	}
	inserted := false
	err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		cur, found, err := store.PSATicketForTx(ctx, tx, ev.TenantID, t.TargetID, t.AlertKey)
		if err != nil || !found || cur.Generation != t.Generation {
			return err
		}
		if ev.Type == projections.EventPSATicketRecorded {
			if !t.OK {
				inserted, err = o.EnqueuePSATicketAlertTx(ctx, tx, ev.TenantID, ev.ID, t)
			}
			return err
		}
		inFlight := (t.Op == store.PSATicketOpOpen && cur.Status == store.PSATicketOpening) ||
			(t.Op == store.PSATicketOpClose && cur.Status == store.PSATicketClosing) ||
			(t.Op == store.PSATicketOpUpdate && cur.LastAlertRef == t.AlertRef && (cur.Status == store.PSATicketOpening || cur.Status == store.PSATicketOpen))
		if !inFlight {
			return nil
		}
		inserted, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: ev.TenantID, Destination: DestinationPSATicket,
			IdempotencyKey: PSATicketOpKey(t.TargetID, t.AlertKey, t.Generation, t.Op, t.AlertRef), Payload: ev.Data})
		return err
	})
	return inserted, err
}

// DestinationRMMInventory is the outbox destination of one inventory of a
// customer's devices in an RMM target (MSP-9): list them under the mapped
// organization, map them to the customer's agents, report agent health back.
const DestinationRMMInventory = "provider.rmm_inventory"

// RMMInventoryRequest is the payload of an inventory.
type RMMInventoryRequest struct {
	TargetID string    `json:"target_id"`
	Bucket   time.Time `json:"bucket"`
}

// RMMInventoryKey is the outbox key of one inventory: one per customer,
// target and sweep interval.
func RMMInventoryKey(targetID string, bucket time.Time) string {
	return "rmm-inventory:" + targetID + ":" + bucket.UTC().Format(time.RFC3339)
}

// DestinationRMMAction is the outbox destination of one agent action run
// through an RMM on a customer's device (MSP-9): install, upgrade or remove.
const DestinationRMMAction = "provider.rmm_action"

// RMMActionKey is the outbox key of one requested action: the request's own
// event.
func RMMActionKey(eventID string) string { return "rmm-action:" + eventID }

// reconcileRMMAction re-enqueues the request still in flight whose
// transaction appended the event but did not commit its outbox entry.
func (o *Orchestrator) reconcileRMMAction(ctx context.Context, ev events.Event) (bool, error) {
	var req projections.RMMDeviceEvent
	if err := json.Unmarshal(ev.Data, &req); err != nil {
		return false, fmt.Errorf("decode retained RMM action: %w", err)
	}
	if err := projections.ValidateRMMDeviceEvent(ev.Type, req); err != nil {
		return false, err
	}
	inserted := false
	err := o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		cur, found, err := store.RMMDeviceForTx(ctx, tx, ev.TenantID, req.TargetID, req.DeviceID)
		if err != nil || !found || cur.ActionEventID != ev.ID || cur.ActionStatus != store.RMMActionRequested {
			return err
		}
		inserted, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: ev.TenantID, Destination: DestinationRMMAction,
			IdempotencyKey: RMMActionKey(ev.ID), Payload: ev.Data})
		return err
	})
	return inserted, err
}

// DestinationDocRecord is the outbox destination of one sync of a
// customer's documentation record in a documentation target (MSP-14).
const DestinationDocRecord = "provider.doc_record"

// DocRecordRequest is one sync: the target and the interval it belongs to.
type DocRecordRequest struct {
	TargetID string    `json:"target_id"`
	Bucket   time.Time `json:"bucket"`
}

// DocRecordKey is the outbox key of one sync: one per customer, target and
// interval.
func DocRecordKey(targetID string, bucket time.Time) string {
	return "doc-record:" + targetID + ":" + bucket.UTC().Format(time.RFC3339)
}
