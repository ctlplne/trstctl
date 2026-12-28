// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// PSATicketAlert is one alert a PSA target should see as a ticket.
type PSATicketAlert struct {
	TargetID          string
	AlertKey          string
	Kind              string
	ExternalCompanyID string
	Summary           string
	Note              string
	AlertRef          string
}

// PSATicketAlertEventID is the event that records one alert for one target:
// a retried notification finds it and does nothing.
func PSATicketAlertEventID(tenantID, targetID, alertKey, alertRef string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("psa-ticket-alert\x00"+tenantID+"\x00"+targetID+"\x00"+alertKey+"\x00"+alertRef)).String()
}

func lockPSATicketTx(ctx context.Context, tx pgx.Tx, tenantID, targetID, alertKey string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"psa-ticket|"+tenantID+"|"+targetID+"|"+alertKey)
	return err
}

// QueuePSATicketAlert records an alert against its subject's ticket and
// queues the PSA operation in the same tenant transaction: the subject's
// first alert (or the first after its ticket closed or failed, or after the
// customer moved to another company) opens a ticket of the next generation;
// a later alert while it is open adds a note. The same alert twice is a
// no-op. It reports the operation queued ("" for none).
func (c Commands) QueuePSATicketAlert(ctx context.Context, tenantID string, a PSATicketAlert) (string, error) {
	if !c.HasOutbox() {
		return "", errors.New("orchestrator: PSA ticket outbox is unavailable")
	}
	if strings.TrimSpace(a.AlertRef) == "" {
		return "", errors.New("orchestrator: a PSA ticket alert names the alert it came from")
	}
	eventID := PSATicketAlertEventID(tenantID, a.TargetID, a.AlertKey, a.AlertRef)
	if found, err := c.Recorded(ctx, eventID); err != nil || found {
		return "", err
	}
	queued := ""
	err := c.TenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockPSATicketTx(ctx, tx, tenantID, a.TargetID, a.AlertKey); err != nil {
			return err
		}
		cur, found, err := store.PSATicketForTx(ctx, tx, tenantID, a.TargetID, a.AlertKey)
		if err != nil {
			return err
		}
		ev := projections.PSATicketEvent{TargetID: a.TargetID, AlertKey: a.AlertKey, Kind: a.Kind,
			ExternalCompanyID: a.ExternalCompanyID, Summary: truncateBytes(a.Summary, projections.PSATicketSummaryMax),
			Note: truncateBytes(a.Note, projections.PSATicketNoteMax), AlertRef: a.AlertRef}
		switch {
		case !found:
			ev.Op, ev.Generation = store.PSATicketOpOpen, 1
		case cur.Status == store.PSATicketClosed || cur.Status == store.PSATicketFailed || cur.ExternalCompanyID != a.ExternalCompanyID:
			ev.Op, ev.Generation = store.PSATicketOpOpen, cur.Generation+1
		case cur.LastAlertRef == a.AlertRef:
			return nil
		default:
			ev.Op, ev.Generation, ev.ExternalCompanyID = store.PSATicketOpUpdate, cur.Generation, cur.ExternalCompanyID
		}
		if err := projections.ValidatePSATicketEvent(projections.EventPSATicketRequested, ev); err != nil {
			return fmt.Errorf("orchestrator: %w", err)
		}
		payload, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		appended, err := c.AppendTx(ctx, tx, events.Event{ID: eventID, Type: projections.EventPSATicketRequested, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
		if _, err := c.EnqueueTx(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: orchestrator.DestinationPSATicket,
			IdempotencyKey: orchestrator.PSATicketOpKey(ev.TargetID, ev.AlertKey, ev.Generation, ev.Op, ev.AlertRef), Payload: appended.Data}); err != nil {
			return err
		}
		queued = ev.Op
		return nil
	})
	return queued, err
}

// QueuePSATicketClose queues the close of an open ticket whose condition
// cleared, with the reason; any other state is left alone.
func (c Commands) QueuePSATicketClose(ctx context.Context, tenantID, targetID, alertKey string, generation int, reason string) (bool, error) {
	if !c.HasOutbox() {
		return false, errors.New("orchestrator: PSA ticket outbox is unavailable")
	}
	queued := false
	err := c.TenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockPSATicketTx(ctx, tx, tenantID, targetID, alertKey); err != nil {
			return err
		}
		cur, found, err := store.PSATicketForTx(ctx, tx, tenantID, targetID, alertKey)
		if err != nil || !found || cur.Generation != generation || cur.Status != store.PSATicketOpen {
			return err
		}
		ev := projections.PSATicketEvent{TargetID: targetID, AlertKey: alertKey, Generation: generation, Op: store.PSATicketOpClose,
			Kind: cur.Kind, ExternalCompanyID: cur.ExternalCompanyID, Reason: truncateBytes(reason, 2000)}
		if err := projections.ValidatePSATicketEvent(projections.EventPSATicketRequested, ev); err != nil {
			return fmt.Errorf("orchestrator: %w", err)
		}
		payload, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		appended, err := c.AppendTx(ctx, tx, events.Event{Type: projections.EventPSATicketRequested, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
		queued, err = c.EnqueueTx(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: orchestrator.DestinationPSATicket,
			IdempotencyKey: orchestrator.PSATicketOpKey(targetID, alertKey, generation, store.PSATicketOpClose, ""), Payload: appended.Data})
		return err
	})
	return queued, err
}

// RecordPSATicketOutcome records an operation's outcome: the PSA's ticket ID
// when it opened, or why it failed (with one alert). An outcome for an
// operation no longer in flight is ignored.
func (c Commands) RecordPSATicketOutcome(ctx context.Context, tenantID string, outcome projections.PSATicketEvent) error {
	outcome.Note, outcome.Summary = "", ""
	if err := projections.ValidatePSATicketEvent(projections.EventPSATicketRecorded, outcome); err != nil {
		return fmt.Errorf("orchestrator: %w", err)
	}
	payload, err := json.Marshal(outcome)
	if err != nil {
		return err
	}
	return c.TenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockPSATicketTx(ctx, tx, tenantID, outcome.TargetID, outcome.AlertKey); err != nil {
			return err
		}
		cur, found, err := store.PSATicketForTx(ctx, tx, tenantID, outcome.TargetID, outcome.AlertKey)
		if err != nil || !found || cur.Generation != outcome.Generation || !psaTicketOpInFlight(cur.Status, outcome.Op) {
			return err
		}
		ev, err := c.AppendTx(ctx, tx, events.Event{Type: projections.EventPSATicketRecorded, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
		if !outcome.OK {
			_, err = c.EnqueuePSATicketAlertTx(ctx, tx, tenantID, ev.ID, outcome)
		}
		return err
	})
}

func psaTicketOpInFlight(status, op string) bool {
	switch op {
	case store.PSATicketOpOpen:
		return status == store.PSATicketOpening
	case store.PSATicketOpClose:
		return status == store.PSATicketClosing
	default:
		return status == store.PSATicketOpening || status == store.PSATicketOpen
	}
}
