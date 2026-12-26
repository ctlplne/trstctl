// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/notify/ticket"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The record of the tickets trstctl has in ServiceNow and Jira. Every step is an
// itsm.ticket.recorded event; the read model is its projection.

// Destinations of the calls on a ticket that exists.
const (
	DestinationITSMJiraClose  = "itsm.jira.close"
	DestinationITSMTicketRead = "itsm.ticket.read"
)

// caseClaimLease is how long one delivery keeps a case's ticket to itself before
// another notice of the same case may open it: longer than one delivery runs.
const caseClaimLease = 30 * time.Second

// ticketStepEventID gives a step that happens once an ID derived from the ticket, so
// that it is found again however old the ticket is and a retry records it once.
func ticketStepEventID(tenantID, ticketID, step string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("itsm-ticket-"+step+"\x00"+tenantID+"\x00"+ticketID)).String()
}

func (o *Orchestrator) recordTicketStepTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, step projections.ITSMTicketRecorded) error {
	payload, err := json.Marshal(step)
	if err != nil {
		return err
	}
	var ev events.Event
	found := false
	if eventID != "" {
		if ev, found, err = o.log.EventByID(ctx, eventID); err != nil {
			return err
		}
	}
	if !found {
		ev, err = o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventITSMTicketRecorded, TenantID: tenantID, Data: payload})
		if err != nil {
			return err
		}
	}
	if ev.TenantID != tenantID || ev.Type != projections.EventITSMTicketRecorded {
		return fmt.Errorf("%w: ticket step changed", store.ErrIdempotencyConflict)
	}
	return o.proj.ApplyTx(ctx, tx, ev)
}

// RecordTicketStep records one step of a ticket. The step that opened it keeps a
// derived event ID, so the system's own record ID is not lost with the queue row.
func (o *Orchestrator) RecordTicketStep(ctx context.Context, tenantID string, step projections.ITSMTicketRecorded) error {
	eventID := ""
	if step.Step == store.ITSMStepOpened {
		eventID = ticketStepEventID(tenantID, step.TicketID, step.Step)
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return o.recordTicketStepTx(ctx, tx, tenantID, eventID, step)
	})
}

// OpenedTicket returns what was recorded when the system returned the ticket.
func (o *Orchestrator) OpenedTicket(ctx context.Context, tenantID, ticketID string) (projections.ITSMTicketRecorded, bool, error) {
	var out projections.ITSMTicketRecorded
	ev, found, err := o.log.EventByID(ctx, ticketStepEventID(tenantID, ticketID, store.ITSMStepOpened))
	if err != nil || !found {
		return out, false, err
	}
	if ev.TenantID != tenantID || ev.Type != projections.EventITSMTicketRecorded {
		return out, false, nil
	}
	if err := json.Unmarshal(ev.Data, &out); err != nil || out.TicketID != ticketID {
		return out, false, fmt.Errorf("orchestrator: read the record of ticket %s: %w", ticketID, err)
	}
	return out, true, nil
}

// ClaimCaseTicket decides what one notice does about its case's ticket. An advisory
// lock over channel and case makes the answer one at a time on every replica, so a
// case has one ticket whatever the order of notices, retries and restarts.
func (o *Orchestrator) ClaimCaseTicket(ctx context.Context, tenantID string, c ticket.Claim) (ticket.Decision, error) {
	var out ticket.Decision
	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
			"itsm-case|"+tenantID+"|"+c.ChannelID+"|"+c.CaseKey); err != nil {
			return err
		}
		cur, found, err := store.LatestCaseTicketTx(ctx, tx, tenantID, c.ChannelID, c.CaseKey)
		if err != nil {
			return err
		}
		worse := found && (c.Mark > cur.Mark)
		generation := 1
		if found {
			generation = cur.Generation
		}
		switch {
		case !found:
		case cur.CaseEnded && cur.AlertRef == c.AlertRef:
			out = ticket.Decision{Action: ticket.Nothing, TicketID: cur.ID}
			return nil
		case cur.CaseEnded || cur.Status == store.ITSMTicketFailed:
			generation++
		case cur.Status == store.ITSMTicketOpening:
			since := time.Since(cur.UpdatedAt)
			if (cur.AlertRef != c.AlertRef && since < caseClaimLease) || (c.System == itsm.Jira && since < ticket.JiraSearchLag) {
				out = ticket.Decision{Action: ticket.Busy}
				return nil
			}
		case cur.AlertRef == c.AlertRef || !worse:
			out = ticket.Decision{Action: ticket.Nothing, TicketID: cur.ID}
			return nil
		case cur.Status == store.ITSMTicketOpen:
			out = ticket.Decision{Action: ticket.AddNote, TicketID: cur.ID, ExternalID: cur.ExternalID, System: cur.System}
			return nil
		default:
			generation++ // a person closed it, and the case got worse since
		}
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("itsm-case-ticket\x00"+tenantID+"\x00"+c.ChannelID+"\x00"+c.CaseKey+
			"\x00"+fmt.Sprint(generation))).String()
		out = ticket.Decision{Action: ticket.Create, TicketID: id}
		return o.recordTicketStepTx(ctx, tx, tenantID, "", projections.ITSMTicketRecorded{TicketID: id, System: c.System,
			Step: store.ITSMStepOpening, ChannelID: c.ChannelID, CaseKey: c.CaseKey, Generation: generation,
			CertificateID: c.CertificateID, Summary: c.Summary, Severity: c.Severity, Mark: c.Mark, AlertRef: c.AlertRef})
	})
	return out, err
}

// EndTicketCase records that a ticket's case is over and, when the ticket is open,
// queues its close.
func (o *Orchestrator) EndTicketCase(ctx context.Context, tenantID string, t store.ITSMTicket) error {
	if t.Status == store.ITSMTicketOpening {
		if time.Since(t.UpdatedAt) < time.Hour {
			return nil // it is closed once it exists
		}
		if err := o.RecordTicketStep(ctx, tenantID, projections.ITSMTicketRecorded{TicketID: t.ID, System: t.System,
			Step: store.ITSMStepFailed, Reason: "The case ended before the ticket could be opened."}); err != nil {
			return err
		}
	}
	if t.Status == store.ITSMTicketOpen {
		if _, err := o.CloseTicket(ctx, tenantID, t.ID, "trstctl: the case this ticket was opened for has ended.", ""); err != nil {
			return err
		}
	}
	return o.RecordTicketStep(ctx, tenantID, projections.ITSMTicketRecorded{TicketID: t.ID, System: t.System, Step: store.ITSMStepEnded})
}

// TicketReadKeyPrefix and TicketReadKeySuffix surround a ticket ID in the outbox key of
// its read: one for each ticket and hour.
const TicketReadKeyPrefix = "itsm-ticket-read:"

// TicketReadKeySuffix names the hour of the read.
func TicketReadKeySuffix(now time.Time) string { return ":" + now.UTC().Format("2006010215") }

// QueueTicketRead queues one read of an open ticket's state for the given hour.
func (o *Orchestrator) QueueTicketRead(ctx context.Context, tenantID, ticketID string, now time.Time) error {
	payload, err := json.Marshal(ServiceNowCloseRequest{TicketID: ticketID})
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: DestinationITSMTicketRead,
			IdempotencyKey: TicketReadKeyPrefix + ticketID + TicketReadKeySuffix(now), Payload: payload})
		return err
	})
}

// TicketKept reports whether the ticket was requested since trstctl keeps records of
// tickets, so that only its recorded ID may name it.
func (o *Orchestrator) TicketKept(ctx context.Context, tenantID, ticketID string) (bool, error) {
	ev, found, err := o.log.EventByID(ctx, ticketStepEventID(tenantID, ticketID, store.ITSMStepOpening))
	return found && ev.TenantID == tenantID, err
}

// TicketRequestedAt is when a ServiceNow ticket was asked for.
func (o *Orchestrator) TicketRequestedAt(ctx context.Context, tenantID, ticketID string) (time.Time, bool, error) {
	ev, found, err := o.log.EventByID(ctx, serviceNowTicketEventID(tenantID, ticketID))
	if err != nil || !found || ev.TenantID != tenantID || ev.Type != EventITSMTicketRequested {
		return time.Time{}, false, err
	}
	return ev.Time, true, nil
}
