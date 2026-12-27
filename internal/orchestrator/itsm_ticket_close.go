// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/itsm"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// EventITSMTicketCloseRequested records a served request to close a ticket that
// trstctl opened. The outbox row is the call to ServiceNow or Jira.
const EventITSMTicketCloseRequested = "itsm.ticket.close_requested"

// ErrTicketNotOpenedHere means no ticket with that ID was opened from this tenant.
var ErrTicketNotOpenedHere = errors.New("orchestrator: no ticket was opened from trstctl with this id")

// ErrTicketCloseConflict means the ticket is already being closed with other notes.
var ErrTicketCloseConflict = errors.New("orchestrator: this ticket is already being closed with other notes")

// ErrTicketCloseThere means trstctl cannot name the ticket's record safely.
var ErrTicketCloseThere = errors.New("orchestrator: trstctl cannot tell which record is this ticket")

// ServiceNowTicketCloseKey is the outbox key of a ticket's close: one for each ticket.
func ServiceNowTicketCloseKey(ticketID string) string { return "servicenow-ticket-close:" + ticketID }

func ticketCloseEventID(tenantID, ticketID string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("itsm-ticket-close\x00"+tenantID+"\x00"+ticketID)).String()
}

// ticketCloseKey is ServiceNowTicketCloseKey for a ticket's first close request, and
// names the request again for one that followed a failed close.
func ticketCloseKey(ticketID, eventID, tenantID string) string {
	key := ServiceNowTicketCloseKey(ticketID)
	if eventID != ticketCloseEventID(tenantID, ticketID) {
		key += ":" + eventID
	}
	return key
}

func ticketCloseDestination(system string) string {
	if system == itsm.Jira {
		return DestinationITSMJiraClose
	}
	return DestinationITSMServiceNowClose
}

// closeRequest is what the worker needs to close the ticket. A ticket from before
// trstctl kept records is known only by the event that asked for it.
func (o *Orchestrator) closeRequest(ctx context.Context, tenantID, ticketID string) (ServiceNowCloseRequest, store.ITSMTicket, error) {
	row, found, err := o.store.GetITSMTicket(ctx, tenantID, ticketID)
	if err != nil {
		return ServiceNowCloseRequest{}, row, err
	}
	request := ServiceNowCloseRequest{TicketID: ticketID}
	if row.System == itsm.Jira {
		request.System = itsm.Jira
	}
	opened, known, err := o.log.EventByID(ctx, serviceNowTicketEventID(tenantID, ticketID))
	if err != nil {
		return request, row, err
	}
	if known && opened.Type == EventITSMTicketRequested && opened.TenantID == tenantID {
		var original ServiceNowTicketRequest
		if err := json.Unmarshal(opened.Data, &original); err != nil || original.ID != ticketID {
			return request, row, fmt.Errorf("orchestrator: read the request of ticket %s: %w", ticketID, err)
		}
		request.InstanceURL, request.Table, request.TokenRef = original.InstanceURL, original.Table, original.TokenRef
		request.CorrelationID, request.AllowPrivateEndpoint = original.CorrelationID, original.AllowPrivateEndpoint
		request.PrivateEgressCIDRs = original.PrivateEgressCIDRs
		// Without a record the close has to search by the correlation ID.
		if !found && !itsm.SafeQueryValue(original.CorrelationID) {
			return request, row, ErrTicketCloseThere
		}
		return request, row, nil
	}
	if !found {
		return request, row, ErrTicketNotOpenedHere
	}
	return request, row, nil
}

// maxTicketCloseRequests bounds how often one ticket is asked to be closed.
const maxTicketCloseRequests = 1000

// ticketCloseRequest is the event ID of the close that this call speaks of, and its event
// where it exists. The requests of a ticket are numbered. An open ticket takes a new one:
// it was never asked, its last close failed, or somebody opened it again. Otherwise the
// last request stands, so that repeating it changes nothing.
func (o *Orchestrator) ticketCloseRequest(ctx context.Context, tenantID, ticketID, status string) (string, events.Event, bool, error) {
	var lastID string
	var last events.Event
	id := ticketCloseEventID(tenantID, ticketID)
	for n := 1; n <= maxTicketCloseRequests; n++ {
		event, found, err := o.log.EventByID(ctx, id)
		if err != nil {
			return "", events.Event{}, false, err
		}
		if !found {
			if lastID != "" && status != store.ITSMTicketOpen {
				return lastID, last, true, nil
			}
			return id, events.Event{}, false, nil
		}
		lastID, last = id, event
		id = uuid.NewSHA1(uuid.NameSpaceOID, []byte(ticketCloseEventID(tenantID, ticketID)+"\x00"+strconv.Itoa(n))).String()
	}
	return "", events.Event{}, false, fmt.Errorf("%w: the ticket was asked to close %d times", ErrTicketCloseConflict, maxTicketCloseRequests)
}

// CloseTicket queues the close of a ticket that trstctl opened. The system, the record
// and the credential come from the ticket's own record, never from the caller, so a
// close reaches only that record. A second close with the same notes changes nothing;
// with other notes it is refused, unless the first one failed.
func (o *Orchestrator) CloseTicket(ctx context.Context, tenantID, ticketID, closeNotes, transition string) (ITSMTicketQueued, error) {
	ticketID, closeNotes = strings.TrimSpace(ticketID), strings.TrimSpace(closeNotes)
	if ticketID == "" || closeNotes == "" {
		return ITSMTicketQueued{}, errors.New("orchestrator: a ticket id and close notes are required")
	}
	request, row, err := o.closeRequest(ctx, tenantID, ticketID)
	if err != nil {
		return ITSMTicketQueued{}, err
	}
	request.CloseNotes, request.Transition = closeNotes, strings.TrimSpace(transition)
	payload, err := json.Marshal(request)
	if err != nil {
		return ITSMTicketQueued{}, err
	}
	var ev events.Event
	var outboxID int64
	var key string
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id, retained, found, err := o.ticketCloseRequest(ctx, tenantID, ticketID, row.Status)
		if err != nil {
			return err
		}
		key = ticketCloseKey(ticketID, id, tenantID)
		if found {
			if string(retained.Data) != string(payload) {
				return ErrTicketCloseConflict
			}
			ev = retained
		} else if ev, err = o.log.Append(ctx, events.Event{ID: id, Type: EventITSMTicketCloseRequested, TenantID: tenantID, Data: payload}); err != nil {
			return err
		}
		if ev.ID != id || ev.TenantID != tenantID {
			return fmt.Errorf("%w: ticket closure changed", store.ErrIdempotencyConflict)
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		if !found && row.ID != "" && row.Status != store.ITSMTicketClosed {
			step := projections.ITSMTicketRecorded{TicketID: ticketID, System: row.System, Step: store.ITSMStepClosing}
			if err := o.recordTicketStepTx(ctx, tx, tenantID, "", step); err != nil {
				return err
			}
		}
		if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: ticketCloseDestination(request.System),
			IdempotencyKey: key, Payload: payload}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT id FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`, tenantID, key).Scan(&outboxID)
	})
	if err != nil {
		return ITSMTicketQueued{}, err
	}
	system := row.System
	if system == "" {
		system = itsm.ServiceNow
	}
	return ITSMTicketQueued{ID: ticketID, TenantID: tenantID, Provider: system, Destination: ticketCloseDestination(system),
		Table: request.Table, Status: "queued", OutboxID: outboxID, IdempotencyKey: key, CreatedAt: ev.Time}, nil
}
