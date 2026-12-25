// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventITSMTicketCloseRequested records a served request to resolve a ServiceNow ticket that
// trstctl opened. The outbox row is the call to ServiceNow.
const EventITSMTicketCloseRequested = "itsm.ticket.close_requested"

// ErrTicketNotOpenedHere means no ticket with that ID was opened from this tenant.
var ErrTicketNotOpenedHere = errors.New("orchestrator: no ServiceNow ticket was opened from trstctl with this id")

// ErrTicketCloseConflict means the ticket is already being closed with other notes.
var ErrTicketCloseConflict = errors.New("orchestrator: this ticket is already being closed with other notes")

// ServiceNowTicketCloseKey is the outbox key of a ticket's resolution: one for each ticket.
func ServiceNowTicketCloseKey(ticketID string) string { return "servicenow-ticket-close:" + ticketID }

// CloseServiceNowTicket resolves a ticket that RequestServiceNowTicket opened. The instance, the
// table and the credential come from the ticket's own request, never from the caller, so a close
// reaches only the place the ticket was opened at. A second close with the same notes changes
// nothing; with other notes it is refused.
func (o *Orchestrator) CloseServiceNowTicket(ctx context.Context, tenantID, ticketID, closeNotes string) (ITSMTicketQueued, error) {
	ticketID, closeNotes = strings.TrimSpace(ticketID), strings.TrimSpace(closeNotes)
	if ticketID == "" || closeNotes == "" {
		return ITSMTicketQueued{}, errors.New("orchestrator: a ticket id and close notes are required")
	}
	opened, found, err := o.log.EventByID(ctx, serviceNowTicketEventID(tenantID, ticketID))
	if err != nil {
		return ITSMTicketQueued{}, err
	}
	if !found || opened.Type != EventITSMTicketRequested || opened.TenantID != tenantID {
		return ITSMTicketQueued{}, ErrTicketNotOpenedHere
	}
	var original ServiceNowTicketRequest
	if err := json.Unmarshal(opened.Data, &original); err != nil || original.ID != ticketID {
		return ITSMTicketQueued{}, fmt.Errorf("orchestrator: read the request of ticket %s: %w", ticketID, err)
	}
	request := ServiceNowCloseRequest{
		TicketID: ticketID, InstanceURL: original.InstanceURL, Table: original.Table, TokenRef: original.TokenRef,
		CorrelationID: original.CorrelationID, CloseNotes: closeNotes,
		AllowPrivateEndpoint: original.AllowPrivateEndpoint, PrivateEgressCIDRs: original.PrivateEgressCIDRs,
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return ITSMTicketQueued{}, err
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("itsm-ticket-close\x00"+tenantID+"\x00"+ticketID)).String()
	var ev events.Event
	var outboxID int64
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		retained, found, err := o.log.EventByID(ctx, id)
		if err != nil {
			return err
		}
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
		if _, err := o.outbox.EnqueueIfAbsent(ctx, tx, Entry{TenantID: tenantID, Destination: DestinationITSMServiceNowClose,
			IdempotencyKey: ServiceNowTicketCloseKey(ticketID), Payload: payload}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT id FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`,
			tenantID, ServiceNowTicketCloseKey(ticketID)).Scan(&outboxID)
	})
	if err != nil {
		return ITSMTicketQueued{}, err
	}
	return ITSMTicketQueued{ID: ticketID, TenantID: tenantID, Provider: "servicenow", Destination: DestinationITSMServiceNowClose,
		Table: original.Table, Status: "queued", OutboxID: outboxID, IdempotencyKey: ServiceNowTicketCloseKey(ticketID), CreatedAt: ev.Time}, nil
}
