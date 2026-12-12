// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	DestinationApplicationTicket    = "application.ticket.sync"
	EventApplicationTicketRequested = "application.ticket_requested"
	EventApplicationTicketStopped   = "application.ticket_stopped"
)

// Only stable identifiers are queued. Dispatch reads the approved inventory
// again and checks that the same operation is still appropriate.
type ApplicationTicketCommand struct {
	ID            string               `json:"id"`
	Selection     cbom.TicketSelection `json:"selection"`
	BindingDigest string               `json:"binding_digest"`
}

type ApplicationTicketStop struct {
	RequestID string `json:"request_id"`
	Reason    string `json:"reason"`
}

func TicketRequestID(tenantID, key string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("application-ticket-request\x00"+tenantID+"\x00"+key)).String()
}

// The same operation has one terminal event across retries and recovery.
func TicketResultID(id string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("application-ticket-result\x00"+id)).String()
}

func ticketEntry(ev events.Event) (Entry, error) {
	var cmd ApplicationTicketCommand
	if ev.Type != EventApplicationTicketRequested || ev.SchemaVersion != 1 || ev.TenantID == "" || json.Unmarshal(ev.Data, &cmd) != nil || cmd.ID != ev.ID || cmd.ID == "" || !cmd.Selection.Valid() || cmd.BindingDigest == "" {
		return Entry{}, errors.New("invalid application ticket command")
	}
	return Entry{TenantID: ev.TenantID, Destination: DestinationApplicationTicket, IdempotencyKey: ev.ID, Payload: ev.Data, EffectLane: DestinationApplicationTicket + ":" + cmd.Selection.CaseID, RequiredAgentRole: "control_plane"}, nil
}

func (o *Orchestrator) RequestApplicationTicket(ctx context.Context, tenantID string, cmd ApplicationTicketCommand) error {
	if !cmd.Selection.Valid() || cmd.ID == "" || cmd.BindingDigest == "" {
		return cbom.ErrTicketChanged
	}
	data, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		ev, ok, err := o.log.EventByID(ctx, cmd.ID)
		if err != nil {
			return err
		}
		if !ok {
			ev, err = o.log.Append(ctx, events.Event{ID: cmd.ID, TenantID: tenantID, Type: EventApplicationTicketRequested, Data: data})
			if err != nil {
				return err
			}
		}
		if ev.TenantID != tenantID || ev.ID != cmd.ID || !bytes.Equal(ev.Data, data) {
			return fmt.Errorf("%w: ticket operation changed", store.ErrIdempotencyConflict)
		}
		entry, err := ticketEntry(ev)
		if err != nil {
			return err
		}
		if err := o.proj.ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		_, err = o.outbox.EnqueueIfAbsent(ctx, tx, entry)
		return err
	})
}

func (o *Orchestrator) reconcileApplicationTicket(ctx context.Context, ev events.Event) (bool, error) {
	entry, err := ticketEntry(ev)
	if err != nil {
		return false, err
	}
	var inserted bool
	err = o.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error {
		var e error
		inserted, e = o.outbox.EnqueueIfAbsent(ctx, tx, entry)
		return e
	})
	return inserted, err
}

func (o *Orchestrator) StopApplicationTicket(ctx context.Context, tenantID, id, reason string) error {
	if reason != "conflict" && reason != "superseded" {
		return cbom.ErrTicketChanged
	}
	data, err := json.Marshal(ApplicationTicketStop{RequestID: id, Reason: reason})
	if err != nil {
		return err
	}
	ev, err := o.emitPrepared(events.ContextWithoutActor(ctx), events.Event{ID: TicketResultID(id), TenantID: tenantID, Type: EventApplicationTicketStopped, Data: data})
	if err != nil {
		return err
	}
	if ev.TenantID != tenantID || ev.Type != EventApplicationTicketStopped || !bytes.Equal(ev.Data, data) {
		return store.ErrIdempotencyConflict
	}
	return nil
}

// RecordApplicationTicket saves only the returned ticket observation. The
// original actor authorized the command. The worker never impersonates that
// actor on the separate, machine-generated receipt.
func (o *Orchestrator) RecordApplicationTicket(ctx context.Context, cmd ApplicationTicketCommand, cat cbom.ApplicationCatalog, u cbom.TicketUpdate, r cbom.TicketReading) error {
	if u.TicketSelection != cmd.Selection || u.TenantID != cat.TenantID {
		return cbom.ErrTicketChanged
	}
	next, err := cat.WithTicketReading(u, r, cmd.ID, time.Now().UTC())
	if err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	in := projections.ApplicationCatalogReviewed{Catalog: next, CatalogSHA256: "sha256:" + crypto.SHA256Hex(raw), PreviousReviewID: cmd.Selection.ReviewID, TicketOperation: cmd.ID}
	_, err = o.reviewApplicationCatalog(events.ContextWithoutActor(ctx), cat.TenantID, in, TicketResultID(cmd.ID))
	return err
}
