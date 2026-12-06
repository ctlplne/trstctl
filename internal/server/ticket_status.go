// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/ticketintake"
)

// ServiceNow change-request approvals (P13). A request intake opened from a
// change request waits on that change's approval: each intake pass of a
// change_request schedule queues one relay read of the approval and state of
// the requests still waiting (at most 100), and the relay's checked report
// approves or denies each matching request once — approved or rejected in
// ServiceNow, nothing else. The decision is attributed to the change, so it
// cannot be mistaken for a reviewer in trstctl.

// dispatchTicketStatusJob queues one approval read for a ServiceNow
// change_request, sc_req_item or sc_request schedule (P13, P13-L2), one in
// flight per schedule.
func (s *Server) dispatchTicketStatusJob(ctx context.Context, tenantID string, sched store.TicketIntakeSchedule) {
	if sched.System != ticketintake.SystemServiceNow || !ticketintake.StatusTables[sched.SNTable] || !sched.Enabled {
		return
	}
	pending, err := s.store.HasPendingTicketStatusJob(ctx, tenantID, sched.Name)
	if err != nil || pending {
		return
	}
	source, err := ticketintake.SourceIdentity(sched.System, sched.Name, sched.InstanceURL)
	if err != nil {
		s.logger.Warn("ticket status dispatch: source refused", slog.String("tenant_id", tenantID), slog.String("error", err.Error()))
		return
	}
	// Each pass reads the next page of the waiting set, so a page of tickets
	// nobody decides cannot keep newer requests from ever being read.
	cursorKey := tenantID + "\x00" + source + "\x00" + sched.SNTable
	cursor, _ := s.ticketStatusCursors.Load(cursorKey)
	after, _ := cursor.(ticketStatusCursor)
	waiting, err := s.store.IssuanceRequestsAwaitingTicketAfter(ctx, tenantID, source, sched.SNTable, after.createdAt, after.id, ticketintake.MaxStatusTickets)
	if err == nil && len(waiting) == 0 && after.id != "" {
		s.ticketStatusCursors.Delete(cursorKey)
		waiting, err = s.store.IssuanceRequestsAwaitingTicket(ctx, tenantID, source, sched.SNTable, ticketintake.MaxStatusTickets)
	}
	if err != nil || len(waiting) == 0 {
		return
	}
	next, more := nextTicketStatusCursor(waiting, ticketintake.MaxStatusTickets)
	refs := make([]string, 0, len(waiting))
	for _, r := range waiting {
		refs = append(refs, strings.TrimPrefix(r.TicketRef, sched.SNTable+":"))
	}
	intent := ticketintake.StatusIntent{Schedule: ticketintake.ScheduleName(sched.Name), ConfigRevision: sched.ConfigRevision, StatusID: uuid.NewString(),
		InstanceURL: sched.InstanceURL, TokenRef: sched.TokenRef, SNTable: sched.SNTable, SourceRefs: refs,
		// C0164: read the mapped subject and profile with the approval, so an
		// approval is bound to the content the request was opened with.
		SubjectField: sched.SubjectField, ProfileField: sched.ProfileField}
	if _, err := ticketintake.StatusEndpoint(intent); err != nil {
		s.logger.Warn("ticket status dispatch: intent refused", slog.String("tenant_id", tenantID), slog.String("error", err.Error()))
		return
	}
	payload, err := json.Marshal(intent)
	if err != nil {
		return
	}
	if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: relay.KindTicketStatus,
			IdempotencyKey: "ticket-status:" + tenantID + ":" + intent.Schedule + ":" + intent.StatusID, Payload: payload,
			RequiredAgentRole: "network"})
		return err
	}); err != nil {
		s.logger.Warn("ticket status dispatch failed", slog.String("tenant_id", tenantID), slog.String("error", err.Error()))
		return
	}
	if more {
		s.ticketStatusCursors.Store(cursorKey, next)
	} else {
		s.ticketStatusCursors.Delete(cursorKey)
	}
}

// ticketStatusCursor is where one schedule's approval read left off in its
// waiting set. It lives in memory: after a restart the read starts again from
// the oldest request, which only repeats reads.
type ticketStatusCursor struct {
	createdAt time.Time
	id        string
}

// nextTicketStatusCursor is the position after a page, and whether the page
// was full (more may follow; a short page ends the turn and the next pass
// starts from the oldest again).
func nextTicketStatusCursor(page []store.IssuanceRequest, limit int) (ticketStatusCursor, bool) {
	if len(page) < limit || len(page) == 0 {
		return ticketStatusCursor{}, false
	}
	last := page[len(page)-1]
	return ticketStatusCursor{createdAt: last.CreatedAt, id: last.ID}, true
}

// recordTicketStatus decides, from a relay's checked report, each waiting
// request whose change ServiceNow approved or rejected. Reading the same
// approval again records nothing new.
func (a *agentService) recordTicketStatus(ctx context.Context, tenantID string, payload []byte, detail string) error {
	var intent ticketintake.StatusIntent
	if err := decodeStrictJSON(payload, &intent); err != nil {
		return fmt.Errorf("server: decode durable ticket status intent: %w", err)
	}
	if len(detail) > maxStructuredSyncReportBytes {
		return fmt.Errorf("server: ticket status report exceeds the %d-byte bound", maxStructuredSyncReportBytes)
	}
	var report ticketintake.StatusReport
	if err := decodeStrictJSON([]byte(detail), &report); err != nil {
		return fmt.Errorf("server: decode ticket status report: %w", err)
	}
	if err := ticketintake.ValidateStatusReport(intent, report); err != nil {
		return err
	}
	if a.orch == nil || a.store == nil {
		return errors.New("ticket status receiver is not configured")
	}
	source, err := ticketintake.SourceIdentity(ticketintake.SystemServiceNow, intent.Schedule, intent.InstanceURL)
	if err != nil {
		return err
	}
	// N0026: the schedule's configurer is the principal who chose which
	// instance decides. Its approval authority must still stand now, and it
	// cannot be the requester of a request the instance decides.
	sched, found, err := a.store.GetTicketIntakeSchedule(ctx, tenantID, ticketintake.SystemServiceNow, intent.Schedule)
	if err != nil {
		return err
	}
	holds := false
	if found {
		if holds, err = subjectHoldsPermission(ctx, a.store, tenantID, sched.ConfiguredBy, authz.CertsIssue); err != nil {
			return err
		}
	}
	if !holds {
		if a.logger != nil {
			a.logger.Warn("ticket status: requests left waiting, the schedule's configurer no longer holds certs:issue", slog.String("tenant_id", tenantID))
		}
		return nil
	}
	for _, ticket := range report.Tickets {
		var to, verb string
		switch ticket.Approval {
		case ticketintake.ApprovalApproved:
			to, verb = issuancerequest.StateApproved, "approved"
		case ticketintake.ApprovalRejected:
			to, verb = issuancerequest.StateDenied, "rejected"
		default:
			continue
		}
		request, found, err := a.store.IssuanceRequestByTicketSource(ctx, tenantID, source, intent.SNTable+":"+ticket.SourceRef)
		if err != nil {
			return err
		}
		if !found || request.Origin != ticketintake.SystemServiceNow || request.Requester == sched.ConfiguredBy {
			continue
		}
		number := ticket.Number
		if number == "" {
			number = ticket.SourceRef
		}
		if to == issuancerequest.StateApproved {
			// C0164: an approval counts only for the content it was read with.
			// No content (an older queued read) leaves the request waiting for
			// the next read; content that no longer matches denies it, so a
			// fresh ticket is needed rather than approving a stale snapshot.
			if ticket.Subject == "" || ticket.Profile == "" {
				continue
			}
			if !ticket.MatchesIntake(request.Subject, request.Profile) {
				if _, err := a.orch.DecideIssuanceRequestFromTicket(ctx, tenantID, request.ID, issuancerequest.StateDenied,
					"servicenow:"+intent.SNTable+":"+number, ticketintake.StatusTicketNoun(intent.SNTable)+" "+number+" changed after intake; raise a new ticket", nil); err != nil {
					return err
				}
				continue
			}
		}
		// P13-L2: a catalog requested item or request decides as a change does,
		// attributed to its own table and number.
		if _, err := a.orch.DecideIssuanceRequestFromTicket(ctx, tenantID, request.ID, to,
			"servicenow:"+intent.SNTable+":"+number, ticketintake.StatusTicketNoun(intent.SNTable)+" "+number+" was "+verb+" in ServiceNow",
			ticket.IndependentApprovers()); err != nil {
			if errors.Is(err, issuancerequest.ErrRequesterCannotDecide) {
				// C0480: an approval counts only with an approver who is neither
				// the ticket's opener or requester nor this request's requester.
				// Without one the request waits, and one ticket's refusal must
				// not stall the other tickets in the same status report.
				if a.logger != nil {
					a.logger.Warn("ticket status: request left waiting, the ticket names no independent approver",
						slog.String("tenant_id", tenantID), slog.String("request_id", request.ID), slog.String("ticket", number))
				}
				continue
			}
			return err
		}
	}
	return nil
}
