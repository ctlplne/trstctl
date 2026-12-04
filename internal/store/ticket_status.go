// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/issuancerequest"
	"trstctl.com/trstctl/internal/ticketintake"
)

// Change-request approvals (P13): the requests intake opened from ServiceNow
// change requests and the relay reads of their approvals.

// IssuanceRequestsAwaitingTicket lists the requests intake opened from a
// ServiceNow table's tickets that still wait on a decision, oldest first.
func (s *Store) IssuanceRequestsAwaitingTicket(ctx context.Context, tenantID, source, table string, limit int) ([]IssuanceRequest, error) {
	return s.IssuanceRequestsAwaitingTicketAfter(ctx, tenantID, source, table, time.Time{}, "", limit)
}

// IssuanceRequestsAwaitingTicketAfter is the next page of that waiting set
// after the request created at afterCreatedAt with afterID (the zero time
// starts from the oldest). A caller that pages reads every waiting request in
// turn, so tickets nobody decides cannot keep newer ones from being read.
func (s *Store) IssuanceRequestsAwaitingTicketAfter(ctx context.Context, tenantID, source, table string,
	afterCreatedAt time.Time, afterID string, limit int) ([]IssuanceRequest, error) {
	out := []IssuanceRequest{}
	if afterCreatedAt.IsZero() || afterID == "" {
		afterCreatedAt, afterID = time.Time{}, "00000000-0000-0000-0000-000000000000"
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+issuanceRequestCols+` FROM issuance_requests
			WHERE tenant_id = $1 AND origin = $2 AND status = $3 AND ticket_source = $4 AND starts_with(ticket_ref, $5)
			  AND (created_at, id) > ($7::timestamptz, $8::uuid)
			ORDER BY created_at, id LIMIT $6`,
			tenantID, ticketintake.SystemServiceNow, issuancerequest.StateRequested, source, table+":", limit,
			afterCreatedAt, afterID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanIssuanceRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// IssuanceRequestByTicketSource prevents one instance's status report from
// choosing another instance's request with the same human-readable ticket key.
func (s *Store) IssuanceRequestByTicketSource(ctx context.Context, tenantID, source, ticketRef string) (IssuanceRequest, bool, error) {
	var out IssuanceRequest
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = scanIssuanceRequest(tx.QueryRow(ctx, `SELECT `+issuanceRequestCols+` FROM issuance_requests
			WHERE tenant_id = $1 AND ticket_source = $2 AND ticket_ref = $3`, tenantID, source, ticketRef))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return out, found, err
}

// IssuanceRequestByTicket reads the one request a ticket opened.
func (s *Store) IssuanceRequestByTicket(ctx context.Context, tenantID, ticketRef string) (IssuanceRequest, bool, error) {
	var out IssuanceRequest
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = scanIssuanceRequest(tx.QueryRow(ctx, `SELECT `+issuanceRequestCols+` FROM issuance_requests
			WHERE tenant_id = $1 AND ticket_ref = $2`, tenantID, ticketRef))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return out, found, err
}

// HasPendingTicketStatusJob reports an unfinished status read for one intake
// schedule, so one read is in flight per schedule.
func (s *Store) HasPendingTicketStatusJob(ctx context.Context, tenantID, schedule string) (bool, error) {
	var pending bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM outbox WHERE tenant_id = $1 AND destination = 'ticket.status'
			   AND status IN ('pending', 'processing') AND claim_completed_at IS NULL
			   AND coalesce(nullif(convert_from(payload, 'UTF8')::jsonb ->> 'schedule', ''), 'default') = $2
			   AND coalesce(convert_from(payload, 'UTF8')::jsonb ->> 'config_revision', '') =
			       (SELECT config_revision FROM ticket_intake_schedules
			        WHERE tenant_id = $1 AND system = 'servicenow' AND name = $2))`,
			tenantID, ticketintake.ScheduleName(schedule)).Scan(&pending)
	})
	return pending, err
}
