// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The states of a ticket as trstctl knows it.
const (
	ITSMTicketOpening = "opening"
	ITSMTicketOpen    = "open"
	ITSMTicketClosing = "closing"
	ITSMTicketClosed  = "closed"
	ITSMTicketFailed  = "failed"
)

// The steps itsm.ticket.recorded reports.
const (
	ITSMStepOpening = "opening" // about to be created
	ITSMStepOpened  = "opened"  // the system returned its record
	ITSMStepNoted   = "noted"   // a note was added because the case got worse
	ITSMStepRead    = "read"    // the state was read
	ITSMStepClosing = "closing" // a close is queued
	ITSMStepClosed  = "closed"
	ITSMStepFailed  = "failed"
	ITSMStepEnded   = "ended" // the case the ticket is about is over
)

// ITSMTicket is one row of the tickets trstctl has in ServiceNow and Jira.
type ITSMTicket struct {
	ID, System, ChannelID, CaseKey     string
	Generation                         int
	Status                             string
	CaseEnded                          bool
	CertificateID, IncidentID, Summary string
	Severity                           string
	Mark                               int64
	AlertRef                           string
	ExternalID, Number, State, Reason  string
	OpenedAt, UpdatedAt                time.Time
}

// ITSMTicketStep is one recorded step; an empty field leaves what the row holds.
type ITSMTicketStep struct {
	ITSMTicket
	Step string
	// Done says that the system reports the ticket as ended.
	Done bool
}

const itsmTicketColumns = `id, system, channel_id, case_key, generation, status, case_ended, certificate_id, incident_id,
	summary, severity, mark, alert_ref, external_id, number, state, reason, opened_at, updated_at`

func scanITSMTicket(row pgx.Row) (ITSMTicket, error) {
	var t ITSMTicket
	err := row.Scan(&t.ID, &t.System, &t.ChannelID, &t.CaseKey, &t.Generation, &t.Status, &t.CaseEnded, &t.CertificateID,
		&t.IncidentID, &t.Summary, &t.Severity, &t.Mark, &t.AlertRef, &t.ExternalID, &t.Number, &t.State, &t.Reason,
		&t.OpenedAt, &t.UpdatedAt)
	return t, err
}

func keepOr(next, current string) string {
	if next == "" {
		return current
	}
	return next
}

// ApplyITSMTicketStepTx projects one step. A replayed or older step changes nothing.
func (s *Store) ApplyITSMTicketStepTx(ctx context.Context, tx pgx.Tx, tenantID string, step ITSMTicketStep, at time.Time, sequence uint64) error {
	if tenantID == "" || step.ID == "" {
		return errors.New("store: a ticket step needs its tenant and ticket")
	}
	seq, err := switchingSequence(sequence)
	if err != nil {
		return err
	}
	var last int64
	cur, found := ITSMTicket{}, true
	row := tx.QueryRow(ctx, `SELECT event_sequence FROM itsm_tickets WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, step.ID)
	if err := row.Scan(&last); errors.Is(err, pgx.ErrNoRows) {
		found = false
		cur = ITSMTicket{ID: step.ID, System: step.System, Generation: 1, Status: ITSMTicketOpening, OpenedAt: at}
	} else if err != nil {
		return err
	} else if last >= seq {
		return nil
	}
	if found {
		if cur, err = scanITSMTicket(tx.QueryRow(ctx, `SELECT `+itsmTicketColumns+` FROM itsm_tickets
			WHERE tenant_id = $1 AND id = $2`, tenantID, step.ID)); err != nil {
			return err
		}
	}
	next := mergeITSMTicket(cur, step)
	next.UpdatedAt = at
	_, err = tx.Exec(ctx, `INSERT INTO itsm_tickets (tenant_id, `+itsmTicketColumns+`, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
		ON CONFLICT (tenant_id, id) DO UPDATE SET status = EXCLUDED.status, case_ended = EXCLUDED.case_ended,
			certificate_id = EXCLUDED.certificate_id, incident_id = EXCLUDED.incident_id, summary = EXCLUDED.summary,
			severity = EXCLUDED.severity, mark = EXCLUDED.mark, alert_ref = EXCLUDED.alert_ref,
			external_id = EXCLUDED.external_id, number = EXCLUDED.number, state = EXCLUDED.state,
			reason = EXCLUDED.reason, updated_at = EXCLUDED.updated_at, event_sequence = EXCLUDED.event_sequence`,
		tenantID, next.ID, next.System, next.ChannelID, next.CaseKey, next.Generation, next.Status, next.CaseEnded,
		next.CertificateID, next.IncidentID, next.Summary, next.Severity, next.Mark, next.AlertRef, next.ExternalID,
		next.Number, next.State, next.Reason, next.OpenedAt, next.UpdatedAt, seq)
	return err
}

// mergeITSMTicket is the row after one step.
func mergeITSMTicket(cur ITSMTicket, step ITSMTicketStep) ITSMTicket {
	next := cur
	next.ChannelID = keepOr(step.ChannelID, cur.ChannelID)
	next.CaseKey = keepOr(step.CaseKey, cur.CaseKey)
	next.CertificateID = keepOr(step.CertificateID, cur.CertificateID)
	next.IncidentID = keepOr(step.IncidentID, cur.IncidentID)
	next.Summary = keepOr(step.Summary, cur.Summary)
	next.Severity = keepOr(step.Severity, cur.Severity)
	next.AlertRef = keepOr(step.AlertRef, cur.AlertRef)
	next.ExternalID = keepOr(step.ExternalID, cur.ExternalID)
	next.Number = keepOr(step.Number, cur.Number)
	next.State = keepOr(step.State, cur.State)
	if step.Generation > 0 {
		next.Generation = step.Generation
	}
	if step.Mark > 0 {
		next.Mark = step.Mark
	}
	next.Reason = step.Reason
	switch step.Step {
	case ITSMStepOpened:
		next.Status = ITSMTicketOpen
	case ITSMStepClosing:
		next.Status = ITSMTicketClosing
	case ITSMStepClosed:
		next.Status = ITSMTicketClosed
	case ITSMStepFailed:
		// A ticket that exists stays open when a later operation on it fails.
		next.Status = ITSMTicketOpen
		if cur.ExternalID == "" {
			next.Status = ITSMTicketFailed
		}
	case ITSMStepRead:
		if step.Done {
			next.Status = ITSMTicketClosed
		} else if cur.Status == ITSMTicketClosed {
			next.Status = ITSMTicketOpen // somebody opened it again
		}
		next.Reason = cur.Reason
	case ITSMStepEnded:
		next.CaseEnded = true
		next.Reason = cur.Reason
	}
	return next
}

func (s *Store) queryITSMTickets(ctx context.Context, tenantID, where string, args ...any) ([]ITSMTicket, error) {
	var out []ITSMTicket
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+itsmTicketColumns+` FROM itsm_tickets WHERE tenant_id = $1 `+where,
			append([]any{tenantID}, args...)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ITSMTicket, error) { return scanITSMTicket(row) })
		return err
	})
	return out, err
}

// ListITSMTickets returns this tenant's tickets, newest first, at most limit; a
// certificate or incident ID narrows them.
func (s *Store) ListITSMTickets(ctx context.Context, tenantID, certificateID, incidentID string, limit int) ([]ITSMTicket, error) {
	return s.queryITSMTickets(ctx, tenantID, `AND ($2 = '' OR certificate_id = $2) AND ($3 = '' OR incident_id = $3)
		ORDER BY opened_at DESC, id LIMIT $4`, certificateID, incidentID, limit)
}

// GetITSMTicket returns one ticket.
func (s *Store) GetITSMTicket(ctx context.Context, tenantID, id string) (ITSMTicket, bool, error) {
	rows, err := s.queryITSMTickets(ctx, tenantID, `AND id = $2`, id)
	if err != nil || len(rows) == 0 {
		return ITSMTicket{}, false, err
	}
	return rows[0], true, nil
}

// LatestCaseTicketTx returns the newest ticket a channel has for a case.
func LatestCaseTicketTx(ctx context.Context, tx pgx.Tx, tenantID, channelID, caseKey string) (ITSMTicket, bool, error) {
	t, err := scanITSMTicket(tx.QueryRow(ctx, `SELECT `+itsmTicketColumns+` FROM itsm_tickets
		WHERE tenant_id = $1 AND channel_id = $2 AND case_key = $3 ORDER BY generation DESC LIMIT 1`,
		tenantID, channelID, caseKey))
	if errors.Is(err, pgx.ErrNoRows) {
		return ITSMTicket{}, false, nil
	}
	return t, err == nil, err
}

// itsmCaseOverSQL holds for a ticket t whose case is over: the certificate that was
// ending is replaced, revoked or gone and no endpoint still serves it; the identity
// whose renewal failed is not failing any more, which also ends a ticket that a late
// notice opened after the recovery; the endpoint serves the right certificate again.
const itsmCaseOverSQL = `CASE
	WHEN t.case_key LIKE 'certificate:%' THEN NOT EXISTS (SELECT 1 FROM certificates c
		WHERE c.tenant_id = t.tenant_id AND c.id::text = substr(t.case_key, 13)
		  AND c.status <> 'revoked' AND c.replaced_at IS NULL
		  AND (c.status <> 'superseded' OR ` + servedThoughReplacedSQL + `))
	WHEN t.case_key LIKE 'renewal:%' THEN NOT EXISTS (SELECT 1 FROM identities i WHERE i.tenant_id = t.tenant_id
		AND i.id::text = substr(t.case_key, 9) AND i.status IN ('renewing', 'renewal_failed'))
	WHEN t.case_key LIKE 'endpoint:%' THEN EXISTS (SELECT 1 FROM endpoint_verifications v
		WHERE v.tenant_id = t.tenant_id AND v.reached AND v.mismatch = '' AND v.last_checked_at > t.opened_at
		  AND t.case_key = 'endpoint:' || v.vantage || '|' || v.address)
	ELSE false END`

// EndedITSMCases returns the channel tickets whose case is over and not yet recorded so.
func (s *Store) EndedITSMCases(ctx context.Context, tenantID string, limit int) ([]ITSMTicket, error) {
	var out []ITSMTicket
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+itsmTicketColumns+` FROM itsm_tickets t
			WHERE t.tenant_id = $1 AND t.case_key <> '' AND NOT t.case_ended AND (`+itsmCaseOverSQL+`)
			ORDER BY t.opened_at LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ITSMTicket, error) { return scanITSMTicket(row) })
		return err
	})
	return out, err
}

// ITSMTicketsToRead returns open tickets that last changed before the time and have no
// read queued under keyPrefix + ID + keySuffix, so that each pass takes others.
func (s *Store) ITSMTicketsToRead(ctx context.Context, tenantID string, before time.Time, keyPrefix, keySuffix string, limit int) ([]ITSMTicket, error) {
	return s.queryITSMTickets(ctx, tenantID, `AND status = 'open' AND external_id <> '' AND updated_at < $2
		AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.tenant_id = itsm_tickets.tenant_id
			AND o.idempotency_key = $3 || itsm_tickets.id || $4)
		ORDER BY updated_at, id LIMIT $5`, before, keyPrefix, keySuffix, limit)
}

// TenantsWithITSMTickets lists the tenants whose tickets the sweep has to look at.
func (s *Store) TenantsWithITSMTickets(ctx context.Context) ([]string, error) {
	rows, err := s.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant by design: the lifecycle sweep enumerates which tenants have live tickets, then re-enters tenant-scoped RLS for the rows
		`SELECT DISTINCT tenant_id::text FROM itsm_tickets
		  WHERE status = 'open' OR (case_key <> '' AND NOT case_ended) ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
