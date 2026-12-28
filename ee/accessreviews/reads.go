// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrNotFound is a campaign, round, delegation or exception that the tenant does not have.
var ErrNotFound = errors.New("accessreviews: not found")

// Campaign is a stored campaign.
type Campaign struct {
	ID          string
	Definition  Definition
	RequestedBy string
	NextStart   *time.Time
	StoppedAt   *time.Time
	CreatedAt   time.Time
	// RequestedKey is the access key that set it up, "" for a sign-in.
	RequestedKey string
}

// Round is one time a campaign ran.
type Round struct {
	ID            string
	CampaignID    string
	Number        int
	PreviousRound string
	State         string
	StartedAt     time.Time
	EndsAt        time.Time
	RemindedAt    *time.Time
	EscalatedAt   *time.Time
	ClosedAt      *time.Time
	ClosedBy      string
	Problems      []string
	Notices       []string
}

// Row is one stored item of a round.
type Row struct {
	Item
	RoundID          string
	AssignedSequence int64
	Decision         string
	DecidedBy        string
	OnBehalfOf       string
	DecidedAt        *time.Time
	Reason           string
	ByDefault        bool
	Withdrawal       string
	Detail           string
	CarriedBy        string
	CheckedAt        *time.Time
	ExceptionID      string
	DecidedKey       string
}

// Delegation is who decides for a reviewer who is away.
type Delegation struct {
	ID        string
	Reviewer  string
	Delegate  string
	From      time.Time
	Until     time.Time
	Reason    string
	CreatedBy string
	EndedAt   *time.Time
}

// Active reports whether the delegation applies at the instant.
func (d Delegation) Active(at time.Time) bool {
	return d.EndedAt == nil && !at.Before(d.From) && at.Before(d.Until)
}

// Exception is access that stays with an accountable person until a date.
type Exception struct {
	ID          string
	CampaignID  string
	RoundID     string
	ItemID      string
	Ref         string
	Name        string
	Accountable string
	Reason      string
	Control     string
	GrantedBy   string
	GrantedAt   time.Time
	EndsAt      time.Time
	AskedAt     *time.Time
	EndedAt     *time.Time
	EndReason   string
	// Who granted it, and who ended it by hand, with the access keys they used.
	GrantedKey string
	EndedBy    string
	EndedKey   string
}

func queryAll[T any](ctx context.Context, tx pgx.Tx, scan func(pgx.Rows, *T) error, query string, args ...any) ([]T, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func read[T any](ctx context.Context, s *Service, tenantID string, scan func(pgx.Rows, *T) error, query string, args ...any) ([]T, error) {
	var out []T
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = queryAll(ctx, tx, scan, query, append([]any{tenantID}, args...)...)
		return err
	})
	return out, err
}

func one[T any](list []T, err error) (T, error) {
	var zero T
	if err != nil {
		return zero, err
	}
	if len(list) == 0 {
		return zero, ErrNotFound
	}
	return list[0], nil
}

const campaignColumns = `campaign_id, definition, requested_by, next_start, stopped_at, created_at, requested_key`

func scanCampaign(rows pgx.Rows, c *Campaign) error {
	var def []byte
	if err := rows.Scan(&c.ID, &def, &c.RequestedBy, &c.NextStart, &c.StoppedAt, &c.CreatedAt, &c.RequestedKey); err != nil {
		return err
	}
	return json.Unmarshal(def, &c.Definition)
}

func (s *Service) campaigns(ctx context.Context, tenantID string) ([]Campaign, error) {
	return read(ctx, s, tenantID, scanCampaign, `SELECT `+campaignColumns+` FROM access_campaigns WHERE tenant_id = $1 ORDER BY created_at DESC, campaign_id LIMIT 200`)
}

func (s *Service) campaign(ctx context.Context, tenantID, id string) (Campaign, error) {
	return one(read(ctx, s, tenantID, scanCampaign, `SELECT `+campaignColumns+` FROM access_campaigns WHERE tenant_id = $1 AND campaign_id = $2`, id))
}

const roundColumns = `round_id, campaign_id, number, previous_round, state, started_at, ends_at, reminded_at, escalated_at, closed_at, closed_by, problems, notices`

func scanRound(rows pgx.Rows, r *Round) error {
	return rows.Scan(&r.ID, &r.CampaignID, &r.Number, &r.PreviousRound, &r.State, &r.StartedAt, &r.EndsAt, &r.RemindedAt, &r.EscalatedAt, &r.ClosedAt, &r.ClosedBy, (*stringList)(&r.Problems), &r.Notices)
}

func (s *Service) round(ctx context.Context, tenantID, id string) (Round, error) {
	return one(read(ctx, s, tenantID, scanRound, `SELECT `+roundColumns+` FROM access_campaign_rounds WHERE tenant_id = $1 AND round_id = $2`, id))
}

// rounds lists a campaign's rounds, newest first.
func (s *Service) rounds(ctx context.Context, tenantID, campaignID string) ([]Round, error) {
	return read(ctx, s, tenantID, scanRound, `SELECT `+roundColumns+` FROM access_campaign_rounds WHERE tenant_id = $1 AND campaign_id = $2 ORDER BY number DESC LIMIT 100`, campaignID)
}

func (s *Service) unfinishedRounds(ctx context.Context, tenantID string) ([]Round, error) {
	return read(ctx, s, tenantID, scanRound, `SELECT `+roundColumns+` FROM access_campaign_rounds WHERE tenant_id = $1 AND state <> 'closed' ORDER BY ends_at LIMIT 100`)
}

const rowColumns = `round_id, item_id, access_ref, kind, holder, concerned, display_name, resource, entitlement, risk, facts,
	last_used_at, since, owner_record, change, previous_decision, reviewer, reviewer_rule, assigned_sequence, decision, decided_by,
	on_behalf_of, decided_at, reason, by_default, withdrawal, withdrawal_detail, carried_by, checked_at, exception_id, decided_key`

func scanRow(rows pgx.Rows, r *Row) error {
	return rows.Scan(&r.RoundID, &r.ID, &r.Ref, &r.Kind, &r.Holder, (*stringList)(&r.Concerned), &r.Name, &r.Resource, &r.Entitlement, &r.Risk, (*stringList)(&r.Facts),
		&r.LastUsedAt, &r.Since, &r.OwnerRecord, &r.Change, &r.Previous, &r.Reviewer, &r.ReviewerRule, &r.AssignedSequence, &r.Decision, &r.DecidedBy,
		&r.OnBehalfOf, &r.DecidedAt, &r.Reason, &r.ByDefault, &r.Withdrawal, &r.Detail, &r.CarriedBy, &r.CheckedAt, &r.ExceptionID, &r.DecidedKey)
}

// rows lists a round, the riskiest first.
func (s *Service) rows(ctx context.Context, tenantID, roundID string) ([]Row, error) {
	return read(ctx, s, tenantID, scanRow, `SELECT `+rowColumns+` FROM access_campaign_items WHERE tenant_id = $1 AND round_id = $2
		ORDER BY CASE risk WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, display_name, item_id LIMIT $3`, roundID, maxItems)
}

func (s *Service) row(ctx context.Context, tenantID, roundID, itemID string) (Row, error) {
	return one(read(ctx, s, tenantID, scanRow, `SELECT `+rowColumns+` FROM access_campaign_items WHERE tenant_id = $1 AND round_id = $2 AND item_id = $3`, roundID, itemID))
}

func (s *Service) waiting(ctx context.Context, tenantID string) ([]Row, error) {
	return read(ctx, s, tenantID, scanRow, `SELECT `+rowColumns+` FROM access_campaign_items i WHERE tenant_id = $1 AND decision = ''
		AND round_id IN (SELECT round_id FROM access_campaign_rounds WHERE tenant_id = $1 AND state = 'open')
		ORDER BY round_id, CASE risk WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, display_name, item_id LIMIT 10000`)
}

func (s *Service) pendingWithdrawals(ctx context.Context, tenantID string) ([]Row, error) {
	return read(ctx, s, tenantID, scanRow, `SELECT `+rowColumns+` FROM access_campaign_items WHERE tenant_id = $1 AND withdrawal IN ('due', 'open')
		ORDER BY checked_at ASC NULLS FIRST, item_id LIMIT 200`)
}

func scanDelegation(rows pgx.Rows, d *Delegation) error {
	return rows.Scan(&d.ID, &d.Reviewer, &d.Delegate, &d.From, &d.Until, &d.Reason, &d.CreatedBy, &d.EndedAt)
}

func (s *Service) delegations(ctx context.Context, tenantID string) ([]Delegation, error) {
	return read(ctx, s, tenantID, scanDelegation, `SELECT delegation_id, reviewer, delegate, from_at, until_at, reason, created_by, ended_at
		FROM access_campaign_delegations WHERE tenant_id = $1 ORDER BY until_at DESC, delegation_id LIMIT 200`)
}

const exceptionColumns = `exception_id, campaign_id, round_id, item_id, access_ref, display_name, accountable, reason, control, granted_by, granted_at, ends_at, asked_at, ended_at, end_reason, granted_key, ended_by, ended_key`

func scanException(rows pgx.Rows, x *Exception) error {
	return rows.Scan(&x.ID, &x.CampaignID, &x.RoundID, &x.ItemID, &x.Ref, &x.Name, &x.Accountable, &x.Reason, &x.Control, &x.GrantedBy, &x.GrantedAt, &x.EndsAt, &x.AskedAt, &x.EndedAt, &x.EndReason, &x.GrantedKey, &x.EndedBy, &x.EndedKey)
}

func (s *Service) exceptions(ctx context.Context, tenantID string) ([]Exception, error) {
	return read(ctx, s, tenantID, scanException, `SELECT `+exceptionColumns+` FROM access_campaign_exceptions WHERE tenant_id = $1
		ORDER BY ended_at IS NOT NULL, ends_at, exception_id LIMIT 500`)
}

func (s *Service) exception(ctx context.Context, tenantID, id string) (Exception, error) {
	return one(read(ctx, s, tenantID, scanException, `SELECT `+exceptionColumns+` FROM access_campaign_exceptions WHERE tenant_id = $1 AND exception_id = $2`, id))
}

// roundExceptions lists every exception that a round granted: at most one a row.
func (s *Service) roundExceptions(ctx context.Context, tenantID, roundID string) ([]Exception, error) {
	return read(ctx, s, tenantID, scanException, `SELECT `+exceptionColumns+` FROM access_campaign_exceptions WHERE tenant_id = $1 AND round_id = $2
		ORDER BY ends_at, exception_id LIMIT $3`, roundID, maxItems)
}
