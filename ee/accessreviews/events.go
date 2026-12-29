// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The events of the feature.
const (
	EventCampaignDefined   = "access_campaign.defined"
	EventCampaignStopped   = "access_campaign.stopped"
	EventRoundStarted      = "access_campaign.round_started"
	EventItemsAdded        = "access_campaign.items_added"
	EventRoundOpened       = "access_campaign.round_opened"
	EventItemsDecided      = "access_campaign.items_decided"
	EventItemsReassigned   = "access_campaign.items_reassigned"
	EventWithdrawalChecked = "access_campaign.withdrawal_checked"
	EventNoticeSent        = "access_campaign.notice_sent"
	EventRoundClosed       = "access_campaign.round_closed"
	EventDelegationSet     = "access_campaign.delegation_set"
	EventDelegationEnded   = "access_campaign.delegation_ended"
	EventExceptionAsked    = "access_campaign.exception_asked"
	EventExceptionRenewed  = "access_campaign.exception_renewed"
	EventExceptionEnded    = "access_campaign.exception_ended"
	noticeReminder         = "reminder"
	noticeEscalation       = "escalation"
	changeNew              = "new"
	changeSeen             = "reviewed_before"
	changeReturned         = "back_after_withdrawal"
	changeStillOpen        = "withdrawal_still_open"
)

// CampaignDefined records a new campaign.
type CampaignDefined struct {
	CampaignID  string     `json:"campaign_id"`
	Definition  Definition `json:"definition"`
	RequestedBy string     `json:"requested_by"`
	// RequestedKey is the access key that set up the review, "" for a sign-in.
	RequestedKey string `json:"requested_key,omitempty"`
}

// CampaignRef names a campaign.
type CampaignRef struct {
	CampaignID string `json:"campaign_id"`
}

// RoundStarted opens the collection of one round.
type RoundStarted struct {
	RoundID       string     `json:"round_id"`
	CampaignID    string     `json:"campaign_id"`
	Number        int        `json:"number"`
	PreviousRound string     `json:"previous_round,omitempty"`
	EndsAt        time.Time  `json:"ends_at"`
	NextStart     *time.Time `json:"next_start,omitempty"`
}

// Item is one row: one access of one holder, with what a decision needs.
type Item struct {
	ID           string     `json:"item_id"`
	Ref          string     `json:"access_ref"`
	Kind         string     `json:"kind"`
	Holder       string     `json:"holder,omitempty"`
	Concerned    []string   `json:"concerned"`
	Name         string     `json:"display_name"`
	Resource     string     `json:"resource"`
	Entitlement  string     `json:"entitlement"`
	Risk         string     `json:"risk"`
	Facts        []string   `json:"facts"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	Since        *time.Time `json:"since,omitempty"`
	OwnerRecord  string     `json:"owner_record,omitempty"`
	Change       string     `json:"change"`
	Previous     string     `json:"previous_decision,omitempty"`
	Reviewer     string     `json:"reviewer,omitempty"`
	ReviewerRule string     `json:"reviewer_rule"`
}

// ItemsAdded carries part of a round's rows.
type ItemsAdded struct {
	RoundID string `json:"round_id"`
	Items   []Item `json:"items"`
}

// RoundOpened ends the collection; Problems is what could not be listed or assigned.
type RoundOpened struct {
	RoundID  string   `json:"round_id"`
	Problems []string `json:"problems,omitempty"`
}

// ExceptionTerms is access that stays although it was not approved by the rule.
type ExceptionTerms struct {
	ExceptionID string    `json:"exception_id"`
	Accountable string    `json:"accountable"`
	Control     string    `json:"control"`
	EndsAt      time.Time `json:"ends_at"`
}

// Decision is what one row got.
type Decision struct {
	ItemID     string          `json:"item_id"`
	Decision   string          `json:"decision"`
	Reason     string          `json:"reason,omitempty"`
	DecidedBy  string          `json:"decided_by,omitempty"`
	OnBehalfOf string          `json:"on_behalf_of,omitempty"`
	ByDefault  bool            `json:"by_default,omitempty"`
	KeyID      string          `json:"key_id,omitempty"`
	Exception  *ExceptionTerms `json:"exception,omitempty"`
}

// ItemsDecided records decisions of one request.
type ItemsDecided struct {
	RoundID   string     `json:"round_id"`
	Decisions []Decision `json:"decisions"`
}

// ItemsReassigned moves waiting rows to another reviewer.
type ItemsReassigned struct {
	RoundID  string   `json:"round_id"`
	ItemIDs  []string `json:"item_ids"`
	Reviewer string   `json:"reviewer"`
	Rule     string   `json:"reviewer_rule"`
}

// WithdrawalChecked records an attempt and what the check found afterwards.
type WithdrawalChecked struct {
	RoundID string `json:"round_id"`
	ItemID  string `json:"item_id"`
	State   string `json:"state"`
	Detail  string `json:"detail"`
	By      string `json:"carried_by,omitempty"`
}

// NoticeSent marks that a message of a round was queued, so it is queued once.
type NoticeSent struct {
	RoundID string `json:"round_id"`
	Kind    string `json:"kind"`
	Key     string `json:"key"`
}

// RoundClosed ends a round.
type RoundClosed struct {
	RoundID string `json:"round_id"`
	By      string `json:"closed_by,omitempty"`
}

// DelegationSet names who decides for a reviewer who is away.
type DelegationSet struct {
	DelegationID string    `json:"delegation_id"`
	Reviewer     string    `json:"reviewer"`
	Delegate     string    `json:"delegate"`
	From         time.Time `json:"from"`
	Until        time.Time `json:"until"`
	Reason       string    `json:"reason"`
	CreatedBy    string    `json:"created_by"`
}

// DelegationRef names a delegation.
type DelegationRef struct {
	DelegationID string `json:"delegation_id"`
}

// ExceptionRef names an exception that was asked about again or ended.
type ExceptionRef struct {
	ExceptionID string `json:"exception_id"`
	Reason      string `json:"reason,omitempty"`
	// By and KeyID name who ended it by hand; an exception that ran out has neither.
	By    string `json:"ended_by,omitempty"`
	KeyID string `json:"key_id,omitempty"`
}

// ExceptionRenewed gives an exception a new end.
type ExceptionRenewed struct {
	ExceptionID string    `json:"exception_id"`
	Accountable string    `json:"accountable"`
	Reason      string    `json:"reason"`
	Control     string    `json:"control"`
	EndsAt      time.Time `json:"ends_at"`
	GrantedBy   string    `json:"granted_by"`
	KeyID       string    `json:"key_id,omitempty"`
}

var projectedTables = []string{"access_campaigns", "access_campaign_rounds", "access_campaign_items",
	"access_campaign_delegations", "access_campaign_exceptions"}

var _ projections.TransactionalTenantLifecycleProjection = (*Projection)(nil)

// Projection builds the read model from the events. Every step may be applied
// twice: the writer applies an event at once and the event tail applies it again.
type Projection struct{ store *store.Store }

// NewProjection returns the projection over st.
func NewProjection(st *store.Store) *Projection { return &Projection{store: st} }

// Name identifies the projection.
func (p *Projection) Name() string { return "access_campaigns" }

// Reset clears the read model before a full replay.
func (p *Projection) Reset(ctx context.Context) error {
	tx, err := p.store.SystemPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := p.ResetTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResetTx clears the read model inside a rebuild.
func (p *Projection) ResetTx(ctx context.Context, tx pgx.Tx) error {
	for _, table := range projectedTables {
		//trstctl:system-query — cross-tenant by design: a full rebuild refills every tenant's rows.
		if _, err := tx.Exec(ctx, `DELETE FROM `+table); err != nil {
			return err
		}
	}
	return nil
}

func mine(eventType string) bool { return strings.HasPrefix(eventType, "access_campaign.") }

// Apply projects one event in its own tenant transaction.
func (p *Projection) Apply(ctx context.Context, ev eventspec.Event) error {
	if !mine(ev.Type) && ev.Type != projections.EventTenantOffboarded {
		return nil
	}
	return p.store.WithTenant(ctx, ev.TenantID, func(tx pgx.Tx) error { return p.ApplyTx(ctx, tx, ev) })
}

// ProjectsTenantLifecycle joins an organization's erasure to the Core's transaction.
func (p *Projection) ProjectsTenantLifecycle() {}

// ReplayTenantLifecycleTx erases the same rows when the history is read again.
func (p *Projection) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	return p.ApplyTx(ctx, tx, ev)
}

func decode[T any](ev eventspec.Event) (T, error) {
	var out T
	if err := json.Unmarshal(ev.Data, &out); err != nil {
		return out, fmt.Errorf("accessreviews: decode %s: %w", ev.Type, err)
	}
	return out, nil
}

// ApplyTx projects one event inside the caller's transaction.
func (p *Projection) ApplyTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	if ev.Type == projections.EventTenantOffboarded {
		if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
			return err
		}
		for _, table := range projectedTables {
			if _, err := tx.Exec(ctx, `DELETE FROM public.`+table+` WHERE tenant_id = $1`, ev.TenantID); err != nil {
				return err
			}
		}
		return nil
	}
	if !mine(ev.Type) {
		return nil
	}
	if ev.Sequence == 0 || ev.Sequence > math.MaxInt64 {
		return fmt.Errorf("accessreviews: %s has no sequence", ev.Type)
	}
	if err := p.store.SetTenantGUCTx(ctx, tx, ev.TenantID); err != nil {
		return err
	}
	a := applier{ctx: ctx, tx: tx, tenant: ev.TenantID, at: ev.Time.UTC(), seq: int64(ev.Sequence)} // #nosec G115 -- bounded by MaxInt64 above.
	return a.apply(ev)
}

type applier struct {
	ctx    context.Context
	tx     pgx.Tx
	tenant string
	at     time.Time
	seq    int64
}

func (a applier) exec(query string, args ...any) error {
	_, err := a.tx.Exec(a.ctx, query, append([]any{a.tenant}, args...)...)
	return err
}

func on[T any](ev eventspec.Event, do func(T) error) error {
	v, err := decode[T](ev)
	if err != nil {
		return err
	}
	return do(v)
}

func (a applier) apply(ev eventspec.Event) error {
	switch ev.Type {
	case EventCampaignDefined:
		return on(ev, a.defined)
	case EventCampaignStopped:
		return on(ev, func(c CampaignRef) error {
			return a.exec(`UPDATE access_campaigns SET stopped_at = $3, next_start = NULL WHERE tenant_id = $1 AND campaign_id = $2 AND stopped_at IS NULL`, c.CampaignID, a.at)
		})
	case EventRoundStarted:
		return on(ev, a.roundStarted)
	case EventItemsAdded:
		return on(ev, a.itemsAdded)
	case EventRoundOpened:
		return on(ev, func(r RoundOpened) error {
			return a.exec(`UPDATE access_campaign_rounds SET state = 'open', problems = $3 WHERE tenant_id = $1 AND round_id = $2 AND state = 'collecting'`,
				r.RoundID, stringList(r.Problems))
		})
	case EventItemsDecided:
		return on(ev, a.decided)
	case EventItemsReassigned:
		return on(ev, func(r ItemsReassigned) error {
			return a.exec(`UPDATE access_campaign_items SET reviewer = $3, reviewer_rule = $4, assigned_sequence = $5, event_sequence = $5
				WHERE tenant_id = $1 AND round_id = $2 AND item_id = ANY($6::uuid[]) AND decision = '' AND event_sequence < $5`,
				r.RoundID, r.Reviewer, r.Rule, a.seq, r.ItemIDs)
		})
	case EventWithdrawalChecked:
		return on(ev, func(w WithdrawalChecked) error {
			return a.exec(`UPDATE access_campaign_items SET withdrawal = $4, withdrawal_detail = $5,
				carried_by = CASE WHEN $6 = '' THEN carried_by ELSE $6 END, checked_at = $7, event_sequence = $8
				WHERE tenant_id = $1 AND round_id = $2 AND item_id = $3 AND withdrawal <> '' AND event_sequence < $8`,
				w.RoundID, w.ItemID, w.State, w.Detail, w.By, a.at, a.seq)
		})
	case EventNoticeSent:
		return on(ev, func(n NoticeSent) error {
			return a.exec(`UPDATE access_campaign_rounds SET notices = CASE WHEN $3 = ANY(notices) THEN notices ELSE array_append(notices, $3) END,
				reminded_at = CASE WHEN $4 = 'reminder' THEN coalesce(reminded_at, $5) ELSE reminded_at END,
				escalated_at = CASE WHEN $4 = 'escalation' THEN coalesce(escalated_at, $5) ELSE escalated_at END
				WHERE tenant_id = $1 AND round_id = $2`, n.RoundID, n.Key, n.Kind, a.at)
		})
	case EventRoundClosed:
		return on(ev, func(r RoundClosed) error {
			return a.exec(`UPDATE access_campaign_rounds SET state = 'closed', closed_at = $3, closed_by = $4 WHERE tenant_id = $1 AND round_id = $2 AND state <> 'closed'`,
				r.RoundID, a.at, r.By)
		})
	case EventDelegationSet:
		return on(ev, func(d DelegationSet) error {
			return a.exec(`INSERT INTO access_campaign_delegations (tenant_id, delegation_id, reviewer, delegate, from_at, until_at, reason, created_by)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`, d.DelegationID, d.Reviewer, d.Delegate, d.From, d.Until, d.Reason, d.CreatedBy)
		})
	case EventDelegationEnded:
		return on(ev, func(d DelegationRef) error {
			return a.exec(`UPDATE access_campaign_delegations SET ended_at = $3 WHERE tenant_id = $1 AND delegation_id = $2 AND ended_at IS NULL`, d.DelegationID, a.at)
		})
	case EventExceptionAsked:
		return on(ev, func(x ExceptionRef) error {
			return a.exec(`UPDATE access_campaign_exceptions SET asked_at = $3, event_sequence = $4
				WHERE tenant_id = $1 AND exception_id = $2 AND asked_at IS NULL AND event_sequence < $4`, x.ExceptionID, a.at, a.seq)
		})
	case EventExceptionRenewed:
		return on(ev, func(x ExceptionRenewed) error {
			return a.exec(`UPDATE access_campaign_exceptions SET accountable = $3, reason = $4, control = $5, ends_at = $6, granted_by = $7,
				granted_at = $8, asked_at = NULL, event_sequence = $9, granted_key = $10 WHERE tenant_id = $1 AND exception_id = $2 AND ended_at IS NULL AND event_sequence < $9`,
				x.ExceptionID, x.Accountable, x.Reason, x.Control, x.EndsAt, x.GrantedBy, a.at, a.seq, x.KeyID)
		})
	case EventExceptionEnded:
		return on(ev, a.exceptionEnded)
	}
	return nil
}

func (a applier) defined(c CampaignDefined) error {
	def, err := json.Marshal(c.Definition)
	if err != nil {
		return err
	}
	first := a.at
	if c.Definition.FirstStart != nil {
		first = c.Definition.FirstStart.UTC()
	}
	return a.exec(`INSERT INTO access_campaigns (tenant_id, campaign_id, definition, name, requested_by, escalate_to, next_start, created_at, requested_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
		c.CampaignID, string(def), c.Definition.Name, c.RequestedBy, c.Definition.EscalateTo, first, a.at, c.RequestedKey)
}

func (a applier) roundStarted(r RoundStarted) error {
	if err := a.exec(`INSERT INTO access_campaign_rounds (tenant_id, round_id, campaign_id, number, previous_round, state, started_at, ends_at)
		VALUES ($1, $2, $3, $4, $5, 'collecting', $6, $7) ON CONFLICT DO NOTHING`,
		r.RoundID, r.CampaignID, r.Number, r.PreviousRound, a.at, r.EndsAt); err != nil {
		return err
	}
	return a.exec(`UPDATE access_campaigns SET next_start = $3 WHERE tenant_id = $1 AND campaign_id = $2 AND stopped_at IS NULL`, r.CampaignID, r.NextStart)
}

func (a applier) itemsAdded(batch ItemsAdded) error {
	for _, it := range batch.Items {
		if err := a.exec(`INSERT INTO access_campaign_items (tenant_id, round_id, item_id, access_ref, kind, holder, concerned, display_name,
				resource, entitlement, risk, facts, last_used_at, since, owner_record, change, previous_decision, reviewer, reviewer_rule, assigned_sequence, event_sequence)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $20) ON CONFLICT DO NOTHING`,
			batch.RoundID, it.ID, it.Ref, it.Kind, it.Holder, stringList(it.Concerned), it.Name, it.Resource, it.Entitlement, it.Risk,
			stringList(it.Facts), it.LastUsedAt, it.Since, it.OwnerRecord, it.Change, it.Previous, it.Reviewer, it.ReviewerRule, a.seq); err != nil {
			return err
		}
	}
	return nil
}

func (a applier) decided(batch ItemsDecided) error {
	for _, d := range batch.Decisions {
		withdrawal, exception := "", ""
		if d.Decision == DecisionWithdraw {
			withdrawal = WithdrawalDue
		}
		if d.Exception != nil {
			exception = d.Exception.ExceptionID
		}
		tag, err := a.tx.Exec(a.ctx, `UPDATE access_campaign_items SET decision = $4, reason = $5, decided_by = $6, on_behalf_of = $7,
				decided_at = $8, by_default = $9, withdrawal = $10, exception_id = $11, event_sequence = $12, decided_key = $13
			WHERE tenant_id = $1 AND round_id = $2 AND item_id = $3 AND decision = '' AND event_sequence < $12`,
			a.tenant, batch.RoundID, d.ItemID, d.Decision, d.Reason, d.DecidedBy, d.OnBehalfOf, a.at, d.ByDefault, withdrawal, exception, a.seq, d.KeyID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 || d.Exception == nil {
			continue
		}
		x := d.Exception
		if err := a.exec(`INSERT INTO access_campaign_exceptions (tenant_id, exception_id, campaign_id, round_id, item_id, access_ref, display_name,
				accountable, reason, control, granted_by, granted_at, ends_at, event_sequence, granted_key)
			SELECT $1, $2, r.campaign_id, i.round_id, i.item_id, i.access_ref, i.display_name, $5, $6, $7, $8, $9, $10, $11, $12
			  FROM access_campaign_items i JOIN access_campaign_rounds r ON r.tenant_id = i.tenant_id AND r.round_id = i.round_id
			 WHERE i.tenant_id = $1 AND i.round_id = $3 AND i.item_id = $4 ON CONFLICT DO NOTHING`,
			x.ExceptionID, batch.RoundID, d.ItemID, x.Accountable, d.Reason, x.Control, d.DecidedBy, a.at, x.EndsAt, a.seq, d.KeyID); err != nil {
			return err
		}
		// A newer exception for the same access replaces the one before it.
		if err := a.exec(`UPDATE access_campaign_exceptions SET ended_at = $3, end_reason = 'replaced by a newer decision'
			WHERE tenant_id = $1 AND access_ref = (SELECT access_ref FROM access_campaign_exceptions WHERE tenant_id = $1 AND exception_id = $2)
			  AND exception_id <> $2 AND ended_at IS NULL`, x.ExceptionID, a.at); err != nil {
			return err
		}
	}
	return nil
}

// exceptionEnded withdraws the access that the exception kept, unless a later
// decision replaced the exception. The row keeps what was decided, an exception,
// so the round's result says what the round came to.
func (a applier) exceptionEnded(x ExceptionRef) error {
	if err := a.exec(`UPDATE access_campaign_items SET withdrawal = 'due', event_sequence = $3
		WHERE tenant_id = $1 AND exception_id = $2 AND decision = 'exception' AND withdrawal = '' AND event_sequence < $3
		  AND EXISTS (SELECT 1 FROM access_campaign_exceptions e WHERE e.tenant_id = $1 AND e.exception_id = $2::uuid AND e.ended_at IS NULL)`,
		x.ExceptionID, a.seq); err != nil {
		return err
	}
	return a.exec(`UPDATE access_campaign_exceptions SET ended_at = $3, end_reason = $4, event_sequence = $5, ended_by = $6, ended_key = $7
		WHERE tenant_id = $1 AND exception_id = $2 AND ended_at IS NULL AND event_sequence < $5`, x.ExceptionID, a.at, x.Reason, a.seq, x.By, x.KeyID)
}

// record appends one event and projects it in one tenant transaction. check runs
// in that transaction first, under its locks, and may give up.
func record(ctx context.Context, st *store.Store, log *events.Log, tenantID, eventType string, build func(context.Context, pgx.Tx) (any, error)) error {
	projection := NewProjection(st)
	return st.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		payload, err := build(ctx, tx)
		if err != nil || payload == nil {
			return err
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		ev, err := log.Append(ctx, events.Event{Type: eventType, TenantID: tenantID, Data: data})
		if err != nil {
			return err
		}
		return projection.ApplyTx(ctx, tx, ev)
	})
}

// stringList is a list kept as a JSON array in a text column.
type stringList []string

// Value implements driver.Valuer.
func (l stringList) Value() (driver.Value, error) {
	raw, err := json.Marshal(nonNil(l))
	return string(raw), err
}

// Scan implements sql.Scanner.
func (l *stringList) Scan(src any) error {
	text, ok := src.(string)
	if !ok {
		return fmt.Errorf("accessreviews: a list column holds %T", src)
	}
	return json.Unmarshal([]byte(text), l)
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
