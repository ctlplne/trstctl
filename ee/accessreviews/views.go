// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"slices"
	"time"
)

// Reader is who asks, as far as it changes what they are told.
type Reader struct {
	Subject string
	// Owners says the reader may read owner records, so their names are shown.
	Owners bool
	// Manages says the reader administers access, and Audits that they read the
	// audit log.
	Manages bool
	Audits  bool
	// Project says whether the reader may read a secrets project.
	Project func(slug string) bool
}

// CampaignView is a campaign as the API gives it.
type CampaignView struct {
	ID          string         `json:"id"`
	Definition  Definition     `json:"definition"`
	RequestedBy string         `json:"requested_by"`
	CreatedAt   time.Time      `json:"created_at"`
	NextStart   *time.Time     `json:"next_start,omitempty"`
	StoppedAt   *time.Time     `json:"stopped_at,omitempty"`
	Rounds      []RoundSummary `json:"rounds,omitempty"`
}

// Counts sums up a round.
type Counts struct {
	Rows      int `json:"rows"`
	Waiting   int `json:"waiting"`
	Kept      int `json:"kept"`
	Withdrawn int `json:"withdrawn"`
	Excepted  int `json:"excepted"`
	Gone      int `json:"proven_gone"`
	StillOpen int `json:"still_open"`
}

// RoundSummary is one round without its rows.
type RoundSummary struct {
	ID         string     `json:"id"`
	CampaignID string     `json:"campaign_id"`
	Number     int        `json:"number"`
	State      string     `json:"state"`
	StartedAt  time.Time  `json:"started_at"`
	EndsAt     time.Time  `json:"ends_at"`
	ClosedAt   *time.Time `json:"closed_at,omitempty"`
	ClosedBy   string     `json:"closed_by,omitempty"`
	Counts     *Counts    `json:"counts,omitempty"`
}

// ItemView is one row as the API gives it.
type ItemView struct {
	ID           string     `json:"item_id"`
	RoundID      string     `json:"round_id"`
	Ref          string     `json:"access_ref"`
	Kind         string     `json:"kind"`
	Holder       string     `json:"holder,omitempty"`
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
	Decision     string     `json:"decision,omitempty"`
	DecidedBy    string     `json:"decided_by,omitempty"`
	OnBehalfOf   string     `json:"on_behalf_of,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	ByDefault    bool       `json:"by_default,omitempty"`
	Withdrawal   string     `json:"withdrawal,omitempty"`
	Detail       string     `json:"withdrawal_detail,omitempty"`
	CarriedBy    string     `json:"carried_by,omitempty"`
	CheckedAt    *time.Time `json:"checked_at,omitempty"`
	ExceptionID  string     `json:"exception_id,omitempty"`
}

// RoundView is one round with its rows.
type RoundView struct {
	RoundSummary
	CampaignName string     `json:"campaign_name"`
	Problems     []string   `json:"problems"`
	Items        []ItemView `json:"items"`
}

// ExceptionView is an exception as the API gives it.
type ExceptionView struct {
	ID          string     `json:"id"`
	RoundID     string     `json:"round_id"`
	ItemID      string     `json:"item_id"`
	Ref         string     `json:"access_ref"`
	Name        string     `json:"display_name"`
	Accountable string     `json:"accountable"`
	Reason      string     `json:"reason"`
	Control     string     `json:"control"`
	GrantedBy   string     `json:"granted_by"`
	GrantedAt   time.Time  `json:"granted_at"`
	EndsAt      time.Time  `json:"ends_at"`
	AskedAt     *time.Time `json:"asked_at,omitempty"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	EndReason   string     `json:"end_reason,omitempty"`
}

// DelegationView is a delegation as the API gives it.
type DelegationView struct {
	ID        string     `json:"id"`
	Reviewer  string     `json:"reviewer"`
	Delegate  string     `json:"delegate"`
	From      time.Time  `json:"from"`
	Until     time.Time  `json:"until"`
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Active    bool       `json:"active"`
}

func campaignView(c Campaign) CampaignView {
	return CampaignView{ID: c.ID, Definition: c.Definition, RequestedBy: c.RequestedBy, CreatedAt: c.CreatedAt, NextStart: c.NextStart, StoppedAt: c.StoppedAt}
}

func summary(r Round, rows []Row) RoundSummary {
	counts := &Counts{Rows: len(rows)}
	for _, row := range rows {
		switch row.Decision {
		case "":
			counts.Waiting++
		case DecisionKeep:
			counts.Kept++
		case DecisionException:
			counts.Excepted++
		case DecisionWithdraw:
			counts.Withdrawn++
		}
		if row.Withdrawal == WithdrawalProven {
			counts.Gone++
		} else if row.Withdrawal != "" {
			counts.StillOpen++
		}
	}
	return RoundSummary{ID: r.ID, CampaignID: r.CampaignID, Number: r.Number, State: r.State, StartedAt: r.StartedAt, EndsAt: r.EndsAt,
		ClosedAt: r.ClosedAt, ClosedBy: r.ClosedBy, Counts: counts}
}

// itemView shows a row. The name of an owner record is left out for a reader who
// may not read owners.
func itemView(r Row, d *directory, reader Reader) ItemView {
	owner := ""
	if o, ok := d.owner(r.OwnerRecord); ok && reader.Owners {
		owner = o.Name
	}
	return ItemView{ID: r.ID, RoundID: r.RoundID, Ref: r.Ref, Kind: r.Kind, Holder: r.Holder, Name: r.Name, Resource: r.Resource,
		Entitlement: r.Entitlement, Risk: r.Risk, Facts: r.Facts, LastUsedAt: r.LastUsedAt, Since: r.Since, OwnerRecord: owner,
		Change: r.Change, Previous: r.Previous, Reviewer: r.Reviewer, ReviewerRule: r.ReviewerRule, Decision: r.Decision,
		DecidedBy: r.DecidedBy, OnBehalfOf: r.OnBehalfOf, DecidedAt: r.DecidedAt, Reason: r.Reason, ByDefault: r.ByDefault,
		Withdrawal: r.Withdrawal, Detail: r.Detail, CarriedBy: r.CarriedBy, CheckedAt: r.CheckedAt, ExceptionID: r.ExceptionID}
}

func exceptionView(x Exception) ExceptionView {
	return ExceptionView{ID: x.ID, RoundID: x.RoundID, ItemID: x.ItemID, Ref: x.Ref, Name: x.Name, Accountable: x.Accountable,
		Reason: x.Reason, Control: x.Control, GrantedBy: x.GrantedBy, GrantedAt: x.GrantedAt, EndsAt: x.EndsAt, AskedAt: x.AskedAt,
		EndedAt: x.EndedAt, EndReason: x.EndReason}
}

func (s *Service) delegationView(d Delegation) DelegationView {
	return DelegationView{ID: d.ID, Reviewer: d.Reviewer, Delegate: d.Delegate, From: d.From, Until: d.Until, Reason: d.Reason,
		CreatedBy: d.CreatedBy, EndedAt: d.EndedAt, Active: d.Active(s.now())}
}

// problems adds to what the listing found what stops a reviewer from hearing of
// their rows now.
func problems(r Round, rows []Row, d *directory) []string {
	out := slices.Clone(r.Problems)
	if r.State != roundOpen {
		return nonNil(out)
	}
	var silent []string
	for _, row := range rows {
		m := d.members[row.Reviewer]
		if row.Decision == "" && row.Reviewer != "" && !slices.Contains(silent, row.Reviewer) {
			switch {
			case m.Status != "active":
				out = append(out, row.Reviewer+" is no longer an active member. Give their rows to somebody else.")
				silent = append(silent, row.Reviewer)
			case m.Email == "":
				out = append(out, row.Reviewer+" has no mail address, so no message reaches them. Add it to their member record.")
				silent = append(silent, row.Reviewer)
			}
		}
	}
	return nonNil(out)
}
