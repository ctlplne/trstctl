// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package accessreviews runs access reviews that come back on a schedule.
//
// A campaign names what is reviewed, who reviews by rule, how long a round is
// open and what happens to what nobody decides. Each round lists the access
// that exists then, gives every row an independent reviewer, asks them, carries
// out what they withdraw and checks that it is gone. A review that somebody
// starts by hand stays in the core and is free.
package accessreviews

import (
	"embed"
	"io/fs"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func init() {
	store.RegisterPersonColumns(
		[]string{"access_campaigns.requested_by", "access_campaigns.escalate_to", "access_campaign_rounds.closed_by",
			"access_campaign_items.holder", "access_campaign_items.reviewer", "access_campaign_items.decided_by",
			"access_campaign_items.on_behalf_of", "access_campaign_items.carried_by",
			"access_campaign_delegations.reviewer", "access_campaign_delegations.delegate", "access_campaign_delegations.created_by",
			"access_campaign_exceptions.accountable", "access_campaign_exceptions.granted_by",
			"access_campaign_exceptions.ended_by"},
		[]string{"access_campaigns.definition", "access_campaign_rounds.problems",
			"access_campaign_items.access_ref", "access_campaign_items.concerned", "access_campaign_items.display_name",
			"access_campaign_items.resource", "access_campaign_items.entitlement", "access_campaign_items.facts",
			"access_campaign_items.owner_record", "access_campaign_items.reviewer_rule", "access_campaign_items.reason",
			"access_campaign_items.withdrawal_detail", "access_campaign_delegations.reason",
			"access_campaign_exceptions.access_ref", "access_campaign_exceptions.display_name",
			"access_campaign_exceptions.reason", "access_campaign_exceptions.control", "access_campaign_exceptions.end_reason"})
}

//go:embed migrations/*.sql
var migrations embed.FS

// MigrationsFS returns the package's tables.
func MigrationsFS() fs.FS { return migrations }

// What a campaign reviews.
const (
	ScopeOrganization   = "organization"
	ScopeDepartment     = "department"
	ScopeApplication    = "application"
	ScopeAdministrators = "administrators"
)

// The kinds of access a row can be.
const (
	KindPerson     = "person"
	KindRole       = "role"
	KindKey        = "access_key"
	KindMachine    = "machine"
	KindPrivileged = "privileged_account"
	KindProject    = "secrets_project"
)

var allKinds = []string{KindPerson, KindRole, KindKey, KindMachine, KindPrivileged, KindProject}

// How a reviewer is chosen. Rules are tried in order; the first that names an
// independent person wins.
const (
	RuleOwner   = "owner"
	RuleManager = "manager"
	RuleNamed   = "named"
	RoleHolders = "role"
)

// What happens at the end of a round to a row that its reviewer did not decide.
const (
	UndecidedLeave    = "leave"
	UndecidedWithdraw = "withdraw"
)

// Decisions.
const (
	DecisionKeep      = "keep"
	DecisionWithdraw  = "withdraw"
	DecisionException = "exception"
)

// The states of a withdrawal. Open means it is still there.
const (
	WithdrawalDue    = "due"
	WithdrawalOpen   = "open"
	WithdrawalProven = "proven"
)

const (
	roundCollecting = "collecting"
	roundOpen       = "open"
	roundClosed     = "closed"

	// maxItems bounds one round, so that its page, its messages and its result
	// stay usable. A larger estate reviews by department or application.
	maxItems          = 2000
	maxException      = 366 * 24 * time.Hour
	exceptionAskAhead = 14 * 24 * time.Hour
)

// Rule chooses reviewers.
type Rule struct {
	Kind     string   `json:"kind"`
	Subjects []string `json:"subjects,omitempty"`
	Role     string   `json:"role,omitempty"`
}

// Scope is what a campaign reviews.
type Scope struct {
	Type  string   `json:"type"`
	Value string   `json:"value,omitempty"`
	Kinds []string `json:"kinds,omitempty"`
}

// Definition is what an administrator sets up.
type Definition struct {
	Name         string     `json:"name"`
	Scope        Scope      `json:"scope"`
	Reviewers    []Rule     `json:"reviewers"`
	EveryMonths  int        `json:"every_months"`
	WindowDays   int        `json:"window_days"`
	Undecided    string     `json:"undecided"`
	EscalateTo   string     `json:"escalate_to"`
	RemindDays   int        `json:"remind_days"`
	EscalateDays int        `json:"escalate_days"`
	FirstStart   *time.Time `json:"first_start,omitempty"`
}
