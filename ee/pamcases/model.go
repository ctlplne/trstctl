// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

const (
	roleLead         = "lead"
	roleInvestigator = "investigator"
	roleReviewer     = "reviewer"
	roleSubject      = "subject"

	stateOpen     = "open"
	stateInReview = "in_review"
	stateClosed   = "closed"
)

// refusal is a sentence a person reads, with the status that goes with it.
type refusal struct {
	sentence string
	status   int
}

func (r refusal) Error() string { return r.sentence }

func refuseAs(status int, format string, args ...any) error {
	return refusal{sentence: fmt.Sprintf(format, args...), status: status}
}

func refuse(format string, args ...any) error {
	return refuseAs(http.StatusBadRequest, format, args...)
}
func conflict(format string, args ...any) error {
	return refuseAs(http.StatusConflict, format, args...)
}
func forbid(format string, args ...any) error {
	return refuseAs(http.StatusForbidden, format, args...)
}

// errNoCase answers a case that does not exist and one the caller is not to
// know about alike.
var errNoCase = refusal{sentence: "There is no such case.", status: http.StatusNotFound}

// Person is one role of one person in a case.
type Person struct {
	Subject string    `json:"subject"`
	Role    string    `json:"role"`
	AddedBy string    `json:"added_by"`
	AddedAt time.Time `json:"added_at"`
	removed bool
}

type link struct {
	sessionID         string
	holder, requester string
	linkedBy          string
	linkedAt          time.Time
	unlinked          bool
}

// Case is a case with the people and sessions of it, as the service reads it.
type Case struct {
	ID            string
	Title         string
	Reason        string
	State         string
	Revision      int64
	Finding       string
	Done          string
	OpenItems     string
	ReviewComment string
	ReopenReason  string
	ReviewedBy    string
	ReviewedAlone bool
	ReviewHolds   string
	ReviewUnseen  []string
	OpenedBy      string
	OpenedAt      time.Time
	ClosedAt      *time.Time
	people        []Person
	links         []link
}

func same(a, b string) bool { return a != "" && authz.SameApprovalPrincipal(a, b) }

// has reports whether subject holds the role now.
func (c *Case) has(subject, role string) bool {
	return slices.ContainsFunc(c.people, func(p Person) bool { return !p.removed && p.Role == role && same(p.Subject, subject) })
}

// workedOn reports whether subject ever led or investigated the case.
func (c *Case) workedOn(subject string) bool {
	return slices.ContainsFunc(c.people, func(p Person) bool {
		return (p.Role == roleLead || p.Role == roleInvestigator) && same(p.Subject, subject)
	})
}

// about reports whether the case looks into subject: named as its subject, or
// the holder or requester of one of its sessions.
func (c *Case) about(subject string) bool {
	return c.has(subject, roleSubject) || slices.ContainsFunc(c.links, func(l link) bool {
		return same(l.holder, subject) || same(l.requester, subject)
	})
}

// member reports whether subject takes part in the case.
func (c *Case) member(subject string) bool {
	return !c.about(subject) && (c.has(subject, roleLead) || c.has(subject, roleInvestigator) || c.has(subject, roleReviewer))
}

// works reports whether subject leads or investigates the case.
func (c *Case) works(subject string) bool {
	return !c.about(subject) && (c.has(subject, roleLead) || c.has(subject, roleInvestigator))
}

func (c *Case) lead() string {
	for _, p := range c.people {
		if p.Role == roleLead && !p.removed {
			return p.Subject
		}
	}
	return ""
}

func (c *Case) active() []link {
	out := []link{}
	for _, l := range c.links {
		if !l.unlinked {
			out = append(out, l)
		}
	}
	return out
}

const caseColumns = `case_id::text, title, reason, state, revision, finding, done_text, open_items, review_comment,
	reopen_reason, reviewed_by, reviewed_alone, opened_by, opened_at, closed_at, review_holds, review_unseen`

func scanCase(row pgx.Row) (*Case, error) {
	c := &Case{}
	err := row.Scan(&c.ID, &c.Title, &c.Reason, &c.State, &c.Revision, &c.Finding, &c.Done, &c.OpenItems, &c.ReviewComment,
		&c.ReopenReason, &c.ReviewedBy, &c.ReviewedAlone, &c.OpenedBy, &c.OpenedAt, &c.ClosedAt, &c.ReviewHolds, &c.ReviewUnseen)
	return c, err
}

// loadCase reads one case; lock holds its row until the transaction ends.
func loadCase(ctx context.Context, tx pgx.Tx, tenantID, caseID string, lock bool) (*Case, error) {
	query := `SELECT ` + caseColumns + ` FROM pam_cases WHERE tenant_id = $1 AND case_id = $2`
	if lock {
		query += ` FOR UPDATE`
	}
	c, err := scanCase(tx.QueryRow(ctx, query, tenantID, caseID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoCase
	}
	if err != nil {
		return nil, err
	}
	return c, loadMembers(ctx, tx, tenantID, c)
}

func loadMembers(ctx context.Context, tx pgx.Tx, tenantID string, c *Case) error {
	rows, err := tx.Query(ctx, `SELECT subject, role, added_by, added_at, removed_at IS NOT NULL FROM pam_case_people
		WHERE tenant_id = $1 AND case_id = $2 ORDER BY added_at, role, subject`, tenantID, c.ID)
	if err != nil {
		return err
	}
	c.people, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (p Person, err error) {
		return p, r.Scan(&p.Subject, &p.Role, &p.AddedBy, &p.AddedAt, &p.removed)
	})
	if err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT session_id::text, holder, requester, linked_by, linked_at, unlinked_at IS NOT NULL
		FROM pam_case_sessions WHERE tenant_id = $1 AND case_id = $2 ORDER BY linked_at, session_id`, tenantID, c.ID)
	if err != nil {
		return err
	}
	c.links, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (l link, err error) {
		return l, r.Scan(&l.sessionID, &l.holder, &l.requester, &l.linkedBy, &l.linkedAt, &l.unlinked)
	})
	return err
}
