// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"errors"
	"regexp"
	"time"
)

// TicketSelection pins the clicked action to the same service, approved
// scope and active review across asynchronous dispatch and redelivery.
type TicketSelection struct {
	ApplicationID string `json:"application_id"`
	ReviewID      string `json:"review_id"`
	CaseID        string `json:"case_id"`
	ScopeDigest   string `json:"scope_digest"`
	Action        string `json:"action"`
}

var ErrTicketChanged = errors.New("compare the current service list and ticket again before requesting this change")
var ticketRevision = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)

func DecodeTicketSelection(raw []byte, dst *TicketSelection) error {
	return decodeReviewDocument(raw, dst)
}
func DecodeTicketReading(raw []byte, dst *TicketReading) error { return decodeReviewDocument(raw, dst) }

func (s TicketSelection) Valid() bool {
	if !present(s.ApplicationID) || len(s.ApplicationID) > 512 || !present(s.ReviewID) || len(s.ReviewID) > 128 {
		return false
	}
	for _, v := range []string{s.ScopeDigest, s.CaseID} {
		if len(v) != 71 || v[:7] != "sha256:" || !validDigest(v[7:]) {
			return false
		}
	}
	switch s.Action {
	case "reassign", "reopen", "refresh", "review", "confirm":
		return true
	}
	return false
}

// TicketUpdate describes the only fields the receiver can change. No
// signing keys, approvals, exception text or application inventory leave
// the control plane. Assignments are sent only on explicit reassignment.
type TicketUpdate struct {
	TicketSelection
	TenantID string `json:"tenant_id"`
	System   string `json:"system"`
	TicketID string `json:"ticket_id"`
	Revision string `json:"revision,omitempty"`
	Assignee string `json:"assignee,omitempty"`
	previous *TicketReport
}

type TicketReading struct {
	TenantID      string       `json:"tenant_id"`
	ApplicationID string       `json:"application_id"`
	CaseID        string       `json:"case_id"`
	System        string       `json:"system"`
	TicketID      string       `json:"ticket_id"`
	LastAction    string       `json:"last_action,omitempty"`
	LastOperation string       `json:"last_operation,omitempty"`
	ScopeDigest   string       `json:"scope_digest,omitempty"`
	Report        TicketReport `json:"report"`
}

func (c ApplicationCatalog) TicketUpdate(result CatalogComparison, in TicketSelection) (TicketUpdate, error) {
	if !in.Valid() || in.ApplicationID != c.ApplicationID || result.Expected == nil || result.TenantID != c.TenantID || result.ApplicationID != c.ApplicationID || result.Revision != c.Revision {
		return TicketUpdate{}, ErrTicketChanged
	}
	for _, s := range result.Services {
		ch := s.Change
		if ch == nil || ch.CaseID != in.CaseID || ch.ScopeSHA256 != in.ScopeDigest {
			continue
		}
		u := TicketUpdate{TicketSelection: in, TenantID: c.TenantID, System: ch.Plan.System, TicketID: ch.Plan.TicketID, previous: ch.Plan.Report}
		if in.Action == "refresh" {
			return u, nil
		}
		if ch.Action != in.Action || u.previous == nil || !ticketRevision.MatchString(u.previous.Revision) {
			break
		}
		u.Revision = u.previous.Revision
		if in.Action == "reassign" {
			if !present(s.OwnerID) {
				break
			}
			u.Assignee = s.OwnerID
		}
		return u, nil
	}
	return TicketUpdate{}, ErrTicketChanged
}

func (u TicketUpdate) ValidateReading(now time.Time, r TicketReading) error {
	if r.TenantID != u.TenantID || r.ApplicationID != u.ApplicationID || r.System != u.System || r.TicketID != u.TicketID || r.CaseID != u.CaseID || !ticketRevision.MatchString(r.Report.Revision) || now.Before(r.Report.ReportedAt) || !now.Before(r.Report.ValidUntil) {
		return ErrTicketChanged
	}
	// Reuse the catalog validator for decision scope, actor and exception dates.
	s := CatalogService{Change: &ServiceChange{System: r.System, TicketID: r.TicketID, Reason: "Ticket observation", WindowStart: r.Report.ReportedAt, WindowEnd: r.Report.ValidUntil, DueAt: r.Report.ValidUntil, Report: &r.Report}}
	return s.validateChange(map[[2]string]bool{})
}

func (u TicketUpdate) Before(r TicketReading) bool {
	return u.previous != nil && u.previous.Revision == r.Report.Revision && !r.Report.ReportedAt.Before(u.previous.ReportedAt) && u.previous.sameFacts(r.Report)
}

// A matching operation marker alone is insufficient. Re-read the ticket
// and check the effect, including the fields that were to stay unchanged.
func (u TicketUpdate) Confirmed(operation string, r TicketReading) bool {
	if u.Action == "refresh" {
		return true
	}
	if u.previous == nil || operation == "" || r.LastOperation != operation || r.LastAction != u.Action || r.ScopeDigest != u.ScopeDigest || u.Revision == r.Report.Revision || !r.Report.ReportedAt.After(u.previous.ReportedAt) {
		return false
	}
	want := *u.previous
	switch u.Action {
	case "reopen":
		want.Status = "open"
	case "reassign":
		want.Assignee = u.Assignee
	case "review", "confirm": // Requests for a human decision leave the ticket open.
	default:
		return false
	}
	return want.sameFacts(r.Report)
}

// WithTicketReading creates a new inventory revision from the active list.
// All report times for other evidence and the original expiry remain intact.
func (c ApplicationCatalog) WithTicketReading(u TicketUpdate, r TicketReading, operation string, now time.Time) (ApplicationCatalog, error) {
	if err := u.ValidateReading(now, r); err != nil || !u.Confirmed(operation, r) {
		return ApplicationCatalog{}, ErrTicketChanged
	}
	next := c
	next.Services = append([]CatalogService(nil), c.Services...)
	for i, s := range next.Services {
		if s.Change == nil || s.Change.System != u.System || s.Change.TicketID != u.TicketID || c.changeScope(s) != u.ScopeDigest {
			continue
		}
		p := *s.Change
		p.Report = &r.Report
		next.Services[i].Change = &p
		next.Revision = "ticket-sync-" + operation
		if !next.TicketsFollow(c) || next.Validate() != nil {
			return ApplicationCatalog{}, ErrTicketChanged
		}
		return next, nil
	}
	return ApplicationCatalog{}, ErrTicketChanged
}
