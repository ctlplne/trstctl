// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// ServiceRef identifies a service within the same tenant and application.
type ServiceRef struct {
	Service     string `json:"service"`
	Environment string `json:"environment"`
}

// A service change describes the planned work and an optional observation
// from the ticket system. Neither an approval nor an exception in a catalog
// confers authority to issue or deploy a credential.
type ServiceChange struct {
	System      string        `json:"system"`
	TicketID    string        `json:"ticket_id"`
	Reason      string        `json:"reason"`
	WindowStart time.Time     `json:"window_start"`
	WindowEnd   time.Time     `json:"window_end"`
	DueAt       time.Time     `json:"due_at"`
	Report      *TicketReport `json:"report,omitempty"`
}

type TicketReport struct {
	Revision   string           `json:"revision"`
	Assignee   string           `json:"assignee"`
	Status     string           `json:"status"`
	ReportedAt time.Time        `json:"reported_at"`
	ValidUntil time.Time        `json:"valid_until"`
	Approval   *ChangeDecision  `json:"approval,omitempty"`
	Exception  *ChangeException `json:"exception,omitempty"`
}

type ChangeDecision struct {
	ID          string    `json:"id"`
	By          string    `json:"by"`
	Decision    string    `json:"decision"`
	At          time.Time `json:"at"`
	ScopeSHA256 string    `json:"scope_digest"`
}

type ChangeException struct {
	ID          string    `json:"id"`
	By          string    `json:"by"`
	Reason      string    `json:"reason"`
	At          time.Time `json:"at"`
	ExpiresAt   time.Time `json:"expires_at"`
	ScopeSHA256 string    `json:"scope_digest"`
}

type DependencyCheck struct {
	ServiceRef
	OwnerID string `json:"owner_id,omitempty"`
	State   string `json:"state"`
}

type ChangeCheck struct {
	Plan           ServiceChange `json:"plan"`
	CaseID         string        `json:"case_id"`
	ScopeSHA256    string        `json:"scope_digest"`
	Action         string        `json:"action"`
	Window         string        `json:"window"`
	Deadline       string        `json:"deadline"`
	ExceptionState string        `json:"exception_state,omitempty"`
}

func (s CatalogService) ref() ServiceRef {
	return ServiceRef{s.Service, s.Environment}
}

func (s CatalogService) validateChange(seen map[[2]string]bool) error {
	if len(s.DependsOn) > MaxServiceDependencies {
		return errors.New("supply at most 250 dependencies per service")
	}
	refs := map[ServiceRef]bool{}
	for _, r := range s.DependsOn {
		if !present(r.Service) || !present(r.Environment) || r == s.ref() || refs[r] {
			return errors.New("name each dependency once with its service and environment, excluding the service itself")
		}
		refs[r] = true
	}
	p := s.Change
	if p == nil {
		return nil
	}
	key := [2]string{p.System, p.TicketID}
	if !present(p.System) || !present(p.TicketID) || seen[key] || (p.Reason != "" && !present(p.Reason)) || p.WindowStart.IsZero() || !p.WindowEnd.After(p.WindowStart) || p.DueAt.IsZero() {
		return errors.New("give each service a distinct change ticket with system, ticket ID, reason, ordered window and deadline")
	}
	seen[key] = true
	r := p.Report
	if r == nil {
		return nil
	}
	if !present(r.Revision) || !present(r.Assignee) || (r.Status != "open" && r.Status != "closed") || r.ReportedAt.IsZero() || !r.ValidUntil.After(r.ReportedAt) {
		return errors.New("provide ticket revision, assignee, open or closed status and ordered observation and expiry times")
	}
	valid := func(id, by, digest string, at time.Time) bool {
		return present(id) && present(by) && strings.HasPrefix(digest, "sha256:") && validDigest(strings.TrimPrefix(digest, "sha256:")) && !at.IsZero() && !at.After(r.ReportedAt)
	}
	if d := r.Approval; d != nil && (!valid(d.ID, d.By, d.ScopeSHA256, d.At) || (d.Decision != "approved" && d.Decision != "denied")) {
		return errors.New("supply a dated approval or denial with its decision ID, reviewer and change digest")
	}
	if x := r.Exception; x != nil && (!valid(x.ID, x.By, x.ScopeSHA256, x.At) || (x.Reason != "" && !present(x.Reason)) || !x.ExpiresAt.After(x.At)) {
		return errors.New("supply a dated exception with its ID, reviewer, reason, change digest and expiry")
	}
	return nil
}

const MaxServiceDependencies = 250

func scopeDigest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return "sha256:" + crypto.SHA256Hex(data)
}

// A refreshed reading or ticket status must not invalidate a decision.
// Sort the unordered lists on copies so previews never rewrite the input.
func (c ApplicationCatalog) changeScope(s CatalogService) string {
	if s.Change == nil {
		return ""
	}
	p := *s.Change
	p.Report = nil
	p.WindowStart = p.WindowStart.UTC()
	p.WindowEnd = p.WindowEnd.UTC()
	p.DueAt = p.DueAt.UTC()
	deps := append([]ServiceRef(nil), s.DependsOn...)
	slices.SortFunc(deps, func(a, b ServiceRef) int {
		return slices.Compare([]string{a.Service, a.Environment}, []string{b.Service, b.Environment})
	})
	certs := slices.Clone(s.Certificates)
	for i, v := range certs {
		certs[i] = v.expectedScope()
	}
	slices.SortFunc(certs, func(a, b CatalogCertificate) int { return strings.Compare(a.IdentityID, b.IdentityID) })
	assets := append([]CatalogAsset(nil), s.Assets...)
	slices.SortFunc(assets, func(a, b CatalogAsset) int {
		return slices.Compare([]string{a.Kind, a.ID, a.Source}, []string{b.Kind, b.ID, b.Source})
	})
	var build []string
	if b := s.Trace; b != nil {
		build = []string{b.SourceReport, b.BuildRecord, b.Repository, b.Commit, b.ImageDigest}
	}
	return scopeDigest([]any{"trstctl.application.change.v1", c.TenantID, c.ApplicationID, c.Source, s.ref(), s.OwnerID, s.BusinessImpact, p, deps, assets, certs, build})
}

func (c ApplicationCatalog) assessChange(now time.Time, s CatalogService, deliveries []time.Time, gap func(string)) *ChangeCheck {
	p := s.Change
	if p == nil {
		return nil
	}
	check := &ChangeCheck{Plan: *p, CaseID: scopeDigest([]string{"trstctl.application.ticket.v1", c.TenantID, c.ApplicationID, p.System, p.TicketID}), ScopeSHA256: c.changeScope(s), Window: "current", Deadline: "pending", Action: "review"}
	if now.Before(p.WindowStart) {
		check.Window = "upcoming"
	} else if !now.Before(p.WindowEnd) {
		check.Window = "ended"
	}
	if !now.Before(p.DueAt) {
		check.Deadline = "overdue"
	}
	if !present(p.Reason) {
		gap("change_reason_missing")
	}
	if !present(s.BusinessImpact) {
		gap("impact_missing")
	}
	if len(deliveries) == len(s.Certificates) && len(deliveries) > 0 {
		check.Deadline = "met"
		for _, at := range deliveries {
			if at.Before(p.WindowStart) || !at.Before(p.WindowEnd) {
				gap("delivery_outside_window")
				break
			}
		}
		for _, at := range deliveries {
			if at.After(p.DueAt) {
				check.Deadline = "late"
				gap("delivery_overdue")
				break
			}
		}
	}
	r := p.Report
	switch {
	case r == nil:
		gap("ticket_missing")
		check.Action = "refresh"
		return check
	case now.Before(r.ReportedAt):
		gap("ticket_future")
		check.Action = "refresh"
		return check
	case !now.Before(r.ValidUntil):
		gap("ticket_stale")
		check.Action = "refresh"
		return check
	}
	if r.Assignee != s.OwnerID {
		gap("ticket_owner")
		check.Action = "reassign"
	}
	d := r.Approval
	switch {
	case d == nil:
		gap("approval_missing")
	case d.ScopeSHA256 != check.ScopeSHA256 || check.ScopeSHA256 == "":
		gap("approval_changed")
	case d.Decision != "approved":
		gap("approval_denied")
	case slices.ContainsFunc(deliveries, func(at time.Time) bool { return at.Before(d.At) }):
		gap("approval_late")
	}
	if x := r.Exception; x != nil {
		switch {
		case !present(x.Reason):
			check.ExceptionState = "incomplete"
			gap("exception_incomplete")
		case x.ScopeSHA256 != check.ScopeSHA256:
			check.ExceptionState = "changed"
			gap("exception_changed")
		case !now.Before(x.ExpiresAt):
			check.ExceptionState = "expired"
			gap("exception_expired")
		default:
			check.ExceptionState = "active"
		}
	}
	return check
}

func serviceChanges(out []CatalogChange, before, after CatalogService) []CatalogChange {
	s := after
	if s.Service == "" {
		s = before
	}
	add := func(kind, a, b string) {
		if a == b {
			return
		}
		out = append(out, CatalogChange{Service: s.Service, Environment: s.Environment, Kind: kind, Before: a, After: b})
	}
	// Keep service and environment paired even if either contains spaces or slashes.
	refs := func(service CatalogService) string {
		if len(service.DependsOn) == 0 {
			return ""
		}
		names := make([]string, 0, len(service.DependsOn))
		for _, r := range service.DependsOn {
			label, _ := json.Marshal([]string{r.Service, r.Environment})
			names = append(names, string(label))
		}
		slices.Sort(names)
		return strings.Join(names, ", ")
	}
	add("dependencies_changed", refs(before), refs(after))
	details := func(service CatalogService) (string, string, string, string) {
		if service.Change == nil {
			return "", "", "", ""
		}
		p := *service.Change
		r := p.Report
		p.Report = nil
		ticket := p.System + " · " + p.TicketID
		p.WindowStart = p.WindowStart.UTC()
		p.WindowEnd = p.WindowEnd.UTC()
		p.DueAt = p.DueAt.UTC()
		if r == nil {
			return ticket, scopeDigest(p), "", ""
		}
		return ticket, scopeDigest(p), r.Assignee, scopeDigest(r)
	}
	id, plan, owner, report := details(before)
	newID, newPlan, newOwner, newReport := details(after)
	add("ticket_changed", id, newID)
	add("plan_changed", plan, newPlan)
	add("assignee_changed", owner, newOwner)
	add("ticket_report_changed", report, newReport)
	return out
}

// TicketsFollow compares a proposed inventory with the active review. The
// inventory and the ticket system have independent clocks and revisions.
// Ticket revisions are opaque. Re-reading a revision can move the observation
// and expiry forward but cannot change the facts reported on that revision.
func (c ApplicationCatalog) TicketsFollow(previous ApplicationCatalog) bool {
	active := make(map[[2]string]*TicketReport)
	for _, s := range previous.Services {
		if p := s.Change; p != nil && p.Report != nil {
			active[[2]string{p.System, p.TicketID}] = p.Report
		}
	}
	for _, s := range c.Services {
		p := s.Change
		if p == nil || p.Report == nil {
			continue
		}
		old := active[[2]string{p.System, p.TicketID}]
		if old == nil {
			continue
		}
		next := p.Report
		if next.ReportedAt.Before(old.ReportedAt) {
			return false
		}
		if next.ReportedAt.Equal(old.ReportedAt) && (next.Revision != old.Revision || !next.ValidUntil.Equal(old.ValidUntil)) {
			return false
		}
		if next.Revision == old.Revision && !next.sameFacts(*old) {
			return false
		}
	}
	return true
}

// SameObservation includes the revision and the observation window.
// A refreshed reading can preserve the decision but change its lifetime.
func (r TicketReport) SameObservation(other TicketReport) bool {
	return r.Revision == other.Revision && r.ReportedAt.Equal(other.ReportedAt) &&
		r.ValidUntil.Equal(other.ValidUntil) && r.sameFacts(other)
}

func (r TicketReport) sameFacts(other TicketReport) bool {
	if r.Assignee != other.Assignee || r.Status != other.Status || (r.Approval == nil) != (other.Approval == nil) || (r.Exception == nil) != (other.Exception == nil) {
		return false
	}
	if r.Approval != nil {
		a, b := *r.Approval, *other.Approval
		a.At, b.At = a.At.UTC(), b.At.UTC()
		if a != b {
			return false
		}
	}
	if r.Exception != nil {
		a, b := *r.Exception, *other.Exception
		a.At, b.At = a.At.UTC(), b.At.UTC()
		a.ExpiresAt, b.ExpiresAt = a.ExpiresAt.UTC(), b.ExpiresAt.UTC()
		if a != b {
			return false
		}
	}
	return true
}
