// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChangeCatalogWire(t *testing.T) {
	now, c, rows := catalogFixture(1)
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"service":"api-0"`, `"service":"api-0","depends_on":[{"service":"db","environment":"prod"}],"change":{"system":"lab","ticket_id":"CHG-42","reason":"Replace the certificate","window_start":"2026-12-12T11:00:00Z","window_end":"2026-12-12T13:00:00Z","due_at":"2026-12-12T14:00:00Z"}`, 1))
	var input ApplicationCatalog
	if err := DecodeApplicationCatalog(b, &input); err != nil {
		t.Fatal(err)
	}
	got, err := CompareInventory(now, input, rows)
	if err != nil || got.State != "open" || got.Services[0].VerifiedTargets != 3 || !slices.ContainsFunc(got.Gaps, func(g CatalogGap) bool { return g.Reason == "dependency_missing" }) {
		t.Fatalf("unknown dependency incorrectly cleared: %+v %v", got, err)
	}
}

func changeFixture() (time.Time, ApplicationCatalog, []ApplicationReading) {
	now, c, rows := catalogFixture(3)
	for i := 0; i < 2; i++ {
		c.Services[i].DependsOn = []ServiceRef{{Service: c.Services[i+1].Service, Environment: "prod"}}
	}
	s := &c.Services[2]
	s.BusinessImpact = "Orders cannot settle"
	s.Change = &ServiceChange{System: "lab", TicketID: "CHG-42", Reason: "Replace the certificate", WindowStart: now.Add(-30 * time.Minute), WindowEnd: now.Add(30 * time.Minute), DueAt: now.Add(time.Hour)}
	s.Change.Report = &TicketReport{Revision: "rev1", Assignee: s.OwnerID, Status: "closed", ReportedAt: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour), Approval: &ChangeDecision{ID: "decision-42", By: "change-board", Decision: "approved", At: now.Add(-time.Hour), ScopeSHA256: c.changeScope(*s)}}
	return now, c, rows
}

func TestChangeClosedTicketCannotHideFailedDeliveryOrConsumerImpact(t *testing.T) {
	now, c, rows := changeFixture()
	checked := func() CatalogComparison {
		t.Helper()
		r, err := CompareInventory(now, c, rows)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	good := checked()
	if good.State != "verified" || good.Covered != 3 || good.Services[2].Change.Action != "none" {
		t.Fatalf("healthy: %+v", good)
	}
	rows[2].Verification.Backends[2].State = "previous"
	bad := checked()
	if bad.State != "open" || bad.Covered != 0 || bad.Services[2].VerifiedTargets != 2 || bad.Services[2].Change.Action != "reopen" || bad.Services[0].VerifiedTargets != 3 || bad.Services[0].Dependencies[0].State != "open" || bad.Services[1].Dependencies[0].State != "open" {
		t.Fatalf("hidden impact: %+v", bad)
	}
	// Transfer without changing the external ticket. The case stays the same,
	// but a prior decision cannot be applied to a different owner.
	s := &c.Services[2]
	s.OwnerID = "other-team"
	rows[2].Owner.ID = s.OwnerID
	rows[2].Verification.Backends[2].State = "verified"
	s.Change.Report.Status = "open"
	reassigned := checked()
	check := reassigned.Services[2].Change
	if check.Action != "reassign" || check.CaseID != good.Services[2].Change.CaseID || check.ScopeSHA256 == good.Services[2].Change.ScopeSHA256 || reassigned.Covered != 0 {
		t.Fatalf("handoff: %+v", check)
	}
	s.Change.Report.Assignee = s.OwnerID
	if fresh := checked(); fresh.Services[2].Change.Action != "review" || fresh.Covered != 0 {
		t.Fatalf("approval transferred: %+v", fresh)
	}
	s.Change.Report.Approval.ScopeSHA256 = check.ScopeSHA256
	if fixed := checked(); fixed.State != "verified" || fixed.Services[2].Change.Action != "confirm" {
		t.Fatalf("repair %+v", fixed)
	}
}

func TestChangeInvalidOrMissingEvidenceKeepsFindingOpen(t *testing.T) {
	for name, run := range map[string]func(s *CatalogService, now time.Time){
		"ticket_missing":          func(s *CatalogService, _ time.Time) { s.Change.Report = nil },
		"ticket_stale":            func(s *CatalogService, now time.Time) { s.Change.Report.ValidUntil = now },
		"ticket_future":           func(s *CatalogService, now time.Time) { s.Change.Report.ReportedAt = now.Add(time.Minute) },
		"approval_missing":        func(s *CatalogService, _ time.Time) { s.Change.Report.Approval = nil },
		"approval_denied":         func(s *CatalogService, _ time.Time) { s.Change.Report.Approval.Decision = "denied" },
		"approval_late":           func(s *CatalogService, now time.Time) { s.Change.Report.Approval.At = now.Add(-5 * time.Minute) },
		"approval_changed":        func(s *CatalogService, _ time.Time) { s.Change.Reason = "other" },
		"delivery_outside_window": func(s *CatalogService, now time.Time) { s.Change.WindowStart = now.Add(-5 * time.Minute) },
		"delivery_overdue":        func(s *CatalogService, now time.Time) { s.Change.DueAt = now.Add(-15 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			now, c, rows := changeFixture()
			s := &c.Services[2]
			run(s, now)
			if name == "delivery_outside_window" || name == "delivery_overdue" {
				s.Change.Report.Approval.ScopeSHA256 = c.changeScope(*s)
			}
			got, err := CompareInventory(now, c, rows)
			if err != nil || got.Covered != 0 || !slices.ContainsFunc(got.Gaps, func(g CatalogGap) bool { return g.Reason == name }) {
				t.Fatalf("%s: %v %+v", name, err, got.Gaps)
			}
		})
	}
}

func TestChangeExceptionNeverReplacesEvidence(t *testing.T) {
	now, c, rows := changeFixture()
	s := &c.Services[2]
	s.Change.DueAt = now.Add(-15 * time.Minute)
	scope := c.changeScope(*s)
	r := s.Change.Report
	r.Approval.ScopeSHA256 = scope
	r.Exception = &ChangeException{ID: "E10", By: "operations", Reason: "Deferred", ScopeSHA256: scope, At: now.Add(-time.Hour), ExpiresAt: now.Add(time.Minute)}
	got, err := CompareInventory(now, c, rows)
	if err != nil || got.Covered != 0 || got.Services[2].Change.ExceptionState != "active" {
		t.Fatalf("exception masked late delivery: %v %+v", err, got)
	}
	got, err = CompareInventory(now.Add(time.Minute), c, rows)
	if err != nil || got.Covered != 0 || got.Services[2].Change.ExceptionState != "expired" || !slices.ContainsFunc(got.Gaps, func(g CatalogGap) bool { return g.Reason == "exception_expired" }) {
		t.Fatalf("expired exception %+v %v", got, err)
	}
	r.Exception.ScopeSHA256 = "sha256:" + strings.Repeat("d", 64)
	got, err = CompareInventory(now, c, rows)
	if err != nil || got.Services[2].Change.ExceptionState != "changed" {
		t.Fatalf("stale waiver: %+v %v", got, err)
	}
}

func TestChangeGraphCyclesAndAmbiguity(t *testing.T) {
	now, c, rows := changeFixture()
	s := &c.Services[2]
	s.DependsOn = []ServiceRef{{"api-0", "prod"}}
	s.Change.Report.Approval.ScopeSHA256 = c.changeScope(*s)
	check := func(want int) {
		t.Helper()
		got, err := CompareInventory(now, c, rows)
		if err != nil || got.Covered != want {
			t.Fatalf("cycle: %+v %v", got, err)
		}
	}
	check(3)
	rows[1].Destination = nil
	check(0)
	s.DependsOn = append(s.DependsOn, s.DependsOn[0])
	if c.Validate() == nil {
		t.Fatal("repeated dependency accepted")
	}
	s.DependsOn = nil
	c.Services[0].Change = s.Change
	if c.Validate() == nil {
		t.Fatal("two services claimed the same external case")
	}
}

func TestChangeRoundTripUsesCanonicalScopeField(t *testing.T) {
	_, c, _ := changeFixture()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var parsed ApplicationCatalog
	if err := DecodeApplicationCatalog(raw, &parsed); err != nil {
		t.Fatalf("approval cannot be read back: %v", err)
	}
	if parsed.Services[2].Change.Report.Approval.ScopeSHA256 != c.changeScope(c.Services[2]) {
		t.Fatal("decision scope changed")
	}
	for _, key := range []string{"Scope_digest", "scope_DIGEST", "scope_digest2", "scope_sha256", "Scope_sha256", "scope_SHA256", "scope_sha255", "scope_sha2562"} {
		var got ApplicationCatalog
		if DecodeApplicationCatalog([]byte(strings.Replace(string(raw), "scope_digest", key, 1)), &got) == nil {
			t.Fatalf("noncanonical field %q accepted", key)
		}
	}
}

func TestChangeTicketProgress(t *testing.T) {
	now, prior, _ := changeFixture()
	_, next, _ := changeFixture()
	report := next.Services[2].Change.Report
	old := *prior.Services[2].Change.Report
	for _, test := range []struct {
		name   string
		mutate func(*TicketReport)
		accept bool
	}{
		{"repeat", func(r *TicketReport) {}, true},
		{"read again", func(r *TicketReport) { r.ReportedAt = now; r.ValidUntil = now.Add(time.Hour) }, true},
		{"older", func(r *TicketReport) { r.ReportedAt = r.ReportedAt.Add(-time.Nanosecond); r.Revision = "v0" }, false},
		{"conflicting observation", func(r *TicketReport) { r.Status = "open"; r.Revision = "v2" }, false},
		{"conflicting expiry", func(r *TicketReport) { r.ValidUntil = r.ValidUntil.Add(time.Hour) }, false},
		{"reused revision", func(r *TicketReport) { r.ReportedAt = now; r.Assignee = "different" }, false},
		{"changed decision", func(r *TicketReport) { r.ReportedAt = now; r.Approval.Decision = "denied" }, false},
		{"changed exception", func(r *TicketReport) { r.ReportedAt = now; r.Exception = &ChangeException{ID: "extra"} }, false},
		{"new decision", func(r *TicketReport) { r.ReportedAt = now; r.Revision = "v2"; r.Approval.Decision = "denied" }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			*report = old
			approval := *old.Approval
			report.Approval = &approval
			test.mutate(report)
			if next.TicketsFollow(prior) != test.accept {
				t.Errorf("unexpected progress for %s", test.name)
			}
		})
	}
}

func TestChangeProofRecomputesDependenciesAndTicket(t *testing.T) {
	now, cat, rows := changeFixture()
	rows[2].Verification.Backends[1].State = "previous"
	original, err := CompareInventory(now, cat, rows)
	if err != nil || original.State != "open" || original.Covered != 0 {
		t.Fatalf("partial rollout: %v %+v", err, original)
	}
	p := ApplicationProof{Version: 1, AsOf: now, ActiveReviewID: "review", Changes: CatalogChanges(ApplicationCatalog{}, cat), Readings: rows, Comparison: original, Limits: cat.EvidenceLimits()}
	p.Selected.Catalog = cat
	r := &p.Selected.Review
	r.ReviewID, r.Reviewer, r.CatalogSHA256, r.ReviewedAt = "review", "Orders", "sha256:"+strings.Repeat("a", 64), now
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ApplicationProof){
		"dropped dependency": func(p *ApplicationProof) { p.Comparison.Services[1].Dependencies = nil },
		"hidden action":      func(p *ApplicationProof) { p.Comparison.Services[2].Change.Action = "none" },
		"missing limits":     func(p *ApplicationProof) { p.Limits = nil },
		"changed decision":   func(p *ApplicationProof) { p.Selected.Catalog.Services[2].Change.Report.Approval.By = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			var copyProof ApplicationProof
			if err := json.Unmarshal(data, &copyProof); err != nil {
				t.Fatal(err)
			}
			if err := copyProof.Validate(); err != nil {
				t.Fatal(err)
			}
			change(&copyProof)
			if err := copyProof.Validate(); err == nil {
				t.Fatal("modified proof accepted")
			}
		})
	}
}
