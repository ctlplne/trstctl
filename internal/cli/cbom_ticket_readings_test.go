// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
)

func TestTicketObservationsMatchBothReviewsAndEveryDecision(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	scope := "sha256:" + strings.Repeat("a", 64)
	caseID := "sha256:" + strings.Repeat("b", 64)
	reading := func(at time.Time) cbom.TicketReading {
		return cbom.TicketReading{TenantID: "tenant", ApplicationID: "app", System: "IT", TicketID: "case", CaseID: caseID, ScopeDigest: scope, Report: cbom.TicketReport{
			Assignee: "team", Status: "closed", Revision: "1", ReportedAt: at, ValidUntil: at.Add(time.Hour),
			Approval:  &cbom.ChangeDecision{ID: "review", By: "reviewer", Decision: "approved", At: now.Add(-time.Hour), ScopeSHA256: scope},
			Exception: &cbom.ChangeException{ID: "exception", By: "reviewer", Reason: "phased update", At: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), ScopeSHA256: scope},
		}}
	}
	snapshot := func(r cbom.TicketReading) *checkedApplication {
		change := &cbom.ServiceChange{TicketID: r.TicketID, System: r.System, Report: &r.Report}
		c := cbom.ApplicationCatalog{TenantID: r.TenantID, ApplicationID: r.ApplicationID, Services: []cbom.CatalogService{{Service: "orders", Environment: "prod", Change: change}}}
		return &checkedApplication{proof: cbom.ApplicationProof{Selected: cbom.ReviewedScope{Catalog: c}},
			Comparison: cbom.CatalogComparison{Services: []cbom.ServiceCoverage{{Service: "orders", Environment: "prod", Change: &cbom.ChangeCheck{CaseID: r.CaseID, ScopeSHA256: scope}}}}}
	}
	marshal := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	a, b := reading(now), reading(now.Add(time.Minute))
	check := func(data []byte, required bool) (*checkedApplication, error) {
		res := snapshot(b)
		res.Before = snapshot(a)
		p := applicationPair{ticketReadings: data}
		return res, p.checkTicketReadings(applicationFiles{requireTickets: required}, res)
	}
	input := marshal([]cbom.TicketReading{b, a})
	out, err := check(input, true)
	if err != nil || len(out.TicketReadings) != 1 || len(out.Before.TicketReadings) != 1 ||
		out.TicketReadings[0].ReadingSHA256 != "sha256:"+crypto.SHA256Hex(marshal(b)) || out.Before.TicketReadings[0].ReadingSHA256 != "sha256:"+crypto.SHA256Hex(marshal(a)) {
		t.Fatalf("lost refreshed readings: %v", err)
	}
	for name, change := range map[string]func(*cbom.TicketReading){
		"tenant":            func(r *cbom.TicketReading) { r.TenantID = "other" },
		"application":       func(r *cbom.TicketReading) { r.ApplicationID = "other" },
		"case":              func(r *cbom.TicketReading) { r.CaseID = "other" },
		"ticket":            func(r *cbom.TicketReading) { r.TicketID = "other" },
		"system":            func(r *cbom.TicketReading) { r.System = "other" },
		"scope":             func(r *cbom.TicketReading) { r.ScopeDigest = "other" },
		"revision":          func(r *cbom.TicketReading) { r.Report.Revision = "2" },
		"owner":             func(r *cbom.TicketReading) { r.Report.Assignee = "other" },
		"status":            func(r *cbom.TicketReading) { r.Report.Status = "open" },
		"expiry":            func(r *cbom.TicketReading) { r.Report.ValidUntil = r.Report.ValidUntil.Add(time.Hour) },
		"decision":          func(r *cbom.TicketReading) { r.Report.Approval.Decision = "denied" },
		"approval scope":    func(r *cbom.TicketReading) { r.Report.Approval.ScopeSHA256 = "different" },
		"approver":          func(r *cbom.TicketReading) { r.Report.Approval.By = "different" },
		"exception expiry":  func(r *cbom.TicketReading) { r.Report.Exception.ExpiresAt = now },
		"missing exception": func(r *cbom.TicketReading) { r.Report.Exception = nil },
	} {
		t.Run(name, func(t *testing.T) {
			modified := reading(now)
			change(&modified)
			if _, err := check(marshal([]cbom.TicketReading{modified, b}), false); err == nil {
				t.Fatal("accepted a conflicting observation even with no requirement flag")
			}
		})
	}
	for _, bad := range [][]byte{nil, []byte("[]"), append(input, '0'), marshal([]cbom.TicketReading{b}), marshal([]cbom.TicketReading{a, a, b}),
		marshal([]cbom.TicketReading{a, b, reading(now.Add(time.Hour))}), []byte(strings.Replace(string(input), `"system":"IT"`, `"system":"IT","system":"IT"`, 1))} {
		if _, err := check(bad, true); err == nil {
			t.Fatal("accepted missing, duplicate, extraneous, or malformed evidence")
		}
	}
	zone := time.FixedZone("east", 3600)
	translated := reading(now.In(zone))
	translated.Report.Approval.At = translated.Report.Approval.At.In(zone)
	if _, err := check(marshal([]cbom.TicketReading{translated, b}), true); err != nil {
		t.Fatal(err)
	}
	same := snapshot(a)
	same.Before = snapshot(a)
	p := applicationPair{ticketReadings: marshal([]cbom.TicketReading{a})}
	if err := p.checkTicketReadings(applicationFiles{requireTickets: true}, same); err != nil {
		t.Fatal(err)
	}
	p.files.size = cbomVerifyFileLimit - uint64(len(p.ticketReadings))
	p.clientReceipts = []byte("[]")
	if p.checkTicketReadings(applicationFiles{}, same) == nil {
		t.Fatal("attachments exceeded the shared budget")
	}
}
