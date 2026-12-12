// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"slices"
	"testing"
	"time"
)

func TestApplicationTicketSyncRequiresReviewedActionAndReadback(t *testing.T) {
	now, cat, rows := changeFixture()
	report := cat.Services[2].Change.Report
	current, err := CompareInventory(now, cat, rows)
	if err != nil {
		t.Fatal(err)
	}
	change := current.Services[2].Change
	s := TicketSelection{ApplicationID: cat.ApplicationID, ReviewID: "r1", CaseID: change.CaseID, ScopeDigest: change.ScopeSHA256, Action: "reopen"}
	if _, err := cat.TicketUpdate(current, s); err == nil {
		t.Fatal("reopened a verified ticket")
	}
	rows[2].Verification.Backends[2].State = "previous"
	drift, err := CompareInventory(now, cat, rows)
	if err != nil {
		t.Fatal(err)
	}
	update, err := cat.TicketUpdate(drift, s)
	if err != nil || update.Revision != report.Revision || update.Action != "reopen" {
		t.Fatalf("no request for drift: %v %+v", err, update)
	}
	read := TicketReading{CaseID: s.CaseID, TicketID: update.TicketID, System: update.System, TenantID: cat.TenantID, ApplicationID: cat.ApplicationID, Report: *report}
	if !update.Before(read) {
		t.Fatal("same revision should permit update")
	}
	read.Report.Assignee = "other"
	if update.Before(read) {
		t.Fatal("different assignment allowed")
	}
	read.Report = *report
	read.Report.Revision = "rev2"
	read.Report.Status = "open"
	read.Report.ReportedAt = now
	read.LastOperation = "op"
	read.LastAction = "reopen"
	read.ScopeDigest = s.ScopeDigest
	if !update.Confirmed("op", read) {
		t.Fatal("did not accept confirmed change")
	}
	for _, what := range []string{"action", "id", "case", "scope", "revision", "tenant", "status", "when", "expired", "system", "ticket", "app"} {
		r := read
		switch what {
		case "action":
			r.LastAction = "review"
		case "id":
			r.LastOperation = "other"
		case "case":
			r.CaseID = "other"
		case "scope":
			r.ScopeDigest = "other"
		case "revision":
			r.Report.Revision = report.Revision
		case "tenant":
			r.TenantID = "other"
		case "status":
			r.Report.Status = "closed"
		case "when":
			r.Report.ReportedAt = report.ReportedAt.Add(-time.Minute)
		case "expired":
			r.Report.ValidUntil = now
		case "system":
			r.System = "another"
		case "ticket":
			r.TicketID = "another"
		case "app":
			r.ApplicationID = "another"
		}
		if update.Confirmed("op", r) && update.ValidateReading(now, r) == nil {
			t.Fatalf("accepted changed %s", what)
		}
	}
	copyServices := slices.Clone(cat.Services)
	s.Action = "close"
	if _, err := cat.TicketUpdate(drift, s); err == nil {
		t.Fatal("allowed automatic closure")
	}
	s.Action = "refresh"
	if _, err := cat.TicketUpdate(drift, s); err != nil {
		t.Fatal(err)
	}
	s.ScopeDigest = "other"
	if _, err := cat.TicketUpdate(drift, s); err == nil {
		t.Fatal("reused old decision")
	}
	if copyServices[2].Change.Report.Status != "closed" {
		t.Fatal("read rewrote approved data")
	}
}
