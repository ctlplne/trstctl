// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestApplicationClientsWire(t *testing.T) {
	now, cat, readings := catalogFixture(1)
	b, _ := json.Marshal(cat)
	var in ApplicationCatalog
	if err := DecodeApplicationCatalog([]byte(strings.Replace(string(b), `"targets":[`, `"clients":["mobile/12","desktop/3"],"targets":[`, 1)), &in); err != nil {
		t.Fatal(err)
	}
	result, err := CompareInventory(now, in, readings)
	if err != nil || result.State != "open" || len(result.Gaps) != 6 || result.Services[0].VerifiedTargets != 3 {
		t.Fatalf("three relay successes must leave six missing client observations: %+v %v", result, err)
	}
}

func clientFixture(t *testing.T) (time.Time, ApplicationCatalog, []ApplicationReading) {
	t.Helper()
	now, cat, readings := changeFixture()
	s := &cat.Services[2]
	cert := &s.Certificates[0]
	cert.Clients = []string{"mobile/12", "desktop/3"}
	s.Change.Report.Approval.ScopeSHA256 = cat.changeScope(*s)
	result, err := CompareInventory(now, cat, readings)
	if err != nil {
		t.Fatal(err)
	}
	check := result.Services[2].ClientChecks[0]
	for _, r := range check.Results {
		cert.ClientReports = append(cert.ClientReports, ClientReport{
			Client: r.Client, TargetID: r.TargetID, ScopeDigest: check.ScopeDigest,
			ObservedAt: now.Add(-2 * time.Minute), Outcome: "accepted", ObservedFingerprint: cert.Fingerprint,
			EvidenceDigest: scopeDigest([]string{r.Client, r.TargetID}),
		})
	}
	return now, cat, readings
}

func TestApplicationClientsReopenChanges(t *testing.T) {
	for reason, edit := range map[string]func(*CatalogCertificate){
		"client_missing":  func(c *CatalogCertificate) { c.ClientReports = c.ClientReports[:5] },
		"client_rejected": func(c *CatalogCertificate) { c.ClientReports[5].Outcome = "rejected" },
		"client_unreachable": func(c *CatalogCertificate) {
			c.ClientReports[5].Outcome = "unreachable"
			c.ClientReports[5].ObservedFingerprint = ""
		},
		"client_wrong_certificate": func(c *CatalogCertificate) { c.ClientReports[5].ObservedFingerprint = strings.Repeat("b", 64) },
		"client_scope_changed":     func(c *CatalogCertificate) { c.ClientReports[5].ScopeDigest = scopeDigest("other") },
		"client_stale": func(c *CatalogCertificate) {
			c.ClientReports[5].ObservedAt = c.ClientReports[5].ObservedAt.Add(-9 * time.Minute)
		},
		"client_needs_readback": func(c *CatalogCertificate) {
			c.ClientReports[5].ObservedAt = c.ClientReports[5].ObservedAt.Add(90 * time.Second)
		},
	} {
		t.Run(reason, func(t *testing.T) {
			now, cat, rows := clientFixture(t)
			c := &cat.Services[2].Certificates[0]
			edit(c)
			got, err := CompareInventory(now, cat, rows)
			if err != nil {
				t.Fatal(err)
			}
			s := got.Services[2]
			if got.State != "open" || got.Covered != 0 || s.Change.Action != "reopen" || s.VerifiedTargets != 3 || s.ClientChecks[0].Accepted != 5 || s.ClientChecks[0].Expected != 6 ||
				!slices.ContainsFunc(got.Gaps, func(g CatalogGap) bool {
					return g.Reason == reason && g.Client == "desktop/3" && g.TargetID == c.Targets[2].TargetID
				}) {
				t.Fatalf("wrong client, impact, count or action: %+v", got)
			}
		})
	}
}

func TestApplicationClientsRefuseAmbiguousOrExcessiveEvidence(t *testing.T) {
	for name, edit := range map[string]func(*CatalogCertificate){
		"unknown client":   func(c *CatalogCertificate) { c.ClientReports[0].Client = "other" },
		"unknown target":   func(c *CatalogCertificate) { c.ClientReports[0].TargetID = "other" },
		"duplicate client": func(c *CatalogCertificate) { c.Clients[1] = c.Clients[0] },
		"reused receipt":   func(c *CatalogCertificate) { c.ClientReports[1].EvidenceDigest = c.ClientReports[0].EvidenceDigest },
		"conflicting reports": func(c *CatalogCertificate) {
			r := c.ClientReports[0]
			r.Outcome = "rejected"
			r.EvidenceDigest = scopeDigest("new")
			c.ClientReports = append(c.ClientReports, r)
		},
		"invented outcome": func(c *CatalogCertificate) { c.ClientReports[0].Outcome = "ok" },
		"no leaf":          func(c *CatalogCertificate) { c.ClientReports[0].ObservedFingerprint = "" },
		"no plan":          func(c *CatalogCertificate) { c.Clients = nil },
	} {
		t.Run(name, func(t *testing.T) {
			_, cat, _ := clientFixture(t)
			edit(&cat.Services[2].Certificates[0])
			if cat.Validate() == nil {
				t.Fatal("accepted invalid client evidence")
			}
		})
	}
	_, cat, _ := catalogFixture(9)
	for _, s := range cat.Services {
		for i := 0; i < MaxClientsPerCertificate; i++ {
			s.Certificates[0].Clients = append(s.Certificates[0].Clients, scopeDigest(i))
		}
	}
	if cat.Validate() == nil {
		t.Fatal("unbounded client expansion")
	}
	cat.Services = cat.Services[:7]
	if err := cat.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationClientsSeparateApprovalsFromEvidence(t *testing.T) {
	now, cat, rows := clientFixture(t)
	got, err := CompareInventory(now, cat, rows)
	if err != nil || got.State != "verified" || got.Services[2].ClientChecks[0].Accepted != 6 {
		t.Fatalf("missing successes %v %v", got, err)
	}
	review := store.ApplicationCatalogReview{ReviewID: "client-1", Reviewer: "team", ReviewedAt: now, CatalogSHA256: scopeDigest(cat)}
	p := ApplicationProof{Version: 1, AsOf: now, ActiveReviewID: review.ReviewID, Selected: ReviewedScope{Review: review, Catalog: cat},
		Comparison: got, Readings: rows, Changes: CatalogChanges(ApplicationCatalog{}, cat), Limits: cat.EvidenceLimits()}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Limits, "some_clients_unassessed") {
		t.Fatal("other services have no clients")
	}
	raw, _ := json.Marshal(p)
	var saved ApplicationProof
	if err = json.Unmarshal(raw, &saved); err != nil || saved.Validate() != nil {
		t.Fatal("cannot replay client evidence")
	}
	saved.Comparison.Services[2].ClientChecks[0].Accepted--
	if saved.Validate() == nil {
		t.Fatal("forged total")
	}
	p.Limits = nil
	if p.Validate() == nil {
		t.Fatal("undisclosed source")
	}
	s := &cat.Services[2]
	c := &s.Certificates[0]
	slices.Reverse(c.Targets)
	slices.Reverse(c.Clients)
	slices.Reverse(c.ClientReports)
	if edits := CatalogChanges(saved.Selected.Catalog, cat); len(edits) != 0 {
		t.Fatal(edits)
	}
	got, err = CompareInventory(now, cat, rows)
	if err != nil || got.State != "verified" {
		t.Fatalf("reordered: %v %v", got, err)
	}
	c.ClientReports[0].EvidenceDigest = scopeDigest("fresh")
	if edits := CatalogChanges(saved.Selected.Catalog, cat); len(edits) != 1 || edits[0].Kind != "client_reports_changed" {
		t.Fatal(edits)
	}
	if cat.changeScope(*s) != s.Change.Report.Approval.ScopeSHA256 {
		t.Fatal("new receipt cancelled approved intent")
	}
	c.Clients = append(c.Clients, "tablet/3")
	got, err = CompareInventory(now, cat, rows)
	if err != nil || got.State != "open" || got.Services[2].ClientChecks[0].Accepted != 0 || cat.changeScope(*s) == s.Change.Report.Approval.ScopeSHA256 {
		t.Fatal("new client reused old test scope")
	}
}
