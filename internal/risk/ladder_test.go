// SPDX-License-Identifier: BUSL-1.1

package risk

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/graph"
)

func ladderRow(now time.Time, mutate func(*CredentialRisk)) ContextualPriority {
	base := CredentialRisk{CredentialID: "c", Subject: "CN=x", Kind: "certificate", OwnerActive: true, ExpiresAt: now.Add(300 * 24 * time.Hour)}
	mutate(&base)
	return contextualPriority(base, graph.Impact{}, now)
}

// The order a PKI engineer defends: expired and in service, broken cryptography in
// service, ending soon with nobody to renew, a distrusted issuer, then a missing owner,
// and what no endpoint serves ranks below the same problem on a live endpoint.
func TestLadderOrdersWhatIsUrgent(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	served := Facts{Places: []string{"10.0.0.5:443"}, Served: []string{"10.0.0.5:443"}}
	files := Facts{Places: []string{"/etc/ssl/a.crt"}, OnlyFiles: true}
	rows := []ContextualPriority{
		ladderRow(now, func(c *CredentialRisk) { c.ExpiresAt, c.Facts = now.Add(-6*24*time.Hour), served }),
		ladderRow(now, func(c *CredentialRisk) {
			c.KeyFindings, c.Facts = []string{"weak key: RSA-1024 is below the 2048-bit minimum"}, served
		}),
		ladderRow(now, func(c *CredentialRisk) { c.ExpiresAt, c.OwnerActive, c.Facts = now.Add(12*24*time.Hour), false, served }),
		ladderRow(now, func(c *CredentialRisk) {
			c.Facts = Facts{Distrusted: "Legacy CA", Served: served.Served, Places: served.Places}
		}),
		ladderRow(now, func(c *CredentialRisk) { c.OwnerActive, c.Facts = false, served }),
		ladderRow(now, func(c *CredentialRisk) { c.Facts = files }),
	}
	for i := 1; i < len(rows); i++ {
		if rows[i-1].ContextualScore <= rows[i].ContextualScore {
			t.Fatalf("row %d scores %.1f, not above row %d at %.1f: %q then %q", i-1, rows[i-1].ContextualScore, i, rows[i].ContextualScore, rows[i-1].Reason, rows[i].Reason)
		}
	}
	if want := "Expired 6 days ago and still served at 10.0.0.5:443"; rows[0].Reason != want {
		t.Fatalf("reason = %q, want %q", rows[0].Reason, want)
	}
	if rows[5].Severity != "low" {
		t.Fatalf("a healthy file nobody serves is %s, want low", rows[5].Severity)
	}
}

// Expired and unserved ranks below the same certificate on a live endpoint, and two
// critical rows do not tie at the cap.
func TestLadderDoesNotSaturate(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	live := ladderRow(now, func(c *CredentialRisk) {
		c.ExpiresAt, c.Facts = now.Add(-6*24*time.Hour), Facts{Served: []string{"a:443"}}
	})
	older := ladderRow(now, func(c *CredentialRisk) {
		c.ExpiresAt, c.Facts = now.Add(-120*24*time.Hour), Facts{Served: []string{"b:443"}}
	})
	file := ladderRow(now, func(c *CredentialRisk) {
		c.ExpiresAt, c.Facts = now.Add(-6*24*time.Hour), Facts{OnlyFiles: true}
	})
	if live.ContextualScore >= 100 || older.ContextualScore >= 100 || live.ContextualScore == older.ContextualScore {
		t.Fatalf("scores %.1f and %.1f saturate or tie", live.ContextualScore, older.ContextualScore)
	}
	if file.ContextualScore >= live.ContextualScore || !strings.Contains(file.Reason, "No endpoint serves it now") {
		t.Fatalf("file copy %.1f %q ranks with the live endpoint %.1f", file.ContextualScore, file.Reason, live.ContextualScore)
	}
}

// Two problems in one certificate's cryptography rank above one, so a weak key under a broken
// hash comes before a weak key alone.
func TestLadderPutsMoreBrokenCryptographyFirst(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	served := Facts{Places: []string{"10.0.0.5:443"}, Served: []string{"10.0.0.5:443"}}
	weak := func(findings string) ContextualPriority {
		return ladderRow(now, func(c *CredentialRisk) { c.KeyFindings, c.Facts = []string{findings}, served })
	}
	one := weak("weak key: RSA-1024 is below the 2048-bit minimum")
	two := weak("weak key: RSA-1024 is below the 2048-bit minimum; the certificate is signed with SHA-1")
	if two.ContextualScore <= one.ContextualScore {
		t.Fatalf("two problems score %.1f, one problem %.1f", two.ContextualScore, one.ContextualScore)
	}
}

// A weak asset next to a credential, on the same host say, does not make the credential's own
// cryptography broken: it ranks with its own problems and no higher for the neighbour.
func TestLadderDoesNotCallANeighboursWeaknessBrokenCryptography(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	served := Facts{Places: []string{"10.0.0.5:443"}, Served: []string{"10.0.0.5:443"}}
	row := ladderRow(now, func(c *CredentialRisk) { c.Facts = served })
	next := contextualPriority(CredentialRisk{CredentialID: "c", Subject: "CN=x", Kind: "certificate", OwnerActive: true,
		ExpiresAt: now.Add(300 * 24 * time.Hour), Facts: served}, graph.Impact{ByKind: map[graph.NodeKind][]graph.Node{
		graph.KindCryptoAsset: {{Attrs: map[string]string{"strength": "weak"}}}}}, now)
	if strings.Contains(next.Reason, "Broken cryptography") || next.ContextualScore >= 70 {
		t.Fatalf("a weak neighbour made the row %q at %.1f; a row with none is %q", next.Reason, next.ContextualScore, row.Reason)
	}
}

// With certificates that live for weeks something always ends within a month. That is nobody's
// work while it is renewed in time, whoever owns it.
func TestRenewalInTimeIsNoExpiryProblem(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	in := ladderInput{now: now, expiresAt: now.Add(5 * 24 * time.Hour), ownerActive: true, facts: Facts{Renewing: true}}
	got := classify(in)
	if got.rung != RungNone || !strings.Contains(got.reason, "Ends in 5 days and is renewed before that") {
		t.Fatalf("a certificate that renews in time = rung %d, %q", got.rung, got.reason)
	}
	in.facts.Renewing = false
	if got := classify(in); got.rung != RungHygiene || !strings.Contains(got.reason, "its owner renews it") {
		t.Fatalf("the same certificate that a person renews = rung %d, %q", got.rung, got.reason)
	}
	in.facts.Renewing, in.ownerActive = true, false
	if got := classify(in); got.rung != RungHygiene || got.reason != "No owner is assigned" {
		t.Fatalf("without an owner = rung %d, %q; its owner is still missing", got.rung, got.reason)
	}
	in.expiresAt = now.Add(-time.Hour)
	if got := classify(in); got.rung != RungExpired {
		t.Fatalf("an ended certificate = rung %d; renewal did not come in time", got.rung)
	}
}

// A certificate that ends within a week and that nothing renews is urgent, whoever owns it. One
// that is meant to end, or that renews in time, is not.
func TestLadderCertificateEndingThisWeekIsHigh(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	row := func(left time.Duration, facts Facts) ContextualPriority {
		return ladderRow(now, func(c *CredentialRisk) { c.ExpiresAt, c.Facts = now.Add(left), facts })
	}
	today := row(5*time.Hour, Facts{NeedsRenewal: true})
	if today.Severity != "high" || today.Reason != "Ends today; its owner has to renew it" {
		t.Fatalf("ends today = %s, %q", today.Severity, today.Reason)
	}
	if later := row(6*24*time.Hour, Facts{NeedsRenewal: true}); later.Severity != "high" || later.ContextualScore >= today.ContextualScore {
		t.Fatalf("ends in six days = %s %.1f, today %.1f", later.Severity, later.ContextualScore, today.ContextualScore)
	}
	for name, got := range map[string]ContextualPriority{
		"renews in time": row(5*time.Hour, Facts{NeedsRenewal: true, Renewing: true}),
		"meant to end":   row(5*time.Hour, Facts{}),
		"a month left":   row(20*24*time.Hour, Facts{NeedsRenewal: true}),
	} {
		if got.Severity == "high" || got.Severity == "critical" {
			t.Errorf("%s = %s, %q", name, got.Severity, got.Reason)
		}
	}
}

// A certificate that a person recorded may be in service anywhere, so it is not ranked as a
// file that nothing serves. One that only a scan saw is.
func TestLadderKnowsWhichCertificatesOnlyAScanSaw(t *testing.T) {
	for source, want := range map[string]bool{
		"discovery:agent:filesystem": true, "cloud-aws-acm": true, "manual": false, "switching:csv": false, "": false,
	} {
		if got := foundByScan(source); got != want {
			t.Errorf("foundByScan(%q) = %v, want %v", source, got, want)
		}
	}
}
