// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/pqc/compatlab"
	"trstctl.com/trstctl/internal/store"
)

const pilotFixtureID = "c404c43e-4189-4c70-bad0-066713765acc"

func TestPilotPlanNeedsEvidenceAlongsideAllNamedClients(t *testing.T) {
	now, cat, rows := clientFixture(t)
	data, err := json.Marshal(cat)
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.Replace(string(data), `"clients":[`, `"pilot":{"id":"`+pilotFixtureID+`","authority_id":"issuer","key_digest":"sha256:`+strings.Repeat("a", 64)+`"},"clients":[`, 1)
	var planned ApplicationCatalog
	if err = DecodeApplicationCatalog([]byte(raw), &planned); err != nil {
		t.Fatal(err)
	}
	got, err := CompareInventory(now, planned, rows)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "open" || got.Services[2].VerifiedTargets != 3 || got.Services[2].Change.Action != "reopen" {
		t.Fatalf("an absent pilot cleared an application: %+v", got)
	}
	for _, g := range got.Gaps {
		if g.Reason == "pilot_missing" {
			return
		}
	}
	t.Fatal("missing pilot went undisclosed")
}

func TestPilotBindsSignedTrafficToTheReviewedListeners(t *testing.T) {
	signer, err := compatlab.NewArtifactSigner("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	now, cat, rows := catalogFixture(1)
	cert := &cat.Services[0].Certificates[0]
	cert.Pilot = &PilotPlan{ID: pilotFixtureID, AuthorityID: "issuer", KeyDigest: "sha256:" + crypto.SHA256Hex(signer.Public().DER)}
	wave := PilotWave{Name: "west", Index: 1, Status: "assessed"}
	trafficAt := now.Add(-3 * time.Minute)
	for i, b := range rows[0].Verification.Backends {
		rows[0].Verification.Backends[i].ServerName = "orders.test"
		wave.Targets = append(wave.Targets, store.PQCPilotTarget{TargetID: b.TargetID, Address: b.Address, ServerName: "orders.test", Fingerprint: cert.Fingerprint})
		wave.Results = append(wave.Results, store.PQCPilotResult{TargetID: b.TargetID, Outcome: "negotiated", ChainBytes: 100, HandshakeMillis: 9, ObservedAt: now.Add(-4 * time.Minute), EvidenceDigest: crypto.SHA256Hex([]byte(b.TargetID)),
			Traffic: &store.PQCPilotTraffic{FindingID: "finding-" + b.TargetID, Server: b.Address, Outcome: "observed", TLSVersion: "TLSv1.2", LastSeen: &trafficAt}})
	}
	rows[0].Pilot = &PilotEvidence{Issuer: "issuer", Observation: PilotSnapshot{ID: pilotFixtureID, TenantID: cat.TenantID, Name: "orders", AuthorityID: "issuer", Status: "completed", CreatedAt: now.Add(-5 * time.Minute), RequireObservedTraffic: true, Waves: []PilotWave{wave}}}
	sign := func(e *PilotEvidence) {
		t.Helper()
		report, err := e.Observation.Report(now.Add(-2 * time.Minute).Unix())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(report.Verdict.Summary, "PQ leaf") || strings.Contains(report.Verdict.Summary, "targeted clients") || !strings.Contains(report.Verdict.Summary, "relay") {
			t.Fatalf("pilot must distinguish relay evidence from client and algorithm claims: %s", report.Verdict.Summary)
		}
		signed, err := compatlab.SignReport(t.Context(), signer, report, "")
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		e.SignedReport = string(b)
	}
	sign(rows[0].Pilot)
	result, err := CompareInventory(now, cat, rows)
	if err != nil || result.State != "verified" || result.Services[0].PilotChecks[0].Confirmed != 3 || !result.Services[0].PilotChecks[0].SignatureVerified {
		t.Fatalf("correct report: %+v %v", result, err)
	}
	review := store.ApplicationCatalogReview{ReviewID: "case", Reviewer: "operations", ReviewedAt: now, CatalogSHA256: scopeDigest(cat)}
	proof := ApplicationProof{Version: 1, AsOf: now, ActiveReviewID: review.ReviewID, Selected: ReviewedScope{Review: review, Catalog: cat}, Changes: CatalogChanges(ApplicationCatalog{}, cat), Comparison: result, Readings: rows, Limits: cat.EvidenceLimits()}
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	copyProof := func() ApplicationProof {
		var p ApplicationProof
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, test := range []struct {
		name, reason string
		resign       bool
		edit         func(*PilotEvidence)
	}{
		{"different tenant", "pilot_scope_changed", true, func(e *PilotEvidence) { e.Observation.TenantID = "other" }},
		{"wrong signer", "pilot_signature_unconfirmed", false, func(e *PilotEvidence) { e.SignedReport = "{}" }},
		{"wrong issuer", "pilot_issuer_unconfirmed", false, func(e *PilotEvidence) { e.Issuer = "other" }},
		{"different pilot authority", "pilot_issuer_unconfirmed", true, func(e *PilotEvidence) { e.Observation.AuthorityID = "other" }},
		{"running", "pilot_running", false, func(e *PilotEvidence) { e.Observation.Status = "running" }},
		{"mutated signed address", "pilot_signature_unconfirmed", false, func(e *PilotEvidence) { e.Observation.Waves[0].Targets[0].Address = "other:443" }},
		{"mutated traffic", "pilot_signature_unconfirmed", false, func(e *PilotEvidence) { e.Observation.Waves[0].Results[0].Traffic.FindingID = "other" }},
		{"mutated leaf", "pilot_signature_unconfirmed", false, func(e *PilotEvidence) { e.Observation.Waves[0].Targets[0].Fingerprint = strings.Repeat("b", 64) }},
		{"signed for another leaf", "pilot_scope_changed", true, func(e *PilotEvidence) { e.Observation.Waves[0].Targets[0].Fingerprint = strings.Repeat("b", 64) }},
		{"wrong SNI", "pilot_scope_changed", true, func(e *PilotEvidence) { e.Observation.Waves[0].Targets[0].ServerName = "another.test" }},
		{"duplicate listener", "pilot_scope_changed", true, func(e *PilotEvidence) { e.Observation.Waves[0].Targets[1] = e.Observation.Waves[0].Targets[0] }},
		{"wrong listener address", "pilot_scope_changed", true, func(e *PilotEvidence) { e.Observation.Waves[0].Targets[0].Address = "elsewhere:443" }},
		{"old review", "pilot_stale", true, func(e *PilotEvidence) { e.Observation.CreatedAt = now.Add(-11 * time.Minute) }},
		{"no traffic gate", "pilot_traffic_unconfirmed", true, func(e *PilotEvidence) { e.Observation.RequireObservedTraffic = false }},
		{"traffic before probe", "pilot_stale", true, func(e *PilotEvidence) {
			v := now.Add(-5 * time.Minute)
			e.Observation.Waves[0].Results[0].Traffic.LastSeen = &v
		}},
		{"traffic at other address", "pilot_traffic_unconfirmed", true, func(e *PilotEvidence) { e.Observation.Waves[0].Results[0].Traffic.Server = "another:443" }},
		{"shared finding", "pilot_traffic_unconfirmed", true, func(e *PilotEvidence) {
			r := e.Observation.Waves[0].Results
			r[1].Traffic.FindingID = r[0].Traffic.FindingID
		}},
		{"halted", "pilot_halted", true, func(e *PilotEvidence) {
			e.Observation.Status = "halted"
			e.Observation.Waves[0].Results[0].Outcome = "rejected"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := copyProof()
			e := p.Readings[0].Pilot
			test.edit(e)
			if test.resign {
				sign(e)
			}
			if p.Validate() == nil {
				t.Fatal("verified claim survived a contradictory pilot")
			}
			got, err := CompareInventory(now, cat, p.Readings)
			if err != nil || got.State != "open" || got.Services[0].VerifiedTargets != 3 {
				t.Fatalf("lost independent server state: %+v %v", got, err)
			}
			for _, g := range got.Gaps {
				if g.Reason == test.reason {
					return
				}
			}
			t.Fatalf("missing %s: %+v", test.reason, got.Gaps)
		})
	}
	// The report only carries whole seconds. A check from that same
	// second could predate completion, even when it follows the traffic.
	for _, delta := range []time.Duration{-time.Second, 0, 900 * time.Millisecond} {
		p := copyProof()
		at := now.Add(-2 * time.Minute).Truncate(time.Second).Add(delta)
		p.Readings[0].Verification.Backends[0].CheckedAt = &at
		got, err := CompareInventory(now, cat, p.Readings)
		if err != nil || got.State != "open" || got.Services[0].PilotChecks[0].Confirmed != 2 || got.Services[0].PilotChecks[0].Results[0].State != "pilot_needs_readback" {
			t.Fatalf("listener confirmation must follow the signed pilot (%s): %+v %v", delta, got, err)
		}
	}
	p := copyProof()
	p.Limits = nil
	if p.Validate() == nil {
		t.Fatal("omitted pilot evidence limits")
	}
	p = copyProof()
	p.Selected.Catalog.Services[0].Certificates[0].Pilot.KeyDigest = scopeDigest("other signer")
	bad, err := CompareInventory(now, p.Selected.Catalog, p.Readings)
	if err != nil || bad.State != "open" || bad.Services[0].PilotChecks[0].SignatureVerified {
		t.Fatal("embedded key vouched for itself")
	}
	if len(CatalogChanges(cat, p.Selected.Catalog)) != 1 {
		t.Fatal("pilot edit invisible")
	}
}
