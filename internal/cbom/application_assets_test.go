// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"testing"
	"time"
)

// A successful TLS rollout is still incomplete if one of the application's
// declared data stores has no current evidence of encryption.
func TestDeclaredStorageNeedsEvidenceAlongsideCorrectListeners(t *testing.T) {
	now, cat, reports := catalogFixture(1)
	baseline, err := CompareApplication(now, cat, reports)
	if err != nil || baseline.State != "verified" || baseline.Covered != 1 || baseline.Services[0].VerifiedTargets != 3 {
		t.Fatalf("need all three listeners confirmed: %+v, %v", baseline, err)
	}
	raw, err := json.Marshal(cat)
	if err != nil {
		t.Fatal(err)
	}
	var expanded map[string]any
	if err = json.Unmarshal(raw, &expanded); err != nil {
		t.Fatal(err)
	}
	service := expanded["services"].([]any)[0].(map[string]any)
	service["assets"] = []any{
		map[string]any{"kind": "volume", "id": "vol-orders", "source": "storage-east", "key_id": "orders-key"},
		map[string]any{"kind": "kms_key", "id": "orders-key", "source": "keys-east"},
	}
	service["asset_reports"] = []any{map[string]any{"source": "keys-east", "status": "succeeded", "reported_at": now, "observations": []any{
		map[string]any{"kind": "kms_key", "id": "orders-key", "observed_at": now.Add(-time.Minute), "state": "enabled", "algorithm": "AES-256"},
	}}}
	raw, err = json.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	var declared ApplicationCatalog
	if err = DecodeApplicationCatalog(raw, &declared); err != nil {
		t.Fatalf("read the expected store and the separate regional report: %v", err)
	}
	verdict, err := CompareApplication(now, declared, reports)
	if err != nil || verdict.State != "open" || verdict.Covered != 0 || verdict.Services[0].VerifiedTargets != 3 || len(verdict.Gaps) != 1 || verdict.Gaps[0].Reason != "asset_source_missing" {
		t.Fatalf("an absent storage report must keep the service open: %+v, %v", verdict, err)
	}
}

// A key reference on an encrypted volume is only one part of the record.
// This inventory is independent of the listener reports.
func storageCatalogFixture() (time.Time, ApplicationCatalog, []ApplicationReading) {
	now, cat, rows := catalogFixture(1)
	s := &cat.Services[0]
	s.Assets = []CatalogAsset{
		{Kind: "volume", ID: "vol-orders", Source: "disk-east", KeyID: "orders-key"},
		{Kind: "database", ID: "orders-db", Source: "db-west", KeyID: "orders-key"},
		{Kind: "kms_key", ID: "orders-key", Source: "keys"},
		{Kind: "supplier_device", ID: "edge", Source: "vendor", Revision: "5"},
		{Kind: "directory", ID: "orders-account", Source: "directory"},
	}
	for _, a := range s.Assets {
		v := AssetObservation{Kind: a.Kind, ID: a.ID, ObservedAt: now.Add(-time.Minute), KeyID: a.KeyID, Revision: a.Revision}
		switch a.Kind {
		case "volume", "database":
			v.State = "encrypted"
		case "kms_key":
			v.State = "enabled"
			v.Algorithm = "AES-256"
		case "supplier_device":
			v.State = "attested"
			v.Algorithm = "SHA256"
			v.Digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		case "directory":
			v.State = "linked"
		}
		s.AssetReports = append(s.AssetReports, AssetReport{Source: a.Source, Status: "succeeded", ReportedAt: now, Observations: []AssetObservation{v}})
	}
	return now, cat, rows
}

func TestAssetEvidenceCannotBeReplacedByVerifiedTLS(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func([]AssetReport, time.Time)
	}{
		{"current", "", func(_ []AssetReport, _ time.Time) {}},
		{"failed region", "asset_source_failed", func(r []AssetReport, _ time.Time) { r[1].Status = "failed" }},
		{"partial source", "asset_source_partial", func(r []AssetReport, _ time.Time) { r[1].Status = "partial" }},
		{"not seen", "asset_unobserved", func(r []AssetReport, _ time.Time) { r[0].Observations = nil }},
		{"old key", "asset_stale", func(r []AssetReport, n time.Time) { r[2].Observations[0].ObservedAt = n.Add(-25 * time.Hour) }},
		{"old device", "asset_stale", func(r []AssetReport, n time.Time) { r[3].Observations[0].ObservedAt = n.Add(-91 * 24 * time.Hour) }},
		{"future report", "asset_time_conflict", func(r []AssetReport, n time.Time) { r[2].ReportedAt = n.Add(time.Second) }},
		{"observation after report", "asset_time_conflict", func(r []AssetReport, n time.Time) { r[2].ReportedAt = n.Add(-2 * time.Minute) }},
		{"volume not encrypted", "storage_encryption_unconfirmed", func(r []AssetReport, _ time.Time) { r[0].Observations[0].State = "plaintext" }},
		{"different key", "storage_key_mismatch", func(r []AssetReport, _ time.Time) { r[1].Observations[0].KeyID = "other" }},
		{"disabled key", "key_unconfirmed", func(r []AssetReport, _ time.Time) { r[2].Observations[0].State = "disabled" }},
		{"missing supplier record", "supplier_evidence_missing", func(r []AssetReport, _ time.Time) { r[3].Observations[0].Digest = "" }},
		{"different firmware", "device_revision_mismatch", func(r []AssetReport, _ time.Time) { r[3].Observations[0].Revision = "6" }},
		{"unlinked directory", "directory_unlinked", func(r []AssetReport, _ time.Time) { r[4].Observations[0].State = "unknown" }},
		{"duplicate", "", func(r []AssetReport, _ time.Time) {
			r[1].Observations = append(r[1].Observations, r[1].Observations[0])
		}},
		{"conflict", "asset_conflict", func(r []AssetReport, _ time.Time) {
			v := r[0].Observations[0]
			v.State = "plaintext"
			r[0].Observations = append(r[0].Observations, v)
		}},
		{"extra", "unexpected_asset", func(r []AssetReport, _ time.Time) {
			v := r[0].Observations[0]
			v.ID = "other"
			r[0].Observations = append(r[0].Observations, v)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, cat, rows := storageCatalogFixture()
			tc.change(cat.Services[0].AssetReports, now)
			verdict, err := CompareApplication(now, cat, rows)
			if err != nil || verdict.Services[0].VerifiedTargets != 3 {
				t.Fatalf("listener result changed: %+v %v", verdict, err)
			}
			if tc.reason == "" {
				if verdict.State != "verified" || verdict.Covered != 1 || len(verdict.Gaps) != 0 || len(verdict.Services[0].AssetChecks) != 5 {
					t.Fatalf("clean or repeated evidence: %+v", verdict)
				}
				return
			}
			if verdict.State != "open" || verdict.Covered != 0 || len(verdict.Gaps) != 1 || verdict.Gaps[0].Reason != tc.reason || verdict.Gaps[0].AssetID == "" || verdict.Gaps[0].Source == "" {
				t.Fatalf("expected %s with an identified source and asset: %+v", tc.reason, verdict)
			}
		})
	}
}

func TestAssetReportsPreserveHistoryAndClearOnlyTheRecoveredRegion(t *testing.T) {
	now, cat, rows := storageCatalogFixture()
	r := cat.Services[0].AssetReports
	r[0].Status = "failed"
	r[1].Observations[0].ObservedAt = now.Add(-48 * time.Hour)
	r[4].Status = "failed"
	before, err := CompareApplication(now, cat, rows)
	if err != nil || len(before.Gaps) != 3 || before.State != "open" {
		t.Fatalf("three independent gaps: %+v %v", before, err)
	}
	r[0].Status = "succeeded"
	r[0].Observations[0].ObservedAt = now
	after, err := CompareApplication(now, cat, rows)
	if err != nil || len(after.Gaps) != 2 || after.State != "open" {
		t.Fatalf("unrelated gaps should stay open: %+v %v", after, err)
	}
	original := before.Services[0].AssetChecks[0]
	if original.SourceStatus != "failed" || original.Observation == nil || !original.Observation.ObservedAt.Equal(now.Add(-time.Minute)) || original.State != "open" {
		t.Fatalf("previous good observation lost or counted fresh: %+v", original)
	}
	r[1].Observations[0].ObservedAt = now
	r[4].Status = "succeeded"
	r[4].Observations[0].ObservedAt = now
	final, err := CompareApplication(now, cat, rows)
	if err != nil || len(final.Gaps) != 0 || final.State != "verified" {
		t.Fatalf("all reported: %+v %v", final, err)
	}
}

func TestCatalogChangesSeparateStorageExpectationsAndReports(t *testing.T) {
	_, a, _ := storageCatalogFixture()
	_, b, _ := storageCatalogFixture()
	s := &b.Services[0]
	s.Assets[0], s.Assets[1] = s.Assets[1], s.Assets[0]
	s.AssetReports[0], s.AssetReports[1] = s.AssetReports[1], s.AssetReports[0]
	s.AssetReports[0].Observations = append(s.AssetReports[0].Observations, s.AssetReports[0].Observations[0])
	if delta := CatalogChanges(a, b); len(delta) != 0 {
		t.Fatalf("ordering or duplicate delivery changed the expected list: %+v", delta)
	}
	s.Assets[3].Revision = "6"
	s.AssetReports[2].Status = "failed"
	delta := CatalogChanges(a, b)
	if len(delta) != 2 {
		t.Fatalf("want two changes: %+v", delta)
	}
	var key, device bool
	for _, d := range delta {
		key = key || (d.Kind == "asset_report_changed" && d.Source == "keys" && d.Before != d.After)
		device = device || (d.Kind == "asset_changed" && d.Source == "vendor" && d.AssetID == "edge" && d.Before == "5" && d.After == "6")
	}
	if !key || !device {
		t.Fatalf("missing source and device change details: %+v", delta)
	}
	b.Services = nil
	var removed int
	for _, d := range CatalogChanges(a, b) {
		if d.Kind == "asset_removed" {
			removed++
		}
	}
	if removed != 5 {
		t.Fatalf("lost %d assets when removing the service", 5-removed)
	}
}

func TestAssetReportProofRecomputesOnlyDeclaredEvidence(t *testing.T) {
	now, cat, rows := storageCatalogFixture()
	cat.Services[0].AssetReports[1].Status = "failed"
	cat.Services[0].AssetReports[1].Observations[0].ObservedAt = now.Add(-72 * time.Hour)
	original, err := CompareInventory(now, cat, rows)
	if err != nil || original.State != "open" || original.Covered != 0 {
		t.Fatalf("stale regional failure: %v %+v", err, original)
	}
	p := ApplicationProof{Version: 1, AsOf: now, ActiveReviewID: "review", Changes: CatalogChanges(ApplicationCatalog{}, cat), Readings: rows, Comparison: original, Limits: cat.EvidenceLimits()}
	p.Selected.Catalog = cat
	p.Selected.Review.ReviewID = "review"
	p.Selected.Review.Reviewer = "Orders"
	p.Selected.Review.CatalogSHA256 = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	p.Selected.Review.ReviewedAt = now
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var saved ApplicationProof
	if err = json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if err = saved.Validate(); err != nil {
		t.Fatal(err)
	}
	saved.Limits = nil
	if err = saved.Validate(); err == nil {
		t.Fatal("missing provenance disclosure was accepted")
	}
	saved.Limits = cat.EvidenceLimits()
	saved.Comparison.Services[0].AssetChecks[1].State = "reported"
	if err = saved.Validate(); err == nil {
		t.Fatal("accepted a claimed success for the failed region")
	}
}

func TestDifferentRegionsCannotDisagreeAboutTheSameKey(t *testing.T) {
	now, cat, rows := storageCatalogFixture()
	svc := &cat.Services[0]
	peer := svc.Assets[2]
	peer.Source = "keys-west"
	svc.Assets = append(svc.Assets, peer)
	v := svc.AssetReports[2].Observations[0]
	v.Algorithm = "AES-128"
	svc.AssetReports = append(svc.AssetReports, AssetReport{Source: peer.Source, Status: "succeeded", ReportedAt: now, Observations: []AssetObservation{v}})
	result, err := CompareApplication(now, cat, rows)
	if err != nil || result.State != "open" || len(result.Gaps) != 2 || result.Gaps[0].Reason != "asset_conflict" || result.Gaps[1].Reason != "asset_conflict" {
		t.Fatalf("two current key descriptions disagree: %v %s gaps=%+v", err, result.State, result.Gaps)
	}
	// A newer reading with the same key attributes can resolve the conflict.
	v.Algorithm = "AES-256"
	v.ObservedAt = now
	svc.AssetReports[5].Observations[0] = v
	result, err = CompareApplication(now, cat, rows)
	if err != nil || result.State != "verified" || len(result.Gaps) != 0 {
		t.Fatalf("matching observations: %v %s gaps=%+v", err, result.State, result.Gaps)
	}
}

func TestAssetInventoryRejectsAmbiguousScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*CatalogService)
	}{
		{"no scope for an empty failed report", func(s *CatalogService) {
			s.AssetReports = append(s.AssetReports, AssetReport{Source: "missing-east", Status: "failed", ReportedAt: s.AssetReports[0].ReportedAt})
		}},
		{"missing key declaration", func(s *CatalogService) { s.Assets[0].KeyID = "not-in-scope" }},
		{"repeated attempt", func(s *CatalogService) { s.AssetReports = append(s.AssetReports, s.AssetReports[1]) }},
		{"duplicate scope", func(s *CatalogService) { s.Assets = append(s.Assets, s.Assets[0]) }},
		{"invalid digest", func(s *CatalogService) { s.AssetReports[3].Observations[0].Digest = "sha256:bad" }},
		{"oversize", func(s *CatalogService) { s.AssetReports[0].Observations = make([]AssetObservation, MaxTraceEntries) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, cat, rows := storageCatalogFixture()
			tc.edit(&cat.Services[0])
			if _, err := CompareApplication(now, cat, rows); err == nil {
				t.Fatal("unusable scope was accepted")
			}
		})
	}
}

func TestAssetChangesCompareInstantsInsteadOfTimeZones(t *testing.T) {
	_, old, _ := storageCatalogFixture()
	_, next, _ := storageCatalogFixture()
	r := &next.Services[0].AssetReports[0]
	zone := time.FixedZone("collector", 19800)
	r.ReportedAt = r.ReportedAt.In(zone)
	r.Observations[0].ObservedAt = r.Observations[0].ObservedAt.In(zone)
	if delta := CatalogChanges(old, next); len(delta) != 0 {
		t.Fatal("equivalent observation times generated a new report")
	}
}

func TestAssetFreshnessIncludesOnlyTheBoundaryInstant(t *testing.T) {
	now, cat, rows := storageCatalogFixture()
	reports := cat.Services[0].AssetReports
	reports[3].Observations[0].ObservedAt = now.Add(-90 * 24 * time.Hour)
	reports[0].Observations[0].ObservedAt = now.Add(-24 * time.Hour)
	accepted, err := CompareApplication(now, cat, rows)
	if err != nil || accepted.State != "verified" {
		t.Fatalf("at boundary: %s, %v", accepted.State, err)
	}
	stale, err := CompareApplication(now.Add(time.Nanosecond), cat, rows)
	if err != nil || stale.State != "open" || len(stale.Gaps) != 2 || stale.Gaps[0].Reason != "asset_stale" || stale.Gaps[1].Reason != "asset_stale" {
		t.Fatalf("older than boundary: %+v, %v", stale.Gaps, err)
	}
}

func TestSharedKeyConflictSpansServicesAndLeavesIndependentServiceAlone(t *testing.T) {
	now, cat, rows := catalogFixture(3)
	for i, source := range []string{"keys-east", "keys-west", "other-account"} {
		key := "account-a/orders-key"
		if i == 2 {
			key = "account-b/orders-key"
		}
		algorithm := "AES-256"
		if i == 1 {
			algorithm = "AES-128"
		}
		svc := &cat.Services[i]
		svc.Assets = []CatalogAsset{{Kind: "kms_key", ID: key, Source: source}}
		svc.AssetReports = []AssetReport{{Source: source, Status: "succeeded", ReportedAt: now, Observations: []AssetObservation{
			{Kind: "kms_key", ID: key, ObservedAt: now, State: "enabled", Algorithm: algorithm},
		}}}
	}
	got, err := CompareApplication(now, cat, rows)
	if err != nil || got.State != "open" || got.Covered != 1 || len(got.Gaps) != 2 || got.Services[2].State != "verified" {
		t.Fatalf("two services disagree about one shared key, third uses a separate key: state %s, covered %d, gaps %+v, error %v", got.State, got.Covered, got.Gaps, err)
	}
	for i, g := range got.Gaps {
		if g.Reason != "asset_conflict" || g.Service != cat.Services[i].Service || got.Services[i].VerifiedTargets != 3 {
			t.Fatal(g)
		}
	}
	cat.Services[1].AssetReports[0].Observations[0].Algorithm = "AES-256"
	got, err = CompareApplication(now, cat, rows)
	if err != nil || got.State != "verified" || got.Covered != 3 || len(got.Gaps) != 0 {
		t.Fatalf("corrected shared key blocked a service: %+v %v", got.Gaps, err)
	}
}
