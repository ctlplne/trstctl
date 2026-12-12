// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func traceFixture() (time.Time, ApplicationCatalog, []ApplicationReading) {
	now, cat, reports := catalogFixture(1)
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	s := &cat.Services[0]
	trace := &BuildTrace{
		BuildRecord: digest("b"), RuntimeRecord: digest("c"),
		Repository: "example/checkout", Commit: strings.Repeat("a", 40), BuiltAt: now.Add(-time.Hour), ImageDigest: digest("d"),
		SourceEvidence: SourceEvidence{Examined: 1, SourceReport: digest("a"), Calls: []SourceCall{{File: "receipt.py", Line: 4, Language: "python", Symbol: "hashlib.sha256", Library: "hashlib", Algorithm: "SHA256", Digest: digest("e")}}},
		Inputs:         []BuildInput{{File: "receipt.py", Digest: digest("e"), Library: "hashlib", Version: "3.13.2"}, {Library: "unused", Version: "2.1"}},
	}
	for _, b := range reports[0].Verification.Backends {
		trace.Instances = append(trace.Instances, RuntimeInstance{IdentityID: reports[0].IdentityID, TargetID: b.TargetID, Revision: b.Revision, Address: b.Address, Process: "receipt", ImageDigest: trace.ImageDigest, ObservedAt: now.Add(-2 * time.Minute)})
	}
	s.Trace = trace
	return now, cat, reports
}

func TestBuildTraceConsistentAcrossReports(t *testing.T) {
	now, cat, reports := traceFixture()
	check := func(c ApplicationCatalog) {
		t.Helper()
		result, err := CompareInventory(now, c, reports)
		if err != nil || result.State != "verified" || result.Covered != 1 {
			t.Fatalf("complete review did not link: %+v %v", result, err)
		}
		trace := result.Services[0].Trace
		if trace == nil || trace.State != "linked" || len(trace.Calls) != 1 || trace.Calls[0].Version != "3.13.2" || trace.Calls[0].State != "included" || trace.Linked != 3 || len(trace.Targets) != 3 || len(trace.DeclaredOnly) != 1 || trace.DeclaredOnly[0].Library != "unused" {
			t.Fatalf("dependency and source call conflated: %+v", trace)
		}
	}
	check(cat)
	data, err := json.Marshal(cat)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ApplicationCatalog
	if err := DecodeApplicationCatalog(data, &decoded); err != nil {
		t.Fatal(err)
	}
	check(decoded)
	decoded.Services[0].Trace.Instances[0].Process = "new process"
	changes := CatalogChanges(cat, decoded)
	if len(changes) != 1 || changes[0].Kind != "trace_changed" || changes[0].Before == changes[0].After {
		t.Fatalf("lost change to process evidence: %+v", changes)
	}
}

func TestBuildTraceOpenEvenWhenAllCertificatesMatch(t *testing.T) {
	for _, tc := range []struct {
		reason string
		edit   func(*BuildTrace, time.Time)
	}{
		{"trace_input_missing", func(p *BuildTrace, _ time.Time) { p.Inputs = p.Inputs[1:] }},
		{"trace_source_changed", func(p *BuildTrace, _ time.Time) { p.Inputs[0].Digest = p.BuildRecord }},
		{"trace_library_unknown", func(p *BuildTrace, _ time.Time) { p.Inputs[0].Version = "" }},
		{"trace_source_skipped", func(p *BuildTrace, _ time.Time) {
			p.Skipped = []SourceOmission{{File: "refunds.go", Reason: "parse_error"}}
		}},
		{"trace_runtime_missing", func(p *BuildTrace, _ time.Time) { p.Instances = p.Instances[1:] }},
		{"trace_runtime_stale", func(p *BuildTrace, now time.Time) { p.Instances[0].ObservedAt = now.Add(-3 * time.Hour) }},
		{"trace_runtime_stale", func(p *BuildTrace, now time.Time) { p.Instances[0].ObservedAt = now.Add(time.Minute) }},
		{"trace_image_changed", func(p *BuildTrace, _ time.Time) { p.Instances[1].ImageDigest = p.SourceReport }},
		{"trace_endpoint_changed", func(p *BuildTrace, _ time.Time) { p.Instances[2].Address = p.Instances[1].Address }},
		{"trace_endpoint_changed", func(p *BuildTrace, _ time.Time) { p.Instances[2].Revision = "retired" }},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			now, cat, reports := traceFixture()
			tc.edit(cat.Services[0].Trace, now)
			got, err := CompareInventory(now, cat, reports)
			if err != nil || got.State != "open" || got.Covered != 0 || got.Services[0].VerifiedTargets != 3 || got.Services[0].Trace.State != "open" || len(got.Gaps) != 1 || got.Gaps[0].Reason != tc.reason {
				t.Fatalf("wrong evidence for %s: %+v %v", tc.reason, got, err)
			}
		})
	}
}

func TestBuildTraceCannotBorrowOrRepeatAnInstance(t *testing.T) {
	for _, edit := range []func(*BuildTrace){
		func(p *BuildTrace) { p.Instances[0].IdentityID = "different" },
		func(p *BuildTrace) { p.Instances = append(p.Instances, p.Instances[0]) },
		func(p *BuildTrace) { p.Inputs = append(p.Inputs, p.Inputs[0]) },
		func(p *BuildTrace) { p.Commit = "latest" },
		func(p *BuildTrace) { p.Calls[0].File = "../other.py" },
		func(p *BuildTrace) { p.RuntimeRecord = "unspecified" },
	} {
		now, cat, reports := traceFixture()
		edit(cat.Services[0].Trace)
		if _, err := CompareInventory(now, cat, reports); err == nil {
			t.Fatal("accepted ambiguous evidence")
		}
	}
}
