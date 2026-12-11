// SPDX-License-Identifier: BUSL-1.1
package switchkit

import (
	"strings"
	"testing"
	"time"
)

func TestSourceLifecycleStatusPreventsActiveImport(t *testing.T) {
	fp := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		src  string
		want []string
	}{
		{"revoked followed by active", "revoked,active", []string{"withheld", "withheld"}},
		{"active followed by superseded", "valid,superseded", []string{"withheld", "withheld"}},
		{"unknown", "vendor-only-state", []string{"withheld"}},
		{"retired", "retired", []string{"withheld"}},
		{"no status", "", []string{OutcomeMappedWithGaps}},
		{"issued", "issued", []string{OutcomeMappedWithGaps}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			export := "fingerprint_sha256,Certificate Status,owner_email\n"
			for _, status := range strings.Split(tc.src, ",") {
				export += fp + "," + status + ",owner@example.test\n"
			}
			rows, err := Parse([]byte(export), nil)
			if err != nil {
				t.Fatal(err)
			}
			report := Map(rows, nil, time.Now())
			if len(report.Items) != len(tc.want) {
				t.Fatalf("items=%d", len(report.Items))
			}
			for i, want := range tc.want {
				if got := report.Items[i]; got.Outcome != want || (want == "withheld" && (got.Reason == "" || got.Fingerprint != fp)) {
					t.Fatalf("row %d outcome=%q; want %q", i+1, got.Outcome, want)
				}
			}
			if tc.want[0] == "withheld" && len(report.Owners) != 0 {
				t.Fatal("withheld rows must not create an owner")
			}
		})
	}
}

func TestInactiveSourceEvidenceSurvivesAmbiguousAndMalformedRows(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	for _, rowsJSON := range []string{
		`[{"fingerprint_sha256":"FP","certificate_status":"active","Status":"revoked"}]`,
		`[{"fingerprint_sha256":"FP","Status":"revoked","certificate_status":"active"}]`,
		`[{"fingerprint_sha256":"FP","certificate_status":{"current":"unknown"}}]`,
		`[{"fingerprint_sha256":"FP","certificate_status":"active"},{"cutover_approval_required":"neither","fingerprint_sha256":"FP","certificate_status":"revoked"}]`,
	} {
		rows, err := Parse([]byte(strings.ReplaceAll(rowsJSON, "FP", fp)), nil)
		if err != nil {
			t.Fatal(err)
		}
		report := Map(rows, nil, time.Now())
		if len(report.Items) == 0 || report.Items[0].Outcome != OutcomeWithheld || len(report.Owners) != 0 {
			t.Fatalf("source disposition did not hold its valid counterpart: %+v", report.Items)
		}
		if len(rows) > 1 && report.Items[1].Outcome != OutcomeUnparseable {
			t.Fatalf("the malformed input lost its own error: %+v", report.Items[1])
		}
	}
}
