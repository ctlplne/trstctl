// SPDX-License-Identifier: BUSL-1.1

package coverage

import (
	"strings"
	"testing"
	"time"
)

func TestFutureRunCannotConfirmCoverage(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	future := now.Add(time.Second)
	rep := Classify(now, []SourceState{{Kind: "cloud_kms_key", Name: "future", LastRunStatus: RunSucceeded, LastCompletedAt: &future}})
	for _, c := range rep.Classes {
		if c.Class == AssetCloudKMSKey {
			if c.Status != StatusUnobserved || len(c.ObservedBy) > 0 || c.LastObservedAt != nil || !strings.Contains(c.Reason, "future") || !strings.Contains(c.Action, "clock") {
				t.Fatalf("a future completion is not fresh evidence: %+v", c)
			}
			return
		}
	}
	t.Fatal("missing key inventory class")
}

func TestClassifyReportsEachSourceOnceAcrossClasses(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	edge := now.Add(-DefaultFreshness)
	stale := edge.Add(-time.Nanosecond)
	future := now.Add(time.Minute)
	rep := Classify(now, []SourceState{
		{Kind: "network", Name: "current", LastRunStatus: RunSucceeded, LastCompletedAt: &edge},
		{Kind: "network", Name: "overdue", LastRunStatus: RunSucceeded, LastCompletedAt: &stale},
		{Kind: "network", Name: "future", LastRunStatus: RunSucceeded, LastCompletedAt: &future, LastSucceededAt: &edge},
		{Kind: "network", Name: "missing"},
		{Kind: "network", Name: "failed", LastRunStatus: "failed", LastCompletedAt: &now, LastSucceededAt: &future},
		{Kind: WeakKeyAuditKind, Name: "analysis"},
	})
	if rep.Observed != 2 {
		t.Fatalf("one current source covers both classes, got %d", rep.Observed)
	}
	for _, c := range rep.Classes {
		if c.Class == AssetTLSEndpoint || c.Class == AssetCertificateKey {
			if len(c.ObservedBy) != 1 || c.ObservedBy[0] != "current" || c.LastObservedAt == nil || !c.LastObservedAt.Equal(edge) {
				t.Fatalf("only the source exactly on the boundary is fresh: %+v", c)
			}
		}
	}
	expected := map[string]string{"overdue": "source_stale", "future": "source_time_conflict", "missing": "source_never_run", "failed": "source_failed"}
	for _, g := range rep.SourceGaps {
		if g.Kind == "" || expected[g.Name] != g.Kind || g.SourceKind != "network" || g.Action == "" {
			t.Fatalf("unexpected, duplicate or incomplete gap: %+v", g)
		}
		if g.Name == "future" && !strings.Contains(g.Reason, edge.Format(time.RFC3339)) {
			t.Fatalf("missing previous success: %+v", g)
		}
		if g.Name == "failed" && strings.Contains(g.Reason, future.Format(time.RFC3339)) {
			t.Fatalf("future report is not a prior success: %+v", g)
		}
		delete(expected, g.Name)
	}
	if len(expected) != 0 {
		t.Fatalf("hidden source gaps: %+v", expected)
	}
}
