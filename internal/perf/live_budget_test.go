// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/bulkhead"
)

func testBudget() RuntimeBudget {
	t := time.Unix(1, 0).UTC()
	return RuntimeBudget{Run: t.Format(time.RFC3339Nano), Start: t, End: t.Add(time.Second), TenantID: liveTenantID, HotPath: "api.inventory", Phase: "realistic", Pool: bulkhead.SubsystemAPI, QueueCapacity: 10}
}

func TestLiveBudgetRecordsPeaksAndFailures(t *testing.T) {
	b := testBudget()
	stats := bulkhead.Stats{Name: b.Pool, Capacity: 10, Queued: 9}
	if err := b.record(stats, 70, 44); err != nil {
		t.Fatal(err)
	}
	stats.Queued = 0
	if err := b.record(stats, 73, 73); err != nil {
		t.Fatal(err)
	}
	b.countHTTP(400) // the ACME parser probe intentionally expects 400
	b.countHTTP(503)
	b.Submitted = 2
	r := Result{Samples: 1, HotPath: "api.inventory", Phase: "realistic"}
	b.apply(&r, HotPaths()[1], b.Run)
	if r.Met || b.Readings != 2 || r.QueueSaturation != 0.9 || r.ProjectionLagEvents != 26 || r.ErrorBudgetPercent != 50 {
		t.Fatalf("bad window reduced to a pass or lost its peak: %+v", r)
	}
	for _, reason := range []string{"queue saturation", "projection lag", "error budget"} {
		if !containsFailure(r.Failures, reason) {
			t.Errorf("lost %s: %v", reason, r.Failures)
		}
	}
}

func TestLiveBudgetDistinguishesMeasuredZeroFromMissing(t *testing.T) {
	b := testBudget()
	b.Responses, b.Submitted = 2, 2
	r := Result{Samples: 1, HotPath: "api.inventory", Phase: "realistic"}
	b.apply(&r, HotPaths()[1], b.Run)
	if r.Met {
		t.Fatal("missing observations passed")
	}
	stats := bulkhead.Stats{Name: b.Pool, Capacity: 10}
	for range 2 {
		if err := b.record(stats, 77, 77); err != nil {
			t.Fatal(err)
		}
	}
	r = Result{Samples: 1, HotPath: "api.inventory", Phase: "realistic"}
	b.apply(&r, HotPaths()[1], b.Run)
	if !r.Met || r.RuntimeBudget == nil || r.QueueSaturation != 0 || r.ProjectionLagEvents != 0 || r.ErrorBudgetPercent != 0 {
		t.Fatalf("lost measured zero: %+v", r)
	}
	b.Responses = 0
	r = Result{Samples: 1, HotPath: "api.inventory", Phase: "realistic"}
	b.apply(&r, HotPaths()[1], b.Run)
	if r.Met {
		t.Fatal("no responses declared a zero error rate")
	}
	if err := b.record(stats, 65, 66); err == nil {
		t.Fatal("impossible stream lag passed")
	}
	stats.Name = bulkhead.SubsystemSigning
	if err := b.record(stats, 77, 77); err == nil {
		t.Fatal("wrong queue passed")
	}
}

func TestLiveBudgetDirectOperationsCountActualReturns(t *testing.T) {
	for _, path := range []string{"signer.rpc", "spine.projection_replay"} {
		b := RuntimeBudget{Pool: livePool(path)}
		call := b.directOperation(func() error { return nil })
		if err := call(); err != nil || b.Responses != 1 || b.Failed != 0 {
			t.Fatalf("%s success not observed: %+v", path, b)
		}
		call = b.directOperation(func() error { return context.Canceled })
		if err := call(); err == nil || b.Responses != 2 || b.Failed != 1 {
			t.Fatalf("%s failed call lost: %+v", path, b)
		}
	}
}

func TestLiveBudgetTracerSeparatesTailAndSamplerWithoutDroppingQueries(t *testing.T) {
	rec := newIssuanceRecorder()
	rec.startPhase("peak")
	rec.begin()
	rec.end(time.Second, issuanceMarks{}) // warm-up
	rec.begin()
	tr := breakdownTracer{rec: rec}
	for _, ctx := range []context.Context{t.Context(), context.WithValue(t.Context(), liveObserverKey{}, true), context.WithValue(t.Context(), liveTailKey{}, true)} {
		// The same ordinary query, commit, and batch in every path. No SQL pattern
		// or timestamp can separate the additional background work from issuance.
		for _, query := range []string{"select 1", "COMMIT"} {
			q := tr.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: query})
			tr.TraceQueryEnd(q, nil, pgx.TraceQueryEndData{})
		}
		b := tr.TraceBatchStart(ctx, nil, pgx.TraceBatchStartData{})
		tr.TraceBatchEnd(b, nil, pgx.TraceBatchEndData{})
	}
	rec.end(time.Second, issuanceMarks{})
	m := rec.phases()[0].Median
	if m.PGRoundTrips != 4 || m.PGCommits != 2 || m.TailPGTrips != 3 || m.UntaggedPGTrips != 3 || m.ObserverPGTrips != 3 {
		t.Fatalf("lost or misattributed database work: %+v", m)
	}
}

func TestLiveBudgetWindowScopeFailsClosed(t *testing.T) {
	for _, change := range []func(*RuntimeBudget){
		func(b *RuntimeBudget) { b.Run = b.Start.Add(-time.Hour).Format(time.RFC3339Nano) },
		func(b *RuntimeBudget) { b.Start = b.Start.Add(-time.Hour) },
		func(b *RuntimeBudget) { b.End = b.Start },
		func(b *RuntimeBudget) { b.TenantID = "another" },
		func(b *RuntimeBudget) { b.Pool = bulkhead.SubsystemSigning },
		func(b *RuntimeBudget) { b.Phase = "peak" },
		func(b *RuntimeBudget) { b.HotPath = "api.secrets" },
	} {
		b := testBudget()
		b.Responses, b.Submitted, b.Readings, b.Head, b.Applied = 2, 2, 2, 77, 77
		r := Result{Samples: 1, HotPath: b.HotPath, Phase: b.Phase}
		run := b.Run
		change(&b)
		b.apply(&r, HotPaths()[1], run)
		if r.Met || !containsFailure(r.Failures, "incomplete served budget") {
			t.Errorf("invalid window accepted: %+v", b)
		}
	}
}
