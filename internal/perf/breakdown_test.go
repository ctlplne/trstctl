// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// CI-L37: the breakdown leaves out each phase's warm-up request, records only
// inside a request, splits a request's time by kind with the rest as HTTP/JSON,
// and reports each field's median and the five slowest requests.
func TestIssuanceRecorderSplitsRequests(t *testing.T) {
	r := newIssuanceRecorder()
	r.add(kindPGRoundTrip, time.Second) // outside any phase: ignored
	r.startPhase("realistic")
	run := func(total time.Duration, parts map[breakdownKind]time.Duration) {
		r.begin()
		for k, d := range parts {
			r.add(k, d)
		}
		r.end(total, issuanceMarks{})
	}
	run(time.Hour, map[breakdownKind]time.Duration{kindSignerRPC: time.Minute}) // the warm-up
	for i := 1; i <= 7; i++ {
		run(time.Duration(10*i)*time.Millisecond, map[breakdownKind]time.Duration{
			kindPoolAcquire: time.Millisecond, kindPGRoundTrip: time.Duration(i) * time.Millisecond,
			kindPGCommit: 2 * time.Millisecond, kindIdempotency: time.Millisecond, kindJetStreamAppend: time.Millisecond,
			kindSignerRPC: time.Millisecond,
		})
	}
	r.stopPhase()
	r.begin() // after the phase: not recorded
	r.add(kindSignerRPC, time.Minute)
	r.end(time.Hour, issuanceMarks{})

	phases := r.phases()
	if len(phases) != 1 || phases[0].Phase != "realistic" || phases[0].Requests != 7 {
		t.Fatalf("phases = %+v", phases)
	}
	m := phases[0].Median
	near := func(a, b float64) bool { return math.Abs(a-b) < 1e-9 }
	// Request 4 is the median: total 40 ms; 1+4+2+1+1+1 = 10 ms accounted.
	if !near(m.TotalMS, 40) || !near(m.PGRoundTripsMS, 4) || !near(m.HTTPJSONMS, 30) || !near(m.PGCommitMS, 2) || m.PGRoundTrips != 1 || m.SignerRPCs != 1 {
		t.Fatalf("median = %+v", m)
	}
	s := phases[0].Slowest
	if len(s) != 5 || !near(s[0].TotalMS, 70) || !near(s[4].TotalMS, 30) || !near(s[0].HTTPJSONMS, 70-13) {
		t.Fatalf("slowest = %+v", s)
	}
}

func TestClassifySQL(t *testing.T) {
	for sql, want := range map[string]breakdownKind{
		"commit": kindPGCommit, " COMMIT ": kindPGCommit,
		"INSERT INTO idempotency_keys (tenant_id, key) VALUES ($1, $2)": kindIdempotency,
		"select 1": kindPGRoundTrip, "BEGIN": kindPGRoundTrip,
	} {
		if got := classifySQL(sql); got != want {
			t.Errorf("classifySQL(%q) = %d, want %d", sql, got, want)
		}
	}
	// A batch that carries an idempotency statement is an idempotency round trip.
	r := newIssuanceRecorder()
	r.startPhase("peak")
	r.begin()
	tr := &breakdownTracer{rec: r}
	b := &pgx.Batch{}
	b.Queue("BEGIN")
	b.Queue("UPDATE idempotency_keys SET state = 'done'")
	ctx := tr.TraceBatchStart(context.Background(), nil, pgx.TraceBatchStartData{Batch: b})
	tr.TraceBatchEnd(ctx, nil, pgx.TraceBatchEndData{})
	ctx = tr.TraceQueryStart(context.Background(), nil, pgx.TraceQueryStartData{SQL: "commit"})
	tr.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})
	if r.n[kindIdempotency] != 1 || r.n[kindPGCommit] != 1 || r.n[kindPGRoundTrip] != 0 {
		t.Fatalf("counts = %v", r.n)
	}
}

func TestTimeWriteFsync(t *testing.T) {
	d, n, err := timeWriteFsync(t.TempDir())
	if err != nil || n != 8192 || d <= 0 {
		t.Fatalf("write+fsync = %s, %d bytes, %v", d, n, err)
	}
}

func TestBatchTimingOnlyFormatsStatementsForTheOptionalSQLReport(t *testing.T) {
	batch := &pgx.Batch{}
	batch.Queue("SET LOCAL ROLE trstctl_app")
	batch.Queue("SELECT id FROM idempotency_keys WHERE tenant_id=$1")
	for _, report := range []string{"", "requested"} {
		t.Setenv("TRSTCTL_PERF_SQL_TOP", report)
		tracer := breakdownTracer{rec: newIssuanceRecorder()}
		ctx := tracer.TraceBatchStart(t.Context(), nil, pgx.TraceBatchStartData{Batch: batch})
		start := ctx.Value(batchTraceKey{}).(tracedStart)
		want := "BATCH"
		if report != "" {
			want += " | SELECT id FROM idempotency_keys WHERE tenant_id=$1"
		}
		if start.kind != kindIdempotency || start.sql != want {
			t.Fatalf("report %q: kind=%d sql=%q", report, start.kind, start.sql)
		}
	}
}

func TestSlowestSoakIssuanceResetsAtEachWindow(t *testing.T) {
	rec := newIssuanceRecorder()
	request := func(d time.Duration) {
		rec.begin()
		rec.add(kindSignerRPC, d/2)
		rec.end(d, issuanceMarks{})
	}
	rec.startWindow()
	request(time.Hour)
	request(10 * time.Millisecond)
	request(21 * time.Millisecond)
	request(time.Millisecond)
	first := rec.finishWindow()
	if first == nil || first.TotalMS != 21 || first.SignerRPCMS != 10.5 || first.SignerRPCs != 1 {
		t.Fatalf("first window = %+v", first)
	}
	request(time.Hour)
	rec.startWindow()
	request(time.Hour)
	request(7 * time.Millisecond)
	second := rec.finishWindow()
	if second == nil || second.TotalMS != 7 || first.TotalMS != 21 || len(rec.phases()) != 0 {
		t.Fatalf("first=%+v second=%+v live phases=%v", first, second, rec.phases())
	}
	rec.startWindow()
	request(time.Hour)
	if got := rec.finishWindow(); got != nil {
		t.Fatalf("warm-up alone produced a measured request: %+v", got)
	}
}

// A concurrent COMMIT may accrue more time than the entire request.
// Stage boundaries must still identify where the caller actually waited.
func TestSoakIssuancePathIgnoresOverlappingObservers(t *testing.T) {
	recorder := newIssuanceRecorder()
	start := time.Unix(1, 0)
	request := func(total time.Duration) {
		recorder.begin()
		recorder.add(kindPGCommit, time.Second)
		recorder.end(total, issuanceMarks{start: start, created: start.Add(time.Millisecond), submitted: start.Add(4 * time.Millisecond), dispatched: start.Add(13 * time.Millisecond)})
	}
	recorder.startWindow()
	request(time.Hour)
	request(20 * time.Millisecond)
	request(574 * time.Millisecond)
	request(23 * time.Millisecond)
	got := recorder.finishWindow()
	want := SoakIssuancePath{Ordinal: 2, CreateIdentityMS: 1, SubmitTransitionMS: 3, DispatchMS: 9, ObserveDeliveryMS: 561}
	if got == nil || got.TotalMS != 574 || got.PGCommitMS != 1000 || got.SoakPath != want {
		t.Fatalf("slowest observation=%+v, want path=%+v", got, want)
	}
	recorder.startWindow()
	request(time.Hour)
	request(31 * time.Millisecond)
	next := recorder.finishWindow()
	if next == nil || next.SoakPath.Ordinal != 1 || next.SoakPath.ObserveDeliveryMS != 18 || got.SoakPath != want {
		t.Fatalf("window carryover: first=%+v next=%+v", got, next)
	}
}
