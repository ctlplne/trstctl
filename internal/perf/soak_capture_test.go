// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
)

func TestCaptureSoakSeriesRejectsInvalidInstrumentedStartupTimeout(t *testing.T) {
	t.Setenv("TRSTCTL_PERF_INSTRUMENTED_TIMEOUT", "89s")
	_, err := CaptureSoakSeries(SoakCaptureOptions{Samples: 2})
	if err == nil || !strings.Contains(err.Error(), "invalid instrumented harness timeout") {
		t.Fatalf("soak capture startup timeout error = %v, want bounded-setting rejection", err)
	}
}

func TestCaptureSoakSeriesFeedsAnalyzer(t *testing.T) {
	series, err := CaptureSoakSeries(SoakCaptureOptions{
		Profile:     "captured-soak-test",
		Samples:     3,
		Step:        time.Minute,
		LoadSamples: 4,
		Sleep:       false,
		Sampler: fixedSoakSampler{
			snapshot: SoakMetricSnapshot{
				DBPoolInUse:         2,
				DBPoolSize:          16,
				ProjectionLagEvents: 3,
				OutboxLagItems:      4,
				StorageBytes:        32 * 1024 * 1024,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if series.Profile != "captured-soak-test" || series.Source != liveStackProfile {
		t.Fatalf("bad series metadata: %+v", series)
	}
	if len(series.Samples) != 3 {
		t.Fatalf("captured samples = %d, want 3", len(series.Samples))
	}
	for i, sample := range series.Samples {
		if sample.SlowestIssuance == (IssuanceRequest{}) || sample.SlowestIssuance.TotalMS <= 0 ||
			sample.SlowestIssuance.SignerRPCs < 1 || sample.SlowestIssuance.JetStreamAppends < 1 ||
			sample.SlowestIssuance.PGRoundTrips < 1 {
			t.Fatalf("sample %d missing measured issuance work: %+v", i, sample.SlowestIssuance)
		}
		path := sample.SlowestIssuance.SoakPath
		elapsed := path.CreateIdentityMS + path.SubmitTransitionMS + path.DispatchMS + path.ObserveDeliveryMS
		if path.Ordinal < 1 || path.Ordinal > sample.IssuanceRequests || path.CreateIdentityMS <= 0 ||
			path.SubmitTransitionMS <= 0 || path.DispatchMS <= 0 || path.ObserveDeliveryMS <= 0 ||
			math.Abs(elapsed-sample.SlowestIssuance.TotalMS) > 0.000001 {
			t.Fatalf("sample %d invalid caller wall times: %+v", i, sample.SlowestIssuance)
		}
		if sample.T.IsZero() {
			t.Fatalf("sample %d has zero timestamp", i)
		}
		if sample.P95MS <= 0 || sample.P99MS <= 0 {
			t.Fatalf("sample %d missing latency capture: %+v", i, sample)
		}
		if sample.RSSBytes <= 0 || sample.HeapBytes <= 0 || sample.Goroutines <= 0 || sample.OpenFDs <= 0 {
			t.Fatalf("sample %d missing resource capture: %+v", i, sample)
		}
		if sample.RSSBytes != 512*1024*1024 || sample.HeapBytes != 300*1024*1024 ||
			sample.Goroutines != 128 || sample.OpenFDs != 64 || sample.P95MS != 40 || sample.P99MS != 80 {
			t.Fatalf("sample %d did not apply the deterministic test-only normalizer: %+v", i, sample)
		}
		if sample.DBPoolSize <= 0 {
			t.Fatalf("sample %d missing DB pool denominator: %+v", i, sample)
		}
		if sample.QueueRejects <= 0 {
			t.Fatalf("sample %d missing bounded queue rejection receipt: %+v", i, sample)
		}
		if sample.DBPoolSize != 16 || sample.OutboxLagItems != 4 || sample.ProjectionLagEvents != 3 || sample.StorageBytes != 32*1024*1024 {
			t.Fatalf("sample %d did not use live sampler metrics: %+v", i, sample)
		}
	}
	report, err := AnalyzeSoak(series.Profile, series.Samples, DefaultSoakThresholds())
	if err != nil {
		t.Fatalf("AnalyzeSoak(captured): %v", err)
	}
	if !report.Summary.OK {
		breaches := make([]MetricTrend, 0, report.Summary.Breached)
		for _, trend := range report.Trends {
			if !trend.OK {
				breaches = append(breaches, trend)
			}
		}
		t.Fatalf("captured live-stack soak series should pass default thresholds: summary=%+v breaches=%+v", report.Summary, breaches)
	}
}

type fixedSoakSampler struct {
	snapshot SoakMetricSnapshot
}

func (s fixedSoakSampler) CaptureSoakMetrics(int) (SoakMetricSnapshot, error) {
	return s.snapshot, nil
}

// NormalizeSoakSample keeps this capture-to-analyzer wiring proof independent of
// race and repository-wide coverage instrumentation. captureOneSoakSample still
// executes every served hot path before applying this test-only receipt; the
// dedicated uninstrumented perf-live wall owns production latency thresholds.
func (fixedSoakSampler) NormalizeSoakSample(sample SoakSample) SoakSample {
	const mib = 1024 * 1024
	sample.RSSBytes = 512 * mib
	sample.HeapBytes = 300 * mib
	sample.Goroutines = 128
	sample.OpenFDs = 64
	sample.P95MS = 40
	sample.P99MS = 80
	sample.P95HotPath, sample.P99HotPath = "", "" // The test sampler supplies these latency values.
	return sample
}

func TestSoakWindowCountsWorkTowardItsInterval(t *testing.T) {
	const step = 15 * time.Second
	for _, c := range []struct{ work, idle time.Duration }{
		{0, step}, {10 * time.Second, 5 * time.Second}, {step, 0}, {19 * time.Second, 0},
	} {
		if got := soakWindowDelay(step, c.work); got != c.idle {
			t.Errorf("after %s of work: idle %s, want %s", c.work, got, c.idle)
		}
	}
}

func TestInterruptedSoakRetainsOnlyCompletedPairedWindows(t *testing.T) {
	stop := errors.New("cannot record more windows")
	var windows []SoakWindow
	probe := fixedSoakSampler{snapshot: SoakMetricSnapshot{StorageBytes: 64 << 20, DBPoolSize: 16, OutboxLagItems: 4}}
	series, err := CaptureSoakSeries(SoakCaptureOptions{
		Samples: 3, LoadSamples: 1, BacklogProbe: probe,
		OnSample: func(w SoakWindow) error {
			if w.Completed == 2 {
				return stop
			}
			windows = append(windows, w)
			return nil
		},
	})
	if !errors.Is(err, stop) || !strings.Contains(err.Error(), "window 2/3") || len(series.Samples) != 0 || len(windows) != 1 {
		t.Fatalf("unexpected completion: err=%v, samples=%d, recorded=%d", err, len(series.Samples), len(windows))
	}
	w := windows[0]
	if w.Completed != 1 || w.Total != 3 || w.Controlled == nil || w.Controlled.T != w.Serving.T || w.Controlled.OutboxLagItems != 4 ||
		w.Serving.IssuanceRequests != 1 || w.Serving.P95HotPath == "" || w.Serving.P99HotPath == "" {
		t.Fatalf("incomplete or unpaired diagnostic: %+v", w)
	}
}

func TestServingSoakSnapshotReadsTheWorkloadsQueueAndCheckpoint(t *testing.T) {
	startup, err := LiveHarnessTimeout()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), startup)
	defer cancel()
	stack, err := startLiveEvalStack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	if err := stack.rotateSecretOverServedAPI(); err != nil {
		t.Fatal(err)
	}
	head, err := stack.log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := stack.store.ProjectionCheckpoint(ctx)
	if err != nil || checkpoint >= head {
		t.Fatalf("idle tail head=%d checkpoint=%d err=%v", head, checkpoint, err)
	}

	queue := orchestrator.NewOutbox(stack.store)
	before, err := stack.CaptureSoakMetrics(0)
	if err != nil {
		t.Fatal(err)
	}
	err = stack.store.WithTenant(ctx, liveTenantID, func(tx pgx.Tx) error {
		_, err := queue.Enqueue(ctx, tx, orchestrator.Entry{TenantID: liveTenantID, Destination: "perf.held", IdempotencyKey: "held-receipt", Payload: []byte(`{}`)})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := stack.CaptureSoakMetrics(0)
	if err != nil {
		t.Fatal(err)
	}
	if after.OutboxLagItems != before.OutboxLagItems+1 || after.ProjectionLagEvents != float64(head-checkpoint) || after.StorageBytes <= 0 ||
		after.DBPoolSize != float64(stack.store.PoolStats()["request"].Max) || after.SignerRestarts != float64(stack.signer.Restarts()) {
		t.Fatalf("sampler diverged from serving resources: before=%+v after=%+v", before, after)
	}
	applied, err := stack.store.ProjectionCheckpoint(ctx)
	if err != nil || applied != checkpoint {
		t.Fatalf("sampling moved the checkpoint to %d from %d: %v", applied, checkpoint, err)
	}
	current, err := stack.log.LastSequence(ctx)
	if err != nil || current != head {
		t.Fatalf("sampling moved the stream to %d from %d: %v", current, head, err)
	}
}
