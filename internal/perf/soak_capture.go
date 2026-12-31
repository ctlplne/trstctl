// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/server"
)

type SoakCaptureOptions struct {
	Profile     string
	Samples     int
	Step        time.Duration
	LoadSamples int
	Sleep       bool
	Sampler     SoakMetricSampler
	// BacklogProbe drives a separately provisioned, controlled backlog. Its
	// readings share the workload timestamps but have their own verdict.
	BacklogProbe SoakMetricSampler
	// OnSample observes completed workload windows, including the last, before
	// returning the complete series. No incomplete window reaches it.
	OnSample func(SoakWindow) error
}

// SoakWindow is a diagnostic record emitted as soon as both measurements
// finish. A capture interrupted later retains the preceding windows.
type SoakWindow struct {
	Completed  int         `json:"completed_windows"`
	Total      int         `json:"expected_windows"`
	Serving    SoakSample  `json:"serving"`
	Controlled *SoakSample `json:"controlled_backlog,omitempty"`
}

const ServingSoakSource = "served-routes+embedded-postgres+embedded-jetstream+outbox+metrics+signer-rpc/same-serving-stack"

type SoakSeries struct {
	Profile           string       `json:"profile"`
	Source            string       `json:"source"`
	GeneratedAt       string       `json:"generated_at"`
	Samples           []SoakSample `json:"samples"`
	ControlledBacklog []SoakSample `json:"controlled_backlog,omitempty"`
}

type SoakMetricSampler interface {
	CaptureSoakMetrics(projectionLagHint int) (SoakMetricSnapshot, error)
}

type SoakMetricSource interface {
	SoakMetricSource() string
}

type SoakSampleNormalizer interface {
	NormalizeSoakSample(SoakSample) SoakSample
}

type SoakMetricSnapshot struct {
	DBPoolInUse         float64
	DBPoolSize          float64
	QueueRejects        float64
	SignerRestarts      float64
	ProjectionLagEvents float64
	OutboxLagItems      float64
	StorageBytes        float64
}

func CaptureSoakSeries(opts SoakCaptureOptions) (SoakSeries, error) {
	if opts.Profile == "" {
		opts.Profile = "captured-soak"
	}
	if opts.Samples <= 0 {
		opts.Samples = 12
	}
	if opts.Samples < 2 {
		return SoakSeries{}, fmt.Errorf("perf soak capture: need at least 2 samples, got %d", opts.Samples)
	}
	if opts.Step <= 0 {
		opts.Step = 5 * time.Second
	}
	if opts.LoadSamples <= 0 {
		opts.LoadSamples = 8
	}
	// The same bounded startup allowance applies to both live-load and soak
	// correctness runs. Race and repository-wide coverage instrumentation can
	// spend most of the default 90 seconds starting the signer and embedded
	// stack; the uninstrumented release wall keeps that default unchanged.
	timeout, err := LiveHarnessTimeout()
	if err != nil {
		return SoakSeries{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pools := bulkhead.Default()
	stack, err := startLiveEvalStack(ctx, func(d *server.Deps) { d.Bulkhead = pools })
	if err != nil {
		pools.Close()
		return SoakSeries{}, err
	}
	defer stack.Close()
	// Run the deployment's durable projection consumer throughout the load.
	// Its own work advances the checkpoint that the sampler subsequently reads.
	tailCtx, stopTail := context.WithCancel(context.Background())
	tailDone := make(chan struct{})
	go func() {
		defer close(tailDone)
		stack.srv.RunProjectionTail(tailCtx)
	}()
	defer func() { stopTail(); <-tailDone }()
	ops, _, err := stack.servedHotPaths()
	if err != nil {
		return SoakSeries{}, err
	}

	sampler := opts.Sampler
	source := liveStackProfile
	if sampler == nil {
		sampler = stack
		source = ServingSoakSource
	} else if named, ok := sampler.(SoakMetricSource); ok && named.SoakMetricSource() != "" {
		source = named.SoakMetricSource()
	}
	series := SoakSeries{
		Profile:     opts.Profile,
		Source:      source,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Samples:     make([]SoakSample, 0, opts.Samples),
	}
	start := time.Now().UTC()
	var previousStart time.Time
	var queueRejectsTotal float64
	for i := 0; i < opts.Samples; i++ {
		if i > 0 && opts.Sleep {
			time.Sleep(soakWindowDelay(opts.Step, time.Since(previousStart)))
		}
		sampleTime := start.Add(time.Duration(i) * opts.Step)
		if opts.Sleep {
			previousStart = time.Now()
			sampleTime = previousStart.UTC()
		}
		stack.breakdown.startWindow()
		sample, queueRejects, err := captureOneSoakSample(sampleTime, ops, opts.LoadSamples, sampler, opts.BacklogProbe)
		if slowest := stack.breakdown.finishWindow(); slowest != nil {
			sample.SlowestIssuance = *slowest
		}
		if err != nil {
			return SoakSeries{}, fmt.Errorf("window %d/%d: %w", i+1, opts.Samples, err)
		}
		queueRejectsTotal += queueRejects
		if sample.QueueRejects < queueRejectsTotal {
			sample.QueueRejects = queueRejectsTotal
		}
		var controlledWindow *SoakSample
		if opts.BacklogProbe != nil {
			probe, err := opts.BacklogProbe.CaptureSoakMetrics(0)
			if err != nil {
				return SoakSeries{}, fmt.Errorf("window %d/%d: capture controlled backlog: %w", i+1, opts.Samples, err)
			}
			controlled := sample.withSpineMetrics(probe)
			controlled.QueueRejects = max(controlled.QueueRejects, queueRejectsTotal)
			series.ControlledBacklog = append(series.ControlledBacklog, controlled)
			controlledWindow = &controlled
		}
		if opts.Sampler == nil {
			for _, pool := range pools.Stats() {
				sample.QueueRejects += float64(pool.Rejected)
			}
		}
		series.Samples = append(series.Samples, sample)
		if opts.OnSample != nil {
			window := SoakWindow{Completed: i + 1, Total: opts.Samples, Serving: sample, Controlled: controlledWindow}
			if err := opts.OnSample(window); err != nil {
				return SoakSeries{}, fmt.Errorf("record window %d/%d: %w", i+1, opts.Samples, err)
			}
		}
	}
	return series, nil
}

// Each sustained-load window starts at least one step after the preceding
// window began. A slow workload consumes that interval and never builds up
// missed ticks to replay later.
func soakWindowDelay(step, work time.Duration) time.Duration {
	return max(0, step-work)
}

func captureOneSoakSample(t time.Time, ops map[string]operation, loadSamples int, sampler, probe SoakMetricSampler) (SoakSample, float64, error) {
	phase, err := StartBoundedRejectionPhase()
	if err != nil {
		return SoakSample{}, 0, err
	}
	defer phase.Close()

	var p95, p99 float64
	var p95Path, p99Path string
	var projectionLag, issuanceRequests int
	var issuanceRate float64
	hostBefore, hostReadable := readHostCounters(procRoot)
	for _, slo := range HotPaths() {
		op, ok := ops[slo.HotPath]
		if !ok {
			return SoakSample{}, 0, fmt.Errorf("perf soak capture: no operation for hot path %s", slo.HotPath)
		}
		result := measure(slo, op, loadSamples, Observation{})
		if result.Errors > 0 {
			return SoakSample{}, 0, fmt.Errorf("perf soak capture: %s produced %d errors: %v", slo.HotPath, result.Errors, result.Failures)
		}
		if result.P95MS > p95 || p95Path == "" {
			p95, p95Path = result.P95MS, slo.HotPath
		}
		if result.P99MS > p99 || p99Path == "" {
			p99, p99Path = result.P99MS, slo.HotPath
		}
		if slo.HotPath == "api.issuance" {
			issuanceRequests, issuanceRate = result.Samples, result.ThroughputPerSecond
		}
		if result.ProjectionLagEvents > projectionLag {
			projectionLag = result.ProjectionLagEvents
		}
	}
	host := hostPressureSince(procRoot, hostBefore, hostReadable)
	rm := captureResourceMetrics(projectionLag)
	if rm.OpenFDs <= 0 {
		return SoakSample{}, 0, fmt.Errorf("perf soak: control-plane file descriptor observation unavailable")
	}
	rss, _, err := ProcessMemoryBytes(os.Getpid())
	if err != nil || rss == 0 {
		return SoakSample{}, 0, fmt.Errorf("perf soak: read control-plane resident memory: bytes=%d error=%v", rss, err)
	}
	if observer, ok := probe.(SoakBackpressureObserver); ok {
		observer.ObserveSoakBackpressure(phase.Stats())
	}
	if observer, ok := sampler.(SoakBackpressureObserver); ok {
		observer.ObserveSoakBackpressure(phase.Stats())
	}
	metrics, err := sampler.CaptureSoakMetrics(projectionLag)
	if err != nil {
		return SoakSample{}, 0, err
	}
	queueRejects := phase.QueueRejects()
	if metrics.QueueRejects < queueRejects {
		metrics.QueueRejects = queueRejects
	}
	if metrics.ProjectionLagEvents < float64(projectionLag) {
		metrics.ProjectionLagEvents = float64(projectionLag)
	}
	if metrics.StorageBytes <= 0 {
		return SoakSample{}, 0, fmt.Errorf("perf soak: sampler did not return datastore storage")
	}
	sample := SoakSample{
		T:          t,
		RSSBytes:   float64(rss),
		HeapBytes:  float64(rm.HeapInuseBytes),
		Goroutines: float64(rm.Goroutines),
		OpenFDs:    float64(rm.OpenFDs),
		P95MS:      p95,
		P99MS:      p99,
		P95HotPath: p95Path,
		P99HotPath: p99Path,
		// Recorded only; no soak threshold reads them.
		IssuanceRequests:      issuanceRequests,
		IssuanceRatePerSecond: issuanceRate,
		Host:                  host,
	}
	sample = sample.withSpineMetrics(metrics)
	if normalizer, ok := sampler.(SoakSampleNormalizer); ok {
		sample = normalizer.NormalizeSoakSample(sample)
	}
	return sample, queueRejects, nil
}

func (s SoakSample) withSpineMetrics(m SoakMetricSnapshot) SoakSample {
	s.DBPoolInUse, s.DBPoolSize = m.DBPoolInUse, m.DBPoolSize
	s.StorageBytes, s.SignerRestarts = m.StorageBytes, m.SignerRestarts
	s.ProjectionLagEvents, s.OutboxLagItems = m.ProjectionLagEvents, m.OutboxLagItems
	s.QueueRejects = m.QueueRejects
	return s
}

// CaptureSoakMetrics reads the exact stores and child supervisor used by the
// eight served operations. Sampling never appends an event or finishes a job.
func (s *liveEvalStack) CaptureSoakMetrics(int) (SoakMetricSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := s.log.StreamStats(ctx)
	if err != nil {
		return SoakMetricSnapshot{}, err
	}
	checkpoint, err := s.store.ProjectionCheckpoint(ctx)
	if err != nil {
		return SoakMetricSnapshot{}, err
	}
	queue, err := s.store.OutboxQueueStats(ctx, liveTenantID)
	if err != nil {
		return SoakMetricSnapshot{}, err
	}

	var pgBytes int64
	err = s.store.WithTenant(ctx, liveTenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&pgBytes)
	})
	if err != nil {
		return SoakMetricSnapshot{}, fmt.Errorf("read serving database size: %w", err)
	}
	request := s.store.PoolStats()["request"]
	if pgBytes <= 0 || request.Max <= 0 || s.signer.Pid() <= 0 {
		return SoakMetricSnapshot{}, fmt.Errorf("perf soak: serving database, request pool or child signer unavailable")
	}
	var lag uint64
	if stream.LastSequence > checkpoint {
		lag = stream.LastSequence - checkpoint
	}
	return SoakMetricSnapshot{
		DBPoolInUse: float64(request.Acquired), DBPoolSize: float64(request.Max),
		ProjectionLagEvents: float64(lag), OutboxLagItems: float64(queue.Pending + queue.Processing),
		StorageBytes: float64(pgBytes) + float64(stream.Bytes), SignerRestarts: float64(s.signer.Restarts()),
	}, nil
}
