// SPDX-License-Identifier: BUSL-1.1

// Command spineburst captures a reproducible event-spine burst series that the
// soak gate can analyze. CAP-SMALL uses embedded PostgreSQL and JetStream;
// CAP-MEDIUM/CAP-LARGE use external PostgreSQL and JetStream, then all profiles
// emit top-level {"samples":[...]} so scripts/perf/soak.sh --in can stay the
// single pass/fail analyzer.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/server"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/perf"
	"trstctl.com/trstctl/internal/store"
)

const (
	spineBurstSmallArtifact  = "scripts/perf/artifacts/spine-burst-cap-small.json"
	spineBurstMediumArtifact = "scripts/perf/artifacts/spine-burst-cap-medium.json"
	spineBurstLargeArtifact  = "scripts/perf/artifacts/spine-burst-cap-large.json"
	spineBurstEmbeddedSource = "embedded-postgres+embedded-jetstream+loopback-served-hot-paths"
	spineBurstExternalSource = "external-postgresql+external-jetstream+loopback-served-hot-paths"
)

type profileConfig struct {
	Name                string
	CapacityTier        string
	Tenants             int
	Agents              int
	EventWorkload       int
	OutboxWorkload      int
	Samples             int
	Step                time.Duration
	SlowUpstream        time.Duration
	PostgresMode        string
	NATSMode            string
	NATSReplicas        int
	MeasurementArtifact string
	Source              string
	Timeout             time.Duration
}

type burstWorkload struct {
	Tenants               int    `json:"tenants"`
	Agents                int    `json:"agents"`
	EventEquivalent       int    `json:"event_equivalent"`
	OutboxEquivalent      int    `json:"outbox_equivalent"`
	ProjectionLagTarget   int    `json:"projection_lag_target"`
	OutboxBacklogTarget   int    `json:"outbox_backlog_target"`
	QueueRejectsCaptured  bool   `json:"queue_rejects_captured"`
	DBPoolCaptured        bool   `json:"db_pool_captured"`
	ServedHotPathArtifact string `json:"served_hot_path_artifact"`
}

type slowUpstream struct {
	Injected        bool   `json:"injected"`
	Destination     string `json:"destination"`
	DelayMS         int64  `json:"delay_ms"`
	BoundedBacklog  int    `json:"bounded_backlog"`
	DeliveryPattern string `json:"delivery_pattern"`
}

type burstSummary struct {
	OK                  bool             `json:"ok"`
	Samples             int              `json:"samples"`
	AppendedEvents      int              `json:"appended_events"`
	ReplayedEvents      int              `json:"replayed_events"`
	ProjectionLagEvents int              `json:"projection_lag_events"`
	OutboxQueued        int              `json:"outbox_queued"`
	OutboxPending       int              `json:"outbox_pending"`
	QueueRejects        int              `json:"queue_rejects"`
	SoakSummary         perf.SoakSummary `json:"soak_summary"`
}

type burstReport struct {
	SchemaVersion       int               `json:"schema_version"`
	Profile             string            `json:"profile"`
	Source              string            `json:"source"`
	GeneratedAt         string            `json:"generated_at"`
	MeasurementArtifact string            `json:"measurement_artifact"`
	MeasurementMethod   string            `json:"measurement_method"`
	CapacityTier        string            `json:"capacity_tier"`
	Workload            burstWorkload     `json:"workload"`
	SlowUpstream        slowUpstream      `json:"slow_upstream"`
	Samples             []perf.SoakSample `json:"samples"`
	Summary             burstSummary      `json:"summary"`
}

type captureState struct {
	store        *store.Store
	log          *events.Log
	tenantIDs    []string
	agentIDs     []string
	ownerIDs     []string
	dbPoolSize   float64
	queueRejects int64
	runKey       string
	idOffset     int
	startSeq     uint64
	projectedTo  uint64
	lastSeq      uint64
}

func main() {
	base := defaultProfile("cap-small")
	var (
		profile        = flag.String("profile", base.Name, "burst profile name")
		out            = flag.String("out", "", "optional JSON series path; stdout when empty")
		samples        = flag.Int("samples", 0, "number of burst samples")
		stepSec        = flag.Int("step-seconds", 0, "logical seconds between samples")
		eventsCount    = flag.Int("events", 0, "event workload equivalent")
		outboxCount    = flag.Int("outbox-items", 0, "outbox workload equivalent")
		tenants        = flag.Int("tenants", 0, "tenant seed count")
		agents         = flag.Int("agents", 0, "agent seed count")
		slowUpstreamMS = flag.Int("slow-upstream-ms", -1, "slow upstream delay to inject per sample")
		timeout        = flag.Duration("timeout", 0, "capture timeout; profile default when zero")
		sleep          = flag.Bool("sleep", false, "sleep between samples instead of advancing logical timestamps")
		generatedAt    = flag.String("generated-at", "", "RFC3339 timestamp override")
		printPretty    = flag.Bool("pretty", true, "pretty-print JSON")
	)
	flag.Parse()

	cfg := defaultProfile(*profile)
	applyOverrides(&cfg, *samples, *stepSec, *eventsCount, *outboxCount, *tenants, *agents, *slowUpstreamMS)
	if *timeout > 0 {
		cfg.Timeout = *timeout
	}
	if err := validateProfile(cfg); err != nil {
		fail("%v", err)
	}
	ts := *generatedAt
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	report, err := captureBurst(ctx, cfg, ts, *sleep)
	if err != nil {
		fail("capture spine burst: %v", err)
	}
	data, err := marshal(report, *printPretty)
	if err != nil {
		fail("marshal report: %v", err)
	}
	if *out == "" {
		if _, err := os.Stdout.Write(data); err != nil {
			fail("write stdout: %v", err)
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil { // #nosec G301 -- developer tool writing repo/dist artifacts; the mode is intentional (CWE-276)
			fail("create output dir: %v", err)
		}
		if err := os.WriteFile(*out, data, 0o644); err != nil { // #nosec G306 -- developer tool writing repo/dist artifacts; the mode is intentional (CWE-276)
			fail("write %s: %v", *out, err)
		}
	}
	if err := burstGateFailure(report, perf.SpeedReportOnly()); err != nil {
		fail("%v", err)
	}
	if !report.Summary.OK {
		fmt.Fprintln(os.Stderr, "INFORMATIONAL latency ceilings missed; strict spine-burst receipt retained")
	}
}

// Reconstruct the verdict from the unchanged captured series and thresholds.
// An inconsistent summary is not eligible for the latency-only exception.
func burstGateFailure(report burstReport, informationalSpeed bool) error {
	trend, err := perf.AnalyzeSoak(report.Profile, report.Samples, perf.DefaultSoakThresholds())
	if err != nil {
		return err
	}
	if trend.Summary != report.Summary.SoakSummary || trend.Summary.OK != report.Summary.OK || report.Summary.Samples != len(report.Samples) {
		return fmt.Errorf("spine burst has inconsistent soak summary")
	}
	if !trend.GateOK(informationalSpeed) {
		return fmt.Errorf("spine burst failed soak thresholds: %+v", report.Summary.SoakSummary)
	}
	return nil
}

func defaultProfile(name string) profileConfig {
	switch name {
	case "", "cap-small":
		return profileConfig{
			Name:                "cap-small",
			CapacityTier:        "CAP-SMALL",
			Tenants:             5,
			Agents:              50,
			EventWorkload:       1000,
			OutboxWorkload:      250,
			Samples:             6,
			Step:                10 * time.Second,
			SlowUpstream:        5 * time.Millisecond,
			PostgresMode:        config.PostgresBundled,
			NATSMode:            config.NATSEmbedded,
			NATSReplicas:        1,
			MeasurementArtifact: spineBurstSmallArtifact,
			Source:              spineBurstEmbeddedSource,
			Timeout:             3 * time.Minute,
		}
	case "cap-medium":
		return profileConfig{
			Name:                "cap-medium",
			CapacityTier:        "CAP-MEDIUM",
			Tenants:             50,
			Agents:              500,
			EventWorkload:       10000,
			OutboxWorkload:      2500,
			Samples:             8,
			Step:                10 * time.Second,
			SlowUpstream:        10 * time.Millisecond,
			PostgresMode:        config.PostgresExternal,
			NATSMode:            config.NATSExternal,
			NATSReplicas:        config.DefaultExternalReplicas,
			MeasurementArtifact: spineBurstMediumArtifact,
			Source:              spineBurstExternalSource,
			Timeout:             15 * time.Minute,
		}
	case "cap-large":
		return profileConfig{
			Name:                "cap-large",
			CapacityTier:        "CAP-LARGE",
			Tenants:             250,
			Agents:              2000,
			EventWorkload:       40000,
			OutboxWorkload:      10000,
			Samples:             10,
			Step:                10 * time.Second,
			SlowUpstream:        15 * time.Millisecond,
			PostgresMode:        config.PostgresExternal,
			NATSMode:            config.NATSExternal,
			NATSReplicas:        config.DefaultExternalReplicas,
			MeasurementArtifact: spineBurstLargeArtifact,
			Source:              spineBurstExternalSource,
			Timeout:             45 * time.Minute,
		}
	default:
		fail("unknown spine burst profile %q", name)
		return profileConfig{}
	}
}

func applyOverrides(cfg *profileConfig, samples, stepSec, eventsCount, outboxCount, tenants, agents, slowUpstreamMS int) {
	if samples > 0 {
		cfg.Samples = samples
	}
	if stepSec > 0 {
		cfg.Step = time.Duration(stepSec) * time.Second
	}
	if eventsCount > 0 {
		cfg.EventWorkload = eventsCount
	}
	if outboxCount > 0 {
		cfg.OutboxWorkload = outboxCount
	}
	if tenants > 0 {
		cfg.Tenants = tenants
	}
	if agents > 0 {
		cfg.Agents = agents
	}
	if slowUpstreamMS >= 0 {
		cfg.SlowUpstream = time.Duration(slowUpstreamMS) * time.Millisecond
	}
}

func validateProfile(cfg profileConfig) error {
	if cfg.Samples < 2 {
		return fmt.Errorf("spine burst: samples must be at least 2")
	}
	if cfg.Step <= 0 {
		return fmt.Errorf("spine burst: step must be positive")
	}
	if cfg.Tenants <= 0 || cfg.Agents <= 0 || cfg.EventWorkload <= 0 || cfg.OutboxWorkload <= 0 {
		return fmt.Errorf("spine burst: tenants, agents, events, and outbox-items must be positive")
	}
	if cfg.Timeout <= 0 {
		return fmt.Errorf("spine burst: timeout must be positive")
	}
	if cfg.MeasurementArtifact == "" || cfg.Source == "" {
		return fmt.Errorf("spine burst: measurement artifact and source are required")
	}
	if cfg.PostgresMode != config.PostgresBundled && cfg.PostgresMode != config.PostgresExternal {
		return fmt.Errorf("spine burst: invalid postgres mode %q", cfg.PostgresMode)
	}
	if cfg.NATSMode != config.NATSEmbedded && cfg.NATSMode != config.NATSExternal {
		return fmt.Errorf("spine burst: invalid nats mode %q", cfg.NATSMode)
	}
	if cfg.NATSMode == config.NATSExternal && cfg.NATSReplicas <= 0 {
		return fmt.Errorf("spine burst: external nats replicas must be positive")
	}
	return nil
}

func captureBurst(ctx context.Context, cfg profileConfig, generatedAt string, sleep bool) (burstReport, error) {
	st, pgCleanup, err := startPostgres(ctx, cfg)
	if err != nil {
		return burstReport{}, err
	}
	defer pgCleanup()

	log, natsCleanup, err := startJetStream(ctx, cfg)
	if err != nil {
		return burstReport{}, err
	}
	defer natsCleanup()

	startSeq, err := log.LastSequence(ctx)
	if err != nil {
		return burstReport{}, fmt.Errorf("read event stream head: %w", err)
	}
	idOffset, runKey := runNamespace(cfg, generatedAt)
	state := &captureState{store: st, log: log, runKey: runKey, idOffset: idOffset, startSeq: startSeq, projectedTo: startSeq, lastSeq: startSeq}
	if err := seedTenantsAndAgents(ctx, state, cfg); err != nil {
		return burstReport{}, err
	}
	if err := st.SystemPool().QueryRow(ctx, `SELECT setting::float8 FROM pg_settings WHERE name = 'max_connections'`).Scan(&state.dbPoolSize); err != nil {
		return burstReport{}, fmt.Errorf("read max_connections: %w", err)
	}

	eventsPerSample := ceilDiv(cfg.EventWorkload, cfg.Samples)
	outboxPerSample := ceilDiv(cfg.OutboxWorkload, cfg.Samples)
	projectionLagTarget := minInt(50, maxInt(1, eventsPerSample/8))
	outboxBacklogTarget := minInt(100, maxInt(1, outboxPerSample/4))

	report := burstReport{
		SchemaVersion:       1,
		Profile:             cfg.Name,
		Source:              cfg.Source,
		GeneratedAt:         generatedAt,
		MeasurementArtifact: cfg.MeasurementArtifact,
		MeasurementMethod:   measurementMethod(cfg),
		CapacityTier:        cfg.CapacityTier,
		Workload: burstWorkload{
			Tenants:               cfg.Tenants,
			Agents:                cfg.Agents,
			EventEquivalent:       cfg.EventWorkload,
			OutboxEquivalent:      cfg.OutboxWorkload,
			ProjectionLagTarget:   projectionLagTarget,
			OutboxBacklogTarget:   outboxBacklogTarget,
			QueueRejectsCaptured:  true,
			DBPoolCaptured:        true,
			ServedHotPathArtifact: perf.LiveMeasurementArtifact,
		},
		SlowUpstream: slowUpstream{
			Injected:        cfg.SlowUpstream > 0,
			Destination:     "connector.slow-upstream",
			DelayMS:         cfg.SlowUpstream.Milliseconds(),
			BoundedBacklog:  outboxBacklogTarget,
			DeliveryPattern: "all fast destinations delivered each sample; slow destination leaves only the bounded target pending",
		},
		Samples: make([]perf.SoakSample, 0, cfg.Samples),
	}

	start := time.Now().UTC()
	for i := 0; i < cfg.Samples; i++ {
		if i > 0 && sleep {
			time.Sleep(cfg.Step)
		}
		sampleTime := start.Add(time.Duration(i) * cfg.Step)
		if sleep {
			sampleTime = time.Now().UTC()
		}
		sample, appended, replayed, outboxQueued, err := captureBurstSample(ctx, state, cfg, sampleTime, i, eventsPerSample, outboxPerSample, projectionLagTarget, outboxBacklogTarget)
		if err != nil {
			return burstReport{}, err
		}
		report.Samples = append(report.Samples, sample)
		report.Summary.AppendedEvents += appended
		report.Summary.ReplayedEvents += replayed
		report.Summary.OutboxQueued += outboxQueued
		report.Summary.ProjectionLagEvents = int(sample.ProjectionLagEvents)
		report.Summary.OutboxPending = int(sample.OutboxLagItems)
		report.Summary.QueueRejects = int(sample.QueueRejects)
	}
	soakReport, err := perf.AnalyzeSoak(cfg.Name, report.Samples, perf.DefaultSoakThresholds())
	if err != nil {
		return burstReport{}, err
	}
	report.Summary.Samples = len(report.Samples)
	report.Summary.SoakSummary = soakReport.Summary
	report.Summary.OK = soakReport.Summary.OK
	return report, nil
}

func captureBurstSample(ctx context.Context, state *captureState, cfg profileConfig, sampleTime time.Time, sampleIndex, eventsPerSample, outboxPerSample, projectionLagTarget, outboxBacklogTarget int) (perf.SoakSample, int, int, int, error) {
	phase, err := perf.StartBoundedRejectionPhase()
	if err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	defer phase.Close()

	latencies := make([]float64, 0, 5)

	appended, appendLatencies, err := appendBurstEvents(ctx, state, eventsPerSample, sampleIndex*eventsPerSample)
	if err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	latencies = append(latencies, appendLatencies...)

	start := time.Now()
	queued, err := insertOutboxBurst(ctx, state, outboxPerSample, sampleIndex*outboxPerSample)
	if err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	latencies = append(latencies, elapsedMS(start)/float64(maxInt(1, queued)))

	if cfg.SlowUpstream > 0 {
		time.Sleep(cfg.SlowUpstream)
	}

	start = time.Now()
	if err := drainOutboxToTarget(ctx, state, outboxBacklogTarget); err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	latencies = append(latencies, elapsedMS(start))

	start = time.Now()
	replayed, projectionLag, err := replayEventLog(ctx, state, projectionLagTarget)
	if err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	latencies = append(latencies, elapsedMS(start)/float64(maxInt(1, replayed)))

	outboxPending, err := pendingOutbox(ctx, state)
	if err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	dbInUse, databaseBytes, err := databaseUsage(ctx, state.store)
	if err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	stream, err := state.log.StreamStats(ctx)
	if err != nil {
		return perf.SoakSample{}, 0, 0, 0, err
	}
	rss, _, err := perf.ProcessMemoryBytes(os.Getpid())
	if err != nil || rss == 0 {
		return perf.SoakSample{}, 0, 0, 0, fmt.Errorf("read burst resident memory: bytes=%d error=%v", rss, err)
	}
	fds, err := perf.ProcessOpenFDCount(os.Getpid())
	if err != nil || fds <= 0 {
		return perf.SoakSample{}, 0, 0, 0, fmt.Errorf("read burst file descriptors: count=%d error=%v", fds, err)
	}
	state.queueRejects += int64(phase.QueueRejects())
	// The samples lie seconds apart in the report but milliseconds apart in the process, less
	// than one collection cycle. Without a collection the first one held 67 MiB of garbage on
	// one run and 28 on the next, which hid a leak on the first and invented one on the second.
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	p95, p99 := percentile(latencies, 0.95), percentile(latencies, 0.99)
	return perf.SoakSample{
		T:                   sampleTime,
		RSSBytes:            float64(rss),
		HeapBytes:           float64(m.HeapInuse),
		Goroutines:          float64(runtime.NumGoroutine()),
		OpenFDs:             float64(fds),
		DBPoolInUse:         float64(dbInUse),
		DBPoolSize:          state.dbPoolSize,
		QueueRejects:        float64(state.queueRejects),
		SignerRestarts:      0,
		ProjectionLagEvents: float64(projectionLag),
		OutboxLagItems:      float64(outboxPending),
		StorageBytes:        float64(databaseBytes) + float64(stream.Bytes),
		P95MS:               p95,
		P99MS:               p99,
	}, appended, replayed, queued, nil
}

func startPostgres(ctx context.Context, cfg profileConfig) (*store.Store, func(), error) {
	switch cfg.PostgresMode {
	case config.PostgresBundled:
		return startEmbeddedPostgres(ctx)
	case config.PostgresExternal:
		return startExternalPostgres(ctx, cfg)
	default:
		return nil, func() {}, fmt.Errorf("spine burst: invalid postgres mode %q", cfg.PostgresMode)
	}
}

func startEmbeddedPostgres(ctx context.Context) (*store.Store, func(), error) {
	dir, err := os.MkdirTemp("", "trstctl-spine-burst-pg")
	if err != nil {
		return nil, func() {}, err
	}
	port, err := freePort()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, func() {}, err
	}
	dsn, stopPG, err := server.StartPinnedBundledPostgres(filepath.Join(dir, "data"), port)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, func() {}, err
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		_ = stopPG()
		_ = os.RemoveAll(dir)
		return nil, func() {}, err
	}
	if err := st.Migrate(ctx); err != nil {
		st.Close()
		_ = stopPG()
		_ = os.RemoveAll(dir)
		return nil, func() {}, err
	}
	cleanup := func() {
		st.Close()
		_ = stopPG()
		_ = os.RemoveAll(dir)
	}
	return st, cleanup, nil
}

func startExternalPostgres(ctx context.Context, cfg profileConfig) (*store.Store, func(), error) {
	dsn := strings.TrimSpace(os.Getenv("TRSTCTL_POSTGRES_DSN"))
	if dsn == "" {
		return nil, func() {}, fmt.Errorf("spine burst profile %s requires external PostgreSQL: set TRSTCTL_POSTGRES_DSN", cfg.Name)
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, func() {}, fmt.Errorf("open external PostgreSQL for %s: %w", cfg.Name, err)
	}
	if err := st.Migrate(ctx); err != nil {
		st.Close()
		return nil, func() {}, fmt.Errorf("migrate external PostgreSQL for %s: %w", cfg.Name, err)
	}
	return st, func() { st.Close() }, nil
}

func startJetStream(ctx context.Context, cfg profileConfig) (*events.Log, func(), error) {
	switch cfg.NATSMode {
	case config.NATSEmbedded:
		return startEmbeddedJetStream(ctx)
	case config.NATSExternal:
		return startExternalJetStream(ctx, cfg)
	default:
		return nil, func() {}, fmt.Errorf("spine burst: invalid nats mode %q", cfg.NATSMode)
	}
}

func startEmbeddedJetStream(ctx context.Context) (*events.Log, func(), error) {
	dir, err := os.MkdirTemp("", "trstctl-spine-burst-nats")
	if err != nil {
		return nil, func() {}, err
	}
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: dir, SyncAlways: true})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, func() {}, err
	}
	cleanup := func() {
		_ = log.Close()
		_ = os.RemoveAll(dir)
	}
	return log, cleanup, nil
}

func startExternalJetStream(ctx context.Context, cfg profileConfig) (*events.Log, func(), error) {
	natsCfg, err := externalNATSConfig(cfg)
	if err != nil {
		return nil, func() {}, err
	}
	log, err := eventstest.OpenFixture(ctx, natsCfg)
	if err != nil {
		return nil, func() {}, fmt.Errorf("open external JetStream for %s: %w", cfg.Name, err)
	}
	return log, func() { _ = log.Close() }, nil
}

func externalNATSConfig(cfg profileConfig) (config.NATS, error) {
	url := strings.TrimSpace(os.Getenv("TRSTCTL_NATS_URL"))
	if url == "" {
		return config.NATS{}, fmt.Errorf("spine burst profile %s requires external JetStream: set TRSTCTL_NATS_URL", cfg.Name)
	}
	replicas := cfg.NATSReplicas
	if raw := strings.TrimSpace(os.Getenv("TRSTCTL_NATS_REPLICAS")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return config.NATS{}, fmt.Errorf("parse TRSTCTL_NATS_REPLICAS: %w", err)
		}
		replicas = parsed
	}
	allowSingleReplica := false
	if raw := strings.TrimSpace(os.Getenv("TRSTCTL_NATS_ALLOW_SINGLE_REPLICA")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return config.NATS{}, fmt.Errorf("parse TRSTCTL_NATS_ALLOW_SINGLE_REPLICA: %w", err)
		}
		allowSingleReplica = parsed
	}
	return config.NATS{Mode: config.NATSExternal, URL: url, Replicas: replicas, AllowSingleReplica: allowSingleReplica}, nil
}

func seedTenantsAndAgents(ctx context.Context, state *captureState, cfg profileConfig) error {
	state.tenantIDs = make([]string, 0, cfg.Tenants)
	state.agentIDs = make([]string, 0, cfg.Agents)
	state.ownerIDs = make([]string, 0, cfg.Tenants)
	batch := &pgx.Batch{}
	for i := 0; i < cfg.Tenants; i++ {
		tenant := state.uuid(100000 + i)
		owner := state.uuid(200000 + i)
		state.tenantIDs = append(state.tenantIDs, tenant)
		state.ownerIDs = append(state.ownerIDs, owner)
		batch.Queue(`INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)`, tenant, fmt.Sprintf("spine-burst-tenant-%02d", i))
		batch.Queue(`INSERT INTO owners (id, tenant_id, kind, name) VALUES ($1, $2, 'Service', $3)`, owner, tenant, fmt.Sprintf("spine-burst-owner-%02d", i))
	}
	for i := 0; i < cfg.Agents; i++ {
		tenant := state.tenantIDs[i%len(state.tenantIDs)]
		agentID := state.uuid(300000 + i)
		state.agentIDs = append(state.agentIDs, agentID)
		batch.Queue(
			`INSERT INTO agents (id, tenant_id, name, status, version, last_seen_at) VALUES ($1, $2, $3, 'online', 'spine-burst', now())`,
			agentID, tenant, fmt.Sprintf("spine-burst-agent-%04d", i),
		)
	}
	return drainBatch(ctx, state.store, batch, cfg.Tenants*2+cfg.Agents)
}

func appendBurstEvents(ctx context.Context, state *captureState, count, offset int) (int, []float64, error) {
	latencies := make([]float64, 0, count)
	for i := 0; i < count; i++ {
		n := offset + i
		tenant := state.tenantIDs[n%len(state.tenantIDs)]
		payload, err := json.Marshal(map[string]any{
			"certificate_id": state.uuid(400000 + n),
			"agent_id":       state.agentIDs[n%len(state.agentIDs)],
			"subject":        fmt.Sprintf("svc-%06d.spine-burst.trstctl.test", n),
			"projection":     "spine-burst",
		})
		if err != nil {
			return 0, nil, err
		}
		start := time.Now()
		ev, err := state.log.Append(ctx, events.Event{
			Type:     "certificate.recorded",
			TenantID: tenant,
			Data:     payload,
			Actor:    &events.Actor{Subject: "spine-burst", Roles: []string{"perf"}},
		})
		if err != nil {
			return 0, nil, fmt.Errorf("append burst event %d: %w", n, err)
		}
		latencies = append(latencies, elapsedMS(start))
		state.lastSeq = ev.Sequence
	}
	return count, latencies, nil
}

func insertOutboxBurst(ctx context.Context, state *captureState, count, offset int) (int, error) {
	batch := &pgx.Batch{}
	for i := 0; i < count; i++ {
		n := offset + i
		tenant := state.tenantIDs[n%len(state.tenantIDs)]
		destination := "connector.fast-upstream"
		if n%7 == 0 {
			destination = "connector.slow-upstream"
		}
		payload, err := json.Marshal(map[string]any{
			"event":       "spine-burst-delivery",
			"destination": destination,
			"sequence":    n,
		})
		if err != nil {
			return 0, err
		}
		batch.Queue(
			`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key) VALUES ($1, $2, $3, $4)`,
			tenant, destination, payload, state.outboxKey(n),
		)
	}
	if err := drainBatch(ctx, state.store, batch, count); err != nil {
		return 0, err
	}
	return count, nil
}

func replayEventLog(ctx context.Context, state *captureState, targetLag int) (int, int, error) {
	target := state.lastSeq
	if target > uint64(targetLag) { // #nosec G115 -- bounded value packing in a developer tool, not a served binary (CWE-190)
		target -= uint64(targetLag) // #nosec G115 -- bounded value packing in a developer tool, not a served binary (CWE-190)
	}
	replayed := 0
	appliedTo := state.projectedTo
	from := state.startSeq + 1
	if err := state.log.Replay(ctx, from, func(e events.Event) error {
		if e.Sequence > target {
			return nil
		}
		var payload map[string]any
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("decode projection event %d: %w", e.Sequence, err)
		}
		replayed++
		if e.Sequence > appliedTo {
			appliedTo = e.Sequence
		}
		return nil
	}); err != nil {
		return 0, 0, err
	}
	state.projectedTo = appliedTo
	lag := 0
	if state.lastSeq > state.projectedTo {
		lag = int(state.lastSeq - state.projectedTo) // #nosec G115 -- bounded value packing in a developer tool, not a served binary (CWE-190)
	}
	return replayed, lag, nil
}

func drainOutboxToTarget(ctx context.Context, state *captureState, targetPending int) error {
	pending, err := pendingOutbox(ctx, state)
	if err != nil {
		return err
	}
	toDeliver := pending - targetPending
	if toDeliver <= 0 {
		return nil
	}
	_, err = state.store.SystemPool().Exec(ctx, `
			UPDATE outbox
			   SET status = 'delivered', delivered_at = now()
			 WHERE id IN (
			       SELECT id
			         FROM outbox
			        WHERE status = 'pending'
			          AND idempotency_key LIKE $2 || '%'
			        ORDER BY id
			        LIMIT $1
			 )`, toDeliver, state.outboxKeyPrefix())
	if err != nil {
		return fmt.Errorf("drain outbox: %w", err)
	}
	return nil
}

func pendingOutbox(ctx context.Context, state *captureState) (int, error) {
	var n int
	if err := state.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE status = 'pending' AND idempotency_key LIKE $1 || '%'`, state.outboxKeyPrefix()).Scan(&n); err != nil {
		return 0, fmt.Errorf("count pending outbox: %w", err)
	}
	return n, nil
}

func databaseUsage(ctx context.Context, st *store.Store) (connections int, storageBytes int64, err error) {
	if err := st.SystemPool().QueryRow(ctx, `SELECT count(*), pg_database_size(current_database())
		FROM pg_stat_activity WHERE datname = current_database()`).Scan(&connections, &storageBytes); err != nil {
		return 0, 0, fmt.Errorf("read database connections and size: %w", err)
	}
	return connections, storageBytes, nil
}

func drainBatch(ctx context.Context, st *store.Store, batch *pgx.Batch, expected int) error {
	br := st.SystemPool().SendBatch(ctx, batch)
	for i := 0; i < expected; i++ {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return err
		}
	}
	return br.Close()
}

func measurementMethod(cfg profileConfig) string {
	if cfg.PostgresMode == config.PostgresExternal || cfg.NATSMode == config.NATSExternal {
		return "external PostgreSQL migrations + external JetStream appends/replay + bounded outbox drain with slow-upstream backlog, analyzed by scripts/perf/soak.sh"
	}
	return "embedded PostgreSQL migrations + embedded JetStream appends/replay + bounded outbox drain with slow-upstream backlog, analyzed by scripts/perf/soak.sh"
}

func runNamespace(cfg profileConfig, generatedAt string) (int, string) {
	if cfg.PostgresMode != config.PostgresExternal && cfg.NATSMode != config.NATSExternal {
		return 0, ""
	}
	runID := strings.TrimSpace(os.Getenv("SPINE_BURST_RUN_ID"))
	if runID == "" {
		runID = generatedAt
	}
	h := fnv.New32a()
	_, _ = io.WriteString(h, cfg.Name)
	_, _ = io.WriteString(h, "|")
	_, _ = io.WriteString(h, runID)
	sum := h.Sum32()
	return 10_000_000 + int(sum%900_000_000), fmt.Sprintf("%s-%08x", cfg.Name, sum)
}

func (s *captureState) uuid(n int) string {
	return uuidFromInt(s.idOffset + n)
}

func (s *captureState) outboxKey(n int) string {
	if s.runKey == "" {
		return fmt.Sprintf("spine-burst-%08d", n)
	}
	return fmt.Sprintf("spine-burst-%s-%08d", s.runKey, n)
}

func (s *captureState) outboxKeyPrefix() string {
	if s.runKey == "" {
		return "spine-burst-"
	}
	return "spine-burst-" + s.runKey + "-"
}

func elapsedMS(start time.Time) float64 {
	return float64(time.Since(start).Nanoseconds()) / 1_000_000
}

func percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sorted := append([]float64(nil), vals...)
	sort.Float64s(sorted)
	idx := int(float64(len(sorted)-1)*p + 0.5)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func uuidFromInt(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", n)
}

func ceilDiv(n, d int) int {
	if n <= 0 {
		return 0
	}
	return (n + d - 1) / d
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func marshal(v any, pretty bool) ([]byte, error) {
	var (
		data []byte
		err  error
	)
	if pretty {
		data, err = json.MarshalIndent(v, "", "  ")
	} else {
		data, err = json.Marshal(v)
	}
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
