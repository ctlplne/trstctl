// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func BenchmarkIssuance(b *testing.B) {
	benchmarkOperation(b, "api.issuance")
}

func BenchmarkInventory(b *testing.B) {
	benchmarkOperation(b, "api.inventory")
}

func BenchmarkGraphRiskQuery(b *testing.B) {
	benchmarkOperation(b, "api.graph_risk")
}

func BenchmarkSecrets(b *testing.B) {
	benchmarkOperation(b, "api.secrets")
}

func BenchmarkProtocolEnrollment(b *testing.B) {
	benchmarkOperation(b, "protocol.enrollment")
}

func BenchmarkOCSPCRL(b *testing.B) {
	benchmarkOperation(b, "revocation.ocsp_crl")
}

func BenchmarkSignerRPC(b *testing.B) {
	benchmarkOperation(b, "signer.rpc")
}

func BenchmarkProjectionReplay(b *testing.B) {
	benchmarkOperation(b, "spine.projection_replay")
}

func TestPerfSmokeGateCoversEveryHotPath(t *testing.T) {
	report, err := RunSmoke("smoke", 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != len(HotPaths()) {
		t.Fatalf("smoke results = %d, want %d", len(report.Results), len(HotPaths()))
	}
	if report.ResourceMetrics == nil || report.ResourceMetrics.CPUCount <= 0 || report.ResourceMetrics.Goroutines <= 0 {
		t.Fatalf("smoke report missing captured process resource metrics: %+v", report.ResourceMetrics)
	}
	if !report.GateOK(SpeedReportOnly()) {
		t.Fatalf("smoke report failed whole-report gate: %+v", report)
	}
	for _, result := range report.Results {
		if !result.GateOK(SpeedReportOnly()) {
			t.Fatalf("%s failed smoke SLO: %+v", result.HotPath, result)
		}
		if !result.Met {
			t.Logf("INFORMATIONAL speed SLO miss: %+v", result)
		}
	}
}

func TestMeasureReportsFailureBeforeTimedSamples(t *testing.T) {
	const samples = 3
	calls := 0
	result := measure(HotPaths()[0], func() error {
		calls++
		if calls == 1 {
			return errors.New("first request failed")
		}
		return nil
	}, samples, Observation{})
	if calls != samples+1 || result.Samples != samples {
		t.Fatalf("made %d calls and measured %d samples", calls, result.Samples)
	}
	if result.Met || result.Errors != 1 || !containsFailure(result.Failures, "warm-up: first request failed") {
		t.Fatalf("lost the warm-up failure: errors=%d met=%t failures=%v", result.Errors, result.Met, result.Failures)
	}
}

func TestPerfSmokeGateFailsInjectedRuntimeBreaches(t *testing.T) {
	report, err := RunSmokeWithObservations("smoke", 8, map[string]Observation{
		"api.issuance":            {QueueSaturation: 0.81},
		"api.inventory":           {ErrorBudgetPercent: 0.11},
		"spine.projection_replay": {ProjectionLagEvents: 51},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.OK {
		t.Fatalf("smoke report unexpectedly passed with injected queue/error/lag breaches: %+v", report.Summary)
	}
	want := map[string]string{
		"api.issuance":            "queue saturation",
		"api.inventory":           "error budget",
		"spine.projection_replay": "projection lag",
	}
	for _, result := range report.Results {
		substr, ok := want[result.HotPath]
		if !ok {
			continue
		}
		if result.Met {
			t.Fatalf("%s met SLO despite injected %q breach: %+v", result.HotPath, substr, result)
		}
		if !containsFailure(result.Failures, substr) {
			t.Fatalf("%s failures = %v, want %q", result.HotPath, result.Failures, substr)
		}
		delete(want, result.HotPath)
	}
	if len(want) != 0 {
		t.Fatalf("missing injected breach results for %v", want)
	}
}

func TestPerfSmokeGateRejectsUnknownObservationHotPath(t *testing.T) {
	_, err := RunSmokeWithObservations("smoke", 1, map[string]Observation{
		"not.a.hot.path": {QueueSaturation: 1},
	})
	if err == nil || !strings.Contains(err.Error(), "unknown hot path") {
		t.Fatalf("RunSmokeWithObservations error = %v, want unknown hot path", err)
	}
}

func TestPerfLiveLoadHarnessCoversEveryHotPathAndPhase(t *testing.T) {
	report, err := RunLiveLoad("live", 16)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(report.HotPathSLOs, HotPaths()) {
		t.Fatalf("live receipt dropped the code-owned thresholds: %+v", report.HotPathSLOs)
	}
	if report.Profile != "live" {
		t.Fatalf("profile = %q, want live", report.Profile)
	}
	if report.MeasurementArtifact != LiveMeasurementArtifact {
		t.Fatalf("measurement artifact = %q, want %q", report.MeasurementArtifact, LiveMeasurementArtifact)
	}
	if !report.ServedStack {
		t.Fatal("live report did not mark the served stack as booted")
	}
	if report.StackProfile == "" {
		t.Fatal("live report has no stack profile")
	}
	if report.EventSpineBurst == nil || report.EventSpineBurst.Artifact != SpineBurstArtifact || !strings.Contains(report.EventSpineBurst.Command, "scripts/perf/soak.sh --in") {
		t.Fatalf("live report missing spine-burst evidence: %+v", report.EventSpineBurst)
	}
	requireFullProductComponentResources(t, report.ComponentResources)
	if len(report.LoadPhases) != 2 {
		t.Fatalf("live phases = %d, want realistic and peak", len(report.LoadPhases))
	}
	if got, want := len(report.Results), len(HotPaths())*len(report.LoadPhases); got != want {
		t.Fatalf("live results = %d, want %d", got, want)
	}

	seen := map[string]bool{}
	for _, result := range report.Results {
		if !result.ServedStack {
			t.Fatalf("%s/%s did not mark served_stack", result.HotPath, result.Phase)
		}
		if result.StackProfile != report.StackProfile {
			t.Fatalf("%s/%s stack profile = %q, want %q", result.HotPath, result.Phase, result.StackProfile, report.StackProfile)
		}
		if result.Phase != "realistic" && result.Phase != "peak" {
			t.Fatalf("%s phase = %q, want realistic or peak", result.HotPath, result.Phase)
		}
		if result.P50MS <= 0 || result.P95MS <= 0 || result.P99MS <= 0 || result.MaxMS <= 0 {
			t.Fatalf("%s/%s missing latency percentiles/max: %+v", result.HotPath, result.Phase, result)
		}
		if result.MaxMS < result.P99MS {
			t.Fatalf("%s/%s max %.4fms < p99 %.4fms", result.HotPath, result.Phase, result.MaxMS, result.P99MS)
		}
		if result.ThroughputPerSecond <= 0 || result.TargetRatePerSecond <= 0 {
			t.Fatalf("%s/%s missing throughput/target rate: %+v", result.HotPath, result.Phase, result)
		}
		if result.Errors != 0 {
			t.Fatalf("%s/%s recorded %d errors: %+v", result.HotPath, result.Phase, result.Errors, result.Failures)
		}
		if result.ResourceMetrics == nil || result.ResourceMetrics.Goroutines <= 0 || result.ResourceMetrics.CPUCount <= 0 {
			t.Fatalf("%s/%s missing resource metrics: %+v", result.HotPath, result.Phase, result.ResourceMetrics)
		}
		observedLag := result.ProjectionLagEvents
		if observedLag < 0 {
			t.Fatalf("%s/%s reported a negative projection lag: %d", result.HotPath, result.Phase, observedLag)
			return
		}
		budget := result.RuntimeBudget
		calls := result.Samples + 1
		if result.HotPath == "api.issuance" {
			calls *= 2
		}
		if budget == nil || budget.TenantID != liveTenantID || budget.Run != report.GeneratedAt ||
			budget.HotPath != result.HotPath || budget.Phase != result.Phase ||
			!budget.End.After(budget.Start) || budget.Readings < 2 ||
			budget.QueueCapacity <= 0 || budget.Submitted < int64(calls) ||
			budget.Responses != calls || budget.Failed != 0 ||
			result.QueueSaturation != float64(budget.MaxQueued)/float64(budget.QueueCapacity) ||
			budget.Head < budget.Applied || uint64(observedLag) != budget.Head-budget.Applied {
			t.Fatalf("%s/%s lacks a matching served runtime budget: %+v", result.HotPath, result.Phase, budget)
		}
		seen[result.HotPath+"/"+result.Phase] = true
	}
	for _, slo := range HotPaths() {
		for _, phase := range []string{"realistic", "peak"} {
			key := slo.HotPath + "/" + phase
			if !seen[key] {
				t.Fatalf("missing live result for %s", key)
			}
		}
	}
	if report.Summary.Measurements != len(report.Results) || report.Summary.HotPaths != len(HotPaths()) {
		t.Fatalf("bad live summary: %+v", report.Summary)
	}
	requireIssuanceRoundTripBudget(t, report.IssuanceBreakdown)
}

// issuanceRoundTripBudget is how often one issuance, from the request that creates the
// identity to the recorded certificate, may wait for an answer from PostgreSQL. The
// load gate measures time, which depends on the machine; this does not, so it names the
// change that added a statement, a transaction or an admission to the path.
const issuanceRoundTripBudget = 160

func requireIssuanceRoundTripBudget(t *testing.T, breakdown *IssuanceBreakdown) {
	t.Helper()
	if breakdown == nil || len(breakdown.Phases) == 0 {
		t.Fatal("the live report does not say where the time of an issuance went")
	}
	for _, phase := range breakdown.Phases {
		m := phase.Median
		trips := m.PGRoundTrips + m.PGCommits + m.IdempotencyStatements
		t.Logf("%s: PG trips include untagged median %d and tail median %d, separate observation median %d", phase.Phase, m.UntaggedPGTrips, m.TailPGTrips, m.ObserverPGTrips)
		t.Logf("%s: an issuance waited for PostgreSQL %d times (%d of them to commit alone), appended %d events and signed %d times",
			phase.Phase, trips, m.PGCommits, m.JetStreamAppends, m.SignerRPCs)
		if phase.Requests == 0 || trips == 0 || trips > issuanceRoundTripBudget {
			t.Errorf("%s: %d round trips to PostgreSQL per issuance over %d requests, want 1 to %d",
				phase.Phase, trips, phase.Requests, issuanceRoundTripBudget)
		}
	}
}

func TestPerfLiveMutationHotPathsMeetSLOFromFreshStack(t *testing.T) {
	for _, hotPath := range []string{"api.issuance", "api.secrets", "revocation.ocsp_crl"} {
		hotPath := hotPath
		t.Run(hotPath, func(t *testing.T) {
			timeout, err := LiveHarnessTimeout()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			stack, pools, closeStack, err := startMeasuredStack(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer closeStack()
			ops, _, err := stack.servedHotPaths()
			if err != nil {
				t.Fatal(err)
			}
			var slo HotPathSLO
			for _, candidate := range HotPaths() {
				if candidate.HotPath == hotPath {
					slo = candidate
					break
				}
			}
			phase := LoadPhase{Name: "fresh", Samples: 128}
			result, err := stack.measureLive(ctx, pools, time.Now().UTC().Format(time.RFC3339Nano), phase, slo, ops[hotPath], nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("fresh served %s: p50=%.2fms p95=%.2fms p99=%.2fms throughput=%.2f/s errors=%d",
				hotPath, result.P50MS, result.P95MS, result.P99MS, result.ThroughputPerSecond, result.Errors)
			if result.Errors != 0 {
				t.Fatalf("fresh served %s had %d operation errors: %v", hotPath, result.Errors, result.Failures)
			}
			if !result.Met {
				if SpeedReportOnly() && result.OnlySpeedFailures() {
					t.Logf("REPORT ONLY: fresh served %s missed its SLO: p50=%.2fms p95=%.2fms p99=%.2fms throughput=%.2f/s failures=%v",
						hotPath, result.P50MS, result.P95MS, result.P99MS, result.ThroughputPerSecond, result.Failures)
					return
				}
				t.Fatalf("fresh served %s missed its SLO: p50=%.2fms p95=%.2fms p99=%.2fms throughput=%.2f/s failures=%v",
					hotPath, result.P50MS, result.P95MS, result.P99MS, result.ThroughputPerSecond, result.Failures)
			}
		})
	}
}

func TestLiveHarnessTimeoutRequiresExplicitInstrumentedSetting(t *testing.T) {
	t.Setenv("TRSTCTL_PERF_INSTRUMENTED_TIMEOUT", "")
	got, err := LiveHarnessTimeout()
	if err != nil || got != 90*time.Second {
		t.Fatalf("default harness timeout = %s, %v; want 90s", got, err)
	}
	t.Setenv("TRSTCTL_PERF_INSTRUMENTED_TIMEOUT", "4m")
	got, err = LiveHarnessTimeout()
	if err != nil || got != 4*time.Minute {
		t.Fatalf("instrumented harness timeout = %s, %v; want 4m", got, err)
	}
	t.Setenv("TRSTCTL_PERF_INSTRUMENTED_TIMEOUT", "89s")
	if _, err := LiveHarnessTimeout(); err == nil {
		t.Fatal("shorter harness timeout accepted")
	}
}

func TestPerfLiveLoadNamesProductionServedRoutes(t *testing.T) {
	report, err := RunLiveLoad("live", 4)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		"api.issuance":            "POST /api/v1/identities",
		"api.inventory":           "GET /api/v1/certificates",
		"api.graph_risk":          "GET /api/v1/graph",
		"api.secrets":             "PUT /api/v1/secrets",
		"protocol.enrollment":     "POST /.well-known/acme",
		"revocation.ocsp_crl":     "POST /ocsp/{tenant}",
		"signer.rpc":              "gRPC trstctl.signing.SignerService",
		"spine.projection_replay": "events replay -> projections.Apply",
	}
	for _, result := range report.Results {
		route, ok := want[result.HotPath]
		if !ok {
			t.Fatalf("unexpected live hot path %q", result.HotPath)
		}
		if !strings.Contains(result.Transport, "served-route: "+route) {
			t.Fatalf("%s/%s transport = %q, want production served route %q", result.HotPath, result.Phase, result.Transport, route)
		}
		if strings.Contains(result.Transport, "/perf/live/") || strings.Contains(result.Transport, "library-only") {
			t.Fatalf("%s/%s transport still reports non-production coverage: %q", result.HotPath, result.Phase, result.Transport)
		}
	}
}

func TestPerfLiveLoadUsesActualListenerAndSignerTransport(t *testing.T) {
	report, err := RunLiveLoad("live", 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range report.Results {
		transport := strings.ToLower(result.Transport)
		for _, forbidden := range []string{"httptest", "bufconn", "library-only", "direct operation"} {
			if strings.Contains(transport, forbidden) {
				t.Fatalf("%s/%s transport = %q, contains forbidden live-gate bypass %q", result.HotPath, result.Phase, result.Transport, forbidden)
			}
		}
		switch result.HotPath {
		case "signer.rpc":
			if !strings.Contains(transport, "unix-domain-socket") && !strings.Contains(transport, "uds") && !strings.Contains(transport, "mtls") {
				t.Fatalf("signer transport = %q, want UDS or mTLS signer process transport", result.Transport)
			}
		case "spine.projection_replay":
			if !strings.Contains(transport, "events replay") {
				t.Fatalf("projection replay transport = %q, want event/projection served path evidence", result.Transport)
			}
		default:
			if !strings.Contains(transport, "actual-listener") {
				t.Fatalf("%s/%s transport = %q, want actual product listener evidence", result.HotPath, result.Phase, result.Transport)
			}
		}
	}

	source, err := os.ReadFile("live.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	for _, forbidden := range []string{
		`"net/http/httptest"`,
		`"google.golang.org/grpc/test/bufconn"`,
		"operations()",
	} {
		if strings.Contains(src, forbidden) {
			t.Fatalf("live load driver source still contains forbidden bypass %q", forbidden)
		}
	}
}

func TestPerfLiveSignerBuildCommandIsLiteralArgv(t *testing.T) {
	args := liveSignerBuildArgs("/tmp/trstctl-signer")
	want := []string{"build", "-o", "/tmp/trstctl-signer", "./cmd/trstctl-signer"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("signer build argv = %#v, want %#v", args, want)
	}
	for _, arg := range args {
		if strings.ContainsAny(arg, "|&;<>()$`\\\n\r") {
			t.Fatalf("signer build arg %q contains shell metacharacter", arg)
		}
	}
}

func TestPerfLiveLoadGateFailsInjectedRuntimeBreaches(t *testing.T) {
	report, err := RunLiveLoadWithObservations("live", 16, map[string]Observation{
		"api.issuance":  {QueueSaturation: 0.81},
		"api.inventory": {}, // no time, phase or tenant, even with numeric zeros
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.OK {
		t.Fatalf("live report unexpectedly passed with injected queue breach: %+v", report.Summary)
	}
	found := false
	denied := 0
	for _, result := range report.Results {
		if result.HotPath == "api.inventory" && !result.Met && containsFailure(result.Failures, "unscoped observations") {
			denied++
		}
		if result.HotPath != "api.issuance" {
			continue
		}
		found = true
		if result.Met {
			t.Fatalf("api.issuance/%s met SLO despite injected queue breach: %+v", result.Phase, result)
		}
		if !containsFailure(result.Failures, "queue saturation") {
			t.Fatalf("api.issuance/%s failures = %v, want queue saturation", result.Phase, result.Failures)
		}
	}
	if denied != 2 {
		t.Fatalf("unscoped zero injection must not qualify either phase, denied %d", denied)
	}
	if !found {
		t.Fatal("missing api.issuance live result")
	}
}

func TestScaleOrchestrationPlanCoversHundredKToMillionCredentials(t *testing.T) {
	plan := ScaleOrchestration("2026-06-29T00:00:00Z")
	if plan.Capability != "CAP-SCALE-01" || !plan.Served {
		t.Fatalf("capability/served = %q/%v, want CAP-SCALE-01/true", plan.Capability, plan.Served)
	}
	if plan.SelectedCapacityTier.ID != "CAP-LARGE" || plan.SelectedCapacityTier.ManagedCredentials < 1_000_000 {
		t.Fatalf("selected tier = %+v, want CAP-LARGE for 1M+ credentials", plan.SelectedCapacityTier)
	}
	if len(plan.HotPathSLOs) != len(HotPaths()) {
		t.Fatalf("hot path SLOs = %d, want %d", len(plan.HotPathSLOs), len(HotPaths()))
	}
	for _, want := range []string{"SCALE-100K", "SCALE-1M"} {
		found := false
		for _, band := range plan.TargetCredentialBands {
			found = found || band.ID == want
		}
		if !found {
			t.Fatalf("missing credential band %s in %+v", want, plan.TargetCredentialBands)
		}
	}
	for _, want := range []string{"scale-issue", "scale-signer", "scale-projections"} {
		found := false
		for _, lane := range plan.ExecutionLanes {
			if lane.ID != want {
				continue
			}
			found = true
			if len(lane.BulkheadEnv) == 0 || lane.BackpressureSignal == "" || lane.HotPathSLO == "" {
				t.Fatalf("lane %s missing bulkhead/backpressure/SLO evidence: %+v", want, lane)
			}
		}
		if !found {
			t.Fatalf("missing execution lane %s", want)
		}
	}
	for _, want := range []string{MeasurementArtifact, LiveMeasurementArtifact, CapacityMeasurementArtifact, SpineBurstArtifact} {
		found := false
		for _, artifact := range plan.MeasurementArtifacts {
			found = found || artifact == want
		}
		if !found {
			t.Fatalf("missing measurement artifact %s in %+v", want, plan.MeasurementArtifacts)
		}
	}
}

func TestCapacityMeasurementArtifactDerivesServedCapacityTiers(t *testing.T) {
	data, err := os.ReadFile("../../" + CapacityMeasurementArtifact)
	if err != nil {
		t.Fatalf("read %s: %v", CapacityMeasurementArtifact, err)
	}
	var report CapacityMeasurementReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("parse %s: %v", CapacityMeasurementArtifact, err)
	}
	if report.MeasurementArtifact != CapacityMeasurementArtifact || !report.Summary.OK {
		t.Fatalf("capacity artifact identity/summary = %q/%+v, want %q and ok", report.MeasurementArtifact, report.Summary, CapacityMeasurementArtifact)
	}
	if report.SampleSize < 1000 {
		t.Fatalf("capacity sample size = %d, want at least 1000", report.SampleSize)
	}
	requiredUnits := map[string]bool{
		"postgres_certificate_row": false,
		"postgres_credential_row":  false,
		"jetstream_event":          false,
		"audit_record_json":        false,
	}
	for _, measurement := range report.StorageMeasurements {
		if measurement.BytesPerUnit <= 0 || measurement.Samples <= 0 || measurement.MeasurementSource == "" {
			t.Fatalf("incomplete storage measurement: %+v", measurement)
		}
		if _, ok := requiredUnits[measurement.ID]; ok {
			requiredUnits[measurement.ID] = true
		}
	}
	for id, seen := range requiredUnits {
		if !seen {
			t.Fatalf("capacity artifact missing measured unit %s", id)
		}
	}
	if report.ResourceMeasurement.CPUCount <= 0 ||
		report.ResourceMeasurement.PeakMemorySysBytes == 0 ||
		report.ResourceMeasurement.PostgresCalibrationConnections <= 0 ||
		report.ResourceMeasurement.SignerRPCPeakThroughputPerSecond <= 0 {
		t.Fatalf("capacity artifact missing live resource/signer/connection counters: %+v", report.ResourceMeasurement)
	}
	requireFullProductComponentResources(t, report.ResourceMeasurement.ComponentResources)
	if got := DeriveCapacityTiers(report); !reflect.DeepEqual(got, report.DerivedCapacityTiers) {
		t.Fatalf("artifact tiers no longer derive from measured artifact:\n got=%+v\nwant=%+v", got, report.DerivedCapacityTiers)
	}
	if !reflect.DeepEqual(CapacityTiers(), report.DerivedCapacityTiers) {
		t.Fatalf("served capacity tiers no longer match measured artifact:\n got=%+v\nwant=%+v", CapacityTiers(), report.DerivedCapacityTiers)
	}
}

func requireFullProductComponentResources(t *testing.T, items []ComponentResourceMetrics) {
	t.Helper()
	if len(items) == 0 {
		t.Fatal("missing full-product component resource counters")
	}
	seen := map[string]ComponentResourceMetrics{}
	for _, item := range items {
		if item.Component == "" {
			t.Fatalf("unnamed component resource counters: %+v", item)
		}
		if item.Kind != "process" && item.Kind != "container" {
			t.Fatalf("%s component kind = %q, want process/container", item.Component, item.Kind)
		}
		if item.Kind == "process" && item.PID <= 0 {
			t.Fatalf("%s component missing process pid: %+v", item.Component, item)
		}
		if item.Kind == "container" && item.ContainerID == "" {
			t.Fatalf("%s component missing container id: %+v", item.Component, item)
		}
		if item.Metrics == nil || item.Metrics.CPUCount <= 0 || item.Metrics.OpenFDs <= 0 ||
			(item.Metrics.HeapInuseBytes == 0 && item.Metrics.RSSBytes == 0) ||
			(item.Metrics.MemorySysBytes == 0 && item.Metrics.RSSBytes == 0) {
			t.Fatalf("%s component has incomplete counters: %+v", item.Component, item.Metrics)
		}
		seen[item.Component] = item
	}
	for _, want := range []string{"control_plane", "signer", "postgresql", "jetstream"} {
		if _, ok := seen[want]; !ok {
			t.Fatalf("missing %s component resource counters in %+v", want, seen)
		}
	}
	control := seen["control_plane"]
	for _, component := range []string{"signer", "postgresql"} {
		item := seen[component]
		if control.Kind == "process" && item.Kind == "process" && control.PID > 0 && item.PID == control.PID {
			t.Fatalf("%s component reused control-plane pid %d", component, item.PID)
		}
	}
}

func TestSpineBurstArtifactPassesSoakThresholds(t *testing.T) {
	data, err := os.ReadFile("../../" + SpineBurstArtifact)
	if err != nil {
		t.Fatalf("read %s: %v", SpineBurstArtifact, err)
	}
	var artifact struct {
		Profile             string `json:"profile"`
		Source              string `json:"source"`
		MeasurementArtifact string `json:"measurement_artifact"`
		Workload            struct {
			Tenants              int  `json:"tenants"`
			Agents               int  `json:"agents"`
			EventEquivalent      int  `json:"event_equivalent"`
			OutboxEquivalent     int  `json:"outbox_equivalent"`
			QueueRejectsCaptured bool `json:"queue_rejects_captured"`
			DBPoolCaptured       bool `json:"db_pool_captured"`
		} `json:"workload"`
		SlowUpstream struct {
			Injected bool `json:"injected"`
		} `json:"slow_upstream"`
		Samples []SoakSample `json:"samples"`
		Summary struct {
			OK             bool `json:"ok"`
			AppendedEvents int  `json:"appended_events"`
			OutboxQueued   int  `json:"outbox_queued"`
			QueueRejects   int  `json:"queue_rejects"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(data, &artifact); err != nil {
		t.Fatalf("parse %s: %v", SpineBurstArtifact, err)
	}
	if artifact.MeasurementArtifact != SpineBurstArtifact || !artifact.Summary.OK {
		t.Fatalf("spine burst artifact identity/summary = %q/%+v, want %q and ok", artifact.MeasurementArtifact, artifact.Summary, SpineBurstArtifact)
	}
	if !strings.Contains(artifact.Source, "embedded-postgres") || !strings.Contains(artifact.Source, "embedded-jetstream") {
		t.Fatalf("spine burst source = %q, want embedded datastore evidence", artifact.Source)
	}
	if artifact.Workload.Tenants < 5 || artifact.Workload.Agents < 50 || artifact.Summary.AppendedEvents < 1000 || artifact.Summary.OutboxQueued < 250 {
		t.Fatalf("spine burst workload too small: workload=%+v summary=%+v", artifact.Workload, artifact.Summary)
	}
	if !artifact.Workload.QueueRejectsCaptured || !artifact.Workload.DBPoolCaptured || !artifact.SlowUpstream.Injected {
		t.Fatalf("spine burst artifact missing queue/db/slow-upstream evidence: workload=%+v slow=%+v", artifact.Workload, artifact.SlowUpstream)
	}
	if artifact.Summary.QueueRejects <= 0 {
		t.Fatalf("spine burst artifact missing nonzero bounded queue rejects: summary=%+v", artifact.Summary)
	}
	report, err := AnalyzeSoak(artifact.Profile, artifact.Samples, DefaultSoakThresholds())
	if err != nil {
		t.Fatalf("analyze %s: %v", SpineBurstArtifact, err)
	}
	if !report.Summary.OK {
		t.Fatalf("spine burst artifact no longer passes soak thresholds: %+v", report.Summary)
	}
}

func TestActiveActiveIssuancePlanServesFencedRegionalIssuance(t *testing.T) {
	plan := ActiveActiveIssuance("2026-06-29T00:00:00Z")
	if plan.Capability != "CAP-SCALE-02" || !plan.Served {
		t.Fatalf("capability/served = %q/%v, want CAP-SCALE-02/true", plan.Capability, plan.Served)
	}
	if len(plan.Regions) < 2 {
		t.Fatalf("regions = %d, want at least two active ingress regions", len(plan.Regions))
	}
	if plan.RPOSeconds <= 0 || plan.RTOSeconds <= 0 {
		t.Fatalf("RPO/RTO = %d/%d, want positive targets", plan.RPOSeconds, plan.RTOSeconds)
	}
	for _, want := range []string{"idempotency", "event-log", "outbox", "leader-workers", "signer-boundary"} {
		found := false
		for _, fence := range plan.TenantWriteFences {
			if fence.ID != want {
				continue
			}
			found = true
			if fence.Mechanism == "" || fence.ConflictOutcome == "" || fence.Evidence == "" {
				t.Fatalf("fence %s missing mechanism/outcome/evidence: %+v", want, fence)
			}
		}
		if !found {
			t.Fatalf("missing write fence %s", want)
		}
	}
	for _, lane := range plan.IssuanceLanes {
		if lane.MutationFence == "" || lane.EventAppend == "" || lane.OutboxMode == "" || lane.SignerMode == "" {
			t.Fatalf("lane missing issuance fences: %+v", lane)
		}
	}
	for _, want := range []string{"regional-smoke", "failover-drill", "architecture-lint"} {
		found := false
		for _, gate := range plan.ReleaseGates {
			found = found || gate.ID == want && gate.Required
		}
		if !found {
			t.Fatalf("missing required release gate %s", want)
		}
	}
	for _, want := range []string{"AN-2", "AN-4", "AN-5", "AN-6", "AN-7"} {
		found := false
		for _, invariant := range plan.ArchitectureInvariants {
			found = found || invariant == want
		}
		if !found {
			t.Fatalf("missing invariant %s in %+v", want, plan.ArchitectureInvariants)
		}
	}
}

func containsFailure(failures []string, substr string) bool {
	for _, failure := range failures {
		if strings.Contains(failure, substr) {
			return true
		}
	}
	return false
}

func benchmarkOperation(b *testing.B, hotPath string) {
	ops, cleanup, err := operations()
	if err != nil {
		b.Fatal(err)
	}
	defer cleanup()
	op, ok := ops[hotPath]
	if !ok {
		b.Fatalf("no perf operation for %s", hotPath)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := op(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestBetaIssuanceAcceptancePreservesFullLoadContract(t *testing.T) {
	sawIssuance := false
	for _, full := range HotPaths() {
		want := full
		if full.HotPath == "api.issuance" {
			sawIssuance = true
			if full.MinThroughputPerSecond != 25 {
				t.Fatalf("full issuance floor = %v, want 25", full.MinThroughputPerSecond)
			}
			want.MinThroughputPerSecond = 0
		}
		if got := liveAcceptanceSLO("live-beta", full); !reflect.DeepEqual(got, want) {
			t.Errorf("beta criterion for %s = %+v, want %+v", full.HotPath, got, want)
		}
		if got := liveAcceptanceSLO("live", full); !reflect.DeepEqual(got, full) {
			t.Errorf("full criterion changed for %s", full.HotPath)
		}
	}
	if !sawIssuance {
		t.Fatal("issuance route missing from the hot-path contract")
	}
}
