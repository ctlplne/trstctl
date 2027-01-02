// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

// SpeedMetric identifies only the latency and throughput measurements whose
// release verdict may be informational. Resource and operation faults have no
// speed classification and therefore cannot enter that exception.
type SpeedMetric string

const (
	SpeedP50        SpeedMetric = "p50_ms"
	SpeedP95        SpeedMetric = "p95_ms"
	SpeedP99        SpeedMetric = "p99_ms"
	SpeedThroughput SpeedMetric = "throughput_per_second"
)

type SpeedFailure struct {
	Metric  SpeedMetric `json:"metric"`
	Message string      `json:"message"`
}

// SpeedReportOnly is an explicit release-policy choice, not a test/error bypass.
// Unknown values retain strict performance gating.
func SpeedReportOnly() bool {
	return os.Getenv("TRSTCTL_PERF_REPORT_ONLY") == "1"
}

func speedFailures(result Result, slo HotPathSLO) []SpeedFailure {
	var failures []SpeedFailure
	add := func(metric SpeedMetric, message string) {
		failures = append(failures, SpeedFailure{Metric: metric, Message: message})
	}
	if result.P50MS > slo.P50MS {
		add(SpeedP50, fmt.Sprintf("p50 %.2fms exceeds %.2fms", result.P50MS, slo.P50MS))
	}
	if result.P95MS > slo.P95MS {
		add(SpeedP95, fmt.Sprintf("p95 %.2fms exceeds %.2fms", result.P95MS, slo.P95MS))
	}
	if result.P99MS > slo.P99MS {
		add(SpeedP99, fmt.Sprintf("p99 %.2fms exceeds %.2fms", result.P99MS, slo.P99MS))
	}
	if slo.MinThroughputPerSecond > 0 && result.ThroughputPerSecond < slo.MinThroughputPerSecond {
		add(SpeedThroughput, fmt.Sprintf("throughput %.2f/s below %.2f/s", result.ThroughputPerSecond, slo.MinThroughputPerSecond))
	}
	return failures
}

func (result *Result) checkSpeed(slo HotPathSLO) {
	for _, failure := range speedFailures(*result, slo) {
		result.Failures = append(result.Failures, failure.Message)
		result.SpeedFailures = append(result.SpeedFailures, failure)
	}
}

func (result Result) contract() (HotPathSLO, bool) {
	for _, slo := range HotPaths() {
		if result.HotPath == slo.HotPath {
			return slo, result.SLOID == slo.ID && result.Benchmark == slo.Benchmark
		}
	}
	return HotPathSLO{}, false
}

func (result Result) hardChecksOK() bool {
	slo, known := result.contract()
	if !known || result.Samples <= 0 || result.Errors < 0 || result.Errors > result.Samples+1 || result.Errors != 0 || result.ProjectionLagEvents < 0 {
		return false
	}
	for _, value := range []float64{result.P50MS, result.P95MS, result.P99MS, result.MaxMS, result.ThroughputPerSecond, result.ErrorBudgetPercent, result.QueueSaturation} {
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return false
		}
	}
	if result.P50MS > result.P95MS || result.P95MS > result.P99MS || result.P99MS > result.MaxMS || result.ErrorBudgetPercent > slo.ErrorBudgetPercent || result.QueueSaturation > slo.MaxQueueSaturation || result.ProjectionLagEvents > slo.MaxProjectionLagEvents {
		return false
	}
	if budget := result.RuntimeBudget; budget != nil {
		if budget.Failed < 0 || budget.Failed > budget.Responses {
			return false
		}
		probe := result
		probe.Failures, probe.SpeedFailures = nil, nil
		budget.apply(&probe, slo, budget.Run)
		if !probe.Met {
			return false
		}
	}
	return true
}

func (result Result) onlySpeedFailures(slo HotPathSLO) bool {
	if !result.hardChecksOK() || result.Met || len(result.Failures) == 0 || len(result.Failures) != len(result.SpeedFailures) {
		return false
	}
	wanted := speedFailures(result, slo)
	if len(wanted) != len(result.SpeedFailures) {
		return false
	}
	for i, failure := range wanted {
		if failure != result.SpeedFailures[i] || failure.Message != result.Failures[i] {
			return false
		}
	}
	return true
}

func (result Result) OnlySpeedFailures() bool {
	slo, known := result.contract()
	return known && result.onlySpeedFailures(slo)
}

// GateOK does not rewrite the strict Met verdict or discard any failure.
func (result Result) GateOK(informationalSpeed bool) bool {
	slo, known := result.contract()
	return known && result.gateOK(slo, informationalSpeed)
}

func (result Result) gateOK(slo HotPathSLO, informationalSpeed bool) bool {
	if !result.hardChecksOK() {
		return false
	}
	if result.Met {
		return len(result.Failures) == 0 && len(result.SpeedFailures) == 0 && len(speedFailures(result, slo)) == 0
	}
	return informationalSpeed && result.onlySpeedFailures(slo)
}

func policySLO(hotPath string) HotPathSLO {
	for _, slo := range HotPaths() {
		if slo.HotPath == hotPath {
			return slo
		}
	}
	return HotPathSLO{}
}

func validPolicyResources(metrics *ResourceMetrics) bool {
	return metrics != nil && metrics.CPUCount > 0 && metrics.OpenFDs >= 0 && metrics.Goroutines >= 0 && metrics.ProjectionLagHint >= 0
}

// GateOK requires the complete measured census even in informational mode.
func (report Report) GateOK(informationalSpeed bool) bool {
	if _, err := time.Parse(time.RFC3339Nano, report.GeneratedAt); err != nil || !validPolicyResources(report.ResourceMetrics) {
		return false
	}
	if report.SchemaVersion != 1 || len(report.Results) == 0 || report.Summary.HotPaths != len(HotPaths()) || report.Summary.Met < 0 || report.Summary.Failed < 0 || report.Summary.Measurements < 0 || report.Summary.Met+report.Summary.Failed != len(report.Results) {
		return false
	}
	live := report.Profile == "live" || report.Profile == "live-beta"
	if !live && report.Profile != "smoke" {
		return false
	}
	phases := map[string]int{"": 0}
	if live {
		if !report.ServedStack || report.StackProfile == "" || report.MeasurementArtifact != LiveMeasurementArtifact || len(report.LoadPhases) != 2 || report.LoadPhases[0].Name != "realistic" || report.LoadPhases[1].Name != "peak" || report.LoadPhases[0].Samples <= 0 || report.LoadPhases[1].Samples != 2*report.LoadPhases[0].Samples {
			return false
		}
		phases = map[string]int{"realistic": report.LoadPhases[0].Samples, "peak": report.LoadPhases[1].Samples}
		components := map[string]bool{"control_plane": false, "signer": false, "postgresql": false, "jetstream": false}
		for _, component := range report.ComponentResources {
			if seen, known := components[component.Component]; known {
				if seen || !validPolicyResources(component.Metrics) {
					return false
				}
				components[component.Component] = true
			}
		}
		for _, present := range components {
			if !present {
				return false
			}
		}
	} else if report.ServedStack || report.MeasurementArtifact != MeasurementArtifact || len(report.LoadPhases) != 0 {
		return false
	}
	if len(report.Results) != len(HotPaths())*len(phases) || (report.Summary.Measurements != 0 && report.Summary.Measurements != len(report.Results)) || (live && report.Summary.Measurements != len(report.Results)) {
		return false
	}
	met, failed := 0, 0
	seen := map[string]bool{}
	for _, result := range report.Results {
		samples, phaseKnown := phases[result.Phase]
		key := result.Phase + "/" + result.HotPath
		if !phaseKnown || seen[key] || (samples != 0 && result.Samples != samples) || !result.gateOK(liveAcceptanceSLO(report.Profile, policySLO(result.HotPath)), informationalSpeed) {
			return false
		}
		seen[key] = true
		if live && (!result.ServedStack || result.StackProfile != report.StackProfile || result.Transport == "" || !validPolicyResources(result.ResourceMetrics) || result.RuntimeBudget == nil || !result.RuntimeBudget.covers(&result, report.GeneratedAt)) {
			return false
		}
		if result.Met {
			met++
		} else {
			failed++
		}
	}
	return met == report.Summary.Met && failed == report.Summary.Failed && report.Summary.OK == (failed == 0)
}

// GateOK validates the complete DefaultSoakThresholds analyzer contract, including
// both families in a paired report. It never relies on the supplied OK flags.
func (report SoakReport) GateOK(informationalSpeed bool) bool {
	if report.SchemaVersion != 1 || report.Profile == "" || report.Samples < 2 || report.DurationSec <= 0 || math.IsNaN(report.DurationSec) || math.IsInf(report.DurationSec, 0) || report.Summary.Metrics != len(report.Trends) || report.Summary.Breached < 0 {
		return false
	}
	if _, err := time.Parse(time.RFC3339Nano, report.GeneratedAt); err != nil {
		return false
	}
	th := DefaultSoakThresholds()
	wanted := map[string]float64{
		"rss_bytes/gauge-ceiling":             th.MaxRSSBytes,
		"heap_bytes/gauge-ceiling":            th.MaxHeapBytes,
		"goroutines/gauge-ceiling":            th.MaxGoroutines,
		"open_fds/gauge-ceiling":              th.MaxOpenFDs,
		"projection_lag_events/gauge-ceiling": th.MaxProjectionLagEvents,
		"outbox_lag_items/gauge-ceiling":      th.MaxOutboxLagItems,
		"p95_ms/gauge-ceiling":                th.MaxP95MS,
		"p99_ms/gauge-ceiling":                th.MaxP99MS,
		"db_pool_utilization/gauge-ceiling":   th.MaxDBPoolUtilization,
		"rss_bytes_growth/leak-slope":         th.MaxRSSGrowthPerMin,
		"heap_bytes_growth/leak-slope":        th.MaxHeapGrowthPerMin,
		"goroutine_growth/leak-slope":         th.MaxGoroutineSlope,
		"fd_growth/leak-slope":                th.MaxFDSlope,
		"projection_lag_growth/leak-slope":    th.MaxProjLagSlope,
		"outbox_lag_growth/leak-slope":        th.MaxOutboxLagSlope,
		"storage_growth/leak-slope":           th.MaxStorageGrowthRate,
		"queue_rejects_rate/counter-rate":     th.MaxQueueRejectsPerMin,
		"signer_restarts_rate/counter-rate":   th.MaxSignerRestartsPerMin,
	}
	paired := len(report.Trends) == 2*len(wanted)
	if paired {
		base := make(map[string]float64, len(wanted))
		for key, limit := range wanted {
			base[key] = limit
		}
		for key, limit := range base {
			wanted["controlled_backlog."+key] = limit
		}
	}
	if len(report.Trends) != len(wanted) {
		return false
	}
	seen := map[string]bool{}
	breached, baseBreached := 0, 0
	for _, trend := range report.Trends {
		key := trend.Metric + "/" + trend.Kind
		limit, known := wanted[key]
		if !known || seen[key] || trend.Limit != limit || trend.Peak < 0 {
			return false
		}
		seen[key] = true
		for _, value := range []float64{trend.Observed, trend.Peak, trend.Limit, trend.SlopePerMin} {
			if math.IsNaN(value) || math.IsInf(value, 0) {
				return false
			}
		}
		consistent := false
		switch trend.Kind {
		case "gauge-ceiling":
			consistent = trend.Observed == trend.Peak && trend.Observed >= 0 && trend.OK == (trend.Peak <= limit)
		case "leak-slope":
			consistent = trend.Observed == trend.SlopePerMin && trend.OK == (trend.SlopePerMin <= limit+math.Abs(limit)*relTolerance+relTolerance)
		case "counter-rate":
			consistent = trend.SlopePerMin == 0 && trend.Observed >= 0 && trend.OK == (trend.Observed <= limit+math.Abs(limit)*relTolerance+relTolerance)
		}
		if !consistent {
			return false
		}
		if !trend.OK {
			breached++
			if !strings.HasPrefix(trend.Metric, "controlled_backlog.") {
				baseBreached++
			}
			speed := trend.Metric == "p95_ms" || trend.Metric == "p99_ms" || trend.Metric == "controlled_backlog.p95_ms" || trend.Metric == "controlled_backlog.p99_ms"
			if !informationalSpeed || trend.Kind != "gauge-ceiling" || !speed {
				return false
			}
		}
	}
	if evidence := report.InputEvidence; evidence != nil {
		summary := evidence.Summary
		baseSummary := SoakSummary{Metrics: 18, Breached: baseBreached, OK: baseBreached == 0}
		identified := (evidence.Source == "embedded-postgres+embedded-jetstream+loopback-served-hot-paths" && evidence.MeasurementArtifact == SpineBurstArtifact && evidence.CapacityTier == "CAP-SMALL") ||
			(evidence.Source == "external-postgresql+external-jetstream+loopback-served-hot-paths" && ((evidence.MeasurementArtifact == "scripts/perf/artifacts/spine-burst-cap-medium.json" && evidence.CapacityTier == "CAP-MEDIUM") || (evidence.MeasurementArtifact == "scripts/perf/artifacts/spine-burst-cap-large.json" && evidence.CapacityTier == "CAP-LARGE")))
		if identified {
			if summary == nil || summary.SoakSummary == nil || *summary.SoakSummary != baseSummary || summary.OK != baseSummary.OK || summary.Samples != report.Samples {
				return false
			}
		} else if summary != nil && !summary.OK {
			return false
		}
	}
	return len(seen) == len(wanted) && breached == report.Summary.Breached && report.Summary.OK == (breached == 0)
}
