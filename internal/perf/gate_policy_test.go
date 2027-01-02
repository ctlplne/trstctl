// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func policyResult(slo HotPathSLO) Result {
	return Result{HotPath: slo.HotPath, SLOID: slo.ID, Benchmark: slo.Benchmark,
		Samples: 4, ThroughputPerSecond: slo.MinThroughputPerSecond + 1, Met: true}
}

func policySpeedResult() Result {
	slo := HotPaths()[0]
	result := policyResult(slo)
	result.P50MS = slo.P50MS + 1
	result.P95MS, result.P99MS, result.MaxMS = result.P50MS, result.P50MS, result.P50MS
	result.checkSpeed(slo)
	result.checkBudgets(slo)
	return result
}

func policyReport() Report {
	report := Report{SchemaVersion: 1, Profile: "smoke", MeasurementArtifact: MeasurementArtifact, GeneratedAt: "2027-01-01T00:00:00Z", ResourceMetrics: &ResourceMetrics{CPUCount: 1, OpenFDs: 1}}
	for _, slo := range HotPaths() {
		report.Results = append(report.Results, policyResult(slo))
	}
	report.Results[0] = policySpeedResult()
	report.Summary = Summary{HotPaths: len(HotPaths()), Measurements: len(report.Results), Met: len(report.Results) - 1, Failed: 1}
	return report
}

func copyPolicyReport(t *testing.T, report Report) Report {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var copied Report
	if err := json.Unmarshal(data, &copied); err != nil {
		t.Fatal(err)
	}
	return copied
}

func TestSpeedPolicyClassifiesExactlyFourCodeOwnedChecks(t *testing.T) {
	slo := HotPaths()[0]
	for _, metric := range []SpeedMetric{SpeedP50, SpeedP95, SpeedP99, SpeedThroughput} {
		t.Run(string(metric), func(t *testing.T) {
			result := policyResult(slo)
			switch metric {
			case SpeedP50:
				result.P50MS = slo.P50MS + 1
				result.P95MS, result.P99MS, result.MaxMS = result.P50MS, result.P50MS, result.P50MS
			case SpeedP95:
				result.P95MS = slo.P95MS + 1
				result.P99MS, result.MaxMS = result.P95MS, result.P95MS
			case SpeedP99:
				result.P99MS, result.MaxMS = slo.P99MS+1, slo.P99MS+1
			case SpeedThroughput:
				result.ThroughputPerSecond = slo.MinThroughputPerSecond - 1
			}
			result.checkSpeed(slo)
			result.checkBudgets(slo)
			if len(result.SpeedFailures) != 1 || result.SpeedFailures[0].Metric != metric || result.Met || result.GateOK(false) || !result.GateOK(true) {
				t.Fatalf("wrong strict/informational classification: %+v", result)
			}
		})
	}
}

func TestSpeedPolicyNeverWaivesMixedUnknownOrResourceFailures(t *testing.T) {
	slo := HotPaths()[0]
	cases := map[string]func(*Result){
		"warm-up error":           func(r *Result) { r.Errors = 1; r.Failures = append(r.Failures, "warm-up: failed") },
		"queue":                   func(r *Result) { r.QueueSaturation = slo.MaxQueueSaturation + .01; r.checkBudgets(slo) },
		"error budget":            func(r *Result) { r.ErrorBudgetPercent = slo.ErrorBudgetPercent + .01; r.checkBudgets(slo) },
		"lag":                     func(r *Result) { r.ProjectionLagEvents = slo.MaxProjectionLagEvents + 1; r.checkBudgets(slo) },
		"missing budget":          func(r *Result) { (&RuntimeBudget{}).apply(r, slo, "invalid-run") },
		"recovered panic":         func(r *Result) { r.Failures = append(r.Failures, "serving pool rejected work or recovered a panic") },
		"unscoped injection":      func(r *Result) { r.Failures = append(r.Failures, "unscoped observations are fault injections only") },
		"unknown":                 func(r *Result) { r.Failures = append(r.Failures, "unknown correctness fault") },
		"old unclassified JSON":   func(r *Result) { r.SpeedFailures = nil },
		"fake resource kind":      func(r *Result) { r.SpeedFailures[0].Metric = SpeedMetric("rss_bytes") },
		"fake message":            func(r *Result) { r.SpeedFailures[0].Message = "arbitrary"; r.Failures[0] = "arbitrary" },
		"fake numeric provenance": func(r *Result) { r.P50MS = 0 },
		"zero samples":            func(r *Result) { r.Samples = 0 },
		"negative samples":        func(r *Result) { r.Samples = -1 },
		"negative errors":         func(r *Result) { r.Errors = -1 },
		"impossible errors":       func(r *Result) { r.Errors = r.Samples + 2 },
		"negative lag":            func(r *Result) { r.ProjectionLagEvents = -1 },
		"nonfinite measurement":   func(r *Result) { r.P99MS = math.Inf(1) },
		"impossible percentiles":  func(r *Result) { r.MaxMS = 0 },
		"wrong identity":          func(r *Result) { r.SLOID = "unknown" },
		"forged green result":     func(r *Result) { r.Met = true; r.Failures = nil; r.SpeedFailures = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			result := policySpeedResult()
			mutate(&result)
			if result.GateOK(false) || result.GateOK(true) {
				t.Fatalf("mandatory failure accepted: %+v", result)
			}
		})
	}
}

func TestSpeedPolicyPreservesRawReportAndRequiresExactCensus(t *testing.T) {
	report := policyReport()
	before, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if report.GateOK(false) || !report.GateOK(true) || report.Summary.OK || report.Results[0].Met {
		t.Fatalf("wrong policy verdict: %+v", report.Summary)
	}
	after, err := json.Marshal(report)
	if err != nil || string(before) != string(after) {
		t.Fatal("policy rewrote the raw measurement or strict verdict")
	}
	for name, mutate := range map[string]func(*Report){
		"missing result":        func(r *Report) { r.Results = r.Results[1:] },
		"duplicate result":      func(r *Report) { r.Results[1] = r.Results[0] },
		"zero hot paths":        func(r *Report) { r.Summary.HotPaths = 0 },
		"negative met":          func(r *Report) { r.Summary.Met = -1 },
		"negative failures":     func(r *Report) { r.Summary.Failed = -1 },
		"negative measurements": func(r *Report) { r.Summary.Measurements = -1 },
		"wrong measurements":    func(r *Report) { r.Summary.Measurements++ },
		"impossible rollup":     func(r *Report) { r.Summary.Met++; r.Summary.Failed-- },
		"false green":           func(r *Report) { r.Summary.OK = true },
		"unknown profile":       func(r *Report) { r.Profile = "unknown" },
		"missing timestamp":     func(r *Report) { r.GeneratedAt = "" },
		"missing resources":     func(r *Report) { r.ResourceMetrics = nil },
		"negative FDs":          func(r *Report) { r.ResourceMetrics.OpenFDs = -1 },
		"negative goroutines":   func(r *Report) { r.ResourceMetrics.Goroutines = -1 },
		"mixed fault":           func(r *Report) { r.Results[0].Failures = append(r.Results[0].Failures, "resource exhaustion") },
	} {
		t.Run(name, func(t *testing.T) {
			copy := copyPolicyReport(t, report)
			mutate(&copy)
			if copy.GateOK(false) || copy.GateOK(true) {
				t.Fatalf("bad report accepted: %+v", copy.Summary)
			}
		})
	}
}

func policySoakReport(t *testing.T, latencyMiss bool) SoakReport {
	t.Helper()
	series := SyntheticHealthySeries(4, time.Minute)
	if latencyMiss {
		for i := range series {
			series[i].P99MS = DefaultSoakThresholds().MaxP99MS + 1
		}
	}
	report, err := AnalyzeSoak("policy", series, DefaultSoakThresholds())
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func copyPolicySoak(report SoakReport) SoakReport {
	report.Trends = append([]MetricTrend(nil), report.Trends...)
	return report
}

func TestEnduranceSpeedPolicyKeepsEveryResourceTrendMandatory(t *testing.T) {
	healthy := policySoakReport(t, false)
	if !healthy.GateOK(false) || !healthy.GateOK(true) {
		t.Fatal("complete healthy analyzer output was rejected")
	}
	report := policySoakReport(t, true)
	if report.GateOK(false) || !report.GateOK(true) || report.Summary.OK {
		t.Fatal("latency policy changed the strict endurance verdict")
	}
	for i, trend := range report.Trends {
		if trend.Metric == "p95_ms" || trend.Metric == "p99_ms" {
			continue
		}
		t.Run(trend.Metric, func(t *testing.T) {
			mixed := copyPolicySoak(report)
			row := &mixed.Trends[i]
			row.Observed, row.OK = row.Limit+1, false
			switch row.Kind {
			case "gauge-ceiling":
				row.Peak = row.Observed
			case "leak-slope":
				row.SlopePerMin = row.Observed
			}
			mixed.Summary.Breached++
			if mixed.GateOK(false) || mixed.GateOK(true) {
				t.Fatalf("mandatory resource/counter trend accepted: %s", trend.Metric)
			}
		})
	}
	paired := copyPolicySoak(report)
	for _, trend := range report.Trends {
		trend.Metric = "controlled_backlog." + trend.Metric
		paired.Trends = append(paired.Trends, trend)
	}
	paired.Summary.Metrics *= 2
	paired.Summary.Breached *= 2
	if paired.GateOK(false) || !paired.GateOK(true) {
		t.Fatal("complete paired latency-only analyzer output got wrong policy")
	}
}

func TestEnduranceSpeedPolicyRejectsIncompleteAndFalseGreenEvidence(t *testing.T) {
	report := policySoakReport(t, true)
	for name, mutate := range map[string]func(*SoakReport){
		"schema":               func(r *SoakReport) { r.SchemaVersion = 0 },
		"profile":              func(r *SoakReport) { r.Profile = "" },
		"timestamp":            func(r *SoakReport) { r.GeneratedAt = "" },
		"zero samples":         func(r *SoakReport) { r.Samples = 0 },
		"negative duration":    func(r *SoakReport) { r.DurationSec = -1 },
		"missing resource row": func(r *SoakReport) { r.Trends = r.Trends[1:]; r.Summary.Metrics-- },
		"missing all but latency": func(r *SoakReport) {
			for _, trend := range r.Trends {
				if trend.Metric == "p99_ms" {
					r.Trends = []MetricTrend{trend}
					break
				}
			}
			r.Summary.Metrics = 1
		},
		"duplicate row":                 func(r *SoakReport) { r.Trends[0] = r.Trends[1] },
		"unknown healthy metric":        func(r *SoakReport) { r.Trends[0].Metric = "unknown" },
		"unknown healthy kind":          func(r *SoakReport) { r.Trends[0].Kind = "unknown" },
		"forged limit":                  func(r *SoakReport) { r.Trends[0].Limit *= 2 },
		"nonfinite healthy observation": func(r *SoakReport) { r.Trends[0].Observed = math.NaN() },
		"nonfinite healthy slope":       func(r *SoakReport) { r.Trends[0].SlopePerMin = math.Inf(1) },
		"false green resource": func(r *SoakReport) {
			r.Trends[0].Observed = r.Trends[0].Limit + 1
			r.Trends[0].Peak = r.Trends[0].Observed
		},
		"negative peak":       func(r *SoakReport) { r.Trends[0].Peak = -1 },
		"wrong observed peak": func(r *SoakReport) { r.Trends[0].Observed++ },
		"negative metrics":    func(r *SoakReport) { r.Summary.Metrics = -1 },
		"negative breached":   func(r *SoakReport) { r.Summary.Breached = -1 },
		"wrong rollup":        func(r *SoakReport) { r.Summary.Breached++ },
		"false green summary": func(r *SoakReport) { r.Summary.OK = true },
	} {
		t.Run(name, func(t *testing.T) {
			changed := copyPolicySoak(report)
			mutate(&changed)
			if changed.GateOK(false) || changed.GateOK(true) {
				t.Fatal("incomplete, nonfinite or inconsistent analyzer evidence accepted")
			}
		})
	}
}

func TestSpeedPolicyRequiresExplicitOptIn(t *testing.T) {
	for _, value := range []string{"", "0", "true", "unknown", "1"} {
		t.Setenv("TRSTCTL_PERF_REPORT_ONLY", value)
		if SpeedReportOnly() != (value == "1") {
			t.Fatalf("unexpected policy for %q", value)
		}
	}
}

// Missing FD observations remain explicit zeroes in informational smoke reports.
// The existing required-serving-capture FD checks remain independently mandatory.
func TestSpeedPolicyDoesNotInventFDObservations(t *testing.T) {
	report := policyReport()
	report.ResourceMetrics.OpenFDs = 0
	if !report.GateOK(true) || report.ResourceMetrics.OpenFDs != 0 {
		t.Fatal("speed policy must neither invent descriptors nor turn an optional missing smoke observation into a product failure")
	}
}

func TestEndurancePolicyDoesNotWaiveUnknownUpstreamFailure(t *testing.T) {
	report := policySoakReport(t, true)
	base := report.Summary
	report.InputEvidence = &SoakInputEvidence{Source: "unknown", Summary: &SoakInputSummary{OK: false, Samples: report.Samples, SoakSummary: &base}}
	if report.GateOK(true) {
		t.Fatal("unknown upstream failure accepted because its rollup happened to match")
	}
	report.InputEvidence.Source = "embedded-postgres+embedded-jetstream+loopback-served-hot-paths"
	report.InputEvidence.MeasurementArtifact = SpineBurstArtifact
	report.InputEvidence.CapacityTier = "CAP-SMALL"
	if !report.GateOK(true) {
		t.Fatal("identified spine producer's exact latency-only base summary was rejected")
	}
	saved := report.InputEvidence.Summary
	report.InputEvidence.Summary = nil
	if report.GateOK(true) {
		t.Fatal("identified spine producer without its mandatory summary was accepted")
	}
	report.InputEvidence.Summary = saved
	report.InputEvidence.Summary.Samples++
	if report.GateOK(true) {
		t.Fatal("inconsistent upstream count accepted")
	}
	report.InputEvidence = &SoakInputEvidence{Source: ServingSoakSource}
	if !report.GateOK(true) {
		t.Fatal("a serving producer without a summary field was treated as a failure")
	}
}

func TestEndurancePolicyAcceptsDecreasingResourceSlopes(t *testing.T) {
	series := SyntheticHealthySeries(4, time.Minute)
	for i := range series {
		series[i].RSSBytes = float64(512-i) * 1024 * 1024
		series[i].HeapBytes = float64(256-i) * 1024 * 1024
		series[i].Goroutines = float64(100 - i)
		series[i].OpenFDs = float64(256 - i)
		series[i].ProjectionLagEvents = float64(10 - i)
		series[i].OutboxLagItems = float64(10 - i)
		series[i].StorageBytes = float64(512-i) * 1024 * 1024
	}
	report, err := AnalyzeSoak("decreasing", series, DefaultSoakThresholds())
	if err != nil {
		t.Fatal(err)
	}
	if !report.GateOK(false) || !report.GateOK(true) {
		t.Fatal("legitimate decreasing resource slopes were treated as negative counts")
	}
}

func TestSpeedPolicyKeepsCodeOwnedBetaContext(t *testing.T) {
	slo := HotPaths()[0]
	result := policyResult(slo)
	result.ThroughputPerSecond = slo.MinThroughputPerSecond / 2
	result.MinThroughputPerSecond = 0
	if result.GateOK(false) || result.GateOK(true) {
		t.Fatal("a result field or false Met waived the code-owned throughput contract")
	}
	if !result.gateOK(liveAcceptanceSLO("live-beta", slo), false) {
		t.Fatal("existing explicit code-owned beta acceptance was changed")
	}
}
