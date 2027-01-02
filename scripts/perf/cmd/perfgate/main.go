// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"trstctl.com/trstctl/internal/perf"
)

func main() {
	var (
		profile     = flag.String("profile", "smoke", "perf profile name")
		out         = flag.String("out", "", "optional JSON output path; stdout when empty")
		obsPath     = flag.String("observations", "", "optional JSON hot-path runtime observations file")
		samples     = flag.Int("samples", 64, "samples per hot path")
		printPretty = flag.Bool("pretty", true, "pretty-print JSON")
	)
	flag.Parse()

	var observations map[string]perf.Observation
	if *obsPath != "" {
		var err error
		observations, err = perf.LoadSmokeObservations(*obsPath)
		if err != nil {
			fail("load perf observations: %v", err)
		}
	}
	report, err := runProfile(*profile, *samples, observations)
	if err != nil {
		fail("run perf %s: %v", *profile, err)
	}
	var data []byte
	if *printPretty {
		data, err = json.MarshalIndent(report, "", "  ")
	} else {
		data, err = json.Marshal(report)
	}
	if err != nil {
		fail("marshal report: %v", err)
	}
	data = append(data, '\n')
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
	if !report.GateOK(perf.SpeedReportOnly()) {
		fail("%s", failureSummary(report))
	}
	if !report.Summary.OK {
		fmt.Fprintf(os.Stderr, "INFORMATIONAL speed SLO miss; strict receipt retained: %s\n", failureSummary(report))
	}
}

func failureSummary(report perf.Report) string {
	var msg strings.Builder
	measured := report.Summary.Measurements
	if measured == 0 {
		measured = len(report.Results)
	} // A smoke run measures each route once.
	fmt.Fprintf(&msg, "perf gate failed: %d of %d measurements missed SLO across %d hot paths", report.Summary.Failed, measured, report.Summary.HotPaths)
	for _, result := range report.Results {
		if result.Met {
			continue
		}
		fmt.Fprintf(&msg, "\n  %s: %s", strings.TrimSpace(result.Phase+" "+result.HotPath), strings.Join(result.Failures, ", "))
	}
	return msg.String()
}

func runProfile(profile string, samples int, observations map[string]perf.Observation) (perf.Report, error) {
	switch profile {
	case "", "smoke":
		return perf.RunSmokeWithObservations(profile, samples, observations)
	case "live-load":
		return perf.RunLiveLoadWithObservations("live", samples, observations)
	case "live", "live-beta":
		return perf.RunLiveLoadWithObservations(profile, samples, observations)
	default:
		return perf.Report{}, fmt.Errorf("unknown perf profile %q", profile)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
