// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"math"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/perf"
)

func TestRequiredServingCaptureRejectsMissingFDObservations(t *testing.T) {
	for _, request := range []struct{ windows, load int }{{0, 0}, {3, 8}} {
		for _, source := range []string{"serving", "controlled"} {
			for _, count := range []float64{0, -1, math.NaN(), math.Inf(1), 1.5} {
				serving := perf.SyntheticHealthySeries(3, time.Minute)
				for i := range serving {
					serving[i].IssuanceRequests = 8
				}
				sf := seriesFile{Source: perf.ServingSoakSource, Samples: serving, ControlledBacklog: append([]perf.SoakSample(nil), serving...)}
				if err := sf.checkServingCapture(request.windows, request.load); err != nil {
					t.Fatalf("known-good series: %v", err)
				}
				samples := sf.Samples
				if source == "controlled" {
					samples = sf.ControlledBacklog
				}
				samples[1].OpenFDs = count
				err := sf.checkServingCapture(request.windows, request.load)
				if err == nil || !strings.Contains(err.Error(), source) || !strings.Contains(err.Error(), "window 2") || !strings.Contains(err.Error(), "file descriptor") {
					t.Fatalf("%s count=%g windows=%d load=%d: %v", source, count, request.windows, request.load, err)
				}
			}
		}
	}
}
