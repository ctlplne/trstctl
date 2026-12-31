// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/signing"
)

func TestSignerProcessFDObservationIdentityAndFailures(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sample     signing.ProcessFDObservation
		currentPID int
		err        error
		valid      bool
	}{
		{"valid", signing.ProcessFDObservation{PID: 123, OpenFDs: 35}, 123, nil, true},
		{"reporter_mismatch", signing.ProcessFDObservation{PID: 456, OpenFDs: 35}, 123, nil, false},
		{"replaced_during_rpc", signing.ProcessFDObservation{PID: 123, OpenFDs: 35}, 456, nil, false},
		{"detached_during_rpc", signing.ProcessFDObservation{PID: 123, OpenFDs: 35}, 0, nil, false},
		{"missing", signing.ProcessFDObservation{}, 123, nil, false},
		{"zero_count", signing.ProcessFDObservation{PID: 123}, 123, nil, false},
		{"negative_count", signing.ProcessFDObservation{PID: 123, OpenFDs: -1}, 123, nil, false},
		{"observation_error", signing.ProcessFDObservation{PID: 123, OpenFDs: 35}, 123, errors.New("unavailable"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fds, err := signerProcessFDCount(t.Context(), 123,
				func(context.Context) (signing.ProcessFDObservation, error) { return tc.sample, tc.err },
				func() int { return tc.currentPID })
			if (err == nil) != tc.valid || (tc.valid && fds != 35) || (!tc.valid && fds != 0) {
				t.Fatalf("fds=%d err=%v valid=%t", fds, err, tc.valid)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	fds, err := signerProcessFDCount(ctx, 123, func(context.Context) (signing.ProcessFDObservation, error) {
		cancel()
		return signing.ProcessFDObservation{PID: 123, OpenFDs: 35}, nil
	}, func() int { return 123 })
	if err == nil || fds != 0 {
		t.Fatalf("canceled observation returned fds=%d err=%v", fds, err)
	}
}

func TestProcessResourceConstructorKeepsOnlyActualObservations(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rss, virt uint64
		fds       int
		valid     bool
	}{
		{"actual", 4096, 16384, 35, true},
		{"zero_rss", 0, 16384, 35, false},
		{"zero_memory", 0, 0, 35, false},
		{"virtual_below_rss", 4096, 2048, 35, false},
		{"missing_fds", 4096, 16384, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics, err := processResourceMetricsFromObservations(tc.rss, tc.virt, tc.fds, 17)
			if (err == nil) != tc.valid || (!tc.valid && metrics != nil) {
				t.Fatalf("metrics=%+v err=%v valid=%t", metrics, err, tc.valid)
			}
			if tc.valid && (metrics.RSSBytes != tc.rss || metrics.VirtualBytes != tc.virt ||
				metrics.HeapInuseBytes != tc.rss || metrics.MemorySysBytes != tc.rss ||
				metrics.OpenFDs != tc.fds || metrics.ProjectionLagHint != 17) {
				t.Fatalf("constructor changed actual observations: %+v", metrics)
			}
		})
	}
}
