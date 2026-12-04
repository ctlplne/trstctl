// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// C0553: a host name that resolves into a reserved range is refused by the
// scanner's dial control; the relay reports it as blocked, not failed.
func TestC0553HostnameResolvingToLoopbackIsReportedBlocked(t *testing.T) {
	served, err := tlsprobe.NewServingTestServer("localhost")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(served.Close)
	port := served.Addr[strings.LastIndex(served.Addr, ":")+1:]
	target := "localhost:" + port
	for _, mode := range []string{DiscoveryModeTLS, DiscoveryModeSSH} {
		report, err := Sweep(t.Context(), DiscoveryScanIntent{Mode: mode, Targets: []string{target}})
		if err != nil {
			t.Fatal(err)
		}
		if report.Blocked != 1 || report.Failed != 0 || len(report.Findings) != 0 {
			t.Fatalf("%s: blocked=%d failed=%d findings=%d results=%+v", mode, report.Blocked, report.Failed, len(report.Findings), report.TargetResults)
		}
		if len(report.TargetResults) != 1 || report.TargetResults[0].Status != "blocked" {
			t.Fatalf("%s: target results = %+v", mode, report.TargetResults)
		}
	}
	// With the toggle on, the same name is dialed.
	report, err := Sweep(t.Context(), DiscoveryScanIntent{Mode: DiscoveryModeTLS, Targets: []string{target}, AllowLoopback: true})
	if err != nil || report.Blocked != 0 || report.Discovered != 1 {
		t.Fatalf("loopback allowed: %+v err=%v", report, err)
	}
}
