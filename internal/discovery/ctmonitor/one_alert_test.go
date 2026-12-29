// SPDX-License-Identifier: BUSL-1.1

package ctmonitor_test

import (
	"context"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/crypto/ctlog"
	"trstctl.com/trstctl/internal/discovery/ctmonitor"
)

// A certificate that two logs hold, and a precertificate with the certificate that follows it, are
// one certificate: one alert, which names the logs.
func TestACertificateInTwoLogsRaisesOneAlertThatNamesThem(t *testing.T) {
	precert := entry("shadow.example.com")
	precert.Precert = true
	final := entry("shadow.example.com")
	final.FingerprintSHA256 = "fp-final"
	other := entry("other.example.com")
	other.SerialHex = "ffee"
	fetch := &fakeFetcher{tree: []ctlog.Entry{precert, final, other}}
	m, alerter := newMonitor(t, fetch, false, "example.com")

	_, findings, err := m.PollAll(context.Background(), tenant, []ctmonitor.LogState{{URL: "log-a"}, {URL: "log-b"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 6 {
		t.Fatalf("findings %d, want one for each entry of each log", len(findings))
	}
	raised := alerter.Raised()
	if len(raised) != 2 {
		t.Fatalf("alerts %d, want one for shadow.example.com and one for other.example.com", len(raised))
	}
	for _, alert := range raised {
		if !slices.Equal(alert.Logs, []string{"log-a", "log-b"}) {
			t.Errorf("alert for %s names logs %v, want both logs", alert.Subject, alert.Logs)
		}
	}
}
