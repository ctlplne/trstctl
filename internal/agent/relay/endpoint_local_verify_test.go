// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// A host looks at its own listeners and at nothing else: the control plane cannot use it to
// connect into the network around it. What it saw it reports as seen from the host.
func TestAHostChecksOnlyItsOwnListeners(t *testing.T) {
	server, err := tlsprobe.NewServingTestServer("payroll.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	expect, err := certinfo.ExpectationFromChain(server.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	check := func(addresses ...string) trustTestReport {
		t.Helper()
		intent := EndpointVerifyIntent{Vantage: transport.VantageLocal}
		for _, address := range addresses {
			intent.Endpoints = append(intent.Endpoints, EndpointExpectation{EndpointID: address, Address: address,
				ServerName: "payroll.example.test", Fingerprint: expect.SHA256Fingerprint})
		}
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		ch := &trustTestChannel{jobs: []Job{{JobID: 7, Attempt: 1, Kind: KindEndpointLocalVerify, Payload: payload}}}
		if _, err := RunOnce(t.Context(), ch, http.DefaultClient, 1, 30); err != nil || len(ch.reports) != 1 {
			t.Fatalf("reports = %+v, %v", ch.reports, err)
		}
		return ch.reports[0]
	}

	var report EndpointVerifyReport
	if got := check(server.Addr); got.outcome != OutcomeExecuted || json.Unmarshal([]byte(got.detail), &report) != nil || len(report.Results) != 1 ||
		!report.Results[0].Transcript.Reached || report.Results[0].Transcript.Mismatch != "" || report.Results[0].Transcript.Vantage != transport.VantageLocal {
		t.Fatalf("a check of the host's own listener = %+v", got)
	}
	for _, elsewhere := range []string{"10.20.30.40:443", "payroll.example.test:443", "[2001:db8::1]:443", "127.0.0.1"} {
		if got := check(server.Addr, elsewhere); got.outcome != OutcomeFailed || !strings.Contains(got.detail, "only listeners of its own machine") {
			t.Fatalf("a check of %s from a host = %+v; want a refusal", elsewhere, got)
		}
	}
}

func TestLocalAddress(t *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1:443": true, "127.8.9.10:443": true, "[::1]:8443": true, "localhost:443": true, "LOCALHOST.:443": true, "0.0.0.0:443": true,
		"10.0.0.1:443": false, "localhost.example.test:443": false, "127.0.0.1.example.test:443": false, "127.0.0.1": false, "": false,
	} {
		if got := LocalAddress(address); got != want {
			t.Errorf("LocalAddress(%q) = %t; want %t", address, got, want)
		}
	}
}
