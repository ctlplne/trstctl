// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// A TCP proxy selects one real TLS listener per new connection. This models
// a watched-file service's delayed activation without replacing verification
// with a fake success result. The live journey separately uses stock Elasticsearch.
func watchedTLSListener(t *testing.T, oldAddress, newAddress string, activateAfter, connectDelay time.Duration) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var active sync.WaitGroup
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		var firstConnection time.Time
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if firstConnection.IsZero() {
				firstConnection = time.Now()
			}
			address := oldAddress
			if time.Since(firstConnection) >= activateAfter {
				address = newAddress
			}
			active.Add(1)
			go func() {
				defer active.Done()
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(2*time.Second + connectDelay))
				if connectDelay > 0 {
					time.Sleep(connectDelay)
				}
				peer, err := net.DialTimeout("tcp", address, time.Second)
				if err != nil {
					return
				}
				defer func() { _ = peer.Close() }()
				_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(peer, conn); _ = peer.Close(); close(copied) }()
				_, _ = io.Copy(conn, peer)
				_ = conn.Close()
				<-copied
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-stopped; active.Wait() })
	return listener.Addr().String()
}

func TestElasticsearchWatchedCertificateVerification(t *testing.T) {
	old, err := tlsprobe.NewServingTestServer("search.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.Close)
	fresh, err := tlsprobe.NewServingTestServer("search.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	expectation, err := certinfo.ExpectationFromChain(fresh.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	material := Material{"credential.cert_pem": fresh.LeafPEM}
	for _, tc := range []struct {
		name          string
		delay         time.Duration
		serverName    string
		cancelAfter   time.Duration
		missingIssuer bool
		strictChain   bool
		splitChain    bool
		want          string
	}{
		{name: "activates_on_five_second_file_watch", delay: 5 * time.Second, serverName: "search.example.test", want: transport.OutcomeVerified},
		{name: "ignored_file_change_still_fails", delay: time.Hour, serverName: "search.example.test", want: transport.OutcomeVerifyFailed},
		{name: "wrong_hostname_still_fails", delay: 0, serverName: "other.example.test", want: transport.OutcomeVerifyFailed},
		// B10-L1: a chain-only mismatch passes, named, unless the target is strict.
		{name: "missing_expected_issuer_passes_named", delay: 0, serverName: "search.example.test", missingIssuer: true, want: transport.OutcomeVerified},
		{name: "missing_expected_issuer_fails_when_strict", delay: 0, serverName: "search.example.test", missingIssuer: true, strictChain: true, want: transport.OutcomeVerifyFailed},
		// B10-L1: the expectation comes from the bytes written, so issuers
		// delivered as credential.chain_pem are checked too.
		{name: "written_issuers_are_checked", delay: 0, serverName: "search.example.test", missingIssuer: true, splitChain: true, want: transport.OutcomeVerified},
		{name: "caller_cancellation_stops_wait", delay: time.Hour, serverName: "search.example.test", cancelAfter: 250 * time.Millisecond, want: transport.OutcomeVerifyFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			material := material
			expectation := expectation
			if tc.missingIssuer {
				chain := append(append([]byte(nil), fresh.LeafPEM...), old.LeafPEM...)
				material = Material{"credential.cert_pem": chain}
				if tc.splitChain {
					material = Material{"credential.cert_pem": fresh.LeafPEM, "credential.chain_pem": old.LeafPEM}
				}
				var err error
				expectation, err = certinfo.ExpectationFromChain(chain)
				if err != nil {
					t.Fatal(err)
				}
			}
			intent := DeployIntent{Connector: "elasticsearch", TargetID: "search-target", VerifyAddress: watchedTLSListener(t, old.Addr, fresh.Addr, tc.delay, 0), VerifyServerName: tc.serverName}
			if tc.strictChain {
				intent.TargetConfig = json.RawMessage(`{"strict_chain":true}`)
			}
			ctx := t.Context()
			if tc.cancelAfter > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.cancelAfter)
				defer cancel()
			}
			start := time.Now()
			outcome, detail, evidence := postDeployVerification(ctx, intent, material)
			elapsed := time.Since(start)
			if outcome != tc.want {
				t.Fatalf("outcome=%s want=%s after=%s detail=%s", outcome, tc.want, elapsed, detail)
			}
			// The production function already has this overall bound. The repair must
			// fit inside it rather than extending a deadline to satisfy this test.
			if elapsed > 10*time.Second {
				t.Fatalf("verification exceeded original 10s budget: %s", elapsed)
			}
			if tc.cancelAfter > 0 {
				if elapsed > time.Second {
					t.Fatalf("cancellation took %s", elapsed)
				}
				return
			}
			var report EndpointVerifyReport
			if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 {
				t.Fatalf("missing report: %s err=%v", detail, err)
			}
			tr := report.Results[0].Transcript
			if evidence == "" || evidence != tr.Digest() || tr.ExpectedFingerprint != expectation.SHA256Fingerprint || tr.Vantage != transport.VantageLocal {
				t.Fatalf("missing exact local signed evidence: %+v", tr)
			}
			if tc.missingIssuer && (!tr.CheckedChain || tr.Mismatch != certinfo.MismatchChain) {
				t.Fatalf("missing issuer accepted or unchecked: %+v", tr)
			}
			if err := tr.Validate(); err != nil {
				t.Fatal(err)
			}
			wantMismatch := certinfo.MismatchNone
			if tc.missingIssuer {
				wantMismatch = certinfo.MismatchChain
			}
			if tc.want == transport.OutcomeVerified && (!tr.Reached || tr.Mismatch != wantMismatch || tr.ObservedFingerprint != expectation.SHA256Fingerprint || tr.CheckedChain != (len(expectation.ChainFingerprints) > 0) || !tr.CheckedSANs || tr.ServerName != tc.serverName) {
				t.Fatalf("verification weakened: %+v", tr)
			}
		})
	}
}

func TestTPMPostDeployVerificationWaitsForBoundedHandshake(t *testing.T) {
	served, err := tlsprobe.NewServingTestServer("tpm.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(served.Close)
	expectation, err := certinfo.ExpectationFromChain(served.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	intent := DeployIntent{
		Connector: "nginx", KeyCustody: HostKeyCustodyTPM, TargetID: "tpm-target",
		VerifyAddress:    watchedTLSListener(t, served.Addr, served.Addr, 0, 1500*time.Millisecond),
		VerifyServerName: "tpm.example.test",
	}
	start := time.Now()
	outcome, detail, evidence := postDeployVerification(t.Context(), intent, Material{"credential.cert_pem": served.LeafPEM})
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("TPM verification exceeded its bounded budget: %s", elapsed)
	}
	if outcome != transport.OutcomeVerified {
		t.Fatalf("TPM listener result = %s, want verified: %s", outcome, detail)
	}
	var report EndpointVerifyReport
	if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 {
		t.Fatalf("TPM listener report = %s, error = %v", detail, err)
	}
	transcript := report.Results[0].Transcript
	if err := transcript.Validate(); err != nil {
		t.Fatal(err)
	}
	if !VerificationPasses(transcript, false) || evidence != transcript.Digest() ||
		transcript.ObservedFingerprint != expectation.SHA256Fingerprint {
		t.Fatalf("TPM listener did not serve the expected certificate: %+v", transcript)
	}
}
