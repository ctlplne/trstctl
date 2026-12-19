// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"sync/atomic"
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
	return routeTLSConnections(t, connectDelay, func(elapsed time.Duration) string {
		if elapsed >= activateAfter {
			return newAddress
		}
		return oldAddress
	})
}

func routeTLSConnections(t *testing.T, connectDelay time.Duration, choose func(time.Duration) string) string {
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
			address := choose(time.Since(firstConnection))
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

// Check the actual certificate at the end of the watcher delay. A successful
// file replacement or a matching hostname alone cannot close the host job.
func TestTraefikWatchedCertificateVerification(t *testing.T) {
	const name = "orders.example.test"
	old, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.Close)
	fresh, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	for _, tc := range []struct {
		name           string
		before, after  string
		want, observed []byte
		delay          time.Duration
		outcome        string
	}{
		{"deploy", old.Addr, fresh.Addr, fresh.LeafPEM, fresh.LeafPEM, 4 * time.Second, transport.OutcomeVerified},
		{"rollback", fresh.Addr, old.Addr, old.LeafPEM, old.LeafPEM, 4 * time.Second, transport.OutcomeVerified},
		{"watcher_ignored", old.Addr, fresh.Addr, fresh.LeafPEM, old.LeafPEM, time.Hour, transport.OutcomeVerifyFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected, err := certinfo.ExpectationFromChain(tc.want)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := certinfo.ExpectationFromChain(tc.observed)
			if err != nil {
				t.Fatal(err)
			}
			intent := DeployIntent{Connector: "traefik", TargetID: "orders",
				VerifyAddress: watchedTLSListener(t, tc.before, tc.after, tc.delay, 0), VerifyServerName: name}
			start := time.Now()
			outcome, detail, evidence := postDeployVerification(t.Context(), intent, Material{"credential.cert_pem": tc.want})
			if elapsed := time.Since(start); outcome != tc.outcome || elapsed > 10*time.Second {
				t.Fatalf("outcome=%s want %s within original 10s budget, elapsed=%s", outcome, tc.outcome, elapsed)
			}
			var report EndpointVerifyReport
			if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 {
				t.Fatalf("expected one listener report, err=%v", err)
			}
			r := report.Results[0]
			tr := r.Transcript
			if r.EndpointID != intent.TargetID || tr.Validate() != nil || evidence == "" || evidence != tr.Digest() || !tr.Reached || tr.Vantage != transport.VantageLocal ||
				tr.ExpectedFingerprint != expected.SHA256Fingerprint || tr.ObservedFingerprint != observed.SHA256Fingerprint || tr.ServerName != name {
				t.Fatalf("missing exact Traefik handshake evidence: %+v", r)
			}
			if tc.outcome == transport.OutcomeVerified && (tr.Mismatch != certinfo.MismatchNone || !tr.CheckedSANs) {
				t.Fatalf("unexpected approval: %+v", tr)
			}
			if tc.outcome == transport.OutcomeVerifyFailed && tr.Mismatch != certinfo.MismatchFingerprint {
				t.Fatalf("missing stale certificate mismatch: %+v", tr)
			}
		})
	}
	t.Run("cancel_while_unchanged", func(t *testing.T) {
		intent := DeployIntent{Connector: "traefik", TargetID: "orders", VerifyAddress: old.Addr, VerifyServerName: name}
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		outcome, _, _ := postDeployVerification(ctx, intent, Material{"credential.cert_pem": fresh.LeafPEM})
		if elapsed := time.Since(start); outcome != transport.OutcomeVerifyFailed || elapsed > time.Second || ctx.Err() != context.DeadlineExceeded {
			t.Fatalf("canceled Traefik verification returned %s after %s (context %v)", outcome, elapsed, ctx.Err())
		}
	})
}

// A graceful reload can leave both generations accepting new connections.
// Seeing the intended leaf once does not mean the superseded worker has drained.
func TestGracefulReloadRequiresConsecutiveMatches(t *testing.T) {
	const name = "reload.example.test"
	old, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.Close)
	fresh, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	want, err := certinfo.ExpectationFromChain(fresh.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := certinfo.ExpectationFromChain(old.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"nginx", "apache", "haproxy"} {
		t.Run(family, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				persistent bool
			}{
				{"mixed_workers", true},
				{"old_worker_drains", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var connections atomic.Int32
					address := routeTLSConnections(t, 0, func(time.Duration) string {
						n := connections.Add(1)
						// Two good handshakes followed by the old worker. Once
						// it drains, start the confirmation count from zero.
						if n == 3 || (tc.persistent && n%3 == 0) {
							return old.Addr
						}
						return fresh.Addr
					})
					intent := DeployIntent{Connector: family, TargetID: "reload", VerifyAddress: address, VerifyServerName: name}
					start := time.Now()
					outcome, detail, evidence := postDeployVerification(t.Context(), intent, Material{"credential.cert_pem": fresh.LeafPEM})
					if elapsed := time.Since(start); elapsed > 10*time.Second {
						t.Fatalf("verification exceeded 10s budget: %s", elapsed)
					}
					if n := connections.Load(); n < 6 {
						t.Fatalf("reported %s after %d connection(s), before the previous worker could be ruled out", outcome, n)
					}
					expectedOutcome, expectedLeaf := transport.OutcomeVerified, want.SHA256Fingerprint
					if tc.persistent {
						expectedOutcome, expectedLeaf = transport.OutcomeVerifyFailed, previous.SHA256Fingerprint
					}
					if outcome != expectedOutcome {
						t.Fatalf("got %s, want %s", outcome, expectedOutcome)
					}
					var report EndpointVerifyReport
					if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 || report.Results[0].EndpointID != intent.TargetID {
						t.Fatalf("invalid result: %s", detail)
					}
					tr := report.Results[0].Transcript
					if err := tr.Validate(); err != nil || !tr.Reached || tr.ExpectedFingerprint != want.SHA256Fingerprint || tr.ObservedFingerprint != expectedLeaf || tr.Digest() != evidence || evidence == "" {
						t.Fatalf("wrong live evidence: %+v (%v)", tr, err)
					}
				})
			}
		})
	}
}

// A successful reload command can return while old workers still accept
// connections. A late handoff must still supply three consecutive matching
// handshakes and the signed observation of the exact replacement leaf.
func TestWorkerReloadVerifiesLateHandoff(t *testing.T) {
	const name = "graceful.example.test"
	old, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.Close)
	next, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	want, err := certinfo.ExpectationFromChain(next.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	var oldConnections, newConnections atomic.Int32
	address := routeTLSConnections(t, 0, func(elapsed time.Duration) string {
		if elapsed < 4*time.Second {
			oldConnections.Add(1)
			return old.Addr
		}
		newConnections.Add(1)
		return next.Addr
	})
	intent := DeployIntent{Connector: "nginx", TargetID: "worker-handoff", VerifyAddress: address, VerifyServerName: name}
	start := time.Now()
	outcome, detail, evidence := postDeployVerification(t.Context(), intent, Material{"credential.cert_pem": next.LeafPEM})
	elapsed := time.Since(start)
	if outcome != transport.OutcomeVerified || elapsed > 10*time.Second || oldConnections.Load() == 0 || newConnections.Load() < 3 {
		t.Fatalf("handoff verdict=%s after %s, previous=%d new=%d", outcome, elapsed, oldConnections.Load(), newConnections.Load())
	}
	var report EndpointVerifyReport
	if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 || report.Results[0].EndpointID != intent.TargetID {
		t.Fatal("missing handoff report")
	}
	tr := report.Results[0].Transcript
	if err := tr.Validate(); err != nil || !tr.Reached || tr.ExpectedFingerprint != want.SHA256Fingerprint || tr.ObservedFingerprint != want.SHA256Fingerprint || tr.Digest() != evidence || evidence == "" {
		t.Fatalf("handoff proof does not match new leaf: %+v (%v)", tr, err)
	}
}

func TestKeystoreWatcherVerifiesOnlyTheServedLeaf(t *testing.T) {
	const name = "search.example.test"
	old, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(old.Close)
	next, err := tlsprobe.NewServingTestServer(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	want, err := certinfo.ExpectationFromChain(next.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, action string
		delay        time.Duration
		want         string
	}{
		{"watcher activates", "", 5 * time.Second, transport.OutcomeVerified},
		{"watcher ignores replacement", "", time.Hour, transport.OutcomeVerifyFailed},
		{"explicit reload keeps the short check", "reload-keystore", 6 * time.Second, transport.OutcomeVerifyFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := json.Marshal(HostTargetConfig{KeystorePath: "/srv/search/http.p12", KeystorePasswordRef: "secret://search/store", Alias: "node", Format: "pkcs12", ReloadAction: tc.action})
			if err != nil {
				t.Fatal(err)
			}
			addr := watchedTLSListener(t, old.Addr, next.Addr, tc.delay, 0)
			intent := DeployIntent{Connector: "java-keystore", TargetConfig: config, TargetID: "search", VerifyAddress: addr, VerifyServerName: name}
			start := time.Now()
			outcome, detail, digest := postDeployVerification(t.Context(), intent, Material{"credential.cert_pem": next.LeafPEM})
			if elapsed := time.Since(start); outcome != tc.want || elapsed > 10*time.Second {
				t.Fatalf("keystore verification = %s in %s, want %s inside 10s", outcome, elapsed, tc.want)
			}
			var result EndpointVerifyReport
			if err := json.Unmarshal([]byte(detail), &result); err != nil || len(result.Results) != 1 || result.Results[0].EndpointID != intent.TargetID {
				t.Fatal("missing listener evidence")
			}
			tr := result.Results[0].Transcript
			if err := tr.Validate(); err != nil || !tr.Reached || tr.Digest() != digest || digest == "" || tr.ExpectedFingerprint != want.SHA256Fingerprint || (tr.ObservedFingerprint == want.SHA256Fingerprint) != (tc.want == transport.OutcomeVerified) {
				t.Fatalf("wrong keystore listener evidence: %v", err)
			}
		})
	}
}
