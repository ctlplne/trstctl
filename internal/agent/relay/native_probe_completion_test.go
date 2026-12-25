// SPDX-License-Identifier: BUSL-1.1

package relay

import (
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

func TestHostNativeReadbackAllowsBothHandshakesWithinVerificationBudget(t *testing.T) {
	executable, upstream, serving := nativeHostProbeFixture(t)
	// Delay the server's response to each handshake. The Go client must
	// discover it cannot read this ML-DSA certificate before OpenSSL retries.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer func() { _ = client.Close() }()
				server, err := net.DialTimeout("tcp", upstream, time.Second)
				if err != nil {
					return
				}
				defer func() { _ = server.Close() }()
				bound := time.Now().Add(10 * time.Second)
				_ = client.SetDeadline(bound)
				_ = server.SetDeadline(bound)
				workers.Go(func() {
					_, _ = io.Copy(server, client)
					_ = server.(*net.TCPConn).CloseWrite()
				})
				time.Sleep(1100 * time.Millisecond)
				_, _ = io.Copy(client, server)
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		workers.Wait()
	})
	intent := DeployIntent{Connector: "nginx", TargetID: "budget-test", VerifyAddress: listener.Addr().String(), VerifyServerName: "api.example.test", SubjectKeyAlgorithm: "ML-DSA-65"}
	for name, native := range map[string]string{"the agent's own reader": "", "a configured OpenSSL": executable} {
		outcome, detail, evidence := postDeployVerificationWithNative(t.Context(), intent, Material{"credential.cert_pem": serving}, native)
		if outcome != transport.OutcomeVerified || evidence == "" {
			t.Fatalf("%s: verification of the matching listener: %s %s", name, outcome, detail)
		}
	}
}

func TestHostNativeReadbackRequiresExactDeployedCertificate(t *testing.T) {
	executable, address, served := nativeHostProbeFixture(t)
	for name, native := range map[string]string{"the agent's own reader": "", "a configured OpenSSL": executable} {
		t.Run(name, func(t *testing.T) { requireExactDeployedCertificate(t, native, address, served) })
	}
}

func requireExactDeployedCertificate(t *testing.T, executable, address string, served []byte) {
	t.Helper()
	intent := DeployIntent{Connector: "nginx", TargetID: "test-target", VerifyAddress: address, VerifyServerName: "api.example.test"}
	material := Material{"credential.cert_pem": served}
	outcome, detail, evidence := postDeployVerificationWithNative(t.Context(), intent, material, executable)
	if outcome != transport.OutcomeVerified || evidence == "" {
		t.Fatalf("actual matching native listener was not verified: %s %s", outcome, detail)
	}
	var report EndpointVerifyReport
	if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 {
		t.Fatal("native result did not use the existing signed transcript envelope")
	}
	transcript := report.Results[0].Transcript
	if err := transcript.Validate(); err != nil || transcript.Digest() != evidence || !transcript.Reached {
		t.Fatal("native result has no valid bound transcript")
	}
	expected, err := certinfo.ExpectationFromChain(served)
	if err != nil {
		t.Fatal(err)
	}
	if transcript.ExpectedFingerprint != expected.SHA256Fingerprint || transcript.ObservedFingerprint != expected.SHA256Fingerprint || transcript.Mismatch != certinfo.MismatchNone {
		t.Fatal("native receipt describes a different certificate")
	}
	other, err := tlsprobe.NewServingTestServer("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	outcome, detail, evidence = postDeployVerificationWithNative(t.Context(), intent, Material{"credential.cert_pem": other.LeafPEM}, executable)
	if outcome != transport.OutcomeVerifyFailed || evidence == "" {
		t.Fatalf("uninstalled certificate became verified: %s", outcome)
	}
	if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 {
		t.Fatal("mismatch receipt missing")
	}
	if report.Results[0].Transcript.ObservedFingerprint != expected.SHA256Fingerprint || report.Results[0].Transcript.Mismatch != certinfo.MismatchFingerprint {
		t.Fatal("mismatch lost the actually served leaf")
	}
	intent.VerifyServerName = "wrong.example.test"
	outcome, _, _ = postDeployVerificationWithNative(t.Context(), intent, material, executable)
	if outcome != transport.OutcomeVerifyFailed {
		t.Fatal("native backend bypassed hostname checking")
	}
}
