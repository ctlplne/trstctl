// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// The fixture speaks MySQL's SSLRequest and then forwards a real TLS
// handshake. It is protocol regression evidence; the QA journey separately
// qualifies a real MySQL server and reload.
func mysqlVerificationListener(t *testing.T, upstream string, offerTLS bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connections sync.WaitGroup
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() {
				defer connections.Done()
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				// MySQL sends a protocol-10 greeting before the client requests TLS.
				greeting := append([]byte{10}, []byte("8.4.11\x00")...)
				greeting = append(greeting, 1, 0, 0, 0)
				greeting = append(greeting, []byte("12345678\x00")...)
				capabilities := uint32(0x00088200) // protocol 4.1, secure connection, plugin auth
				if offerTLS {
					capabilities |= 0x0800
				}
				greeting = binary.LittleEndian.AppendUint16(greeting, uint16(capabilities&0xffff))
				greeting = append(greeting, 255, 2, 0)
				greeting = binary.LittleEndian.AppendUint16(greeting, uint16(capabilities>>16))
				greeting = append(greeting, 21)
				greeting = append(greeting, make([]byte, 10)...)
				greeting = append(greeting, []byte("abcdefghijkl\x00caching_sha2_password\x00")...)
				if len(greeting) > 255 {
					return // the fixed fixture uses a one-byte payload length
				}
				packet := append([]byte{byte(len(greeting) & 0xff), 0, 0, 0}, greeting...)
				if _, err := conn.Write(packet); err != nil {
					return
				}
				var request [36]byte
				if _, err := io.ReadFull(conn, request[:]); err != nil || !bytes.Equal(request[:4], []byte{32, 0, 0, 1}) {
					return
				}
				flags := binary.LittleEndian.Uint32(request[4:8])
				if !offerTLS || flags&0x0a00 != 0x0a00 || flags & ^capabilities != 0 {
					return
				}
				peer, err := net.DialTimeout("tcp", upstream, time.Second)
				if err != nil {
					return
				}
				defer func() { _ = peer.Close() }()
				_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(peer, conn); _ = peer.Close(); close(copied) }()
				_, _ = io.Copy(conn, peer)
				_ = conn.Close()
				<-copied
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-stopped; connections.Wait() })
	return ln.Addr().String()
}

func TestMySQLNetworkVerificationKeepsProtocolAndReportsDivergence(t *testing.T) {
	server, err := tlsprobe.NewServingTestServer("database.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	address := mysqlVerificationListener(t, server.Addr, true)
	expect, err := certinfo.ExpectationFromChain(server.LeafPEM)
	if err != nil {
		t.Fatal(err)
	}
	intent := EndpointVerifyIntent{Endpoints: []EndpointExpectation{
		{EndpointID: "mysql", Address: address, ServerName: "database.example.test", Connector: "mysql", Fingerprint: expect.SHA256Fingerprint},
		{EndpointID: "wrong-leaf", Address: address, ServerName: "database.example.test", Connector: "mysql", Fingerprint: "00"},
		{EndpointID: "refuses-tls", Address: mysqlVerificationListener(t, server.Addr, false), Connector: "mysql", Fingerprint: expect.SHA256Fingerprint},
		{EndpointID: "legacy-direct", Address: server.Addr, ServerName: "database.example.test", Fingerprint: expect.SHA256Fingerprint},
	}}
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	ch := &trustTestChannel{jobs: []Job{{JobID: 36, Attempt: 1, Kind: KindEndpointVerify, Payload: payload}}}
	if _, err := RunOnce(t.Context(), ch, http.DefaultClient, 1, 30); err != nil {
		t.Fatal(err)
	}
	if ch.redeemCalls != 0 || len(ch.reports) != 1 || ch.reports[0].outcome != OutcomeExecuted || ch.reports[0].evidence == "" {
		t.Fatalf("verification redeemed credentials or lost its evidence: %+v", ch)
	}
	var report EndpointVerifyReport
	if err := json.Unmarshal([]byte(ch.reports[0].detail), &report); err != nil || len(report.Results) != 4 {
		t.Fatalf("incomplete sweep: %+v err=%v", report, err)
	}
	for _, index := range []int{0, 3} {
		got := report.Results[index].Transcript
		if !got.Reached || got.Mismatch != certinfo.MismatchNone || got.ServerName != "database.example.test" || got.Vantage != transport.VantageRelay {
			t.Fatalf("valid listener not verified: %+v", got)
		}
	}
	if report.Results[1].Transcript.Mismatch != certinfo.MismatchFingerprint || report.Results[2].Transcript.Reached {
		t.Fatalf("divergence or TLS refusal blessed: %+v", report)
	}
	if ch.reports[0].evidence != sweepDigest(report) {
		t.Fatal("evidence digest does not commit to the complete sweep")
	}
}

func TestMySQLHostPreviewAndPostDeployNegotiateSSLRequest(t *testing.T) {
	server, err := tlsprobe.NewServingTestServer("database.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	address := mysqlVerificationListener(t, server.Addr, true)
	if got := probeHostListener(t.Context(), address, "database.example.test", nil); got.Status != StepFailed {
		t.Fatal("fixture accepted bare TLS")
	}
	root := t.TempDir()
	certPath, keyPath := filepath.Join(root, "server.crt"), filepath.Join(root, "server.key")
	for _, p := range []string{certPath, keyPath} {
		if err := os.WriteFile(p, []byte("unchanged fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command, err := exec.LookPath("true")
	if err != nil {
		t.Skip("host exec profile requires a local true command")
	}
	command, err = filepath.EvalSymlinks(command)
	if err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(HostTargetConfig{CertPath: certPath, KeyPath: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	intent := DeployIntent{Connector: "mysql", Target: "database", TargetID: "database-target", TargetConfig: config, VerifyAddress: address, VerifyServerName: "database.example.test"}
	legacyPlan, legacyErr := DryRunOnHost(t.Context(), http.DefaultClient, connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{{LogicalName: "mysqladmin", Command: command, PassArgs: true}}}, intent, nil)
	if legacyErr != nil || legacyPlan.Ready {
		t.Fatalf("legacy grant-table reload profile admitted: ready=%v err=%v", legacyPlan.Ready, legacyErr)
	}
	plan, err := DryRunOnHost(t.Context(), http.DefaultClient, connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{{LogicalName: "mysql-tls-reload", Command: command, PassArgs: true}}}, intent, nil)
	if err != nil || !plan.Ready {
		t.Fatalf("MySQL preview: ready=%v steps=%+v err=%v", plan.Ready, plan.Steps, err)
	}
	var authority string
	for _, step := range plan.Steps {
		if step.Name == "host-authority" && step.Status == StepOK {
			authority = step.Detail
		}
	}
	for _, want := range []string{"ssl_ca", "current and replacement", "client", "does not verify"} {
		if !strings.Contains(authority, want) {
			t.Errorf("missing MySQL trust limit %q in preview: %s", want, authority)
		}
	}
	for _, p := range []string{certPath, keyPath} {
		b, err := os.ReadFile(p) // #nosec G304 -- p is one of two fixed filenames under t.TempDir, with no external input (CWE-22).
		if err != nil || string(b) != "unchanged fixture" {
			t.Fatalf("preview changed %s", p)
		}
	}
	material := Material{"credential.cert_pem": server.LeafPEM}
	outcome, detail, evidence := postDeployVerification(context.Background(), intent, material)
	if outcome != transport.OutcomeVerified || evidence == "" {
		t.Fatalf("post-deploy outcome=%s detail=%s evidence=%s", outcome, detail, evidence)
	}
	var report EndpointVerifyReport
	if err := json.Unmarshal([]byte(detail), &report); err != nil || len(report.Results) != 1 || !report.Results[0].Transcript.Reached || report.Results[0].Transcript.ServerName != intent.VerifyServerName {
		t.Fatalf("missing exact signed transcript: %s err=%v", detail, err)
	}
	// A reachable database with the wrong identity must still fail, and a
	// server declining SSLRequest must never be treated as healthy plaintext.
	intent.VerifyServerName = "wrong.example.test"
	if outcome, _, _ := postDeployVerification(t.Context(), intent, material); outcome != transport.OutcomeVerifyFailed {
		t.Fatalf("wrong hostname accepted: %s", outcome)
	}
	intent.VerifyServerName = "database.example.test"
	intent.VerifyAddress = mysqlVerificationListener(t, server.Addr, false)
	if got := probeHostListener(t.Context(), intent.VerifyAddress, intent.VerifyServerName, listenerNegotiation(intent.Connector, intent.VerifyAddress, "")); got.Status != StepFailed {
		t.Fatal("TLS refusal accepted in preview")
	}
	if outcome, _, _ := postDeployVerification(t.Context(), intent, material); outcome != transport.OutcomeVerifyFailed {
		t.Fatalf("TLS refusal accepted after deploy: %s", outcome)
	}
}

func TestMySQLReloadHistoryPreservesRecoveryAndTrustGuidance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.jsonl")
	history, err := OpenDeployFailureLog(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	old := deployFailureLog.Swap(history)
	t.Cleanup(func() { SetDeployFailureLog(old) })
	const success = "mysql: TLS reload failed; predecessor files restored and TLS reload completed:"
	const failed = "mysql: TLS reload failed; predecessor files restored but its TLS activation failed:"
	const missing = "mysql: TLS reload failed and predecessor restore failed:"
	const sensitive = "/private/fixture/raw-output"
	for _, tc := range []struct {
		name, connector, message, want string
	}{
		{"reloaded", "mysql", success, "reported a successful reload of the previous files"},
		{"reload failed", "mysql", failed, "previous files were restored but their reload failed"},
		{"restore failed", "mysql", missing, "could not restore the previous files"},
		{"unrecognized", "mysql", "mysql: TLS reload failed: " + success, ""},
		{"unrelated", "nginx", "nginx: reload: " + success, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent := DeployIntent{Connector: tc.connector, Target: "test service"}
			recordHostInstallFailure(Job{JobID: 123}, intent, errors.New(tc.message+" "+sensitive), nil)
			entries, err := ReadDeployFailures(path)
			if err != nil || len(entries) == 0 {
				t.Fatalf("read deployment history: %v", err)
			}
			last := entries[len(entries)-1]
			if last.Step != DeployStepReload || strings.Contains(last.Reason, sensitive) {
				t.Fatal("reload step lost or raw output persisted")
			}
			if tc.connector == "mysql" {
				for _, want := range []string{"ssl_ca", "current and replacement", "VERIFY_IDENTITY", tc.want} {
					if !strings.Contains(last.Reason, want) {
						t.Errorf("expected %q in %q", want, last.Reason)
					}
				}
			} else if strings.Contains(last.Reason, "ssl_ca") {
				t.Fatal("MySQL advice applied to another service")
			}
			if tc.want == "" && strings.Contains(last.Reason, "previous files") {
				t.Fatal("inferred recovery from unrelated text")
			}
			if tc.message != success && strings.Contains(last.Reason, "successful reload") {
				t.Fatal("reported successful recovery after failure")
			}
		})
	}
}
