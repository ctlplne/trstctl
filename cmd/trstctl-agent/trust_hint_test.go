// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHeartbeatFailureNamesTheTrustBundleCommand(t *testing.T) {
	err := errors.New(`rpc error: code = Unavailable desc = connection error: tls: failed to verify certificate: x509: certificate signed by unknown authority`)
	if got := heartbeatFailureText(err); !strings.Contains(got, err.Error()) || !strings.Contains(got, "trstctl agent-trust-bundle") {
		t.Fatalf("heartbeat failure = %q; want the error and the command", got)
	}
	other := errors.New("connection refused")
	if got := heartbeatFailureText(other); got != "connection refused" {
		t.Fatalf("heartbeat failure = %q; want it unchanged", got)
	}
}

func TestCheckAgentChannelNamesTheServerCertificateNames(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	addr := strings.TrimPrefix(server.URL, "https://")
	if err := checkAgentChannel(context.Background(), addr, "example.com", ca); err != nil {
		t.Fatalf("correct name refused: %v", err)
	}
	err := checkAgentChannel(context.Background(), addr, "wl-agent2", ca)
	if err == nil || !strings.Contains(err.Error(), "example.com") || !strings.Contains(err.Error(), "--server-name") || !strings.Contains(err.Error(), "not used up") {
		t.Fatalf("wrong name error = %v; want the certificate's names, the option and that the token is kept", err)
	}
	err = checkAgentChannel(context.Background(), addr, "example.com", nil)
	if err == nil || !strings.Contains(err.Error(), "--ca-bundle") {
		t.Fatalf("untrusted CA error = %v; want the CA option named", err)
	}
}

func TestHeartbeatFailureForAWrongNameSaysNoNewTokenIsNeeded(t *testing.T) {
	err := errors.New(`tls: failed to verify certificate: x509: certificate is valid for cp.lab.test, not wl-agent2`)
	if got := heartbeatFailureText(err); !strings.Contains(got, "needs no new token") || !strings.Contains(got, "--server-name") {
		t.Fatalf("heartbeat failure = %q", got)
	}
}

// A host may start its agent before the control plane is reachable. The agent stays up, says what
// it waits for, and goes on when the channel answers; a mistake in the settings still ends it.
func TestAgentWaitsForItsChannelInsteadOfEnding(t *testing.T) {
	pauses := agentChannelPauses
	agentChannelPauses = []time.Duration{20 * time.Millisecond}
	defer func() { agentChannelPauses = pauses }()
	server := httptest.NewUnstartedServer(nil)
	addr := server.Listener.Addr().String()
	if err := server.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	var said lockedBuffer
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	certificate := httptest.NewTLSServer(nil)
	trusted := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw})
	pair := certificate.TLS.Certificates
	certificate.Close()
	go func() { done <- awaitAgentChannel(ctx, &said, addr, "example.com", trusted) }()
	for !strings.Contains(said.String(), "Trying again in") {
		if ctx.Err() != nil {
			t.Fatal("the agent did not say that it waits")
		}
		time.Sleep(5 * time.Millisecond)
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("the free port was taken: %v", err)
	}
	server.Listener = listener
	server.TLS = certificate.TLS.Clone()
	server.TLS.Certificates = pair
	server.StartTLS()
	defer server.Close()
	if err := <-done; err != nil {
		t.Fatalf("the agent did not go on when the channel answered: %v", err)
	}
	if text := said.String(); !strings.Contains(text, "The bootstrap token is not used up") {
		t.Fatalf("said %q", text)
	}
	for name, err := range map[string]error{
		"wrong name":   awaitAgentChannel(ctx, &said, addr, "wl-agent2", trusted),
		"untrusted CA": awaitAgentChannel(ctx, &said, addr, "example.com", nil),
		"no port":      awaitAgentChannel(ctx, &said, "127.0.0.1", "example.com", trusted),
	} {
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v; want an error at once", name, err)
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
