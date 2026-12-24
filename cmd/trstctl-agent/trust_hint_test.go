// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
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
