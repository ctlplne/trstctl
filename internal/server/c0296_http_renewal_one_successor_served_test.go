// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// C0296: over the agent HTTPS renewal listener one presented certificate
// yields one successor. A byte-identical retry replays the same chain; a
// different CSR presented with the same certificate is refused, so a second
// holder of the key cannot mint its own renewable line from it.
func TestServedHTTPRenewalYieldsOneSuccessorPerCertificateC0296(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentHTTPRenewal(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	baseURL := "https://" + ln.Addr().String()

	const name = "edge-c0296-one-successor"
	current := bootstrapAgentIdentityForHTTPRenewal(t, h, name)
	client := agentHTTPRenewalClient(t, h, current)
	csrBody := func() []byte {
		t.Helper()
		key, err := mtls.GenerateAgentKey(name)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := key.CSR()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{"csr": base64.StdEncoding.EncodeToString(csr)})
		return body
	}
	renew := func(body []byte) (int, string) {
		t.Helper()
		status, data, err := postHTTPRenewal(client, baseURL, body)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Certificate string `json:"certificate"`
		}
		_ = json.Unmarshal(data, &out)
		return status, out.Certificate
	}

	first := csrBody()
	status, chain := renew(first)
	if status != http.StatusOK || chain == "" {
		t.Fatalf("first renewal = %d", status)
	}
	if status, again := renew(first); status != http.StatusOK || again != chain {
		t.Fatalf("identical retry = %d, replayed the same chain: %v", status, again == chain)
	}
	if status, second := renew(csrBody()); status == http.StatusOK || second != "" {
		t.Fatalf("a second CSR under the same certificate = %d and minted a successor", status)
	}
}
