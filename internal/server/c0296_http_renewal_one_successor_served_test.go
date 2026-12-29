// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orchestrator"
)

// C0296: over the agent HTTPS renewal listener a byte-identical retry replays
// the same chain. A device that lost the answer and made a new key gets a new
// certificate, a few times over and no more, so a second holder of the key
// cannot mint without end.
func TestServedHTTPRenewalYieldsAFewSuccessorsPerCertificateC0296(t *testing.T) {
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
	// The answer was lost and the device made a new key.
	for n := 2; n <= orchestrator.MaxSuccessorsPerCertificate; n++ {
		body := csrBody()
		status, next := renew(body)
		if status != http.StatusOK || next == "" || next == chain {
			t.Fatalf("renewal %d with a new key = %d", n, status)
		}
		if status, again := renew(body); status != http.StatusOK || again != next {
			t.Fatalf("retry of renewal %d = %d, same chain: %v", n, status, again == next)
		}
	}
	if status, over := renew(csrBody()); status != http.StatusConflict || over != "" {
		t.Fatalf("renewal beyond the limit = %d, want 409", status)
	}
	// A revoked certificate is refused with the reason, even for a request
	// that was answered before.
	admin := seedScopedToken(t, h.store, h.tenant, "agents:write", "agents:read")
	if status, out := secretsReq(t, h, http.MethodPost, "/api/v1/agents/"+agentRowID(h.tenant, name)+"/cert-revocations", admin, map[string]any{"all": true}); status != http.StatusCreated {
		t.Fatalf("revoke = %d %s", status, out)
	}
	status, data, err := postHTTPRenewal(client, baseURL, first)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusForbidden || !strings.Contains(string(data), "revoked") {
		t.Fatalf("renewal of a revoked certificate = %d %s", status, data)
	}
}
