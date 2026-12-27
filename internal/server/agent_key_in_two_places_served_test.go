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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/notify"
)

func startAgentChannelForTest(t *testing.T, h *servedHarness) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentChannel(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

// servedRenewals renews over the HTTPS listener. It returns the next identity,
// or nil with the answer that refused it.
func servedRenewals(t *testing.T, h *servedHarness, name string) func(*mtls.AgentIdentity) (*mtls.AgentIdentity, int, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentHTTPRenewal(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
	return func(who *mtls.AgentIdentity) (*mtls.AgentIdentity, int, string) {
		t.Helper()
		next, err := mtls.GenerateAgentKey(name)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := next.CSR()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{"csr": base64.StdEncoding.EncodeToString(csr)})
		code, data, err := postHTTPRenewal(agentHTTPRenewalClient(t, h, who), "https://"+ln.Addr().String(), body)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Certificate string `json:"certificate"`
		}
		if code != http.StatusOK || json.Unmarshal(data, &out) != nil {
			return nil, code, string(data)
		}
		if err := next.UseCertificate([]byte(out.Certificate)); err != nil {
			t.Fatal(err)
		}
		return next, code, ""
	}
}

func keyInTwoPlacesNotices(t *testing.T, h *servedHarness) int {
	t.Helper()
	var notices int
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = $2`,
		h.tenant, notify.DestinationAgentJob).Scan(&notices); err != nil {
		t.Fatal(err)
	}
	return notices
}

// A copy of an agent's key renews first, or after the agent. Either way the two
// cannot both go on, and the administrators are told.
func TestServedCopiedAgentKeyIsNoticed(t *testing.T) {
	t.Run("the agent used its certificate and the copy renews", func(t *testing.T) {
		h := newServedHarness(t, config.Protocols{}, withAgentChannel)
		const name = "edge-copied"
		renew := servedRenewals(t, h, name)
		first := bootstrapAgentIdentityForHTTPRenewal(t, h, name)
		second, code, body := renew(first)
		if code != http.StatusOK {
			t.Fatalf("the agent's renewal = %d %s", code, body)
		}
		if _, code, body = renew(second); code != http.StatusOK {
			t.Fatalf("the agent's next renewal = %d %s", code, body)
		}
		if _, code, body = renew(first); code != http.StatusForbidden || !strings.Contains(body, "in two places") {
			t.Fatalf("the copy's renewal = %d %s", code, body)
		}
		if got := keyInTwoPlacesNotices(t, h); got != 1 {
			t.Fatalf("notices = %d, want 1", got)
		}
		if !h.hasEvent(t, agentKeyReusedEvent) {
			t.Error("no audit record of the key in two places")
		}
	})
	t.Run("the copy renews before the agent used its certificate", func(t *testing.T) {
		h := newServedHarness(t, config.Protocols{}, withAgentChannel)
		const name = "edge-copied-early"
		renew := servedRenewals(t, h, name)
		first := bootstrapAgentIdentityForHTTPRenewal(t, h, name)
		device, code, body := renew(first)
		if code != http.StatusOK {
			t.Fatalf("the agent's renewal = %d %s", code, body)
		}
		copied, code, body := renew(first)
		if code != http.StatusOK {
			t.Fatalf("a second renewal of an unused successor = %d %s", code, body)
		}
		if got := keyInTwoPlacesNotices(t, h); got != 0 {
			t.Fatalf("notices before anything shows two holders = %d", got)
		}
		// The agent presents the certificate that was taken for unused.
		if _, code, body = renew(device); code != http.StatusForbidden {
			t.Fatalf("renewal of the replaced certificate = %d %s", code, body)
		}
		if _, code, body = renew(copied); code != http.StatusForbidden {
			t.Fatalf("the copy's line goes on: %d %s", code, body)
		}
		if _, code, body = renew(first); code != http.StatusForbidden {
			t.Fatalf("the copied certificate still renews: %d %s", code, body)
		}
		if got := keyInTwoPlacesNotices(t, h); got != 1 {
			t.Fatalf("notices = %d, want 1", got)
		}
	})
}

// Over the agent channel a certificate that connected is in use: a second renewal
// of its predecessor is refused.
func TestServedAgentChannelSecondRenewalAfterUseIsRefused(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	const name = "edge-copied-channel"
	a := enrollAgent(t, h, name, "agent.trstctl.local")
	addr := startAgentChannelForTest(t, h)
	dial := func() *transport.AgentClient {
		t.Helper()
		creds, err := a.Credentials()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := transport.Dial(addr, creds)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return transport.NewAgentClient(conn)
	}
	old := dial()
	if _, err := a.Heartbeat(t.Context(), channelClientAdapter{old}, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.RenewOverChannel(t.Context(), channelClientAdapter{old}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Heartbeat(t.Context(), channelClientAdapter{dial()}, nil); err != nil {
		t.Fatal(err)
	}
	_, err := old.Renew(t.Context(), &transport.RenewRequest{CSRDER: newAgentCSR(t, name)})
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "in two places") {
		t.Fatalf("second renewal of a certificate whose successor connected = %v", err)
	}
	if got := keyInTwoPlacesNotices(t, h); got != 1 {
		t.Fatalf("notices = %d, want 1", got)
	}
}
