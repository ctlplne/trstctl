// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/accessconsole"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// consoleExchange serves one raw request through serveAWSConsole on an
// in-memory connection and returns the response.
func consoleExchange(t *testing.T, intent SessionIntent, request string) *http.Response {
	t.Helper()
	raw, err := json.Marshal(struct {
		ID      secret.JSONBytes `json:"access_key_id"`
		Key     secret.JSONBytes `json:"secret_access_key"`
		Token   secret.JSONBytes `json:"session_token"`
		Expires time.Time        `json:"expiration"`
	}{[]byte("owned-id"), []byte("owned-key-material"), []byte("owned-session-material"), time.Now().Add(time.Hour)}) // #nosec G117 -- owned STS-envelope fixture; parsed into locked bytes and scratch wiped (CWE-200)
	if err != nil {
		t.Fatal(err)
	}
	state := consoleStateForAttempt(1)
	t.Cleanup(state.destroy)
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveAWSConsole(context.Background(), server, raw, intent, state, nil, nil)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close(); _ = client.Close(); <-done })
	return resp
}

// TestC0395AWSConsoleHandoffRequiresTheLocalTunnelCapability pins that the
// console handoff page is behind the same local capability as every other
// browser tunnel: no cookie is refused, the bootstrap URL sets one.
func TestC0395AWSConsoleHandoffRequiresTheLocalTunnelCapability(t *testing.T) {
	capability := localTunnelCapability("owned-ticket")
	intent := SessionIntent{
		SessionID: "owned-session", TargetID: "t", ConsoleRole: "r", ExpiresAt: time.Now().Add(time.Minute),
		Console:         &accessconsole.Binding{FederationEndpoint: "https://127.0.0.1:9/federation", Destination: "https://127.0.0.1:9/console"},
		localCapability: capability,
	}
	host := "Host: " + crypto.LocalTunnelBrowserHost(capability) + ":8000\r\nConnection: close\r\n"
	if resp := consoleExchange(t, intent, "GET / HTTP/1.1\r\n"+host+"\r\n"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("handoff page without the capability = %d, want 403", resp.StatusCode)
	}
	resp := consoleExchange(t, intent, "GET /?trstctl_tunnel="+capability+" HTTP/1.1\r\n"+host+"\r\n")
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Set-Cookie"), "trstctl_tunnel="+capability) {
		t.Fatalf("bootstrap = %d %q, want 303 with the capability cookie", resp.StatusCode, resp.Header.Get("Set-Cookie"))
	}
	if resp := consoleExchange(t, intent, "GET / HTTP/1.1\r\n"+host+"Cookie: trstctl_tunnel="+capability+"\r\n\r\n"); resp.StatusCode != http.StatusOK {
		t.Fatalf("handoff page with the capability = %d, want 200", resp.StatusCode)
	}
}
