// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func keycloakBridgeGateway(gateways string) (netip.Addr, error) {
	for _, raw := range strings.Fields(gateways) {
		ip, err := netip.ParseAddr(raw)
		if err == nil && ip.Is4() && ip.IsPrivate() {
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("Keycloak lab needs a local Docker bridge with a private IPv4 gateway")
}

// Publish only the designated agent's public keys. Each request reads the
// current served key set so a revocation is visible on the next refresh.
func serveKeycloakBridgeKeys(t *testing.T, gateway netip.Addr, path string, keys http.Handler) string {
	t.Helper()
	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp4", net.JoinHostPort(gateway.String(), "0"))
	if err != nil {
		t.Fatalf("listen on the local Docker bridge for Keycloak: %v", err)
	}
	front := httptest.NewUnstartedServer(keycloakBridgeKeys(path, keys))
	_ = front.Listener.Close()
	front.Listener = ln
	front.Config.ReadHeaderTimeout = 5 * time.Second
	front.Config.ReadTimeout = 5 * time.Second
	front.Config.WriteTimeout = 5 * time.Second
	front.Config.IdleTimeout = 5 * time.Second
	front.Start()
	t.Cleanup(front.Close)
	return front.URL + path
}

func keycloakBridgeKeys(path string, keys http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.RequestURI != path {
			http.NotFound(w, r)
			return
		}
		keys.ServeHTTP(w, httptest.NewRequestWithContext(r.Context(), http.MethodGet, path, nil))
	})
}

func TestKeycloakBridgeGatewayRequiresPrivateIPv4(t *testing.T) {
	if ip, err := keycloakBridgeGateway("fd00::1\n172.17.0.1\n"); err != nil || ip.String() != "172.17.0.1" {
		t.Fatalf("private bridge gateway = %v, err = %v", ip, err)
	}
	for _, input := range []string{"", "localhost", "0.0.0.0", "127.0.0.1", "192.0.2.1", "::ffff:172.17.0.1"} {
		if _, err := keycloakBridgeGateway(input); err == nil {
			t.Errorf("accepted invalid gateway %q", input)
		}
	}
}

func TestKeycloakBridgePublishesOnlyCurrentAgentKeys(t *testing.T) {
	const path = "/agent-keys/lab/agent-7/jwks.json"
	calls := 0
	keys := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "" || r.URL.Path != path {
			t.Fatal("bridge forwarded an unexpected header or path")
		}
		w.WriteHeader(http.StatusOK)
	})
	front := keycloakBridgeKeys(path, keys)
	for _, tc := range []struct {
		method, url string
		status      int
	}{
		{"GET", path, 200}, {"GET", path, 200}, {"POST", path, 404},
		{"GET", "/agent-keys/other/agent-7/jwks.json", 404},
		{"GET", "/agent-keys/lab/agent-8/jwks.json", 404},
		{"GET", path + "?other=1", 404}, {"GET", "/api/v1/secrets", 404},
	} {
		req := httptest.NewRequest(tc.method, tc.url, nil)
		req.Header.Set("Authorization", "fixture")
		w := httptest.NewRecorder()
		front.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Errorf("%s %s returned %d, want %d", tc.method, tc.url, w.Code, tc.status)
		}
	}
	if calls != 2 {
		t.Fatalf("key reads = %d, want both refreshes", calls)
	}
}

func TestKeycloakBridgeRefreshesAfterRevocation(t *testing.T) {
	const path = "/agent-keys/lab/agent-7/jwks.json"
	var revoked atomic.Bool
	keys := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() {
			_, _ = io.WriteString(w, `{"keys":[]}`)
			return
		}
		_, _ = io.WriteString(w, `{"keys":[{"kid":"fixture"}]}`)
	})
	endpoint := serveKeycloakBridgeKeys(t, netip.MustParseAddr("127.0.0.1"), path, keys)
	client := &http.Client{Timeout: 5 * time.Second}
	for i, want := range []string{`{"keys":[{"kid":"fixture"}]}`, `{"keys":[]}`} {
		revoked.Store(i != 0)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req) // #nosec G704 -- only the fixture's loopback listener (CWE-918)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != want {
			t.Fatalf("key refresh %d status = %d, err = %v, matched = %t", i, resp.StatusCode, err, string(body) == want)
		}
	}
}
