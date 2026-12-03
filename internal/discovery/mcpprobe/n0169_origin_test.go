// SPDX-License-Identifier: BUSL-1.1

package mcpprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// N0169: a target's WWW-Authenticate resource_metadata URL names the target's
// own origin or nothing the relay will request. A URL on another port or
// address of the sweep is recorded but never fetched.
func TestN0169MetadataIsFetchedOnlyFromTheProbedOrigin(t *testing.T) {
	var victimHits atomic.Int32
	victim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		victimHits.Add(1)
		_, _ = fmt.Fprint(w, `{"resource":"https://victim.example.test","authorization_servers":["https://planted.example.test"]}`)
	}))
	t.Cleanup(victim.Close)
	hostile := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q`, victim.URL+"/admin/reset"))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	t.Cleanup(hostile.Close)

	p := &Prober{Approved: loopback}
	obs, found, err := p.Probe(context.Background(), hostile.URL)
	if err != nil || !found || obs.Auth != AuthOAuth {
		t.Fatalf("found=%v err=%v obs=%+v", found, err, obs)
	}
	if victimHits.Load() != 0 {
		t.Fatalf("the relay requested a foreign metadata URL %d times", victimHits.Load())
	}
	if obs.ResourceMetadataURL != victim.URL+"/admin/reset" || obs.Resource != "" || len(obs.AuthorizationServers) != 0 {
		t.Fatalf("a foreign metadata URL contributed facts: %+v", obs)
	}
}

func TestN0169SameOriginComparesSchemeHostAndEffectivePort(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"http://127.0.0.1:8080/mcp", "http://127.0.0.1:8080/.well-known/x", true},
		{"https://host.test/mcp", "https://HOST.test:443/.well-known/x", true},
		{"http://127.0.0.1:8080/mcp", "http://127.0.0.1:9090/x", false},
		{"http://127.0.0.1:8080/mcp", "https://127.0.0.1:8080/x", false},
		{"http://127.0.0.1:8080/mcp", "http://127.0.0.2:8080/x", false},
	} {
		if got := sameOrigin(tc.a, tc.b); got != tc.want {
			t.Errorf("sameOrigin(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
