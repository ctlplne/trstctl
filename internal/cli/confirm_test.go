// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// A recovery whose endpoint name leads to a private address says which one, and reads from
// exactly that address only with --yes.
func TestRecoverDERAsksBeforeAllowingAPrivateAddress(t *testing.T) {
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if strings.Contains(string(body), "allow_private_endpoint") {
			_, _ = w.Write([]byte(`{"outcome":"recovered"}`))
			return
		}
		_, _ = w.Write([]byte(`{"outcome":"private_address","private_address":"10.4.0.7"}`))
	}))
	defer server.Close()
	env := cli.Env{Server: server.URL, Token: "t", HTTPClient: server.Client()}
	args := []string{"certificates", "recover-der", "c1", "-f", "-", "--force"}
	code, stdout, stderr := run(t, args, env, `{"method":"endpoint"}`)
	if code != 0 || len(bodies) != 1 || !strings.Contains(stdout, "private_address") || !strings.Contains(stderr, "10.4.0.7") || !strings.Contains(stderr, "--yes") {
		t.Fatalf("without --yes: %d %q %q %v", code, stdout, stderr, bodies)
	}
	bodies = nil
	code, stdout, stderr = run(t, append(args, "--yes"), env, `{"method":"endpoint"}`)
	if code != 0 || len(bodies) != 2 || !strings.Contains(bodies[1], `"private_egress_cidrs":["10.4.0.7/32"]`) || !strings.Contains(stdout, "recovered") {
		t.Fatalf("with --yes: %d %q %q %v", code, stdout, stderr, bodies)
	}
}

// Turning single-operator mode on shows what changes and needs --yes; turning it off does not.
func TestSingleOperatorOnNeedsYes(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, r.Method+" "+string(body))
		_, _ = w.Write([]byte(`{"kinds":[{"title":"certificate requests","you_can_decide":true,"others_who_decide":[]}]}`))
	}))
	defer server.Close()
	env := cli.Env{Server: server.URL, Token: "t", HTTPClient: server.Client()}
	on := []string{"tenant", "single-operator", "set", "--enabled=true", "--reason", "one administrator"}
	code, _, stderr := run(t, on, env, "")
	if code != 2 || len(requests) != 1 || !strings.HasPrefix(requests[0], "GET") || !strings.Contains(stderr, "only you can decide today: certificate requests") || !strings.Contains(stderr, "--yes") {
		t.Fatalf("without --yes: %d %q %v", code, stderr, requests)
	}
	requests = nil
	if code, _, stderr = run(t, append(on, "--yes"), env, ""); code != 0 || len(requests) != 1 || requests[0] != `PUT {"enabled":true,"reason":"one administrator"}` {
		t.Fatalf("with --yes: %d %q %v", code, stderr, requests)
	}
	requests = nil
	if code, _, stderr = run(t, []string{"tenant", "single-operator", "set", "--enabled=false"}, env, ""); code != 0 || len(requests) != 1 || !strings.HasPrefix(requests[0], "PUT") {
		t.Fatalf("turning off: %d %q %v", code, stderr, requests)
	}
}
