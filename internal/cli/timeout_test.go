// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A server on a busy host needed longer than the 30 seconds that the CLI waited, and nothing
// could change them. The operator reads what became of the change and how to go on.
func TestAnAnswerThatDoesNotComeSaysHowToGoOn(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	run := func(args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := Run(t.Context(), append([]string{"--timeout", "100ms"}, args...), Env{Server: srv.URL, Token: "t"}, strings.NewReader("{}"), &stdout, &stderr); code != 1 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		return stderr.String()
	}
	change := run("owners", "create", "-f", "-")
	if !strings.Contains(change, "may still finish this change") || !regexp.MustCompile(`--idempotency-key cli-[0-9a-f]{32}`).MatchString(change) {
		t.Errorf("after a change: %s", change)
	}
	read := run("owners", "list")
	if strings.Contains(read, "idempotency") || !strings.Contains(read, "--timeout") {
		t.Errorf("after a read: %s", read)
	}
}

func TestTheTimeoutOfARequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		env     Env
		command time.Duration
		want    time.Duration
	}{
		{"default", Env{}, 0, 2 * time.Minute},
		{"a command that takes longer", Env{}, 10 * time.Minute, 10 * time.Minute},
		{"the setting", Env{Timeout: 20 * time.Second}, 0, 20 * time.Second},
		{"the setting does not cut a long command", Env{Timeout: 5 * time.Minute}, 10 * time.Minute, 10 * time.Minute},
		{"the flag does", Env{Timeout: 5 * time.Second, timeoutFlag: true}, 10 * time.Minute, 5 * time.Second},
	} {
		client, err := baseHTTPClientForEnv(tc.env, "", tc.command)
		if err != nil || client.Timeout != tc.want {
			t.Errorf("%s: %s (%v), want %s", tc.name, client.Timeout, err, tc.want)
		}
	}
	for raw, want := range map[string]time.Duration{"": 0, "90s": 90 * time.Second, " 5m ": 5 * time.Minute, "5": -1, "-1s": -1, "soon": -1} {
		got, err := ParseTimeout(raw)
		if (err != nil) != (want < 0) || err == nil && got != want {
			t.Errorf("TRSTCTL_TIMEOUT=%q: %s %v", raw, got, err)
		}
	}
}
