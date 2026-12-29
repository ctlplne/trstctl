// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// The variable names a file, as the flag does. A token in the environment or a flag comes first.
func TestTokenFileFromTheEnvironment(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	path, other, empty := filepath.Join(dir, "token"), filepath.Join(dir, "other"), filepath.Join(dir, "empty")
	for name, content := range map[string]string{path: "from-variable\n", other: "from-flag\n", empty: "\n"} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		args []string
		env  cli.Env
		want string
	}{
		{"variable", nil, cli.Env{TokenFile: path}, "Bearer from-variable"},
		{"token first", nil, cli.Env{TokenFile: path, Token: "from-environment"}, "Bearer from-environment"},
		{"flag first", []string{"--token-file", other}, cli.Env{TokenFile: path}, "Bearer from-flag"},
	} {
		got = ""
		c.env.Server = srv.URL
		if code, _, stderr := run(t, append(c.args, "owners", "list"), c.env, ""); code != 0 || got != c.want {
			t.Errorf("%s: code %d, sent %q, want %q; stderr %s", c.name, code, got, c.want, stderr)
		}
	}
	if code, _, stderr := run(t, []string{"owners", "list"}, cli.Env{Server: srv.URL, TokenFile: empty}, ""); code != 2 || !strings.Contains(stderr, "the file that TRSTCTL_TOKEN_FILE names is empty") {
		t.Errorf("empty file: code %d, stderr %s", code, stderr)
	}
}

// Standard output often goes into another program, so the last line on standard error says why.
func TestRefusedCommandSaysWhyOnStandardError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"title":"Service Unavailable","status":503,"detail":"Configure the public agent address before minting a token.\u202e"}`))
	}))
	defer srv.Close()
	code, _, stderr := run(t, []string{"owners", "list"}, cli.Env{Server: srv.URL, Token: "t"}, "")
	if code != 1 || !strings.Contains(stderr, "error: server returned status 503: Configure the public agent address before minting a token.\n") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
}
