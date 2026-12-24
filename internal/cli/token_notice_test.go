// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cli"
)

// A script's log is where somebody sees that its token has to be replaced. The note goes to
// standard error, so the answer on standard output stays the JSON it was.
func TestCLISaysThatItsTokenEnds(t *testing.T) {
	ends := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if ends != "" {
			w.Header().Set("Trstctl-Token-Expires", ends)
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	t.Cleanup(srv.Close)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client(), Token: "in-the-environment"}
	args := []string{"access", "tokens", "list"}

	code, answer, stderr := run(t, args, env, "")
	if code != 0 || stderr != "" {
		t.Fatalf("a token that lasts: code=%d stderr=%q", code, stderr)
	}
	for left, want := range map[time.Duration]string{
		5*24*time.Hour + time.Minute: "in 5 days",
		30*time.Hour + time.Minute:   "in 30 hours",
	} {
		ends = time.Now().Add(left).UTC().Format(time.RFC3339)
		code, stdout, stderr := run(t, args, env, "")
		if code != 0 || stdout != answer {
			t.Errorf("the note changed the answer: code=%d stdout=%q, want %q", code, stdout, answer)
		}
		if !strings.Contains(stderr, "this API token ends") || !strings.Contains(stderr, want) || strings.Count(stderr, "\n") != 1 {
			t.Errorf("stderr = %q, want one line that says %q", stderr, want)
		}
	}
}

// A certificate that names no revocation address is the operator's to repair, so the
// note the server sends with the answer reaches standard error, once.
func TestCLISaysWhatTheServerNotesWithAnAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trstctl-Notice", "Certificates name no revocation address; set ca.hierarchy_revocation_base_url.")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	t.Cleanup(srv.Close)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client(), Token: "in-the-environment"}
	code, stdout, stderr := run(t, []string{"access", "tokens", "list"}, env, "")
	if code != 0 || stdout == "" || !strings.Contains(stderr, "note: Certificates name no revocation address") || strings.Count(stderr, "\n") != 1 {
		t.Fatalf("code=%d stdout=%q stderr=%q; want the note on one line of standard error", code, stdout, stderr)
	}
}
