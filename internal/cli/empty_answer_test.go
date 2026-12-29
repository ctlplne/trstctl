// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// A server that has nothing to add answers with no body. The person who typed the
// command still learns that it worked, and a script's standard output stays empty.
func TestCLIConfirmsACommandThatTheServerAnswersWithNothing(t *testing.T) {
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	t.Cleanup(srv.Close)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client(), Token: "in-the-environment"}
	args := []string{"access", "tokens", "revoke", "11111111-1111-1111-1111-111111111111", "--force"}

	if code, stdout, stderr := run(t, args, env, ""); code != 0 || stdout != "" || stderr != "access tokens revoke: done\n" {
		t.Fatalf("code=%d stdout=%q stderr=%q, want a confirmation on standard error only", code, stdout, stderr)
	}
	status = http.StatusBadGateway
	if code, _, stderr := run(t, args, env, ""); code != 1 || strings.Contains(stderr, "done") || !strings.Contains(stderr, "status 502") {
		t.Fatalf("code=%d stderr=%q, want a failure without a confirmation", code, stderr)
	}
}
