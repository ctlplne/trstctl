// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// The guide's command for a person who leaves takes no request file.
func TestMemberOffboardNeedsNoRequestFile(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{}`, &captured)
	env := cli.Env{Server: srv.URL, Token: "admin", HTTPClient: srv.Client()}
	code, _, stderr := run(t, []string{"access", "members", "offboard", "bob", "--force"}, env, "")
	if code != 0 || captured.Path != "/api/v1/access/members/bob/offboard" || len(captured.Body) != 0 {
		t.Fatalf("exit %d %s: %s %s %q", code, stderr, captured.Method, captured.Path, captured.Body)
	}
}
