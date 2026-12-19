// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestOwnershipQueuePagingCLI(t *testing.T) {
	for _, tc := range []struct {
		command []string
		path    string
	}{
		{[]string{"owners", "unowned"}, "/api/v1/owners/unowned"},
		{[]string{"owners", "ownership-conflicts"}, "/api/v1/owners/ownership-conflicts"},
		{[]string{"owners", "exceptions", "list", "example-id"}, "/api/v1/identities/example-id/ownership-exceptions"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var captured capture
			srv := mockServer(t, http.StatusOK, `{"items":[],"next_cursor":"another-page"}`, &captured)
			env := cli.Env{Server: srv.URL, Token: "test-owner", Tenant: "tenant-a", HTTPClient: srv.Client()}
			code, out, stderr := run(t, append(tc.command, "--limit", "20", "--cursor", "row.position"), env, "")
			if code != 0 || stderr != "" || !strings.Contains(out, `"next_cursor": "another-page"`) {
				t.Fatalf("list exit %d, missing continuation", code)
			}
			q, err := url.ParseQuery(captured.Query)
			if err != nil || q.Get("limit") != "20" || q.Get("cursor") != "row.position" || len(q) != 2 || captured.Path != tc.path || captured.Method != "GET" || len(captured.Body) != 0 || captured.Header.Get("Idempotency-Key") != "" {
				t.Fatal("unexpected path, flags or write request")
			}
		})
	}
}
