// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"trstctl.com/trstctl/internal/cli"
)

func TestDynamicLeaseHistoryCLI(t *testing.T) {
	var captured capture
	srv := mockServer(t, http.StatusOK, `{"items":[{"id":"lease-new","state":"pending"}],"next_cursor":"more"}`, &captured)
	env := cli.Env{Server: srv.URL, Token: "history-fixture", Tenant: "tenant-a", HTTPClient: srv.Client()}
	code, stdout, stderr := run(t, []string{"secrets", "leases", "list", "--limit", "5", "--cursor", "cursor-7"}, env, "")
	if code != 0 || stderr != "" || !strings.Contains(stdout, `"id": "lease-new"`) || !strings.Contains(stdout, `"next_cursor": "more"`) {
		t.Fatalf("history exit %d, missing receipt or cursor", code)
	}
	q, err := url.ParseQuery(captured.Query)
	if err != nil || q.Get("limit") != "5" || q.Get("cursor") != "cursor-7" || len(q) != 2 {
		t.Fatal("history changed paging arguments")
	}
	if captured.Method != http.MethodGet || captured.Path != "/api/v1/secrets/leases" || len(captured.Body) != 0 || captured.Header.Get("Idempotency-Key") != "" {
		t.Fatal("lease history must perform only a read")
	}
}
