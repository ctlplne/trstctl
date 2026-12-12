// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"net/url"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestApplicationInventoryAndComparisonUseReadOnlyRoutes(t *testing.T) {
	var got capture
	srv := mockServer(t, http.StatusOK, `{"identities":[]}`, &got)
	env := cli.Env{Server: srv.URL, Token: "fixture", Tenant: "tenant-a", HTTPClient: srv.Client()}
	if code, _, _ := run(t, []string{"cbom", "application"}, env, ""); code == 0 || got.Method != "" {
		t.Fatal("unscoped query sent")
	}
	code, _, stderr := run(t, []string{"cbom", "application", "--application-id", "orders + api"}, env, "")
	q, err := url.ParseQuery(got.Query)
	if code != 0 || err != nil || q.Get("application_id") != "orders + api" || got.Method != http.MethodGet || got.Path != "/api/v1/cbom/application" || got.Header.Get("Idempotency-Key") != "" {
		t.Fatalf("lookup exit=%d %s", code, stderr)
	}
	body := "{\n  \"version\": 1, \"complete\": false\n}\n"
	code, _, stderr = run(t, []string{"cbom", "compare-live", "-f", "-"}, env, body)
	if code != 0 || got.Method != http.MethodPost || got.Path != "/api/v1/cbom/application/compare" || string(got.Body) != body || got.Header.Get("Idempotency-Key") != "" {
		t.Fatalf("read-only compare changed catalog bytes or request, exit=%d %s", code, stderr)
	}
}
