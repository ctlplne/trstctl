// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestOwnerExpiryCoverageCommands(t *testing.T) {
	const revision = "2a4bfad5-476c-4e6d-bac1-0d3985e5a394"
	for _, tc := range []struct{ name, body string }{
		{"show", ""},
		{"assign", `{"action":"assign","responder_id":"ea0759bf-a628-46d0-8de3-c0d69b02674c","previous_revision":"` + revision + `"}`},
		{"clear", `{"action":"clear","previous_revision":"` + revision + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			srv := mockServer(t, http.StatusOK, `{"revision":"`+revision+`"}`, &got)
			env := cli.Env{Server: srv.URL, Token: "owner-token", Tenant: "tenant-1", HTTPClient: srv.Client(), IdempotencyKey: "reviewed-change"}
			args := []string{"owners", "expiry-coverage", "show"}
			method, key := http.MethodGet, ""
			if tc.body != "" {
				args = []string{"owners", "expiry-coverage", "set", "-f", "-"}
				method, key = http.MethodPut, env.IdempotencyKey
			}
			code, _, stderr := run(t, args, env, tc.body)
			if code != 0 || got.Method != method || got.Path != "/api/v1/ownership/expiry-coverage" {
				t.Fatalf("exit=%d %s %s stderr=%s", code, got.Method, got.Path, stderr)
			}
			if got.Header.Get("Idempotency-Key") != key || got.Header.Get("Authorization") != "Bearer owner-token" || got.Header.Get("X-Tenant-ID") != "tenant-1" {
				t.Fatal("request lost tenant, authority or retry semantics")
			}
			if tc.body == "" && len(got.Body) > 0 || tc.body != "" && !sameJSON(got.Body, []byte(tc.body)) {
				t.Fatal("request changed the reviewed action or revision")
			}
		})
	}
}
