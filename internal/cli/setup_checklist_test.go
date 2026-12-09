// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

func TestFirstRunCLIReadsAndUpdatesTheServedTenantChecklist(t *testing.T) {
	for _, tc := range []struct{ command, method, path, body string }{
		{"setup checklist show", "GET", "/api/v1/setup/checklist", ""},
		{"tenant name set", "PUT", "/api/v1/tenant/name", `{"name":"Example"}`},
		{"setup issuer set", "PUT", "/api/v1/setup/checklist/issuer", `{"source":"external","id":"chosen-issuer"}`},
		{"setup key-backup confirm", "POST", "/api/v1/setup/key-backup/confirm", `{"confirmed":true}`},
		{"setup checklist completion", "PUT", "/api/v1/setup/checklist/completion", `{"completed":false}`},
	} {
		t.Run(tc.command, func(t *testing.T) {
			var got capture
			srv := mockServer(t, http.StatusOK, `{"organization_name":"Example"}`, &got)
			env := cli.Env{Server: srv.URL, Token: "checklist-test", HTTPClient: srv.Client(), IdempotencyKey: "setup-retry"}
			args := strings.Fields(tc.command)
			wantKey := ""
			if tc.body != "" {
				args = append(args, "-f", "-")
				wantKey = env.IdempotencyKey
			}
			code, out, stderr := run(t, args, env, tc.body)
			if code != 0 || stderr != "" || !strings.Contains(out, "Example") {
				t.Fatalf("exit=%d stderr=%q output=%q", code, stderr, out)
			}
			if got.Method != tc.method || got.Path != tc.path || got.Header.Get("Idempotency-Key") != wantKey || string(got.Body) != tc.body {
				t.Fatalf("unexpected request %s %s, key=%q body=%q", got.Method, got.Path, got.Header.Get("Idempotency-Key"), got.Body)
			}
		})
	}
}
