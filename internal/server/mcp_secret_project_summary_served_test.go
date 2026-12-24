// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestServedMCPSecretProjectSummary(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAIEnabled(), withSecretsEnabled(t, nil), func(d *Deps) { d.AIRateMax = 32 })
	registerServedTenant(t, h, "Project summary")
	// Permission errors refer to an administrator. Give the fixture unique names
	// so the test detects actual subject disclosure on success and denial.
	const adminSubject = "summary-private-administrator-91"
	const memberSubject = "summary-project-member-92"
	admin := seedScopedTokenSubject(t, h.store, h.tenant, adminSubject, "secrets:read", "secrets:write", "access:write")
	member := seedScopedTokenSubject(t, h.store, h.tenant, memberSubject, "secrets:read", "secrets:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "observer", "secrets:read")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "unrelated", "owners:read")
	const project = "summary-private"
	const base = "/api/v1/secrets/projects"
	const value = "summary-noncredential"
	setup := func(method, path, key string, body any, want int) {
		t.Helper()
		code, _ := doBearer(t, h.ts, method, path, admin, key, body)
		if code != want {
			t.Fatalf("%s returned %d, expected %d", key, code, want)
		}
	}
	setup(http.MethodPost, base, "project", map[string]any{"admins": []string{adminSubject}, "slug": project, "environments": []map[string]any{{"slug": "training"}, {"slug": "production", "restricted": true}}}, 201)
	setup(http.MethodPut, base+"/"+project+"/members/"+memberSubject, "member", map[string]any{"role": "developer", "environments": []string{"production"}}, 200)
	for _, env := range []string{"training", "production"} {
		code, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/secrets/store", member, "item-"+env, map[string]string{"name": project + "/" + env + "/private-field", "value": value})
		if code != 201 {
			t.Fatalf("fixture creation returned %d", code)
		}
	}
	for _, tc := range []struct {
		token, visible, hidden string
		want                   int
		complete               bool
	}{{member, "2", "0", 200, true}, {reader, "1", "1", 200, false}, {other, "", "", 403, false}} {
		args := map[string]any{"path_params": map[string]string{"project": project}}
		status, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_get_secret_project", tc.token, args)
		if status != tc.want {
			t.Fatalf("project returned %d, want %d", status, tc.want)
		}
		for _, s := range []string{project, "training", "production", "private-field", value, adminSubject, memberSubject} {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatal("raw project detail escaped")
			}
		}
		if status == 200 && bytes.Contains(raw, []byte("administrator")) {
			t.Fatal("unexpected account detail in project summary")
		}
		if status != 200 {
			continue
		}
		var out mcpToolResult
		if len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || json.Unmarshal(raw, &out) != nil || out.Sufficient == nil || *out.Sufficient != tc.complete || len(out.Findings) != 1 {
			t.Fatal("missing or misleading coverage")
		}
		a := out.Findings[0].Attributes
		if a["visible_secrets"] != tc.visible || a["hidden_environments"] != tc.hidden || a["environments"] != "2" {
			t.Fatal("wrong scoped counts")
		}
	}
}
