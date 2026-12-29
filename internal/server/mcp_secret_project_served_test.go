// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestServedMCPSecretProjectPlanResults(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAIEnabled(), withSecretsEnabled(t, nil), func(d *Deps) { d.AIRateMax = 48 })
	registerServedTenant(t, h, "Secret plans")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "administrator", "secrets:read", "secrets:write", "access:write")
	member := seedScopedTokenSubject(t, h.store, h.tenant, "member", "secrets:read", "secrets:write")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "other", "secrets:read", "secrets:write")
	unrelated := seedScopedTokenSubject(t, h.store, h.tenant, "unrelated", "owners:read")
	const project = "private-restore"
	const name = project + "/training/private-field"
	const base = "/api/v1/secrets/projects"
	const storePath = "/api/v1/secrets/store"
	const placeholder = "fixture-noncredential"
	send := func(token, method, path, key string, body any, want int) []byte {
		t.Helper()
		code, raw := doBearer(t, h.ts, method, path, token, key, body)
		if code != want {
			t.Fatalf("%s returned %d, want %d", key, code, want)
		}
		return raw
	}
	send(admin, http.MethodPost, base, "new-project", map[string]any{"admins": []string{"administrator"}, "slug": project, "environments": []map[string]any{{"slug": "training"}, {"slug": "production", "restricted": true}}}, 201)
	send(admin, http.MethodPut, base+"/"+project+"/members/member", "member", map[string]any{"role": "developer", "environments": []string{"production"}}, 200)
	created := send(member, http.MethodPost, storePath, "create", map[string]string{"name": name, "value": placeholder}, 201)
	var first struct {
		At time.Time `json:"updated_at"`
	}
	if json.Unmarshal(created, &first) != nil || first.At.IsZero() {
		t.Fatal("missing stored timestamp")
	}
	at := first.At
	send(member, http.MethodPut, storePath+"/"+name, "update", map[string]string{"value": placeholder + "-next"}, 200)
	before, err := h.store.GetSecret(t.Context(), h.tenant, name)
	if err != nil || before.Version != 2 {
		t.Fatal("missing native version")
	}
	for _, tc := range []struct {
		action string
		body   map[string]any
		field  string
		other  int
	}{
		{"promotion", map[string]any{"from": "training", "to": "production"}, "create", 403},
		{"restore", map[string]any{"environment": "training", "at": at}, "restore", 200},
		{"restore", map[string]any{"environment": "production", "at": at}, "", 403},
	} {
		operation := "rest_preview_secret_" + tc.action
		for _, user := range []struct {
			token  string
			status int
		}{{member, 200}, {other, tc.other}, {unrelated, 403}} {
			args := map[string]any{"path_params": map[string]string{"project": project}, "body": tc.body}
			status, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+operation, user.token, args)
			if status != user.status {
				t.Fatalf("%s returned %d, expected %d", operation, status, user.status)
			}
			for _, private := range []string{project, "private-field", placeholder, "plan_digest\":", "production", "training"} {
				if bytes.Contains(raw, []byte(private)) {
					t.Fatal("project data in MCP response")
				}
			}
			if user.status != 200 {
				continue
			}
			native := send(user.token, http.MethodPost, base+"/"+project+"/"+tc.action+"s/preview", "preview-"+tc.action, tc.body, 200)
			var reference struct {
				Digest  string `json:"plan_digest"`
				Changes int    `json:"changes"`
			}
			if json.Unmarshal(native, &reference) != nil || reference.Digest == "" || bytes.Contains(raw, []byte(reference.Digest)) {
				t.Fatal("native digest missing or exposed")
			}
			var result mcpToolResult
			if json.Unmarshal(raw, &result) != nil || result.Sufficient == nil || !*result.Sufficient || len(result.Findings) != 1 || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 {
				t.Fatalf("%s omitted typed counts", operation)
			}
			a := result.Findings[0].Attributes
			if tc.field != "" {
				if a[tc.field] != "1" || a["changes"] != "1" || reference.Changes != 1 {
					t.Fatal("expected one native planned change")
				}
			} else if a["changes"] != "0" || reference.Changes != 0 {
				t.Fatal("empty scope produced changes")
			}
		}
	}
	after, err := h.store.GetSecret(t.Context(), h.tenant, name)
	if err != nil || after.Version != before.Version {
		t.Fatal("preview advanced a secret")
	}
}

// Whether a secret exists in an environment that the caller may not write is not theirs to
// learn: a name that exists and one that does not get the same refusal, and nobody is asked.
func TestServedMCPDoesNotSayWhichRestrictedSecretsExist(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), withSecretsEnabled(t, nil), func(d *Deps) { d.AIRateMax = 48 })
	registerServedTenant(t, h, "Restricted names")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "administrator", "secrets:read", "secrets:write", "access:read", "access:write")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "other", "secrets:read", "secrets:write")
	send := func(method, path, key string, body any, want int) {
		t.Helper()
		if code, raw := doBearer(t, h.ts, method, path, admin, key, body); code != want {
			t.Fatalf("%s returned %d, want %d: %s", key, code, want, raw)
		}
	}
	send(http.MethodPost, "/api/v1/secrets/projects", "new-project", map[string]any{"slug": "payroll", "admins": []string{"administrator"},
		"environments": []map[string]any{{"slug": "production", "restricted": true}}}, http.StatusCreated)
	send(http.MethodPut, "/api/v1/secrets/projects/payroll/members/administrator", "member", map[string]any{"role": "admin", "environments": []string{"production"}}, http.StatusOK)
	send(http.MethodPost, "/api/v1/secrets/store", "create", map[string]string{"name": "payroll/production/there", "value": "fixture-noncredential"}, http.StatusCreated)

	for _, tool := range []string{"rest_delete_secret", "rest_rotate_secret"} {
		answers := map[string]string{}
		for _, name := range []string{"there", "missing"} {
			args := map[string]any{"path_params": map[string]string{"name": "payroll/production/" + name}}
			if tool == "rest_rotate_secret" {
				args["body"] = map[string]string{"value": "fixture-noncredential-next"}
			}
			code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, other, tool+name, args)
			if code != http.StatusForbidden {
				t.Errorf("%s of %q by somebody without the right = %d %s", tool, name, code, raw)
			}
			answers[name] = string(raw)
		}
		if answers["there"] != answers["missing"] {
			t.Errorf("%s tells the two apart:\n%s\n%s", tool, answers["there"], answers["missing"])
		}
	}
	if code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", admin, "", nil); code != http.StatusOK || bytes.Contains(raw, []byte("resource_kind")) {
		t.Errorf("a person was asked: %d %s", code, raw)
	}
}
