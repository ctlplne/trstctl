// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

const projectReadDenyPolicy = `package trstctl.abac
default deny := false
deny if {
	input.permission == "secrets:read"
	input.resource.project == "payments"
	input.actor == "project-reader"
}
deny if {
	input.permission == "secrets:read"
	startswith(input.resource["request.path"], "/api/v1/secrets/store/payments/")
	input.actor == "path-reader"
}`

func TestServedSecretReferenceReadsEnforceReferencedProjectPolicy(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.EnableABAC = true
		d.ABACModule = projectReadDenyPolicy
	})
	registerServedTenant(t, h, "Secret project policy tenant")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "project-admin", "access:write", "secrets:read", "secrets:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "project-reader", "secrets:read", "secrets:write", "notifications:write")
	pathReader := seedScopedTokenSubject(t, h.store, h.tenant, "path-reader", "secrets:read", "secrets:write")
	call := func(token, key, method, path string, body any, want int) {
		t.Helper()
		status, response := secretsReqKey(t, h, method, path, token, key, body)
		if status != want {
			t.Fatalf("%s %s = HTTP %d %s, want %d", method, path, status, response, want)
		}
	}
	call(admin, "project-create", http.MethodPost, "/api/v1/secrets/projects", map[string]any{
		"slug": "payments", "environments": []any{map[string]any{"slug": "dev"}},
	}, http.StatusCreated)
	call(admin, "project-secret", http.MethodPost, "/api/v1/secrets/store", map[string]any{
		"name": "payments/dev/db", "value": "project-value",
	}, http.StatusCreated)
	call(reader, "reader-alias", http.MethodPost, "/api/v1/secrets/store", map[string]any{
		"name": "scratch", "value": "${secret.payments/dev/db}",
	}, http.StatusCreated)
	call(reader, "reader-direct", http.MethodGet, "/api/v1/secrets/store/payments/dev/db", nil, http.StatusForbidden)
	call(reader, "reader-resolve", http.MethodGet, "/api/v1/secrets/store/scratch?resolve=true", nil, http.StatusNotFound)
	call(pathReader, "path-reader-resolve", http.MethodGet, "/api/v1/secrets/store/scratch?resolve=true", nil, http.StatusNotFound)
	call(reader, "reader-preview", http.MethodPost, "/api/v1/secrets/access/preview", map[string]any{
		"name": "payments/dev/db", "env_var": "DB_PASSWORD",
	}, http.StatusForbidden)
	call(reader, "reader-reference", http.MethodPost, "/api/v1/notification-channels", map[string]any{
		"id": "webhook", "channel_type": "webhook", "label": "project pager",
		"endpoint_url": "https://notifications.example.test/hook", "credential_ref": "secret://payments/dev/db", "enabled": true,
	}, http.StatusForbidden)
	call(admin, "workspace-create", http.MethodPost, "/api/v1/secrets/projects", map[string]any{
		"slug": "workspace", "environments": []any{map[string]any{"slug": "dev"}, map[string]any{"slug": "stage"}},
	}, http.StatusCreated)
	call(reader, "workspace-link", http.MethodPost, "/api/v1/secrets/store", map[string]any{
		"name": "workspace/dev/link", "value": "${secret.payments/dev/db}",
	}, http.StatusCreated)
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/projects/workspace/promotions/preview", reader,
		"workspace-preview", map[string]any{"from": "dev", "to": "stage"})
	var plan promotionPlanView
	if status != http.StatusOK || json.Unmarshal(raw, &plan) != nil || plan.Blocked == 0 {
		t.Fatalf("promotion preview = HTTP %d %s, want blocked plan", status, raw)
	}
}
