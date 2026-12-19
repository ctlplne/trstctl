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

func TestServedMCPDynamicLeaseReads(t *testing.T) {
	const configured = "22222222-2222-4222-8222-222222222259"
	h := newServedHarness(t, config.Protocols{}, withAIEnabled(), withSecretsEnabled(t, nil), func(d *Deps) {
		d.AIRateMax = 60
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {&leaseRotationDouble{}}, configured: {&leaseRotationDouble{}}}
	})
	registerServedTenant(t, h, "temporary credentials")
	startServedExternalCADispatcher(t, h)
	const other = "22222222-2222-4222-8222-222222222258"
	registerServedTenantID(t, h, other, "another tenant")
	registerServedTenantID(t, h, configured, "separate service")
	outsider := seedScopedToken(t, h.store, configured, "secrets:read")
	op := seedScopedTokenSubject(t, h.store, h.tenant, "private-operator", "secrets:read", "secrets:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "private-reader", "secrets:read")
	denied := seedScopedToken(t, h.store, h.tenant, "owners:read")
	neighbor := seedScopedToken(t, h.store, other, "secrets:read")
	const catalog = "rest_list_dynamic_secret_providers"
	const list = "rest_list_my_dynamic_secret_leases"
	const detail = "rest_get_dynamic_secret_lease"
	const preview = "rest_preview_dynamic_secret_lease"
	type result struct {
		mcpToolResult
		Next      string `json:"next_cursor"`
		Truncated bool   `json:"truncated"`
	}
	call := func(token, tool string, args map[string]any, want int) result {
		t.Helper()
		if args == nil {
			args = map[string]any{}
		}
		code, b := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, args)
		if code != want {
			t.Fatalf("%s HTTP %d, want %d", tool, code, want)
		}
		var p result
		for _, s := range []string{"dsn-for-", "role-lease-", "private-operator", "private-reader", "request_fingerprint", "configuration_revision", "backend_ref", "requested_by", "rev-a201"} {
			if bytes.Contains(b, []byte(s)) {
				t.Fatalf("%s returned a private field", tool)
			}
		}
		if want == 200 && (json.Unmarshal(b, &p) != nil || p.Tool != tool || p.Sufficient == nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), b)) != 0) {
			t.Fatalf("%s did not return structured evidence", tool)
		}
		return p
	}
	call(denied, catalog, nil, 403)
	if p := call(reader, catalog, nil, 200); len(p.Findings) != 1 || p.Findings[0].Attributes["provider"] != "pg-double" || p.Findings[0].Attributes["allowed_roles"] != "reporting" {
		t.Fatal("wrong provider catalog")
	}
	if p := call(neighbor, catalog, nil, 200); len(p.Findings) != 0 || !*p.Sufficient {
		t.Fatal("another tenant saw this catalog")
	}
	body := map[string]any{"provider": "pg-double", "role": "reporting", "ttl_seconds": 600}
	args := map[string]any{"body": body}
	call(reader, preview, args, 403)
	for range 2 {
		p := call(op, preview, args, 200)
		if len(p.Findings) != 1 || p.Findings[0].Attributes["effective_ttl_seconds"] != "600" || p.Findings[0].Attributes["effect_free"] != "true" {
			t.Fatal("preview differs from the request")
		}
	}
	if p := call(op, list, nil, 200); len(p.Findings) != 0 || !*p.Sufficient {
		t.Fatal("preview created a lease")
	}
	var ids []string
	for _, key := range []string{"first-reader", "second-reader"} {
		code, b := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/leases", op, key, body)
		var lease struct {
			ID string `json:"id"`
		}
		if code != 201 || json.Unmarshal(b, &lease) != nil || lease.ID == "" {
			t.Fatalf("issue HTTP %d", code)
		}
		ids = append(ids, lease.ID)
	}
	if p := call(reader, list, nil, 200); len(p.Findings) != 0 {
		t.Fatal("a different reader saw the operator's history")
	}
	call(op, list, map[string]any{"query": map[string]string{"user": "other"}}, 400)
	call(op, list, map[string]any{"query": map[string]string{"cursor": "not-a-cursor"}}, 400)
	first := call(op, list, map[string]any{"query": map[string]string{"limit": "1"}}, 200)
	if len(first.Findings) != 1 || !first.Truncated || first.Next == "" || *first.Sufficient || first.Findings[0].Attributes["lease_id"] != ids[1] {
		t.Fatal("lost the most recent record or continuation")
	}
	second := call(op, list, map[string]any{"query": map[string]string{"limit": "1", "cursor": first.Next}}, 200)
	if len(second.Findings) != 1 || second.Truncated || second.Next != "" || !*second.Sufficient || second.Findings[0].Attributes["lease_id"] != ids[0] {
		t.Fatal("wrong final page")
	}
	path := map[string]any{"path_params": map[string]string{"lease_id": ids[0]}}
	call(denied, detail, path, 403)
	call(neighbor, detail, path, 503) // No provider configured.
	if p := call(outsider, catalog, nil, 200); len(p.Findings) != 1 {
		t.Fatal("missing second tenant provider")
	}
	if p := call(outsider, list, nil, 200); len(p.Findings) != 0 {
		t.Fatal("cross-tenant access to history")
	}
	call(outsider, detail, path, 404)
	if p := call(op, detail, path, 200); len(p.Findings) != 1 || p.Findings[0].Attributes["lease_state"] != "active" || p.Findings[0].Attributes["provider"] != "pg-double" {
		t.Fatal("wrong active lease")
	}
	code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/leases/"+ids[0]+"/revoke", op, "end-reader", map[string]any{})
	if code != 200 {
		t.Fatalf("revoke HTTP %d", code)
	}
	if p := call(op, detail, path, 200); len(p.Findings) != 1 || p.Findings[0].Attributes["lease_state"] != "revoked" || p.Findings[0].Attributes["revocation_status"] == "" {
		t.Fatal("lost removal status")
	}
}
