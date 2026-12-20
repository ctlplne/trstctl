// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestServedMCPBrokerInventory(t *testing.T) {
	pgDSN, stop := startPAMPostgres(t)
	defer stop()
	ref := pamPostgresAdminFileRef(t, pgDSN)
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) {
		d.AIRateMax = 30
		wirePAMPostgresProvider(d, ref, time.Minute)
		d.PAM = PAMConfig{Enabled: true, RequiredApprovals: 2, Attestors: []attest.Attestor{servedPAMAttestor{}}}
	})
	const other = "22222222-2222-4222-8222-222222222345"
	registerServedTenantID(t, h, other, "alternate broker directory")
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "private-registrar", "access:read", "access:targets.write")
	denied := seedScopedToken(t, h.store, h.tenant, "owners:read")
	reader := seedScopedToken(t, h.store, h.tenant, "access:read")
	neighbor := seedScopedToken(t, h.store, other, "access:read")
	input := map[string]any{"id": "catalog-db", "target_type": "postgres", "provider_id": "pam-pg-provider", "allowed_roles": []string{"readonly"}}
	if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/targets", operator, "mcp-inventory-register", input); code != 201 {
		t.Fatalf("register target: HTTP %d", code)
	}
	const targets = "rest_list_pam_targets"
	for _, tool := range []string{targets, "rest_list_pam_checkouts", "rest_list_pam_emergency_grants"} {
		path := "/api/v1/mcp/tools/" + tool
		if code, _ := aiReq(t, h, http.MethodPost, path, denied, map[string]any{}); code != 403 {
			t.Fatalf("%s directory-only HTTP %d", tool, code)
		}
		if code, _ := aiReq(t, h, http.MethodPost, path, reader, map[string]any{"query": map[string]string{"limit": "1"}}); code != 400 {
			t.Fatalf("%s ignored unsupported limit, HTTP %d", tool, code)
		}
		for _, who := range []struct {
			token string
			local bool
		}{{reader, true}, {neighbor, false}} {
			status, body := aiReq(t, h, http.MethodPost, path, who.token, map[string]any{})
			var result mcpToolResult
			if status != 200 || json.Unmarshal(body, &result) != nil || result.Tool != tool || result.Sufficient == nil || !*result.Sufficient || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), body)) != 0 {
				t.Fatalf("%s failed to return complete inventory, HTTP %d", tool, status)
			}
			for _, hidden := range []string{"private-registrar", "pam-pg-provider", "readonly", "registered_by", "allowed_roles"} {
				if bytes.Contains(body, []byte(hidden)) {
					t.Fatalf("%s included a private field", tool)
				}
			}
			if who.local && tool == targets {
				if len(result.Findings) != 1 || result.Findings[0].Kind != "pam_target" || result.Findings[0].Attributes["target_id"] != "catalog-db" || result.Findings[0].Attributes["enabled"] != "true" {
					t.Fatal("target omitted or mismatched")
				}
			} else if len(result.Findings) != 0 || bytes.Contains(body, []byte("catalog-db")) {
				t.Fatal("wrong tenant or collection")
			}
		}
	}
}
