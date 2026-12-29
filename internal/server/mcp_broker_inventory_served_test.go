// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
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

	t.Run("exact target", func(t *testing.T) {
		const tool = "rest_get_pam_target"
		const native = "/api/v1/access/targets/postgres/catalog-db"
		const path = "/api/v1/mcp/tools/" + tool
		args := map[string]any{"path_params": map[string]string{"target_type": "postgres", "id": "catalog-db"}}
		for _, tc := range []struct {
			token string
			want  int
		}{{denied, http.StatusForbidden}, {neighbor, http.StatusNotFound}, {reader, http.StatusOK}} {
			code, catalog := aiReq(t, h, http.MethodGet, "/api/v1/mcp/tools", tc.token, nil)
			var listing struct {
				Tools        []string
				Descriptions map[string]string
			}
			visible := tc.want != http.StatusForbidden
			if code != http.StatusOK || json.Unmarshal(catalog, &listing) != nil ||
				slices.Contains(listing.Tools, tool) != visible || (listing.Descriptions[tool] != "") != visible {
				t.Fatal("target lookup visibility disagrees with access:read")
			}
			if visible && (!strings.Contains(listing.Descriptions[tool], "path_params.target_type") ||
				!strings.Contains(listing.Descriptions[tool], "path_params.id") || strings.Contains(listing.Descriptions[tool], "Receipt only")) {
				t.Fatal("target lookup description does not explain both selectors")
			}
			nativeStatus, _ := aiReq(t, h, http.MethodGet, native, tc.token, nil)
			status, body := aiReq(t, h, http.MethodPost, path, tc.token, args)
			if nativeStatus != tc.want || status != tc.want {
				t.Fatalf("target lookup HTTP %d, native HTTP %d, want %d", status, nativeStatus, tc.want)
			}
			for _, hidden := range []string{"private-registrar", "pam-pg-provider", "readonly", "registered_by", "allowed_roles", "provider_id"} {
				if bytes.Contains(body, []byte(hidden)) {
					t.Fatal("target detail included a private field")
				}
			}
			if status != http.StatusOK {
				if bytes.Contains(body, []byte("pam_target:")) || bytes.Contains(body, []byte("catalog-db")) {
					t.Fatal("denied lookup returned a target")
				}
				continue
			}
			var result mcpToolResult
			if json.Unmarshal(body, &result) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), body)) != 0 ||
				result.Tool != tool || result.Sufficient == nil || !*result.Sufficient || len(result.Findings) != 1 {
				t.Fatal("missing target detail")
			}
			f := result.Findings[0]
			if f.FindingID != "pam_target:postgres:catalog-db" || f.Kind != "pam_target" ||
				f.Attributes["target_id"] != "catalog-db" || f.Attributes["target_type"] != "postgres" ||
				f.Attributes["source"] != "tenant" || f.Attributes["enabled"] != "true" || f.ObservedAt == nil {
				t.Fatal("target detail does not match the registration")
			}
		}
		for _, args := range []map[string]any{
			{"path_params": map[string]string{"id": "catalog-db"}},
			{"path_params": map[string]string{"target_type": "postgres", "id": "catalog-db", "tenant_id": other}},
		} {
			if code, _ := aiReq(t, h, http.MethodPost, path, reader, args); code != http.StatusBadRequest {
				t.Fatalf("incomplete or extra target selectors returned HTTP %d", code)
			}
		}
	})
}
