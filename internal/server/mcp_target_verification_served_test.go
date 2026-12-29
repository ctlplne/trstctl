// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPVerificationTargetSummary(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	const other = "9a44fa4a-d2d8-47ce-8275-5d525be031e9"
	registerServedTenantID(t, h, other, "unrelated target")
	reader := seedScopedToken(t, h.store, h.tenant, "connectors:read")
	neighbor := seedScopedToken(t, h.store, other, "connectors:read")
	restricted := seedScopedToken(t, h.store, h.tenant, "owners:read")
	cfg, err := json.Marshal(map[string]string{"verify_address": "127.0.0.1:8443", "verify_server_name": "private.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	target, err := h.srv.orch.UpsertDeploymentTarget(t.Context(), h.tenant, store.DeploymentTarget{Name: "private-target", Type: "nginx", Config: cfg, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := aiReq(t, h, http.MethodGet, "/api/v1/connectors/targets/"+target.ID+"/verification-suggestions", reader, nil)
	if code != 200 || !bytes.Contains(raw, []byte("127.0.0.1:8443")) || !bytes.Contains(raw, []byte(`"suggestions":[]`)) {
		t.Fatal("native target not ready")
	}
	const tool = "rest_list_verification_address_suggestions"
	call := func(token string, want int) {
		t.Helper()
		code, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, map[string]any{"path_params": map[string]string{"id": target.ID}})
		if code != want || bytes.Contains(body, []byte("127.0.0.1")) || bytes.Contains(body, []byte("private.")) {
			t.Fatalf("wanted %d and no address, status %d", want, code)
		}
		if code != 200 {
			return
		}
		var result mcpToolResult
		if len(mcpSchemaProblems(t, mcpserver.ResultSchema(), body)) != 0 || json.Unmarshal(body, &result) != nil || len(result.Findings) != 1 || result.Sufficient == nil || *result.Sufficient {
			t.Fatal("invalid result")
		}
		a := result.Findings[0].Attributes
		if a["configured"] != "true" || a["target_id"] != target.ID || a["suggestion_count"] != "0" {
			t.Fatal("empty suggestions and configured verification were confused")
		}
	}
	call(reader, 200)
	call(neighbor, 404)
	call(restricted, 403)
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("missing read audit")
	}
}
