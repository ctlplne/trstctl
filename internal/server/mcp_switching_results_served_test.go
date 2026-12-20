// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
)

func TestServedMCPSwitchingResults(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled(), func(d *Deps) { d.AIRateMax = 5 })
	h.tenant = uuid.NewString()
	registerServedTenant(t, h, "Read imported evidence")
	writer := seedScopedTokenSubject(t, h.store, h.tenant, "planner", "certs:write", "certs:read", "connectors:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "reader", "certs:read")
	unrelated := seedScopedTokenSubject(t, h.store, h.tenant, "unrelated", "owners:read")
	other := uuid.NewString()
	registerServedTenantID(t, h, other, "Separate import owner")
	neighbor := seedScopedTokenSubject(t, h.store, other, "neighbor", "certs:read")
	const api = "/api/v1/switching/imports"
	const mcp = "/api/v1/mcp/tools/rest_"
	const hidden = "private-asset.example.test"
	fp := strings.Repeat("a", 64)
	csv := "fingerprint_sha256,Certificate Status,common_name,not_after,application\n" + fp + ",issued," + hidden + ",2020-02-01,training\n" + strings.Repeat("b", 64) + ",revoked," + hidden + ",2040-02-01,training\n"
	input := map[string]string{"name": hidden, "export": csv}
	type result struct {
		Text     string
		Findings []struct {
			Kind       string
			Attributes map[string]string
		}
		Next       string `json:"next_cursor"`
		Truncated  bool
		Sufficient *bool
	}
	tool := func(token, op string, args map[string]any, status int) result {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodPost, mcp+op, token, "", args)
		if code != status {
			t.Fatalf("%s HTTP %d, want %d", op, code, status)
		}
		var out result
		if code == http.StatusOK {
			if json.Unmarshal(raw, &out) != nil || out.Sufficient == nil || strings.Contains(string(raw), "rest_response") {
				t.Fatalf("%s is missing selected results", op)
			}
			if strings.Contains(string(raw), hidden) || strings.Contains(string(raw), fp) || strings.Contains(string(raw), "training") {
				t.Fatal("import details leaked")
			}
		}
		return out
	}
	preview := tool(writer, "preview_switching_import", map[string]any{"body": input}, http.StatusOK)
	if len(preview.Findings) != 1 || preview.Findings[0].Attributes["withheld"] != "1" || preview.Findings[0].Attributes["expired"] != "1" {
		t.Fatal("wrong preview totals")
	}
	tool(reader, "preview_switching_import", map[string]any{"body": input}, http.StatusForbidden)
	initial := tool(reader, "list_switching_imports", nil, http.StatusOK)
	if !*initial.Sufficient || len(initial.Findings) != 0 {
		t.Fatal("a preview must not create an import")
	}
	code, raw := doBearer(t, h.ts, http.MethodPost, api+"/preview", writer, "", input)
	var current struct{ Digest string }
	if code != http.StatusOK || json.Unmarshal(raw, &current) != nil || current.Digest == "" {
		t.Fatalf("direct preview HTTP %d", code)
	}
	input["preview_digest"] = current.Digest
	code, raw = doBearer(t, h.ts, http.MethodPost, api, writer, "reviewed-source", input)
	var imported struct{ ID string }
	if code != http.StatusCreated || json.Unmarshal(raw, &imported) != nil || imported.ID == "" {
		t.Fatalf("direct apply HTTP %d", code)
	}
	applySwitchingImportsPass(t, h, t.Context())
	id := map[string]string{"id": imported.ID}
	args := map[string]any{"path_params": id}
	one := tool(reader, "get_switching_import", args, http.StatusOK)
	if len(one.Findings) != 1 || one.Findings[0].Attributes["import_id"] != imported.ID || one.Findings[0].Attributes["status"] != "completed" || one.Findings[0].Attributes["rows_recorded"] != "2" {
		t.Fatal("completed import not visible")
	}
	tool(unrelated, "get_switching_import", args, http.StatusForbidden)
	tool(neighbor, "get_switching_import", args, http.StatusNotFound)
	page := func(q map[string]string, want int) result {
		t.Helper()
		return tool(reader, "list_switching_import_rows", map[string]any{"path_params": id, "query": q}, want)
	}
	first := page(map[string]string{"limit": "1"}, http.StatusOK)
	if len(first.Findings) != 1 || first.Findings[0].Attributes["outcome"] != "expired" || first.Next != "2" || !first.Truncated || *first.Sufficient {
		t.Fatal("first page dropped its continuation")
	}
	last := page(map[string]string{"limit": "2", "after": first.Next, "outcome": "withheld"}, http.StatusOK)
	if len(last.Findings) != 1 || last.Findings[0].Attributes["row_number"] != "3" || last.Next != "" || !*last.Sufficient {
		t.Fatal("row filter or continuation did not match")
	}
	none := page(map[string]string{"watch_status": "unreachable"}, http.StatusOK)
	if len(none.Findings) > 0 || !*none.Sufficient {
		t.Fatal("unobserved endpoint presented as failed")
	}
	page(map[string]string{"outcome": " "}, http.StatusBadRequest)
	page(map[string]string{"after": "invalid"}, http.StatusBadRequest)
	wave := map[string]any{"path_params": id, "body": map[string]any{"name": hidden, "assignments": []any{map[string]any{"row_number": 2, "target_id": uuid.NewString()}}}}
	tool(reader, "preview_switching_wave", wave, http.StatusForbidden)
	plan := tool(writer, "preview_switching_wave", wave, http.StatusOK)
	if len(plan.Findings) != 1 || plan.Findings[0].Attributes["excluded"] != "1" || plan.Findings[0].Attributes["planned"] != "0" {
		t.Fatal("expired source included in transfer")
	}
	history := tool(reader, "list_switching_waves", args, http.StatusOK)
	if len(history.Findings) != 0 || !*history.Sufficient || !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("preview changed renewal ownership or omitted audit")
	}
}
