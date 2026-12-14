// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
)

// TestServedMCPNoContentResult checks the client's actual JSON-RPC response
// against an independent read through the owner API. A successful deletion
// must return one structured receipt even though the inner route has no body.
func TestServedMCPNoContentResult(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	token := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "graph:read")
	id := servedCreateID(t, h, token, "mcp-test-create-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "disposable-mcp-owner"})
	owner := func() int {
		status, _ := doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+id, token, "", nil)
		return status
	}
	if code := owner(); code != http.StatusOK {
		t.Fatalf("read before delete = %d", code)
	}
	var in, out bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"qa","version":"1"}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rest_delete_owner","arguments":{"path_params":{"id":"` + id + `"},"idempotency_key":"mcp-delete-disposable-owner"}}}` + "\n")
	env := cli.Env{Server: h.ts.URL, Token: token, Tenant: h.tenant, HTTPClient: h.ts.Client()}
	if code := cli.Run(t.Context(), []string{"mcp", "serve"}, env, &in, &out, io.Discard); code != 0 {
		t.Fatalf("MCP bridge exit %d", code)
	}
	dec := json.NewDecoder(&out)
	var init struct {
		ID     int
		Result json.RawMessage
	}
	if err := dec.Decode(&init); err != nil || init.ID != 1 || len(init.Result) == 0 {
		t.Fatal("MCP initialization failed")
	}
	var call struct {
		ID     int
		Error  json.RawMessage
		Result struct {
			IsError           bool
			StructuredContent json.RawMessage
		}
	}
	if err := dec.Decode(&call); err != nil || call.ID != 2 || len(call.Error) > 0 || call.Result.IsError {
		t.Fatal("MCP call did not succeed")
	}
	if code := owner(); code != http.StatusNotFound {
		t.Fatalf("read after delete = %d, want 404", code)
	}
	raw := call.Result.StructuredContent
	if len(raw) == 0 {
		t.Fatal("owner was removed but the CLI returned no structuredContent")
	}
	if problems := mcpSchemaProblems(t, mcpserver.ResultSchema(), raw); len(problems) != 0 {
		t.Fatalf("structuredContent failed %d result schema checks", len(problems))
	}
	var result struct {
		Schema, Tool, Text string
		Findings           []mcpserver.Finding
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Schema != mcpserver.ResultSchemaID || result.Tool != "rest_delete_owner" || !strings.Contains(result.Text, "204") || len(result.Findings) != 1 || result.Findings[0].Kind != "rest_response" {
		t.Fatalf("owner removed but receipt is missing or incorrect (schema match %t, tool match %t, status 204 reported %t, findings %d)", result.Schema == mcpserver.ResultSchemaID, result.Tool == "rest_delete_owner", strings.Contains(result.Text, "204"), len(result.Findings))
	}
	status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_delete_owner", token, "mcp-delete-disposable-owner", map[string]any{"path_params": map[string]string{"id": id}})
	if status != http.StatusOK || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), body)) != 0 {
		t.Fatalf("MCP replay status %d, want 200 with a schema-valid receipt", status)
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("no MCP audit record for the completed operation")
	}
}
