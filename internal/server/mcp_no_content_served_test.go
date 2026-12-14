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
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "independent-reviewer", "*")
	proposal := proposeOwnerDeletion(t, h, token, reviewer, id, "mcp-delete-disposable-owner")
	if !h.hasEvent(t, "mcp.tool.rest.proposed") {
		t.Fatal("missing MCP review proposal in audit")
	}
	if owner() != http.StatusOK {
		t.Fatal("proposal removed the owner before review")
	}
	decision := map[string]any{"intent_digest": proposal.IntentDigest}
	status, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/approval-requests/"+proposal.ID+"/approvals", reviewer, "review-disposable-owner", decision)
	if status != http.StatusOK || owner() != http.StatusOK {
		t.Fatalf("independent review status %d, want 200 without executing the deletion", status)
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
	if !h.hasEvent(t, "mcp.tool.authorized") {
		t.Fatal("no record of independent authority being used")
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("no MCP audit record for the completed operation")
	}
}

type mcpReviewRow struct {
	ID           string `json:"id"`
	IntentDigest string `json:"intent_digest"`
	ResourceKind string `json:"resource_kind"`
	ResourceName string `json:"resource_name"`
	Action       string `json:"action"`
}

func proposeOwnerDeletion(t *testing.T, h *servedHarness, requester, reviewer, id, key string) mcpReviewRow {
	t.Helper()
	status, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_delete_owner", requester, key, map[string]any{"path_params": map[string]string{"id": id}})
	var proposal struct {
		Outcome    string
		ApprovalID string `json:"approval_request_id"`
	}
	if status != http.StatusAccepted || json.Unmarshal(raw, &proposal) != nil || proposal.Outcome != "proposed" || proposal.ApprovalID == "" || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 {
		t.Fatalf("delete status %d, want 202 with a schema-valid pending request", status)
	}
	status, raw = doBearer(t, h.ts, http.MethodGet, "/api/v1/approval-requests?status=pending", reviewer, "", nil)
	var queue struct{ Items []mcpReviewRow }
	if status != http.StatusOK || json.Unmarshal(raw, &queue) != nil {
		t.Fatalf("review queue status %d", status)
	}
	for _, row := range queue.Items {
		if row.ID == proposal.ApprovalID && row.IntentDigest != "" && row.ResourceKind == "mcp_tool" && row.Action == "execute" && strings.Contains(row.ResourceName, id) {
			return row
		}
	}
	t.Fatal("the operator could not identify the proposed deletion in the review queue")
	return mcpReviewRow{}
}

func TestServedMCPDestructiveReviewDenial(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	token := seedScopedTokenSubject(t, h.store, h.tenant, "operator", "*")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "reviewer", "*")
	id := servedCreateID(t, h, token, "create-denied-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "mcp-retained-owner"})
	key := "mcp-retain-owner"
	proposal := proposeOwnerDeletion(t, h, token, reviewer, id, key)
	repeat := proposeOwnerDeletion(t, h, token, reviewer, id, key)
	if proposal != repeat {
		t.Fatal("repeating the pending deletion changed the request")
	}
	path := "/api/v1/approval-requests/" + proposal.ID
	for _, sole := range []bool{false, true} {
		status, _ := doBearer(t, h.ts, http.MethodPost, path+"/approvals", token, "self-review", map[string]any{"intent_digest": proposal.IntentDigest, "single_operator": sole})
		if status != http.StatusForbidden {
			t.Errorf("self approval with single operator %t = %d, want 403", sole, status)
		}
	}
	status, _ := doBearer(t, h.ts, http.MethodPost, path+"/denials", reviewer, "deny-delete", map[string]any{"intent_digest": proposal.IntentDigest, "reason": "retain this owner"})
	if status != http.StatusOK {
		t.Fatalf("deny request = %d", status)
	}
	status, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_delete_owner", token, key, map[string]any{"path_params": map[string]string{"id": id}})
	if status != http.StatusForbidden {
		t.Errorf("repeat denied operation = %d, want 403", status)
	}
	status, _ = doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+id, token, "", nil)
	if status != http.StatusOK || h.hasEvent(t, "mcp.tool.authorized") {
		t.Fatalf("denial did not preserve the original owner, status %d", status)
	}
}
