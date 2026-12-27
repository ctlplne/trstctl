// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestServedMCPToolListReflectsCaller(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	for _, test := range []struct {
		name            string
		scopes          []string
		readOnly        bool
		present, absent []string
	}{
		{"owner reader", []string{"owners:read"}, true, []string{"rest_list_owners", "rest_get_owner"}, []string{"rest_create_owner", "rest_delete_owner", "issue_certificate", "rotate_certificate", "rest_get_graph", "explain_incident", "crypto_inventory"}},
		{"graph and owners", []string{"graph:read", "owners:read"}, true, []string{"rest_list_owners", "rest_get_graph"}, []string{"issue_certificate", "rest_create_owner", "rest_delete_owner", "crypto_inventory", "explain_incident", "get_blast_radius"}},
		{"graph, access and audit", []string{"graph:read", "access:read", "audit:read", "owners:read"}, true, []string{"rest_list_owners", "explain_incident", "get_blast_radius"}, []string{"rest_create_owner"}},
		{"owner editor", []string{"owners:read", "owners:write"}, false, []string{"rest_list_owners", "rest_create_owner", "rest_delete_owner"}, []string{"rest_get_graph", "explain_incident", "issue_certificate", "rotate_certificate"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The rate limit follows the caller. Three users with separate
			// grants must have independent budgets, even for the same tool.
			subject := "mcp-" + strings.ReplaceAll(test.name, " ", "-")
			token := seedScopedTokenSubject(t, h.store, h.tenant, subject, test.scopes...)
			status, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", token, "", nil)
			var listing struct {
				ReadOnly     bool              `json:"read_only"`
				Tools        []string          `json:"tools"`
				Descriptions map[string]string `json:"descriptions"`
				Impact       map[string]string `json:"impact"`
			}
			if status != http.StatusOK || json.Unmarshal(body, &listing) != nil {
				t.Errorf("list status %d, want 200 and a valid catalog", status)
			} else {
				if len(listing.Impact) != len(listing.Tools) || listing.Impact["rest_list_owners"] != "read" {
					t.Error("expected exactly one classification per visible tool and a read-only owner list")
				}
				if !test.readOnly && (listing.Impact["rest_create_owner"] != "change" || listing.Impact["rest_delete_owner"] != "destructive") {
					t.Error("owner creation and deletion must carry different impact")
				}
				if listing.ReadOnly != test.readOnly {
					t.Errorf("read_only=%t for caller, want %t", listing.ReadOnly, test.readOnly)
				}
				for _, name := range test.present {
					if !slices.Contains(listing.Tools, name) || listing.Descriptions[name] == "" {
						t.Errorf("authorized tool %q absent or undescribed", name)
					}
				}
				for _, name := range test.absent {
					if slices.Contains(listing.Tools, name) || listing.Descriptions[name] != "" || listing.Impact[name] != "" {
						t.Errorf("catalog advertises unavailable tool %q", name)
					}
				}
			}
			env := cli.Env{Server: h.ts.URL, Token: token, Tenant: h.tenant, HTTPClient: h.ts.Client()}
			checkOwnerToolCLI(t, env, listing.Tools, listing.Impact)
			code, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_list_owners", token, "", map[string]any{})
			if code != http.StatusOK {
				t.Errorf("list owners through MCP = %d, want 200", code)
			}
			if !slices.Contains(test.scopes, "graph:read") {
				code, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/explain_incident", token, "", map[string]any{"subject": "lab"})
				if code != http.StatusForbidden {
					t.Errorf("graph operation without graph permission = %d, want 403", code)
				}
			}
		})
	}
}

// Verify the tool list seen by a real client, then use a listed operation
// without requesting access to any extra part of the credential graph.
func checkOwnerToolCLI(t *testing.T, env cli.Env, wantNames []string, impact map[string]string) {
	t.Helper()
	var in, out bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"qa","version":"1"}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rest_list_owners","arguments":{}}}` + "\n")
	if exit := cli.Run(t.Context(), []string{"mcp", "serve", "--tools", "all"}, env, &in, &out, io.Discard); exit != 0 {
		t.Fatalf("MCP command failed with exit code %d", exit)
	}
	dec := json.NewDecoder(&out)
	var schema json.RawMessage
	for id := 1; id <= 3; id++ {
		var response struct {
			ID     int
			Error  json.RawMessage
			Result struct {
				ProtocolVersion string
				Tools           []struct {
					Name         string
					OutputSchema json.RawMessage
					Annotations  map[string]bool
				}
				IsError           bool
				StructuredContent json.RawMessage
			}
		}
		if dec.Decode(&response) != nil || response.ID != id || len(response.Error) > 0 || response.Result.IsError {
			t.Fatalf("invalid MCP response for request %d", id)
		}
		switch id {
		case 1:
			if response.Result.ProtocolVersion == "" {
				t.Fatal("missing negotiated protocol version")
			}
		case 2:
			var names []string
			for _, tool := range response.Result.Tools {
				names = append(names, tool.Name)
				tier := impact[tool.Name]
				read, hasRead := tool.Annotations["readOnlyHint"]
				destructive, hasDestructive := tool.Annotations["destructiveHint"]
				if !hasRead || !hasDestructive || (tier != "read" && tier != "change" && tier != "destructive") || read != (tier == "read") || destructive != (tier == "destructive") {
					t.Errorf("CLI annotations for %s disagree with impact %q", tool.Name, tier)
				}
				if tool.Name == "rest_list_owners" {
					schema = tool.OutputSchema
				}
			}
			if !slices.Equal(names, wantNames) || len(schema) == 0 {
				t.Fatal("CLI catalog differs from served tools or has no owner result schema")
			}
		case 3:
			raw := response.Result.StructuredContent
			var receipt struct{ Schema, Tool string }
			if json.Unmarshal(raw, &receipt) != nil || receipt.Schema != mcpserver.ResultSchemaID || receipt.Tool != "rest_list_owners" || len(mcpSchemaProblems(t, schema, raw)) != 0 {
				t.Fatal("CLI owner listing failed the advertised schema or identified a different tool")
			}
		}
	}
}
