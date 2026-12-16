// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPInventoryReturnsFilteredPagesWithoutSecretMaterial(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 20 })
	owner, err := h.srv.orch.CreateOwner(t.Context(), h.tenant, "team", "mcp-inventory", "owner@example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mcp-target-a", "mcp-target-b", "unrelated"} {
		if _, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{
			Subject: "CN=" + name + ".example.test", Serial: name, Fingerprint: crypto.SHA256Hex([]byte(name)), Source: "issued",
			NotAfter: timePtr(time.Now().Add(24 * time.Hour)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// A secret identity is visible by kind and name, never by its value or attributes.
	if _, err := h.srv.orch.CreateIdentity(t.Context(), h.tenant, store.Identity{Kind: store.KindSecret, Name: "mcp-target-secret", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"private_key":"-----BEGIN PRIVATE KEY-----"}`)}); err != nil {
		t.Fatal(err)
	}
	const tenantB = "22222222-2222-2222-2222-222222222222"
	registerServedTenantID(t, h, tenantB, "MCP neighbor")
	foreignOwner, err := h.srv.orch.CreateOwner(t.Context(), tenantB, "team", "foreign-mcp", "owner@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.CreateIdentity(t.Context(), tenantB, store.Identity{Kind: store.KindX509Certificate, Name: "mcp-target-foreign", OwnerID: foreignOwner.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.RecordCertificate(t.Context(), tenantB, store.Certificate{Subject: "CN=mcp-target-foreign.example.test", Serial: "mcp-target-foreign", Fingerprint: crypto.SHA256Hex([]byte("mcp-target-foreign")), Source: "issued"}); err != nil {
		t.Fatal(err)
	}
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "identities:read")
	for _, tc := range []struct {
		tool     string
		query    map[string]string
		wantKind string
	}{
		{"rest_list_certificates", map[string]string{"q": "mcp-target", "limit": "1"}, "certificate"},
		{"query_credentials", map[string]string{"q": "mcp-target", "kind": "x509_certificate", "limit": "1"}, "identity"},
	} {
		cursor := ""
		seen := map[string]bool{}
		for page := 0; page < 2; page++ {
			q := map[string]string{}
			for k, v := range tc.query {
				q[k] = v
			}
			if cursor != "" {
				q["cursor"] = cursor
			}
			status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tc.tool, token, map[string]any{"query": q})
			if status != http.StatusOK {
				t.Fatalf("%s page %d: %d %s", tc.tool, page, status, body)
			}
			if problems := mcpSchemaProblems(t, mcpserver.ResultSchema(), body); len(problems) != 0 {
				t.Fatalf("%s page %d violates the published schema: %s", tc.tool, page, body)
			}
			var result struct {
				NextCursor string       `json:"next_cursor"`
				Findings   []mcpFinding `json:"findings"`
				Text       string       `json:"text"`
			}
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Findings) != 1 || result.Findings[0].Kind != tc.wantKind || result.NextCursor == "" && page == 0 {
				t.Fatalf("%s page %d: %s", tc.tool, page, body)
			}
			name := result.Findings[0].Attributes["subject"]
			if tc.wantKind == "identity" {
				name = result.Findings[0].Attributes["name"]
			}
			if !strings.Contains(name, "mcp-target") || seen[name] {
				t.Fatalf("%s wrong or duplicate row: %s", tc.tool, body)
			}
			seen[name] = true
			for _, secret := range []string{"PRIVATE KEY", "unrelated", "mcp-target-secret", "full response body is omitted"} {
				if strings.Contains(string(body), secret) {
					t.Fatalf("%s exposed %q: %s", tc.tool, secret, body)
				}
			}
			cursor = result.NextCursor
		}
		if len(seen) != 2 {
			t.Fatalf("%s showed %d target rows", tc.tool, len(seen))
		}
		if cursor != "" {
			q := map[string]string{}
			for k, v := range tc.query {
				q[k] = v
			}
			q["cursor"] = cursor
			status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tc.tool, token, map[string]any{"query": q})
			if status != http.StatusOK || strings.Contains(string(body), "mcp-target-foreign") {
				t.Fatalf("%s continued into another tenant: %d %s", tc.tool, status, body)
			}
		}
		status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tc.tool, token, map[string]any{"query": map[string]string{"unknown_filter": "ignored"}})
		if status != http.StatusBadRequest {
			t.Fatalf("%s silently ignored a filter: %d %s", tc.tool, status, body)
		}
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("inventory tools returned rows without a durable MCP audit record")
	}
	var mcpIn, mcpOut bytes.Buffer
	mcpIn.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"qa","version":"1"}}}` + "\n")
	mcpIn.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n")
	mcpIn.WriteString(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rest_list_certificates","arguments":{"query":{"q":"mcp-target","limit":"1"}}}}` + "\n")
	mcpIn.WriteString(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_credentials","arguments":{"query":{"kind":"secret","filter":"mcp-target-secret"}}}}` + "\n")
	if code := cli.Run(t.Context(), []string{"mcp", "serve"}, cli.Env{Server: h.ts.URL, Token: token, Tenant: h.tenant, HTTPClient: h.ts.Client()}, &mcpIn, &mcpOut, io.Discard); code != 0 {
		t.Fatalf("scoped stdio MCP client exit %d", code)
	}
	dec := json.NewDecoder(&mcpOut)
	for id := 1; id <= 4; id++ {
		var message struct {
			ID     int `json:"id"`
			Result struct {
				IsError bool `json:"isError"`
				Tools   []struct {
					Name         string          `json:"name"`
					OutputSchema json.RawMessage `json:"outputSchema"`
				} `json:"tools"`
				StructuredContent json.RawMessage `json:"structuredContent"`
			} `json:"result"`
		}
		if err := dec.Decode(&message); err != nil || message.ID != id {
			t.Fatalf("stdio MCP message %d: %+v, err %v", id, message, err)
		}
		if id == 2 {
			for _, tool := range message.Result.Tools {
				if tool.Name == "query_credentials" && !bytes.Contains(tool.OutputSchema, []byte(`"next_cursor"`)) {
					t.Fatal("stdio client did not receive the paging schema")
				}
			}
		}
		if id >= 3 {
			if message.Result.IsError || len(message.Result.StructuredContent) == 0 || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), message.Result.StructuredContent)) != 0 {
				t.Fatalf("stdio MCP tool %d did not return schema-valid structured content: %s", id, message.Result.StructuredContent)
			}
			if id == 3 && !bytes.Contains(message.Result.StructuredContent, []byte(`"next_cursor"`)) {
				t.Fatal("stdio certificate page lost its cursor")
			}
			if id == 4 && (!bytes.Contains(message.Result.StructuredContent, []byte("mcp-target-secret")) || bytes.Contains(message.Result.StructuredContent, []byte("PRIVATE KEY"))) {
				t.Fatalf("stdio secret identity result is incomplete or leaked an attribute: %s", message.Result.StructuredContent)
			}
		}
	}
	status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/query_credentials", token, map[string]any{"query": map[string]string{"kind": "secret", "filter": "mcp-target-secret"}})
	if status != http.StatusOK || !strings.Contains(string(body), "mcp-target-secret") || strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatalf("secret identity inventory exposed a value or lost the filtered record: %d %s", status, body)
	}
	status, body = aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/query_credentials", token, map[string]any{"query": map[string]string{"kind": "invalid"}})
	if status != http.StatusBadRequest {
		t.Fatalf("invalid identity kind was ignored: %d %s", status, body)
	}
	foreignToken := seedScopedToken(t, h.store, tenantB, "certs:read", "identities:read")
	for _, tool := range []string{"rest_list_certificates", "query_credentials"} {
		status, body = aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, foreignToken, map[string]any{"query": map[string]string{"q": "mcp-target"}})
		if status != http.StatusOK || !strings.Contains(string(body), "mcp-target-foreign") || strings.Contains(string(body), "mcp-target-a") {
			t.Fatalf("%s crossed tenant scope: %d %s", tool, status, body)
		}
	}
	noRead := seedScopedToken(t, h.store, h.tenant, "graph:read")
	for _, tool := range []string{"rest_list_certificates", "query_credentials"} {
		status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, noRead, map[string]any{"query": map[string]string{"q": "mcp-target"}})
		if status != http.StatusForbidden {
			t.Fatalf("%s missing inventory permission: %d %s", tool, status, body)
		}
	}
	denied := map[string]bool{}
	if err := h.log.Replay(t.Context(), 0, func(ev events.Event) error {
		if ev.TenantID != h.tenant || ev.Type != orchestrator.EventAuthzDecision {
			return nil
		}
		var decision orchestrator.AuthzDecision
		if err := json.Unmarshal(ev.Data, &decision); err != nil {
			return err
		}
		if decision.Decision == "deny" && decision.Resource == "api_route" {
			denied[decision.Permission] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !denied["certs:read"] || !denied["identities:read"] {
		t.Fatalf("inventory permission refusals lacked durable audit decisions: %v", denied)
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"rest_list_certificates", "query_credentials"} {
		status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, map[string]any{"query": map[string]string{"q": "mcp-target"}})
		if status != http.StatusServiceUnavailable || strings.Contains(string(body), "mcp-target-a") {
			t.Fatalf("%s returned inventory without durable audit: %d %s", tool, status, body)
		}
	}
}

func timePtr(t time.Time) *time.Time { return &t }
