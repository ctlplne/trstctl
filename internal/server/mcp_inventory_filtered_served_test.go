// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/mcpserver"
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
