// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/mcpserver"
)

func TestMCPReceiptOnlyReadCatalogAndAnswer(t *testing.T) {
	const read = "rest_get_managed_key_custody"
	const route = "GET /api/v1/managed-keys/custody"
	a := New(nil, nil, nil, WithInsecureHeaderResolver(), WithAISurface(AISurfaceBackend{MCPWriteTools: true}))
	request := func(method, path string) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
		r.Header.Set("X-Subject", "operator")
		r.Header.Set("X-Roles", "admin")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s HTTP %d", path, w.Code)
		}
		return w.Body.Bytes()
	}
	var catalog mcpToolsResponse
	if err := json.Unmarshal(request(http.MethodGet, "/api/v1/mcp/tools"), &catalog); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(catalog.Descriptions[read], "Receipt only") || !strings.Contains(catalog.Descriptions[read], route) {
		t.Error("the read must advertise its evidence limit and backing operation before invocation")
	}
	for _, tool := range []string{"query_credentials", "rest_list_certificates", "rest_list_owners", "rest_create_owner", "rest_delete_owner"} {
		if catalog.Descriptions[tool] == "" || strings.Contains(catalog.Descriptions[tool], "Receipt only") {
			t.Errorf("incorrect receipt label on %s", tool)
		}
	}
	// B8-08: every tool shares one input schema, so a required argument was
	// learned only from being refused. The catalog names each tool's arguments.
	for tool, want := range map[string]string{
		"rest_get_access_authority": " Arguments: query.principal (required): the user or machine principal.",
		"rest_delete_owner":         " Arguments: path_params.id (required).",
		"rest_create_owner":         "body.kind (required); body.name (required)",
		read:                        " Takes no arguments.",
	} {
		if !strings.Contains(catalog.Descriptions[tool], want) {
			t.Errorf("%s does not name its arguments, want %q: %s", tool, want, catalog.Descriptions[tool])
		}
	}
	if catalog.Impact[read] != mcpserver.Read || catalog.Impact["rest_delete_owner"] != mcpserver.Destructive {
		t.Fatal("the evidence label changed operation impact")
	}
	// There is actual setup information behind this receipt, even without a provider.
	var source map[string]any
	if err := json.Unmarshal(request(http.MethodGet, "/api/v1/managed-keys/custody"), &source); err != nil || len(source) == 0 {
		t.Fatal("empty control response")
	}
	raw := request(http.MethodPost, "/api/v1/mcp/tools/"+read)
	var result mcpCallResponse
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Sufficient == nil || *result.Sufficient || len(result.Findings) != 1 || result.Findings[0].Kind != "rest_response" {
		t.Fatal("a successful receipt must not claim to answer the question")
	}
	if !strings.Contains(result.Text, "Receipt only") || !strings.Contains(result.Text, route) || !strings.Contains(result.Text, "200") || !strings.Contains(result.Text, "unknown") || result.Findings[0].Summary != result.Text {
		t.Fatal("text and structured output must agree on HTTP success and the missing evidence")
	}
	for _, field := range []string{"configured_providers", "tenant_provider", "security_boundary", "secret_delivery", "blockers"} {
		if strings.Contains(string(raw), field) {
			t.Errorf("unexpected response field %s", field)
		}
	}
}
