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

// The catalog says before a call what a read returns: selected records, typed
// facts, or only a receipt. The answer then keeps to it.
func TestMCPReadCatalogSaysWhatEachReadReturns(t *testing.T) {
	const custody, download = "rest_get_managed_key_custody", "rest_download_compliance_report_artifact"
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
	if !strings.Contains(catalog.Descriptions[download], "Receipt only") {
		t.Errorf("a download the contract does not describe must advertise a receipt: %s", catalog.Descriptions[download])
	}
	if d := catalog.Descriptions[custody]; strings.Contains(d, "Receipt only") || !strings.Contains(d, "Free text that people wrote is left out") || !strings.Contains(d, mcpPersonReads) || strings.Contains(d, route) {
		t.Errorf("a typed read must say what it returns and where the rest is: %s", d)
	}
	for _, tool := range []string{"query_credentials", "rest_list_certificates", "rest_list_owners", "rest_create_owner", "rest_delete_owner"} {
		if d := catalog.Descriptions[tool]; d == "" || strings.Contains(d, "Receipt only") || strings.Contains(d, "left out") {
			t.Errorf("incorrect evidence label on %s: %s", tool, d)
		}
	}
	// B8-08: every tool shares one input schema, so a required argument was
	// learned only from being refused. The catalog names each tool's arguments.
	for tool, want := range map[string]string{
		"rest_get_access_authority": " Arguments: query.principal (required): the user or machine principal.",
		"rest_delete_owner":         " Arguments: path_params.id (required): A UUID.",
		"rest_create_owner":         "body.kind (required): One of user, team, workload, service, vendor; body.name (required)",
		custody:                     " Takes no arguments.",
	} {
		if !strings.Contains(catalog.Descriptions[tool], want) {
			t.Errorf("%s does not name its arguments, want %q: %s", tool, want, catalog.Descriptions[tool])
		}
	}
	if catalog.Impact[custody] != mcpserver.Read || catalog.Impact["rest_delete_owner"] != mcpserver.Destructive {
		t.Fatal("the evidence label changed operation impact")
	}

	var source any
	if err := json.Unmarshal(request(http.MethodGet, "/api/v1/managed-keys/custody"), &source); err != nil {
		t.Fatal(err)
	}
	raw := request(http.MethodPost, "/api/v1/mcp/tools/"+custody)
	var result mcpCallResponse
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) == 0 || result.Findings[0].Kind != "response_facts" || result.Findings[0].Attributes["ready"] != "false" || result.Findings[0].Attributes["blockers.count"] == "" {
		t.Fatalf("the custody read lost its typed facts: %s", raw)
	}
	if result.Sufficient == nil || *result.Sufficient {
		t.Error("an answer with text left out must not claim to answer the question")
	}
	sentences := 0
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			if strings.Contains(v, " ") {
				sentences++
				if strings.Contains(string(raw), v) {
					t.Errorf("response text reached the result: %q", v)
				}
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	walk(source)
	if sentences == 0 {
		t.Fatal("the control response has no text to leave out")
	}
}
