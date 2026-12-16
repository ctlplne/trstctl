// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

func TestMCPRESTCatalogHonorsGraphPolicyAndRechecksAtCall(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	rule := &approvalQueueABAC{denyReasons: map[string]string{}}
	api := New(nil, nil, nil, WithInsecureHeaderResolver(), WithAISurface(AISurfaceBackend{}), WithABACDenyOverlay(rule, nil, nil))
	req := func(method, suffix string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/mcp/tools"+suffix, strings.NewReader("{}"))
		r.Header.Set("X-Tenant-ID", tenant)
		r.Header.Set("X-Subject", "owner-reader")
		r.Header.Set("X-Roles", "mcp")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	list := func() mcpToolsResponse {
		w := req(http.MethodGet, "")
		var catalog mcpToolsResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &catalog) != nil {
			t.Fatalf("catalog status %d", w.Code)
		}
		return catalog
	}
	if !slices.Contains(list().Tools, "explain_incident") {
		t.Fatal("graph tool was unavailable before policy change")
	}
	rule.calls = nil
	rule.denyReasons[string(authz.GraphRead)] = "graph disabled"
	catalog := list()
	if !slices.Contains(catalog.Tools, "rest_list_owners") {
		t.Error("unrelated owner reader lost its operation")
	}
	for _, name := range []string{"rest_get_graph", "get_blast_radius", "explain_incident", "compliance_status"} {
		if slices.Contains(catalog.Tools, name) || catalog.Descriptions[name] != "" {
			t.Errorf("denied graph tool %q was advertised", name)
		}
	}
	if !slices.Contains(catalog.Tools, "query_credentials") {
		t.Error("identity inventory tool was incorrectly tied to graph access")
	}
	calls := 0
	for _, p := range rule.calls {
		if p == string(authz.GraphRead) {
			calls++
		}
	}
	if calls != 1 {
		t.Errorf("checked the same catalog permission %d times, want one", calls)
	}
	for _, name := range []string{"rest_get_graph", "get_blast_radius", "explain_incident", "compliance_status"} {
		if w := req(http.MethodPost, "/"+name); w.Code != http.StatusForbidden {
			t.Errorf("denied graph call %s = %d", name, w.Code)
		}
	}
	rule.denyReasons[string(authz.IdentitiesRead)] = "identity inventory disabled"
	if slices.Contains(list().Tools, "query_credentials") {
		t.Error("identity query remained advertised after identities:read denial")
	}
	if w := req(http.MethodPost, "/query_credentials"); w.Code != http.StatusForbidden {
		t.Errorf("denied identity query = %d", w.Code)
	}
}
