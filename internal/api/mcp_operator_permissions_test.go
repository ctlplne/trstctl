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
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestMCPOperatorReviewRequiresWrites(t *testing.T) {
	const review = "rest_review_application_catalog"
	r := func(method, path string) *http.Request {
		req := httptest.NewRequest(method, "/api/v1/mcp/tools"+path, strings.NewReader("{}"))
		req.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
		req.Header.Set("X-Subject", "operator")
		req.Header.Set("X-Roles", "admin")
		return req
	}
	a := New(nil, nil, nil, WithInsecureHeaderResolver(), WithAISurface(AISurfaceBackend{}))
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, r(http.MethodGet, ""))
	var list mcpToolsResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || !list.ReadOnly {
		t.Fatalf("read-only listing HTTP %d", rec.Code)
	}
	if !slices.Contains(list.Tools, "rest_compare_application_estate") {
		t.Fatal("non-mutating comparison missing")
	}
	if slices.Contains(list.Tools, review) || list.Descriptions[review] != "" || list.Impact[review] != "" {
		t.Error("a saved review is a mutation and must be hidden when writes are disabled")
	}
	rec = httptest.NewRecorder()
	a.ServeHTTP(rec, r(http.MethodPost, "/"+review))
	if rec.Code != http.StatusNotFound {
		t.Errorf("direct review reached the handler in read-only mode, HTTP %d", rec.Code)
	}
}

func TestMCPOperatorCatalogMatchesAdditionalGrants(t *testing.T) {
	rule := &approvalQueueABAC{denyReasons: map[string]string{}}
	a := New(nil, nil, nil, WithInsecureHeaderResolver(), WithAISurface(AISurfaceBackend{MCPWriteTools: true}), WithABACDenyOverlay(rule, nil, nil))
	list := func() mcpToolsResponse {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/mcp/tools", nil)
		r.Header.Set("X-Tenant-ID", "11111111-1111-4111-8111-111111111111")
		r.Header.Set("X-Subject", "operator")
		r.Header.Set("X-Roles", "admin")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, r)
		var out mcpToolsResponse
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("catalog HTTP %d", rec.Code)
		}
		return out
	}
	full := list()
	for _, n := range []string{"rest_review_application_catalog", "rest_change_expiry_coverage", "rest_sync_application_ticket"} {
		if full.Impact[n] != mcpserver.Destructive {
			t.Errorf("%s impact %q, want mandatory review", n, full.Impact[n])
		}
	}
	reads := []authz.Permission{authz.IdentitiesRead, authz.OwnersRead, authz.CertsRead, authz.ConnectorsRead, authz.RiskRead}
	writes := append(slices.Clone(reads), authz.IdentitiesWrite, authz.OwnersWrite)
	settings := []authz.Permission{authz.OwnersRead, authz.NotificationsRead}
	expected := map[string][]authz.Permission{
		"rest_get_application_estate":      reads,
		"rest_compare_application_estate":  reads,
		"rest_export_application_coverage": reads,
		"rest_get_application_ticket_sync": reads,
		"rest_review_application_catalog":  writes,
		"rest_sync_application_ticket":     append(slices.Clone(writes), authz.IncidentsWrite),
		"rest_get_expiry_coverage":         settings,
		"rest_change_expiry_coverage":      append(slices.Clone(settings), authz.OwnersWrite, authz.NotificationsWrite),
	}
	for _, p := range append(slices.Clone(writes), authz.IncidentsWrite, authz.NotificationsRead, authz.NotificationsWrite) {
		rule.denyReasons[string(p)] = "test denial"
		now := list()
		delete(rule.denyReasons, string(p))
		for name, grants := range expected {
			visible := !slices.Contains(grants, p)
			if !slices.Contains(full.Tools, name) || slices.Contains(now.Tools, name) != visible || (now.Impact[name] != "") != visible || (now.Descriptions[name] != "") != visible {
				t.Errorf("%s visibility after %s denial, want visible=%t", name, p, visible)
			}
		}
	}
}
