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

func TestMCPSecondaryIssuanceGrantBeforeReview(t *testing.T) {
	rule := &approvalQueueABAC{denyReasons: map[string]string{}}
	a := New(nil, nil, nil, WithInsecureHeaderResolver(), WithRemediation(), WithAISurface(AISurfaceBackend{MCPWriteTools: true}), WithABACDenyOverlay(rule, nil, nil))
	const tenant = "11111111-1111-4111-8111-111111111111"
	send := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Tenant-ID", tenant)
		r.Header.Set("X-Subject", "responder")
		r.Header.Set("X-Roles", "admin")
		r.Header.Set("Content-Type", "application/json")
		if method == http.MethodPost {
			r.Header.Set("Idempotency-Key", "responder-check")
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	operations := map[string]string{
		"preview_fleet_reissuance": "/incidents/fleet-reissuance-runs/preview",
		"start_fleet_reissuance":   "/incidents/fleet-reissuance-runs",
		"resume_fleet_reissuance":  "/incidents/fleet-reissuance-runs/{id}/resume",
		"start_migration_run":      "/migrations/runs",
		"resume_migration_run":     "/migrations/runs/{id}/resume",
		"preview_endpoint_binding": "/lifecycle/endpoint-bindings/preview",
		"create_endpoint_binding":  "/lifecycle/endpoint-bindings",
		"cut_over_switching_wave":  "/switching/imports/{id}/waves",
		"resume_switching_wave":    "/switching/waves/{id}/resume",
	}
	for _, allowed := range []bool{true, false} {
		if !allowed {
			rule.denyReasons[string(authz.CertsIssue)] = "test requires separate issuer access"
		}
		var catalog mcpToolsResponse
		res := send(http.MethodGet, "/api/v1/mcp/tools", "")
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &catalog) != nil {
			t.Fatalf("catalog HTTP %d", res.Code)
		}
		verify := func(op string, want bool) {
			t.Helper()
			name := "rest_" + op
			if visible := slices.Contains(catalog.Tools, name); visible != want || (catalog.Descriptions[name] != "") != want || (catalog.Impact[name] != "") != want {
				t.Errorf("%s visible=%v, want %v and consistent metadata", name, visible, want)
			}
		}
		for op := range operations {
			verify(op, allowed)
		}
		for _, op := range []string{"preview_switching_wave", "pause_fleet_reissuance", "rollback_migration_run", "rollback_switching_wave", "list_incident_executions"} {
			verify(op, true)
		}
		verify("execute_incident", false)
	}
	// An old saved tool name must not open an approval when issue is denied.
	// Use a valid UUID in the path, but deliberately omit the request details.
	// This tests that the denial precedes body validation, lookup and review.
	const id = "22222222-2222-4222-8222-222222222222"
	for op, path := range operations {
		payload := "{\"body\":{}}"
		if strings.Contains(path, "{id}") {
			payload = "{\"body\":{},\"path_params\":{\"id\":\"" + id + "\"}}"
		}
		for url, body := range map[string]string{
			"/api/v1/" + strings.TrimPrefix(strings.ReplaceAll(path, "{id}", id), "/"): "{}",
			"/api/v1/mcp/tools/rest_" + op:                                             payload,
		} {
			if rec := send(http.MethodPost, url, body); rec.Code != http.StatusForbidden {
				t.Errorf("%s denied issue HTTP %d, want 403", url, rec.Code)
			}
		}
	}
	if ok, why := a.runtimeRouteAvailability(route{opID: "executeIncident"}, tenant); ok || !strings.Contains(why, "retired") {
		t.Errorf("retired single-identity command available=%v reason=%q", ok, why)
	}
}
