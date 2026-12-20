// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedMCPIncidentWriterDoesNotOfferUnavailableIssuance(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	for _, allowed := range []bool{false, true} {
		scopes := []string{"incidents:write", "connectors:write", "keys:write"}
		subject := "mcp-incident-writer"
		if allowed {
			scopes = append(scopes, "certs:issue")
			subject += "-issuer"
		}
		token := seedScopedTokenSubject(t, h.store, h.tenant, subject, scopes...)
		code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", token, "", nil)
		var catalog struct{ Tools []string }
		if code != http.StatusOK || json.Unmarshal(body, &catalog) != nil {
			t.Fatalf("catalog HTTP %d", code)
		}
		for _, op := range []string{"preview_fleet_reissuance", "start_fleet_reissuance", "resume_fleet_reissuance", "create_endpoint_binding", "preview_endpoint_binding", "start_migration_run", "resume_migration_run", "cut_over_switching_wave", "resume_switching_wave"} {
			if slices.Contains(catalog.Tools, "rest_"+op) != allowed {
				t.Errorf("%s with issue=%v: incorrect visibility", op, allowed)
			}
		}
		if slices.Contains(catalog.Tools, "rest_execute_incident") {
			t.Error("retired command advertised")
		}
		if !slices.Contains(catalog.Tools, "rest_pause_fleet_reissuance") {
			t.Error("hiding issuance should not hide the safe pause")
		}
		code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/incidents/executions", token, "retired-"+subject, map[string]any{})
		if code != http.StatusConflict || !strings.Contains(string(body), "retired") {
			t.Errorf("retired direct contract status=%d", code)
		}
		if allowed {
			continue
		}
		code, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/rest_start_fleet_reissuance", token, "request-without-issue", map[string]any{"body": map[string]any{}})
		if code != http.StatusForbidden {
			t.Errorf("guarded MCP without issuer status=%d, want 403 before review", code)
		}
	}
}
