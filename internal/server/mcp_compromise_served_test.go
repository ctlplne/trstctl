// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestServedMCPCompromiseLookupMissingCommand(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	id := mcpGateIdentity(t, h, "lookup", orchestrator.StateRequested)
	const key = "never-submitted"
	const tool = "rest_read_key_compromise"
	path := "/api/v1/identities/" + id.ID + "/compromise"
	args := map[string]any{"path_params": map[string]string{"id": id.ID}, "query": map[string]string{"request_key": key}}
	for _, tc := range []struct {
		role   string
		scopes []string
		want   int
	}{
		{"identity", []string{"identities:read"}, http.StatusForbidden},
		{"connector", []string{"connectors:read"}, http.StatusForbidden},
		{"both", []string{"identities:read", "connectors:read"}, http.StatusNotFound},
	} {
		t.Run(tc.role, func(t *testing.T) {
			token := seedScopedTokenSubject(t, h.store, h.tenant, "mcp-compromise-"+tc.role, tc.scopes...)
			code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", token, "", nil)
			var catalog struct{ Tools []string }
			if code != http.StatusOK || json.Unmarshal(body, &catalog) != nil {
				t.Fatalf("catalog HTTP %d", code)
			}
			if slices.Contains(catalog.Tools, tool) != (tc.want != http.StatusForbidden) {
				t.Error("catalog visibility disagrees with required grants")
			}
			rest, data := doBearer(t, h.ts, http.MethodGet, path+"?request_key="+key, token, "", nil)
			mcp, msg := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, "", args)
			if rest != tc.want || mcp != tc.want {
				t.Errorf("missing command REST=%d MCP=%d, want %d", rest, mcp, tc.want)
			}
			if strings.Contains(string(data), key) || strings.Contains(string(msg), key) {
				t.Error("response included a submitted request key")
			}
			if tc.want != http.StatusForbidden {
				if !strings.Contains(string(data), "key_compromise_command_not_found") {
					t.Error("missing command has no actionable problem code")
				}
				for _, q := range []string{"", "?request_key=%20", "?request_key=a&request_key=b"} {
					status, _ := doBearer(t, h.ts, http.MethodGet, path+q, token, "", nil)
					if status != http.StatusBadRequest {
						t.Errorf("ambiguous or blank request key status %d, want 400", status)
					}
				}
			}
		})
	}
}
