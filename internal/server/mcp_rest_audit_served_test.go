// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedMCPRESTReadWithholdsResultWhenAuditAppendFails(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled())
	token := seedScopedToken(t, h.store, h.tenant, "owners:read")
	status, body := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_list_owners", token, map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("control read: %d %s", status, body)
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	status, body = aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/rest_list_owners", token, map[string]any{})
	if status != http.StatusServiceUnavailable || strings.Contains(string(body), "rest_response") {
		t.Fatalf("REST tool exposed a successful read without MCP audit: %d %s", status, body)
	}
}
