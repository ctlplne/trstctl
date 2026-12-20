// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestServedMCPRiskCatalogMatchesInventoryGrants(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withMCPWriteToolsEnabled())
	for _, tc := range []struct {
		name                       string
		additional                 []string
		assets, scores, priorities bool
	}{
		{"risk", nil, false, false, false},
		{"discovery", []string{"discovery:read"}, true, false, false},
		{"inventory", []string{"discovery:read", "certs:read", "identities:read"}, true, true, false},
		{"context", []string{"discovery:read", "certs:read", "identities:read", "access:read"}, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grants := append([]string{"risk:read"}, tc.additional...)
			token := seedScopedTokenSubject(t, h.store, h.tenant, "risk-report-"+tc.name, grants...)
			code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/mcp/tools", token, "", nil)
			var listing struct {
				Tools        []string
				Descriptions map[string]string
				Impact       map[string]string
			}
			if code != http.StatusOK || json.Unmarshal(body, &listing) != nil {
				t.Fatalf("catalog status %d, want a valid 200 response", code)
			}
			for name, want := range map[string]bool{
				"rest_list_cbom_assets":                tc.assets,
				"rest_list_risk_scores":                tc.scores,
				"rest_list_contextual_risk_priorities": tc.priorities,
			} {
				visible := slices.Contains(listing.Tools, name)
				if visible != want || (listing.Descriptions[name] != "") != want || (listing.Impact[name] != "") != want {
					t.Errorf("%s visible=%v, want %v with matching metadata", name, visible, want)
				}
				// Direct calls must remain independently authorized.
				status, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/mcp/tools/"+name, token, "", map[string]any{})
				expected := http.StatusForbidden
				if want {
					expected = http.StatusOK
				}
				if status != expected {
					t.Errorf("%s status %d, want %d", name, status, expected)
				}
			}
		})
	}
}
