// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// Home tells of hosts with an old agent, and names them, only to whoever may read agents.
func TestServedHomeNamesOldAgentsOnlyToReadersOfAgents(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "old agents")
	now := time.Now().UTC()
	// The agent CA was renewed after the agent came; the first certificate ends in 30 days.
	for i, recorded := range []time.Time{now.Add(-48 * time.Hour), now} {
		if _, err := h.store.SystemPool().Exec(t.Context(), `INSERT INTO own_ca_certificates (signer_handle, fingerprint, certificate, not_after, recorded_at)
			VALUES ('agent-ca', $1, '\x01', $2, $3)`, strings.Repeat(string(rune('a'+i)), 64), now.Add(time.Duration(30*(i+1))*24*time.Hour), recorded); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.store.UpsertAgent(t.Context(), store.Agent{ID: "22000000-0000-4000-8000-0000000008a1", TenantID: h.tenant, Name: "web-old", Status: "active",
		Version: "v0.7.5", Roles: []string{"host"}, LastSeenAt: &now}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE agents SET created_at = $2 WHERE tenant_id = $1`, h.tenant, now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		scopes []string
		hosts  int
	}{
		"with":    {[]string{"identities:read", "agents:read"}, 1},
		"without": {[]string{"identities:read"}, 0},
	} {
		token := seedScopedTokenSubject(t, h.store, h.tenant, "reader-"+name, tc.scopes...)
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/home/attention", token, nil)
		var home struct {
			Old struct {
				Count int      `json:"count"`
				Names []string `json:"names"`
			} `json:"old_agents"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &home) != nil || home.Old.Count != tc.hosts || len(home.Old.Names) != tc.hosts {
			t.Errorf("%s agents:read: %d %s", name, status, body)
		}
	}
}
