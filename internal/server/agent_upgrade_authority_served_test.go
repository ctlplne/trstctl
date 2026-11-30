// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

func TestAgentUpgradeRequiresFleetTrustAuthority(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	writer := seedScopedToken(t, h.store, h.tenant, "agents:read", "agents:write")
	upgrader := seedScopedToken(t, h.store, h.tenant, "agents:read", "agents:relay.grant")
	agent := seedAgent(t, h, "upgrade-authority-agent", "1.0.0")
	upgradeEvents := func() int {
		t.Helper()
		count := 0
		if err := h.log.Replay(t.Context(), 1, func(event events.Event) error {
			if event.TenantID == h.tenant && strings.HasPrefix(event.Type, "agent.upgrade.") {
				count++
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}

	for _, tc := range []struct {
		path string
		key  string
		body any
	}{
		{"/api/v1/agents/upgrade-ring", "upgrade-authority-ring", map[string]any{"agent_id": agent.ID, "ring": "canary"}},
		{"/api/v1/agents/upgrade-rings/auto-assign", "upgrade-authority-auto", map[string]any{}},
		{"/api/v1/agents/upgrade-campaign", "upgrade-authority-campaign", map[string]any{"target_version": "2.0.0"}},
	} {
		before := upgradeEvents()
		if status, body := secretsReqKey(t, h, http.MethodPost, tc.path, writer, tc.key, tc.body); status != http.StatusForbidden {
			t.Fatalf("%s with fleet-write authority: %d %s", tc.path, status, body)
		}
		if after := upgradeEvents(); after != before {
			t.Fatalf("%s changed upgrade events after refusal: before=%d after=%d", tc.path, before, after)
		}
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/upgrade-ring", upgrader,
		"upgrade-authority-ring-allowed", map[string]any{"agent_id": agent.ID, "ring": "canary"}); status != http.StatusOK {
		t.Fatalf("ring assignment with upgrade authority: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/upgrade-campaign", upgrader,
		"upgrade-authority-campaign-allowed", map[string]any{"target_version": "2.0.0"}); status != http.StatusCreated {
		t.Fatalf("campaign with upgrade authority: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/upgrade-campaign/pause", writer,
		"upgrade-authority-pause", nil); status != http.StatusOK {
		t.Fatalf("safety pause with fleet-write authority: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/upgrade-campaign/resume", writer,
		"upgrade-authority-resume-refused", nil); status != http.StatusForbidden {
		t.Fatalf("resume with fleet-write authority: %d %s", status, body)
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/agents/upgrade-campaign/resume", upgrader,
		"upgrade-authority-resume-allowed", nil); status != http.StatusConflict {
		t.Fatalf("resume reached campaign state validation with upgrade authority: %d %s", status, body)
	}
}
