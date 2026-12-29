// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestServedMCPAgentPresence(t *testing.T) {
	h := newRoleHarnessNamedWithEventOptions(t, "private-edge", []string{mtls.AgentRoleHost}, nil, nil,
		withIsolatedTenant, withAIEnabled(), func(d *Deps) { d.AIRateMax = 40 })
	if _, err := h.client.Heartbeat(t.Context(), &transport.HeartbeatRequest{Status: "active", Version: "private-build"}); err != nil {
		t.Fatal(err)
	}
	srv := h.servedHarness
	id := agentRowID(h.tenant, h.agent)
	reader := seedScopedToken(t, h.store, h.tenant, "agents:read")
	denied := seedScopedToken(t, h.store, h.tenant, "owners:read")
	other := uuid.NewString()
	registerServedTenantID(t, srv, other, "presence-neighbor")
	foreign := seedScopedToken(t, h.store, other, "agents:read")
	const tool = "rest_list_agents"
	status, raw := aiReq(t, srv, http.MethodGet, "/api/v1/mcp/tools", reader, nil)
	var catalog struct {
		Descriptions map[string]string `json:"descriptions"`
	}
	if status != 200 || json.Unmarshal(raw, &catalog) != nil || !strings.Contains(catalog.Descriptions[tool], "query.name") ||
		strings.Contains(catalog.Descriptions[tool], "Receipt only") {
		t.Fatal("agent reader needs a discoverable projection")
	}
	type result struct {
		mcpToolResult
		Cursor    string `json:"next_cursor"`
		Truncated bool   `json:"truncated"`
	}
	call := func(actor string, query map[string]string, want int) result {
		t.Helper()
		got, body := aiReq(t, srv, http.MethodPost, "/api/v1/mcp/tools/"+tool, actor, map[string]any{"query": query})
		if got != want {
			t.Fatalf("agent read HTTP %d, want %d", got, want)
		}
		var page result
		if want == 200 {
			if json.Unmarshal(body, &page) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), body)) != 0 ||
				page.Sufficient == nil || page.Findings == nil || page.Tool != tool {
				t.Fatal("agent response is missing or invalid")
			}
			for _, private := range []string{"private-build", "tenant_id", "claim_quota", "live_claims", "offboard_reason", "reported_capabilities"} {
				if bytes.Contains(body, []byte(private)) {
					t.Fatal("private agent metadata reached the result")
				}
			}
		}
		return page
	}
	exact := map[string]string{"name": h.agent}
	call(denied, exact, 403)
	if p := call(foreign, exact, 200); len(p.Findings) != 0 || !*p.Sufficient {
		t.Fatal("cross-tenant lookup exposed an agent")
	}
	if p := call(reader, map[string]string{"name": "absent-edge"}, 200); len(p.Findings) != 0 || !*p.Sufficient {
		t.Fatal("exact name was ignored")
	}
	found := call(reader, exact, 200)
	if len(found.Findings) != 1 || !*found.Sufficient || found.Cursor != "" {
		t.Fatal("missing enrolled agent")
	}
	f := found.Findings[0]
	if f.Kind != "agent_presence" || f.Attributes["agent_id"] != id || f.Attributes["state"] != "online" ||
		f.Attributes["online"] != "true" || f.ObservedAt == nil || len(f.Attributes) != 5 || f.Attributes["name"] != h.agent {
		t.Fatal("heartbeat assessment did not survive projection")
	}
	first := call(reader, map[string]string{"limit": "1"}, 200)
	if first.Cursor == "" || !first.Truncated || *first.Sufficient || len(first.Findings) != 1 || first.Findings[0].FindingID != f.FindingID {
		t.Fatal("full agent page lost its continuation")
	}
	last := call(reader, map[string]string{"limit": "1", "cursor": first.Cursor}, 200)
	if last.Cursor != "" || last.Truncated || !*last.Sufficient || len(last.Findings) != 0 {
		t.Fatal("unexpected end of agent list")
	}
	call(reader, map[string]string{"name": h.agent, "cursor": first.Cursor}, 400)
	call(reader, map[string]string{"limit": "101"}, 400)
}
