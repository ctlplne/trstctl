// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func TestServedMCPOwnerAccountability(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 50 })
	ctx := t.Context()
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "private-department", "private@example.test")
	if err != nil {
		t.Fatal(err)
	}
	fields := json.RawMessage(`{"granted_scopes":["secrets:read","secrets:write","admin:*"],"used_scopes":["secrets:read"],"last_used_at":"2026-06-25T12:00:00Z"}`)
	_, err = h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.IdentityKind("service_account"), Name: "private-automation", OwnerID: owner.ID, Attributes: fields})
	if err != nil {
		t.Fatal(err)
	}
	const other = "22222222-2222-4222-8222-222222222225"
	registerServedTenantID(t, h, other, "neighbor")
	reader := seedScopedToken(t, h.store, h.tenant, "nhi:read")
	operator := seedScopedToken(t, h.store, h.tenant, "incidents:read")
	wrong := seedScopedToken(t, h.store, h.tenant, "owners:read")
	neighbor := seedScopedToken(t, h.store, other, "incidents:read", "nhi:read")
	const actions = "rest_list_owner_remediation_actions"
	const attribution = "rest_list_ownership_attribution"
	call := func(token, name string, query map[string]string, want int) map[string]string {
		t.Helper()
		status, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+name, token, map[string]any{"query": query})
		if status != want || bytes.Contains(raw, []byte("private")) || bytes.Contains(raw, []byte("example.test")) {
			t.Fatalf("unexpected or unsafe %s status %d instead of %d", name, status, want)
		}
		if want != 200 {
			return nil
		}
		var result mcpToolResult
		if json.Unmarshal(raw, &result) != nil || result.Tool != name || result.Sufficient == nil || !*result.Sufficient || len(result.Findings) != 1 || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 {
			t.Fatalf("incomplete projection for %s", name)
		}
		return result.Findings[0].Attributes
	}
	for _, name := range []string{actions, attribution} {
		call(wrong, name, nil, 403)
	}
	sel := map[string]string{"owner_id": owner.ID}
	call(reader, attribution, sel, 400)
	call(operator, actions, map[string]string{"owner_id": ""}, 400)
	call(operator, actions, map[string]string{"owner_id": "bad-id"}, 400)
	for _, tc := range []struct {
		path, tool, token string
		query             map[string]string
		fields            []string
	}{
		{"/api/v1/ownership/attribution", attribution, reader, nil, []string{"total", "attributed", "orphaned", "team"}},
		{"/api/v1/remediation/owner-actions?owner_id=" + owner.ID, actions, operator, sel, []string{"total", "open", "accepted", "critical", "high", "medium", "low"}},
	} {
		status, raw := aiReq(t, h, http.MethodGet, tc.path, tc.token, nil)
		var snapshot struct {
			Summary map[string]int `json:"summary"`
		}
		if status != 200 || json.Unmarshal(raw, &snapshot) != nil || snapshot.Summary["total"] == 0 {
			t.Fatalf("need a non-empty source for %s, got HTTP %d", tc.tool, status)
		}
		a := call(tc.token, tc.tool, tc.query, 200)
		for _, key := range tc.fields {
			if a[key] != strconv.Itoa(snapshot.Summary[key]) {
				t.Fatalf("%s %s disagrees with source", tc.tool, key)
			}
		}
		if tc.tool == actions && (a["open"] != "1" || a["owner_id"] != owner.ID) {
			t.Fatal("selected owner does not have the expected action")
		}
		if tc.tool == attribution && a["team"] != "1" {
			t.Fatal("missing team assignment")
		}
	}
	if call(neighbor, actions, sel, 200)["total"] != "0" || call(neighbor, attribution, nil, 200)["team"] != "0" {
		t.Fatal("other tenant saw an assignment")
	}
	if !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("no audited REST invocation")
	}
}
