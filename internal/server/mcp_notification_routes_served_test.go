// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/notify"
)

func TestServedSeverityOnlyRuleRemainsReadable(t *testing.T) {
	sink := &namedFlakyNotificationChannel{name: "email"}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.NotificationChannels = []notify.Notifier{sink} })
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write")
	const path = "/api/v1/notification-routing-policies"
	draft := map[string]any{"name": "Critical mail only", "scope_kind": "global", "channels_by_severity": map[string][]string{"critical": {"email"}}, "default_channels": []string{}}
	type rule struct {
		ID         string              `json:"id"`
		Default    []string            `json:"default_channels"`
		BySeverity map[string][]string `json:"channels_by_severity"`
	}
	check := func(action string, r rule) {
		t.Helper()
		if r.Default == nil || len(r.Default) != 0 || len(r.BySeverity["critical"]) != 1 || r.BySeverity["critical"][0] != "email" {
			t.Errorf("%s lost critical email or returned null instead of an empty default channel list", action)
		}
	}
	code, data := secretsReq(t, h, http.MethodPost, path+"/preview", tok, draft)
	var preview rule
	if code != 200 || json.Unmarshal(data, &preview) != nil {
		t.Fatalf("preview HTTP %d", code)
	}
	check("preview", preview)
	code, data = secretsReqKey(t, h, http.MethodPost, path, tok, "critical-rule", draft)
	var created rule
	if code != 201 || json.Unmarshal(data, &created) != nil || created.ID == "" {
		t.Fatalf("create HTTP %d", code)
	}
	check("create", created)
	code, data = secretsReq(t, h, http.MethodGet, path, tok, nil)
	var list struct {
		Items []rule `json:"items"`
	}
	if code != 200 || json.Unmarshal(data, &list) != nil || len(list.Items) != 1 || list.Items[0].ID != created.ID {
		t.Fatalf("list HTTP %d", code)
	}
	check("list", list.Items[0])
	code, data = secretsReq(t, h, http.MethodGet, path+"/"+created.ID, tok, nil)
	var one rule
	if code != 200 || json.Unmarshal(data, &one) != nil || one.ID != created.ID {
		t.Fatalf("detail HTTP %d", code)
	}
	check("detail", one)
	for _, severity := range []string{"warning", "critical"} {
		code, data = secretsReq(t, h, http.MethodGet, "/api/v1/notification-routing-preview?severity="+severity, tok, nil)
		var actual struct {
			Policy    rule     `json:"matched_policy"`
			Effective []string `json:"effective_channels"`
			Ready     bool     `json:"delivery_ready"`
		}
		if code != 200 || json.Unmarshal(data, &actual) != nil || actual.Policy.ID != created.ID {
			t.Fatalf("effective route HTTP %d", code)
		}
		check("route", actual.Policy)
		if actual.Effective == nil || actual.Ready != (severity == "critical") || severity == "warning" && len(actual.Effective) != 0 || severity == "critical" && (len(actual.Effective) != 1 || actual.Effective[0] != "email") {
			t.Errorf("incorrect delivery evidence for %s", severity)
		}
	}
	if sink.deliveries() != 0 {
		t.Fatal("review sent email")
	}
}

func TestServedMCPNotificationRoutes(t *testing.T) {
	selected := &namedFlakyNotificationChannel{name: "slack"}
	h := newOperatingServedHarness(t, config.Protocols{}, withAIEnabled(), func(d *Deps) { d.AIRateMax = 60; d.NotificationChannels = []notify.Notifier{selected} })
	const other = "22222222-2222-4222-8222-222222222229"
	registerServedTenantID(t, h, other, "second")
	author := seedScopedToken(t, h.store, h.tenant, "notifications:write", "notifications:read")
	reader := seedScopedToken(t, h.store, h.tenant, "notifications:read")
	neighbor := seedScopedToken(t, h.store, other, "notifications:read")
	denied := seedScopedToken(t, h.store, h.tenant, "owners:read")
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-routing-policies", author, "mcp-owner-route", map[string]any{
		"name": "private-asset", "scope_kind": "asset", "scope_ref": "identity/private-asset", "owner_ref": "team/private-team", "owner_email": "private-owner@example.test", "channels_by_severity": map[string][]string{"critical": {"slack"}}, "default_channels": []string{"slack"}})
	var policy struct {
		ID string `json:"id"`
	}
	if status != 201 || json.Unmarshal(body, &policy) != nil || policy.ID == "" {
		t.Fatalf("create policy HTTP %d", status)
	}
	const channels = "rest_list_notification_channels"
	const channel = "rest_get_notification_channel"
	const routes = "rest_list_notification_routing_policies"
	const route = "rest_get_notification_routing_policy"
	call := func(token, tool, id string, filter bool, want int) mcpToolResult {
		t.Helper()
		req := map[string]any{}
		if id != "" {
			req["path_params"] = map[string]string{"id": id}
		}
		if filter {
			req["query"] = map[string]string{"q": "unmatched"}
		}
		code, raw := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, req)
		if code != want {
			t.Fatalf("%s HTTP %d, want %d", tool, code, want)
		}
		for _, forbidden := range []string{"private-", "@example.test", "credential_ref", "endpoint_url", "owner_email", "scope_ref"} {
			if bytes.Contains(raw, []byte(forbidden)) {
				t.Fatalf("%s returned restricted metadata", tool)
			}
		}
		var result mcpToolResult
		if want == 200 {
			if json.Unmarshal(raw, &result) != nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), raw)) != 0 || result.Sufficient == nil || !*result.Sufficient || result.Tool != tool {
				t.Fatalf("%s lost structured evidence", tool)
			}
			for _, f := range result.Findings {
				if f.Kind == "rest_response" {
					t.Fatalf("%s returned a receipt without configuration", tool)
				}
			}
		} else if bytes.Contains(raw, []byte("routing_policy_id")) || bytes.Contains(raw, []byte("channel_source")) {
			t.Fatalf("%s returned restricted records on failure", tool)
		}
		return result
	}
	for tool, id := range map[string]string{channels: "", channel: "slack", routes: "", route: policy.ID} {
		call(denied, tool, id, false, 403)
		call(reader, tool, id, true, 400)
	}
	code, raw := aiReq(t, h, http.MethodGet, "/api/v1/notification-channels", reader, nil)
	var catalog struct {
		Items []struct {
			ID         string `json:"id"`
			Configured bool   `json:"configured"`
		} `json:"items"`
	}
	if code != 200 || json.Unmarshal(raw, &catalog) != nil || len(catalog.Items) < 8 {
		t.Fatal("missing REST channel catalog")
	}
	all := call(reader, channels, "", false, 200)
	if len(all.Findings) != len(catalog.Items) {
		t.Fatal("MCP lost channels")
	}
	for i, c := range catalog.Items {
		listed := all.Findings[i]
		result := call(reader, channel, c.ID, false, 200)
		a := listed.Attributes
		if listed.Kind != "notification_channel" || a["channel_id"] != c.ID || (a["configured"] == "true") != c.Configured || a["configured"] == "" || len(result.Findings) != 1 || result.Findings[0].FindingID != listed.FindingID || result.Findings[0].Attributes["configured"] != a["configured"] {
			t.Fatal("catalog differs from the detail or REST")
		}
	}
	for _, p := range []mcpToolResult{call(reader, routes, "", false, 200), call(reader, route, policy.ID, false, 200)} {
		if len(p.Findings) != 1 || p.Findings[0].Kind != "notification_routing_policy" || p.Findings[0].Attributes["routing_policy_id"] != policy.ID || p.Findings[0].Attributes["critical_channels"] != "slack" || p.Findings[0].Attributes["scope_kind"] != "asset" || p.Findings[0].Attributes["route_contact_set"] != "true" || p.Findings[0].Attributes["route_owner_set"] != "true" {
			t.Fatal("wrong route or missing selected channel")
		}
	}
	if p := call(neighbor, routes, "", false, 200); len(p.Findings) != 0 {
		t.Fatal("foreign tenant can see a route")
	}
	call(neighbor, route, policy.ID, false, 404)
	if selected.deliveries() != 0 || !h.hasEvent(t, "mcp.tool.rest") {
		t.Fatal("reading routes sent an alert or skipped audit")
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	call(reader, route, policy.ID, false, 503)
}
