// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPNotificationRouteUsesDispatcherPrecedence(t *testing.T) {
	const rule = `{"id":"9107a217-b4a8-482b-a79f-77348226b223","scope_kind":"global","channels_by_severity":{"low":["webhook"],"informational":["email"],"critical":["slack"]},"default_channels":["sms"],"digest_interval_seconds":7200,"updated_at":"2026-12-19T00:00:00Z"}`
	output, err := mcpInventoryResult("rest_get_notification_routing_policy", []byte(rule))
	if err != nil || len(output.Findings) != 1 {
		t.Fatal("missing policy")
	}
	a := output.Findings[0].Attributes
	if a["warning_channels"] != "webhook" || a["informational_channels"] != "email" || a["critical_channels"] != "slack" || a["default_channels"] != "sms" {
		t.Fatal("severity override and low fallback disagree with delivery")
	}
}

func TestMCPNotificationCatalogFiltersPrivateFields(t *testing.T) {
	const sample = `{"id":"webhook","channel_type":"webhook","label":"private-name","enabled":false,"configured":false,"endpoint_configured":true,"credential_ref":"private-secret","server_fallback_configured":true,"source":"tenant","delivery":"private-url","endpoint_url":"private-url","secret_handling":"private-handling"}`
	const sink = `{"id":"private-hook","channel_type":"private-hook","configured":true,"enabled":true,"source":"process"}`
	const rule = `{"id":"9107a217-b4a8-482b-a79f-77348226b223","tenant_id":"private-tenant","name":"private-name","scope_kind":"owner","scope_ref":"owner/private-owner","owner_email":"private-person@example.test","owner_ref":"private-person","channels_by_severity":{"critical":["slack","private-hook"],"warning":["webhook"]},"default_channels":["email"],"digest_interval_seconds":7200,"digest_timezone":"private-zone","updated_at":"2026-12-19T00:00:00Z"}`
	check := func(tool, input string, count int) []map[string]string {
		t.Helper()
		p, err := mcpInventoryResult(tool, []byte(input))
		if err != nil || len(p.Findings) != count || p.Sufficient == nil || !*p.Sufficient || p.Truncated || p.NextCursor != "" {
			t.Fatalf("%s missing or incomplete records: %v", tool, err)
		}
		raw, err := json.Marshal(p)
		if err != nil || strings.Contains(string(raw), "private-") || strings.Contains(string(raw), "@example.test") || strings.Contains(string(raw), "credential_ref") {
			t.Fatal("channel or policy returned private material")
		}
		var attrs []map[string]string
		for _, f := range p.Findings {
			if len(f.EvidenceIDs) != 1 || f.EvidenceIDs[0] != f.FindingID || f.Kind == "rest_response" {
				t.Fatal("no evidence for returned record")
			}
			attrs = append(attrs, f.Attributes)
		}
		return attrs
	}
	channels := check("rest_list_notification_channels", `{"items":[`+sample+","+sink+`]}`, 2)
	c := check("rest_get_notification_channel", sample, 1)[0]
	if c["channel_id"] != "webhook" || c["channel_source"] != "tenant" || c["enabled"] != "false" || c["configured"] != "false" || c["endpoint_configured"] != "true" || c["server_fallback_configured"] != "true" || channels[0]["channel_id"] != c["channel_id"] {
		t.Fatal("lost disabled channel or masked server fallback")
	}
	custom := channels[1]
	if custom["channel_id"] != "" || !strings.HasPrefix(custom["channel_ref"], "custom-") || custom["endpoint_configured"] != "" || custom["server_fallback_configured"] != "" {
		t.Fatal("unexpected evidence for a custom server-side sink")
	}
	routes := check("rest_list_notification_routing_policies", `{"items":[`+rule+`]}`, 1)
	p := check("rest_get_notification_routing_policy", rule, 1)[0]
	if p["routing_policy_id"] != "9107a217-b4a8-482b-a79f-77348226b223" || p["scope_kind"] != "owner" || p["route_owner_set"] != "true" || p["route_contact_set"] != "true" || p["default_channels"] != "email" || p["critical_channels"] != "slack, "+custom["channel_ref"] || p["warning_channels"] != "webhook" || p["digest_interval_seconds"] != "7200" || p["updated_at"] == "" || routes[0]["routing_policy_id"] != p["routing_policy_id"] {
		t.Fatal("routing scope, channel identity or schedule lost")
	}
	check("rest_list_notification_routing_policies", `{"items":[]}`, 0)
	for tool, cases := range map[string][]string{
		"rest_get_notification_channel":        {"null", "{}", strings.Replace(sample, `"source":"tenant"`, `"source":"private-other"`, 1), strings.Replace(sample, `"enabled":false,`, "", 1)},
		"rest_get_notification_routing_policy": {"null", "{}", strings.Replace(rule, "9107a217", "bad", 1), strings.Replace(rule, `"critical"`, `"private-level"`, 1), strings.Replace(rule, `"scope_kind":"owner"`, `"scope_kind":"private-foreign"`, 1)},
	} {
		for _, input := range cases {
			if _, err := mcpInventoryResult(tool, []byte(input)); err == nil {
				t.Errorf("%s returned malformed evidence", tool)
			}
		}
	}
}
