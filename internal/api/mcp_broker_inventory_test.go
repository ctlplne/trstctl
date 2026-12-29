// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestMCPBrokerInventory(t *testing.T) {
	const id = "12345678-1234-4000-8000-123456789abc"
	const at = "2026-12-20T10:00:00Z"
	const later = "2026-12-20T10:15:00Z"
	target := map[string]any{"target_type": "postgres", "id": "reports", "source": "tenant", "registered_at": at, "enabled": true,
		"account_secret": "private-ref", "host": "private-host", "registered_by": "private-actor", "provider_id": "private-provider", "gateway_address": "private-gateway", "principals": []string{"private-login"}}
	checkout := map[string]any{"request_id": id, "target_type": "account", "target_id": "reports", "status": "checked_in", "revealed_at": at, "expires_at": later, "ended_at": later,
		"reason": "private-reason", "requested_by": "private-person", "account_secret": "private-secret", "credential": "private-value", "ended_by": "private-person"}
	grant := map[string]any{"session_id": id, "target_type": "ssh", "target_id": "reports", "opened_at": at, "expires_at": later,
		"reason": "private-reason", "responder": "private-responder", "review": map[string]any{"status": "reviewed", "outcome": "justified", "reviewed_at": later, "reviewer": "private-reviewer", "notes": "private-notes"}}
	for _, tc := range []struct {
		tool                  string
		row                   map[string]any
		kind, attribute, want string
	}{
		{"rest_list_pam_targets", target, "pam_target", "enabled", "true"},
		{"rest_list_pam_checkouts", checkout, "pam_checkout", "checkout_status", "checked_in"},
		{"rest_list_pam_emergency_grants", grant, "pam_emergency_grant", "review_status", "reviewed"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			v, ok := mcpInventoryViews[tc.tool]
			if !ok {
				t.Fatal("broker tool only provides a transport receipt")
			}
			for _, req := range []mcpCallRequest{{Subject: "reports"}, {Query: map[string]string{"limit": "1"}}, {PathParams: map[string]string{"id": id}}, {Body: json.RawMessage(`{}`)}} {
				if _, err := v.query(req); err == nil {
					t.Fatal("ignored unserved selector")
				}
			}
			p, err := v.result(tc.tool, mcpCallRequest{}, []byte(`{"items":[]}`))
			if err != nil || p.Sufficient == nil || !*p.Sufficient || p.Findings == nil || len(p.Findings) != 0 || p.Text != "0 records on this page" {
				t.Fatalf("empty result lost: %v", err)
			}
			encoded := func(rows ...map[string]any) []byte {
				b, e := json.Marshal(map[string]any{"items": rows})
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			r, err := v.result(tc.tool, mcpCallRequest{}, encoded(tc.row))
			if err != nil || len(r.Findings) != 1 || len(r.Citations) != 1 || r.Sufficient == nil || !*r.Sufficient {
				t.Fatalf("missing recorded row: %v", err)
			}
			f := r.Findings[0]
			if f.Kind != tc.kind || f.Attributes["target_id"] != "reports" || f.Attributes[tc.attribute] != tc.want || f.ObservedAt == nil || f.FindingID != r.Citations[0] {
				t.Fatal("lost selected metadata or evidence identity")
			}
			b, _ := json.Marshal(r)
			if bytes.Contains(b, []byte("private-")) {
				t.Fatal("returned a private field")
			}
			for _, raw := range [][]byte{[]byte(`{}`), []byte(`{"items":null}`), []byte(`{"items":[],"items":[]}`), []byte(`{"items":[{}]}`), encoded(tc.row, tc.row)} {
				if _, err := v.result(tc.tool, mcpCallRequest{}, raw); err == nil {
					t.Fatal("incomplete or ambiguous data was reported as complete")
				}
			}
		})
	}
}

func TestMCPBrokerHistoryLimits(t *testing.T) {
	for _, tool := range []string{"rest_list_pam_targets", "rest_list_pam_checkouts", "rest_list_pam_emergency_grants"} {
		t.Run(tool, func(t *testing.T) {
			rows := make([]map[string]any, 0, 201)
			for i := 0; i < 500; i++ {
				id := fmt.Sprintf("12345678-1234-4000-8000-%012d", i)
				row := map[string]any{"id": fmt.Sprintf("local-%d", i), "target_type": "ssh", "target_id": "demo", "source": "operator", "enabled": true, "session_id": id, "request_id": id, "status": "revealed", "review": map[string]string{"status": "pending"}, "expires_at": "2026-12-21T01:00:00Z", "opened_at": "2026-12-21T00:00:00Z", "revealed_at": "2026-12-21T00:00:00Z"}
				rows = append(rows, row)
				if i < 198 || i > 200 && i != 499 {
					continue
				}
				body, _ := json.Marshal(map[string]any{"items": rows})
				r, err := mcpInventoryViews[tool].result(tool, mcpCallRequest{}, body)
				capped := len(rows) > 200 || tool == "rest_list_pam_emergency_grants" && len(rows) == 200
				if err != nil || len(r.Findings) != min(len(rows), 200) || len(r.Findings) != len(r.Citations) || r.Sufficient == nil || *r.Sufficient == capped || r.Truncated != capped {
					t.Fatalf("wrong completeness at %d: %v", len(rows), err)
				}
			}
		})
	}
}

func TestMCPBrokerStateConsistency(t *testing.T) {
	const id = "12345678-1234-4000-8000-123456789abc"
	const now = "2026-12-20T10:00:00Z"
	const end = "2026-12-20T10:15:00Z"
	for _, tc := range []struct {
		tool string
		row  map[string]any
	}{
		{"rest_list_pam_targets", map[string]any{"id": "reports", "target_type": "postgres", "source": "operator"}},
		{"rest_list_pam_targets", map[string]any{"id": "reports", "target_type": "postgres", "source": "tenant", "enabled": true, "disabled_at": end, "registered_at": now}},
		{"rest_list_pam_targets", map[string]any{"id": "reports", "target_type": "postgres", "source": "tenant", "enabled": false, "disabled_at": now, "registered_at": end}},
		{"rest_list_pam_checkouts", map[string]any{"request_id": id, "target_id": "db", "target_type": "account", "status": "revealed", "revealed_at": now, "expires_at": end, "ended_at": end}},
		{"rest_list_pam_checkouts", map[string]any{"request_id": id, "target_id": "db", "target_type": "account", "status": "expired", "revealed_at": now, "expires_at": end}},
		{"rest_list_pam_emergency_grants", map[string]any{"session_id": id, "target_id": "db", "target_type": "account", "opened_at": now, "expires_at": end, "review": map[string]any{"status": "pending", "outcome": "justified"}}},
		{"rest_list_pam_emergency_grants", map[string]any{"session_id": id, "target_id": "db", "target_type": "account", "opened_at": now, "expires_at": end, "review": map[string]any{"status": "reviewed", "reviewed_at": now, "outcome": "internal-note"}}},
	} {
		raw, err := json.Marshal(map[string]any{"items": []any{tc.row}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mcpInventoryResult(tc.tool, raw); err == nil {
			t.Errorf("accepted inconsistent status for %s", tc.tool)
		}
	}
}

func TestMCPBrokerTargetDetail(t *testing.T) {
	const tool = "rest_get_pam_target"
	view, ok := mcpInventoryViews[tool]
	if !ok {
		t.Fatal("target detail still returns a transport receipt")
	}
	for _, tc := range []struct {
		kind, id, source string
		state            string
	}{
		{"postgres", "trial-pg", "tenant", `"enabled":true,"registered_at":"2026-12-20T10:00:00Z"`},
		{"ssh", "bastion", "tenant", `"enabled":false,"registered_at":"2026-12-20T10:00:00Z","disabled_at":"2026-12-20T10:10:00Z"`},
		{"mysql", "reports.eu", "operator", `"enabled":true`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			req := mcpCallRequest{PathParams: map[string]string{"target_type": tc.kind, "id": tc.id}}
			if q, err := view.query(req); err != nil || len(q) != 0 {
				t.Fatal("exact target selectors rejected")
			}
			row := []byte(fmt.Sprintf(`{"target_type":%q,"id":%q,"source":%q,%s,
				"provider_id":"private-provider","registered_by":"private-registrar","disabled_reason":"private-reason",
				"host":"private-host","allowed_roles":["private-role"],"account_secret":"private-reference",
				"gateway_agent_id":"private-agent","gateway_address":"private-gateway","host_key_fingerprints":["private-pin"],
				"principals":["private-principal"],"hardware_key_holders":["private-holder"],"owner_id":"private-owner",
				"health":{"status":"private-health"},"web":{"origin":"private-origin"}}`, tc.kind, tc.id, tc.source, tc.state))
			list, err := mcpBrokerInventory(mcpPAMTargets, []byte(`{"items":[`+string(row)+`]}`))
			if err != nil || len(list.Findings) != 1 {
				t.Fatal("invalid list fixture")
			}
			got, err := view.result(tool, req, row)
			if err != nil || got.Tool != tool || got.Sufficient == nil || !*got.Sufficient || got.Truncated ||
				got.Text != list.Findings[0].Summary || !reflect.DeepEqual(got.Findings, list.Findings) ||
				!reflect.DeepEqual(got.Citations, list.Citations) {
				t.Fatal("detail does not match the selected list entry")
			}
			for key := range got.Findings[0].Attributes {
				switch key {
				case "target_type", "target_id", "source", "enabled", "registered_at", "disabled_at":
				default:
					t.Fatal("unexpected target attribute")
				}
			}
			if encoded, err := json.Marshal(got); err != nil || bytes.Contains(encoded, []byte("private-")) {
				t.Fatal("private target metadata reached the result")
			}
		})
	}
}

func TestMCPBrokerTargetRequiresConcreteLabels(t *testing.T) {
	for _, bad := range []string{"", "[redacted]", ".", ".."} {
		for _, pair := range [][2]string{{"postgres", bad}, {bad, "trial-pg"}} {
			raw, err := json.Marshal(map[string]any{"target_type": pair[0], "id": pair[1], "source": "operator", "enabled": true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mcpBrokerRecord(mcpPAMTargets, raw); err == nil {
				t.Error("target list accepted an unusable type or ID")
			}
		}
	}
}

func TestMCPBrokerTargetDetailRequiresExactScope(t *testing.T) {
	const tool = "rest_get_pam_target"
	v, ok := mcpInventoryViews[tool]
	if !ok {
		t.Fatal("missing target detail projection")
	}
	path := map[string]string{"target_type": "postgres", "id": "trial-pg"}
	for _, req := range []mcpCallRequest{
		{}, {PathParams: map[string]string{"id": "trial-pg"}},
		{PathParams: map[string]string{"target_type": "postgres"}, Subject: "trial-pg"},
		{PathParams: map[string]string{"target_type": "postgres", "id": ""}},
		{PathParams: map[string]string{"target_type": " postgres", "id": "trial-pg"}},
		{PathParams: map[string]string{"target_type": "postgres", "id": "trial-pg "}},
		{PathParams: map[string]string{"target_type": "postgres", "id": ".."}},
		{PathParams: map[string]string{"target_type": "postgres", "id": "[redacted]"}},
		{PathParams: map[string]string{"target_type": "[redacted]", "id": "trial-pg"}},
		{PathParams: map[string]string{"target_type": "postgres", "id": "one/two"}},
		{PathParams: map[string]string{"target_type": "postgres", "id": "trial-pg", "other": "ignored"}},
		{PathParams: path, Subject: "trial-pg"}, {PathParams: path, Query: map[string]string{"limit": "1"}},
		{PathParams: path, Body: json.RawMessage(`{}`)},
	} {
		if _, err := v.query(req); err == nil {
			t.Error("accepted an incomplete or ambiguous request")
		}
	}
	for _, raw := range []string{
		"", "null", "{}", `{"items":[]}`,
		`{"target_type":"postgres","id":"other","source":"operator","enabled":true}`,
		`{"target_type":"ssh","id":"trial-pg","source":"operator","enabled":true}`,
		`{"target_type":"postgres","id":"other","ID":"trial-pg","source":"operator","enabled":true}`,
		`{"target_type":"postgres","id":"trial-pg","source":"operator"}`,
		`{"target_type":"postgres","id":"trial-pg","source":"tenant","enabled":true}`,
		`{"target_type":"postgres","id":"trial-pg","source":"operator","enabled":false}`,
	} {
		if got, err := v.result(tool, mcpCallRequest{PathParams: path}, []byte(raw)); err == nil || len(got.Findings) != 0 {
			t.Error("reported a record with missing, ambiguous or mismatched target metadata")
		}
	}
}
