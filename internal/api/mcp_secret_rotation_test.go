// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPRotationReadBoundaries(t *testing.T) {
	const id = "75d2ba12-a4cc-473b-80d7-d27aa8da4c6b"
	const list = "rest_list_static_secret_rotations"
	const get = "rest_get_static_secret_rotation"
	const report = "rest_list_secret_deliveries"
	const plan = "rest_preview_static_secret_rotation"
	const schedules = "rest_list_secret_rotation_schedules"
	const schedule = "rest_get_secret_rotation_schedule"
	const job = `{"id":"` + id + `","provider":"orders","key":"db/reader","phase":"completed","terminal":true,"credential_valid":true,"result_version":6,"consumer_adoption":"pending","consumers":["billing/api"],"consumer_states":[{"consumer":"billing/api","verified_version":3,"adopted":false}],"new_ref":"private-token","old_ref":"private-secret","retire_approved_by":"private-person","error":"private-driver","updated_at":"2026-01-02T12:00:00Z"}`
	const delivery = `{"name":"db/reader","current_version":6,"consumers":[{"consumer":"billing/api","state":"behind","verified_version":3,"injected_version":3},{"consumer":"orders","state":"verified","verified_version":6,"injected_version":6},{"consumer":"analytics","state":"injected","injected_version":6,"verified_version":5}],"credential":"private-secret"}`
	const timing = `{"id":"` + id + `","name":"daily","provider":"orders","key":"db/reader","enabled":false,"interval_seconds":3600,"next_run_at":"2026-02-01T10:00:00Z","last_run_status":"failed","last_error":"private-error","old_ref":"private-token","last_new_ref":"private-reference","tenant_id":"private-tenant","updated_at":"2026-01-02T12:00:00Z"}`
	const draft = `{"provider":"orders","key":"db/reader","old_ref":"private-reference"}`
	const blocked = `{"provider":"orders","key":"db/reader","old_ref":"private-reference","current_version":6,"next_version":7,"effect_free":true,"ready":false,"required_permission":"secrets:write","capability":"F37","blockers":["private-internal"],"preview_writes":[],"preview_external_effects":[],"request_fingerprint":"private-digest","execute_writes":["private-note"]}`
	page := func(row string) string { return `{"items":[` + row + `],"next_cursor":"next"}` }
	read := func(tool, body string, req mcpCallRequest) mcpCallResponse {
		t.Helper()
		v, ok := mcpInventoryViews[tool]
		if !ok {
			t.Fatalf("missing view for %s", tool)
		}
		if _, err := v.query(req); err != nil {
			t.Fatal(err)
		}
		r, err := v.result(tool, req, []byte(body))
		if err != nil || r.Sufficient == nil || r.Tool != tool {
			t.Fatalf("%s: %v", tool, err)
		}
		raw, err := json.Marshal(r)
		if err != nil || bytes.Contains(raw, []byte("private-")) {
			t.Fatalf("%s exposed private fields", tool)
		}
		return r
	}
	one := mcpCallRequest{PathParams: map[string]string{"id": id}}
	for _, tc := range []struct{ list, detail, row string }{{list, get, job}, {schedules, schedule, timing}} {
		p := read(tc.list, page(tc.row), mcpCallRequest{})
		if *p.Sufficient || !p.Truncated || p.NextCursor != "next" || len(p.Findings) != 1 {
			t.Fatal("first page presented as complete")
		}
		d := read(tc.detail, tc.row, one)
		if len(d.Findings) != 1 || d.Findings[0].FindingID != p.Findings[0].FindingID {
			t.Fatal("page/detail mismatch")
		}
	}
	verifying := strings.NewReplacer(`"completed"`, `"verified"`, `"terminal":true`, `"terminal":false`).Replace(job)
	if a := read(get, verifying, one).Findings[0].Attributes; a["terminal"] != "false" || a["credential_valid"] != "true" || a["consumer_adoption"] != "pending" {
		t.Fatal("verified command hidden while waiting for consumers")
	}
	j := read(get, job, one).Findings[0].Attributes
	if j["rotation_id"] != id || j["consumer_adoption"] != "pending" || j["credential_valid"] != "true" || j["applications_confirmed"] != "0" {
		t.Fatal("provider success concealed missing adoption")
	}
	ss := read(schedule, timing, one).Findings[0].Attributes
	if ss["schedule_id"] != id || ss["schedule_state"] != "paused" || ss["next_run_at"] != "" || ss["last_run_status"] != "failed" {
		t.Fatal("paused schedule appears due")
	}
	q := mcpCallRequest{Query: map[string]string{"name": "db/reader"}}
	app := read(report, delivery, q)
	if len(app.Findings) != 3 || app.Findings[0].Attributes["application_state"] != "behind" || app.Findings[0].Attributes["verified_version"] != "3" || app.Findings[1].Attributes["application_state"] != "verified" || app.Findings[2].Attributes["application_state"] != "injected" {
		t.Fatal("lost an application or conflated loading with verification")
	}
	empty := read(report, `{"name":"db/reader","current_version":6,"consumers":[]}`, q)
	if len(empty.Findings) != 0 || !strings.Contains(empty.Text, "6") {
		t.Fatal("empty delivery report must preserve the current version")
	}
	p := mcpCallRequest{Body: json.RawMessage(draft)}
	result := read(plan, blocked, p)
	if len(result.Findings) != 1 || result.Findings[0].Attributes["ready"] != "false" || result.Findings[0].Attributes["next_version"] != "7" {
		t.Fatal("blocked preview hidden")
	}
	for _, tc := range []struct {
		tool, body string
		req        mcpCallRequest
	}{
		{get, strings.Replace(job, "completed", "private-internal", 1), one},
		{get, strings.Replace(job, id, "private-ref", 1), one},
		{get, strings.Replace(job, "pending", "adopted", 1), one},
		{report, strings.Replace(delivery, "behind", "verified", 1), q},
		{report, strings.Replace(delivery, "db/reader", "db/other", 1), q},
		{schedule, strings.Replace(timing, "failed", "private-db-error", 1), one},
		{plan, strings.Replace(blocked, "orders", "other", 1), p},
		{plan, strings.Replace(blocked, "false", "true", 1), p},
		{plan, strings.Replace(blocked, "true", "false", 1), p},
		{plan, strings.Replace(blocked, `"preview_writes":[]`, `"preview_writes":["write"]`, 1), p},
	} {
		if _, err := mcpInventoryViews[tc.tool].result(tc.tool, tc.req, []byte(tc.body)); err == nil {
			t.Errorf("%s accepted inconsistent evidence", tc.tool)
		}
	}
	for _, tc := range []struct {
		tool string
		req  mcpCallRequest
	}{
		{report, mcpCallRequest{}}, {report, mcpCallRequest{Query: map[string]string{"name": " "}}},
		{list, mcpCallRequest{Query: map[string]string{"key": " "}}}, {list, mcpCallRequest{Query: map[string]string{"provider": "wrong"}}},
		{get, mcpCallRequest{Subject: "invalid"}}, {schedule, mcpCallRequest{Subject: "bad"}},
		{schedules, mcpCallRequest{Query: map[string]string{"enabled": "true"}}},
		{plan, mcpCallRequest{Body: json.RawMessage(`{"provider":"p","key":"k","old_ref":"x","password":"private-secret"}`)}},
	} {
		if _, err := mcpInventoryViews[tc.tool].query(tc.req); err == nil {
			t.Errorf("%s accepted invalid arguments", tc.tool)
		}
	}
}

// Only known rotation namespaces can contain a colon. Ordinary labels keep
// their original restrictions, even after a recognized prefix.
func TestMCPRotationScheduleProvider(t *testing.T) {
	for _, tc := range []struct{ provider, want string }{
		{"pg-local", "pg-local"},
		{"dynamic-lease:wizard212-reader", "dynamic-lease:wizard212-reader"},
		{"connector:reports-production", "connector:reports-production"},
		{"unsupported:application", "[redacted]"},
		{"dynamic-lease:", "[redacted]"},
		{"dynamic-lease:../private", "[redacted]"},
		{"connector:private:name", "[redacted]"},
		{"connector:private/path", "[redacted]"},
		{"connector:..", "[redacted]"},
	} {
		body, err := json.Marshal(map[string]any{"id": "12345678-1234-4000-8000-123456789abc", "provider": tc.provider, "key": "reader", "name": "reports", "interval_seconds": 3600, "enabled": false, "updated_at": "2026-12-20T10:00:00Z"})
		if err != nil {
			t.Fatal(err)
		}
		result, err := mcpInventoryResult("rest_get_secret_rotation_schedule", body)
		if err != nil || len(result.Findings) != 1 || result.Findings[0].Attributes["provider"] != tc.want {
			t.Errorf("unexpected projection for %q: %v", tc.provider, err)
		}
	}
}
