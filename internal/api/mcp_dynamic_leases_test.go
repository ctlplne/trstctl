// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPDynamicLeaseReadBoundaries(t *testing.T) {
	const id = "lease-0294904a-dc5d-42b6-8cb3-2f098045259b"
	const detail = "rest_get_dynamic_secret_lease"
	const list = "rest_list_my_dynamic_secret_leases"
	const catalog = "rest_list_dynamic_secret_providers"
	const preview = "rest_preview_dynamic_secret_lease"
	const page = `{"items":[{"id":"` + id + `","provider":"accounting","role":"reporting","state":"revoked","revocation_status":"pending","requested_at":"2026-01-10T15:05:00Z","expires_at":"2026-01-10T15:35:00Z","requested_by":"private-someone","backend_ref":"private-reference","credential":"private-value"}],"next_cursor":"next"}`
	const one = `{"id":"` + id + `","provider":"accounting","role":"reporting","state":"revoked","revocation_status":"completed","revocation_completed_at":"2026-01-10T15:20:00Z","revocation_method":"native_expiry","issued_at":"2026-01-10T15:06:00Z","expires_at":"2026-01-10T15:35:00Z","native_expires_at":"2026-01-10T15:19:00Z","requested_by":"private-caller","credential":"private-credential","backend_ref":"private-backend"}`
	const providers = `{"configured_providers":[{"id":"accounting","type":"postgresql","ready":true,"minimum_ttl_seconds":60,"maximum_ttl_seconds":1800,"allowed_roles":["reporting"],"configuration_revision":"private-revision","environment":"private-env","endpoint":"private-server","label":"private-title"}],"blockers":["private-error"]}`
	const request = `{"provider":"accounting","role":"reporting","ttl_seconds":300}`
	const plan = `{"capability":"F65","operation":"issue_dynamic_secret_lease","ready":true,"effect_free":true,"provider_id":"accounting","provider_type":"postgresql","role":"reporting","requested_ttl_seconds":300,"effective_ttl_seconds":300,"maximum_ttl_seconds":1800,"required_permission":"secrets:write","request_fingerprint":"private-fingerprint","execute_writes":["private-action"],"configuration_revision":"private-revision","preview_writes":[],"preview_external_effects":[]}`
	read := func(tool, body string, req mcpCallRequest) map[string]string {
		t.Helper()
		v, ok := mcpInventoryViews[tool]
		if !ok {
			t.Fatalf("no record view for %s", tool)
		}
		if _, err := v.query(req); err != nil {
			t.Fatal(err)
		}
		got, err := v.result(tool, req, []byte(body))
		if err != nil || len(got.Findings) != 1 || got.Sufficient == nil || got.Tool != tool {
			t.Fatalf("missing finding from %s, error %v", tool, err)
		}
		out, err := json.Marshal(got)
		if err != nil || bytes.Contains(out, []byte("private-")) {
			t.Fatal("private field copied into a read")
		}
		if tool == list && (*got.Sufficient || got.NextCursor != "next" || !got.Truncated) {
			t.Fatal("history presented as complete")
		}
		return got.Findings[0].Attributes
	}
	if a := read(list, page, mcpCallRequest{}); a["lease_id"] != id || a["lease_state"] != "revoked" || a["revocation_status"] != "pending" || a["revocation_completed_at"] != "" {
		t.Fatal("pending cleanup misreported")
	}
	if a := read(detail, one, mcpCallRequest{PathParams: map[string]string{"lease_id": id}}); a["revocation_method"] != "native_expiry" || a["revocation_completed_at"] == "" || a["native_expires_at"] == "" {
		t.Fatal("missing native expiry evidence")
	}
	if a := read(catalog, providers, mcpCallRequest{}); a["provider"] != "accounting" || a["allowed_roles"] != "reporting" || a["maximum_ttl_seconds"] != "1800" {
		t.Fatal("missing scope")
	}
	req := mcpCallRequest{Body: json.RawMessage(request)}
	if a := read(preview, plan, req); a["role"] != "reporting" || a["effect_free"] != "true" || a["effective_ttl_seconds"] != "300" {
		t.Fatal("missing plan")
	}
	for _, bad := range []string{strings.Replace(plan, "300", "299", 1), strings.Replace(plan, "reporting", "other", 1), strings.Replace(plan, "accounting", "other", 1), strings.Replace(plan, "true", "false", 1), strings.Replace(plan, `"preview_writes":[]`, `"preview_writes":["write"]`, 1)} {
		if _, err := mcpInventoryViews[preview].result(preview, req, []byte(bad)); err == nil {
			t.Fatal("accepted a different or unsafe preview")
		}
	}
	for _, tc := range []struct {
		tool string
		req  mcpCallRequest
	}{
		{list, mcpCallRequest{Query: map[string]string{"subject": "another"}}},
		{list, mcpCallRequest{Query: map[string]string{"provider": "typo"}}},
		{list, mcpCallRequest{Subject: "another"}},
		{catalog, mcpCallRequest{Query: map[string]string{"limit": "1"}}},
		{detail, mcpCallRequest{PathParams: map[string]string{"id": id}}},
		{detail, mcpCallRequest{PathParams: map[string]string{"lease_id": id}, Subject: "other"}},
		{preview, mcpCallRequest{}},
		{preview, mcpCallRequest{Body: json.RawMessage(`{"provider":"accounting","role":"reporting","ttl_seconds":300,"preview_fingerprint":"unexpected"}`)}},
	} {
		if _, err := mcpInventoryViews[tc.tool].query(tc.req); err == nil {
			t.Errorf("%s accepted unsupported input", tc.tool)
		}
	}
	for _, entry := range []string{strings.Replace(one, id, "private-value", 1), strings.Replace(one, "completed", "private-outcome", 1), strings.Replace(one, "revoked", "private-state", 1), strings.Replace(one, "native_expiry", "private-method", 1)} {
		if _, err := mcpInventoryResult(detail, []byte(entry)); err == nil {
			t.Fatal("accepted malformed lease")
		}
	}
}
