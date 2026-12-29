// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/mcpserver"
)

func TestServedMCPRotationEvidence(t *testing.T) {
	const neighbor = "22222222-2222-4222-8222-222222222263"
	provider := &staticRotationProviderDouble{name: "pg-main", role: "db/reporting", initialRef: "role:old"}
	h := newServedHarness(t, config.Protocols{}, withAIEnabled(), withSecretsEnabled(t, nil), func(d *Deps) {
		d.AIRateMax = 80
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {provider}, neighbor: {&staticRotationProviderDouble{name: "other", role: "test", initialRef: "other-role"}}}
	})
	registerServedTenant(t, h, "Rotation evidence")
	registerServedTenantID(t, h, neighbor, "Another tenant")
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "private-user", "secrets:read", "secrets:write")
	reader := seedScopedToken(t, h.store, h.tenant, "secrets:read")
	outsider := seedScopedToken(t, h.store, neighbor, "secrets:read")
	denied := seedScopedToken(t, h.store, h.tenant, "owners:read")
	const list = "rest_list_static_secret_rotations"
	const get = "rest_get_static_secret_rotation"
	const report = "rest_list_secret_deliveries"
	const preview = "rest_preview_static_secret_rotation"
	const schedules = "rest_list_secret_rotation_schedules"
	const schedule = "rest_get_secret_rotation_schedule"
	type result struct {
		mcpToolResult
		Next      string `json:"next_cursor"`
		Truncated bool   `json:"truncated"`
	}
	call := func(token, tool string, args map[string]any, want int) result {
		t.Helper()
		if args == nil {
			args = map[string]any{}
		}
		code, b := aiReq(t, h, http.MethodPost, "/api/v1/mcp/tools/"+tool, token, args)
		if code != want {
			t.Fatalf("%s HTTP %d, want %d", tool, code, want)
		}
		var p result
		for _, s := range []string{"dsn-for-", "role:old", "role:db/", "old_ref", "new_ref", "request_fingerprint", "private-user", "backend_ref", "retire_approved_by"} {
			if bytes.Contains(b, []byte(s)) {
				t.Fatalf("%s returned a private field", tool)
			}
		}
		if want == 200 && (json.Unmarshal(b, &p) != nil || p.Tool != tool || p.Sufficient == nil || len(mcpSchemaProblems(t, mcpserver.ResultSchema(), b)) != 0) {
			t.Fatalf("%s did not return structured evidence", tool)
		}
		return p
	}

	post := func(path, key string, body map[string]any) []byte {
		t.Helper()
		status, b := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/"+path, operator, key, body)
		if status != http.StatusOK && status != http.StatusCreated {
			t.Fatalf("%s returned %d", path, status)
		}
		return b
	}
	post("store", "initial", map[string]any{"name": provider.role, "value": "dsn-for-role:old"})
	draft := map[string]any{"provider": provider.name, "key": provider.role, "old_ref": provider.initialRef, "consumers": []string{"orders/app"}, "retire_after_seconds": 3600}
	args := map[string]any{"body": draft}
	call(reader, preview, args, 403)
	call(denied, list, nil, 403)
	for i := 0; i < 2; i++ {
		p := call(operator, preview, args, 200)
		if len(p.Findings) != 1 || p.Findings[0].Attributes["ready"] != "true" || p.Findings[0].Attributes["next_version"] != "2" {
			t.Fatal("incorrect preview")
		}
	}
	if m, r, v := provider.snapshot(); len(m) != 0 || len(r) != 0 || v != 0 {
		t.Fatal("preview contacted provider")
	}
	if len(call(reader, list, nil, 200).Findings) != 0 {
		t.Fatal("preview created a job")
	}
	var sched struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(post("rotation-schedules", "paused", map[string]any{"provider": provider.name, "key": provider.role, "old_ref": provider.initialRef, "name": "daily", "enabled": false, "interval_seconds": 86400}), &sched) != nil || sched.ID == "" {
		t.Fatal("missing schedule")
	}
	lookup := func(id string) map[string]any { return map[string]any{"path_params": map[string]string{"id": id}} }
	for _, r := range []result{call(reader, schedules, nil, 200), call(reader, schedule, lookup(sched.ID), 200)} {
		if len(r.Findings) != 1 || r.Findings[0].Attributes["schedule_state"] != "paused" || r.Findings[0].Attributes["schedule_id"] != sched.ID {
			t.Fatal("incorrect schedule")
		}
	}
	if len(call(outsider, schedules, nil, 200).Findings) != 0 {
		t.Fatal("another tenant saw the schedule")
	}
	var cmd struct {
		ID string `json:"command_id"`
	}
	if json.Unmarshal(post("rotations", "change", draft), &cmd) != nil || cmd.ID == "" {
		t.Fatal("missing command")
	}
	q := func(name string) map[string]any { return map[string]any{"query": map[string]string{"name": name}} }
	call(denied, report, q(provider.role), 403)
	call(outsider, get, lookup(cmd.ID), 404)
	if len(call(outsider, list, nil, 200).Findings) != 0 {
		t.Fatal("another tenant saw the rotation")
	}
	call(reader, list, map[string]any{"query": map[string]string{"provider": "typo"}}, 400)
	if len(call(reader, list, map[string]any{"query": map[string]string{"key": "another"}}, 200).Findings) != 0 {
		t.Fatal("ignored key")
	}
	p := call(reader, list, map[string]any{"query": map[string]string{"key": provider.role, "limit": "1"}}, 200)
	if len(p.Findings) != 1 || p.Findings[0].Attributes["rotation_id"] != cmd.ID || !p.Truncated || p.Next == "" || *p.Sufficient {
		t.Fatal("first page lost its continuation")
	}
	if next := call(reader, list, map[string]any{"query": map[string]string{"key": provider.role, "cursor": p.Next}}, 200); len(next.Findings) > 0 || !*next.Sufficient {
		t.Fatal("repeated command")
	}
	// The provider's proof comes before the record of it, so wait for the record.
	deadline := time.Now().Add(15 * time.Second)
	for {
		h.srv.dispatchOnce(t.Context())
		if r := call(reader, get, lookup(cmd.ID), 200); len(r.Findings) == 1 && r.Findings[0].Attributes["credential_valid"] == "true" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the rotation never recorded a valid credential")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, _, n := provider.snapshot(); n == 0 {
		t.Fatal("the provider never verified the new credential")
	}
	check := func(adoption string) {
		t.Helper()
		r := call(reader, get, lookup(cmd.ID), 200)
		if len(r.Findings) != 1 {
			t.Fatal("missing rotation evidence")
		}
		a := r.Findings[0].Attributes
		if a["result_version"] != "2" || a["credential_valid"] != "true" || a["consumer_adoption"] != adoption {
			t.Fatalf("wrong provider/adoption state, got %s with %s", a["rotation_state"], a["consumer_adoption"])
		}
	}
	check("pending")
	for _, state := range []string{"injected", "verified"} {
		post("deliveries", "report-"+state, map[string]any{"consumer": "orders/app", "state": state, "secrets": []map[string]any{{"name": provider.role, "version": 2}}})
		r := call(reader, report, q(provider.role), 200)
		if len(r.Findings) != 1 || r.Findings[0].Attributes["application_state"] != state || r.Findings[0].Attributes["current_version"] != "2" {
			t.Fatal("incorrect application state")
		}
		if state == "injected" {
			check("pending")
		} else {
			check("adopted")
		}
	}
}
