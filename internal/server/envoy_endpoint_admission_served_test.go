// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

func TestServedEnvoyEndpointAdmission(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		withAgentChannel(d)
		d.AgentClaimableJobKinds = []string{"endpoint.renew", "connector.deploy"}
	})
	registerServedTenant(t, h, "Envoy management admission")
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "connectors:read", "connectors:write", "certs:issue", "secrets:read")
	agent := seedDestinationHost(t, h.store, h.tenant)
	const targets = "/api/v1/connectors/targets"
	const preview = "/api/v1/lifecycle/endpoint-bindings/preview"
	postID := func(path string, request any) string {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodPost, path, token, request)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", path, code, body)
		}
		var row struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &row); err != nil || row.ID == "" {
			t.Fatalf("create %s: missing id", path)
		}
		return row.ID
	}
	owner := postID("/api/v1/owners", map[string]any{"kind": "workload", "name": "Envoy owner"})
	request := func() map[string]any {
		return map[string]any{"owner_id": owner, "identity_name": "envoy.example.test", "issuer": map[string]string{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "review the management endpoint"}
	}
	host := func(name, endpoint string) map[string]any {
		return map[string]any{"name": name, "connector": "envoy", "enabled": true, "config": map[string]any{"endpoint": endpoint, "secret_name": "edge", "executor": "agent", "required_agent_id": agent, "required_agent_role": "host", "verify_address": "127.0.0.1:8443", "verify_server_name": "envoy.example.test"}}
	}
	current := postID(targets, host("existing", "http://127.0.0.1:19080"))
	refuse := func(t *testing.T, method, path string, body any, why string) {
		t.Helper()
		before, err := h.log.LastSequence(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		code, raw := secretsReq(t, h, method, path, token, body)
		if code != http.StatusUnprocessableEntity || !jsonContains(t, raw, why) {
			t.Errorf("%s %s: want 422 mentioning %q, got %d", method, path, why, code)
		}
		after, err := h.log.LastSequence(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if after != before {
			t.Errorf("%s %s changed the event log from %d to %d", method, path, before, after)
		}
	}
	for _, tc := range []struct{ name, endpoint, ref string }{
		{"cleartext", "http://sds.invalid", ""},
		{"missing reference", "https://sds.invalid", ""},
		{"reference does not make an endpoint local", "https://sds.invalid", "secret://envoy/management"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := host(tc.name, tc.endpoint)
			cfg := target["config"].(map[string]any)
			if tc.ref != "" {
				cfg["token_ref"] = tc.ref
			}
			plan := request()
			plan["target"] = target
			refuse(t, http.MethodPost, preview, plan, "loopback")
			refuse(t, http.MethodPost, targets, target, "loopback")
			refuse(t, http.MethodPut, targets+"/"+current, target, "loopback")
		})
	}
	// A destination saved by an earlier release must not bypass the preview.
	saved, _ := json.Marshal(host("old", "http://sds.invalid")["config"])
	legacy, err := h.srv.orch.UpsertDeploymentTarget(t.Context(), h.tenant, store.DeploymentTarget{Name: "old", Type: "envoy", Config: saved, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	plan := request()
	plan["target_id"] = legacy.ID
	refuse(t, http.MethodPost, preview, plan, "loopback")
	for _, ep := range []string{"http://127.0.0.19:19080", "http://[::1]:19080", "https://localhost:19080"} {
		plan = request()
		plan["target"] = host("local", ep)
		code, body := secretsReq(t, h, http.MethodPost, preview, token, plan)
		var result struct {
			Ready      bool `json:"ready"`
			EffectFree bool `json:"effect_free"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &result) != nil || !result.Ready || !result.EffectFree {
			t.Errorf("local preview %s: %d %s", ep, code, body)
		}
	}
	noRead := seedScopedToken(t, h.store, h.tenant, "connectors:write")
	protected := map[string]any{"name": "restricted relay", "connector": "envoy", "config": map[string]any{"endpoint": "https://sds.invalid", "vantage": "network", "token_ref": "secret://envoy/management", "secret_name": "edge"}} // #nosec G101 -- canonical reference in a denied-request fixture; no credential value (CWE-798)
	if code, _ := secretsReq(t, h, http.MethodPost, targets, noRead, protected); code != http.StatusForbidden {
		t.Errorf("missing secrets:read got %d", code)
	}
	for _, tc := range []struct{ name, endpoint, ref, why string }{
		{"cleartext relay", "http://sds.invalid", "secret://envoy/management", "https"},
		{"no reference", "https://sds.invalid", "", "token_ref"},
		{"incomplete reference", "https://sds.invalid", "secret://", "token_ref"},
		{"authenticated relay", "https://sds.invalid", "secret://envoy/management", ""},
		{"relay loopback", "http://localhost:19080", "", ""},
	} {
		cfg := map[string]any{"endpoint": tc.endpoint, "secret_name": "edge", "vantage": "network"}
		if tc.ref != "" {
			cfg["token_ref"] = tc.ref
		}
		target := map[string]any{"name": tc.name, "connector": "envoy", "config": cfg}
		if tc.why != "" {
			refuse(t, http.MethodPost, targets, target, tc.why)
		} else {
			postID(targets, target)
		}
	}
}
