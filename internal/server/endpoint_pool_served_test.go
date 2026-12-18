// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Each host owns one key. Adding a pool member must not repoint or supersede
// a sibling, inherit its approvals or relax the ordinary duplicate-name check.
func TestServedEndpointPoolEnrollment(t *testing.T) {
	ctx := t.Context()
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant)
	token := seedScopedTokenSubject(t, h.store, h.tenant, "pool-operator", "owners:read", "identities:read", "identities:write", "certs:issue", "connectors:read", "connectors:write", "lifecycle:read")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "observer", "connectors:read", "identities:read")
	owner, err := h.srv.orch.CreateOwnerRecord(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerWorkload, Name: "Orders", ApplicationID: "commerce", Service: "orders"})
	if err != nil {
		t.Fatal(err)
	}
	const name = "orders.served.test"
	const path = "/api/v1/lifecycle/endpoint-bindings"
	enroll := func(agent, name string) store.DeploymentTarget {
		t.Helper()
		cfg, err := json.Marshal(map[string]string{"executor": "agent", "required_agent_id": agentRowID(h.tenant, agent), "required_agent_role": "host", "cert_path": "/srv/orders/listener.crt", "key_path": "/srv/orders/listener.key", "verify_address": "127.0.0.1:8443", "verify_server_name": "orders.served.test"})
		if err != nil {
			t.Fatal(err)
		}
		target, err := h.srv.orch.UpsertDeploymentTarget(ctx, h.tenant, store.DeploymentTarget{Name: name, Type: "nginx", Config: cfg, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		return target
	}
	heartbeat := func(client *transport.AgentClient, agent string) {
		t.Helper()
		if _, err := client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: agent, Version: "test", Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	heartbeat(h.client, h.agent)
	hosts := []store.DeploymentTarget{enroll(h.agent, "orders-one")}
	for _, cn := range []string{"orders-two", "orders-three"} {
		a := enrollAgentWithRoles(t, h.servedHarness, cn, h.serverName, []string{mtls.AgentRoleHost})
		creds, err := a.Credentials()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := transport.Dial(h.channelAddr, creds)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		heartbeat(transport.NewAgentClient(conn), cn)
		hosts = append(hosts, enroll(cn, cn))
	}
	body := map[string]any{"owner_id": owner.ID, "identity_name": name, "issuer": map[string]string{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "host the Orders application", "target_id": hosts[0].ID}
	post := func(endpoint, actor, key string, want int) []byte {
		t.Helper()
		code, raw := secretsReqKey(t, h.servedHarness, http.MethodPost, endpoint, actor, key, body)
		if code != want {
			t.Fatalf("%s got HTTP %d, expected %d: %.240s", key, code, want, raw)
		}
		return raw
	}
	preview := func(key, source string) {
		t.Helper()
		delete(body, "preview_fingerprint")
		data := post(path+"/preview", token, key, http.StatusOK)
		var p struct {
			Fingerprint string   `json:"request_fingerprint"`
			Pool        string   `json:"pool_identity_id"`
			Writes      []string `json:"preview_writes"`
		}
		if json.Unmarshal(data, &p) != nil || len(p.Fingerprint) != 64 || p.Pool != source || len(p.Writes) != 0 {
			t.Fatal("preview did not bind the exact source without writes")
		}
		body["preview_fingerprint"] = p.Fingerprint
	}
	create := func(key string) string {
		t.Helper()
		data := post(path, token, key, http.StatusCreated)
		if !bytes.Equal(data, post(path, token, key, http.StatusCreated)) {
			t.Fatal("retry lost original enrollment result")
		}
		var got struct {
			Identity struct {
				ID string `json:"id"`
			} `json:"identity"`
		}
		if json.Unmarshal(data, &got) != nil || got.Identity.ID == "" {
			t.Fatal("missing issued identity")
		}
		return got.Identity.ID
	}
	before := eventCount(t, h.log, h.tenant, projections.EventIdentityCreated)
	preview("first-review", "")
	first := create("first-enrollment")
	body["target_id"] = hosts[1].ID
	post(path+"/preview", token, "implicit-duplicate", http.StatusConflict)
	body["pool_identity_id"] = first
	body["replace_identity_id"] = first
	post(path+"/preview", token, "ambiguous", http.StatusBadRequest)
	delete(body, "replace_identity_id")
	body["target_id"] = hosts[0].ID
	post(path+"/preview", token, "same-target", http.StatusConflict)
	body["target_id"] = enroll(h.agent, "same-host").ID
	post(path+"/preview", token, "same-host", http.StatusConflict)
	body["target_id"] = hosts[1].ID
	preview("add-second", first)
	post(path, reader, "unauthorized", http.StatusForbidden)
	body["target_id"] = hosts[2].ID
	post(path, token, "substituted", http.StatusConflict)
	body["target_id"] = hosts[1].ID
	second := create("second-enrollment")
	if first == second {
		t.Fatal("first identity was reused")
	}
	post(path+"/preview", token, "occupied", http.StatusConflict)
	body["target_id"] = hosts[2].ID
	preview("add-third", first)
	third := create("third-enrollment")
	if third == first || third == second {
		t.Fatal("third identity was reused")
	}
	for i, id := range []string{first, second, third} {
		ident, err := h.store.GetIdentity(ctx, h.tenant, id)
		var attrs map[string]any
		if err != nil || ident.Name != name || ident.Status != "issued" || ident.OwnerID != owner.ID || json.Unmarshal(ident.Attributes, &attrs) != nil || attrs["deployment_target_id"] != hosts[i].ID || attrs["issuing_authority_id"] != "trstctl-issuing-ca" || attrs["endpoint_replaces_identity_id"] != nil || (i > 0 && attrs["endpoint_pool_identity_id"] != first) {
			t.Fatalf("host %d lost its own reviewed enrollment: %v", i+1, err)
		}
	}
	// A pool must come from the exact reviewed links. A matching DNS name alone
	// must never grant access or make a host appear verified. Initial enrollment
	// has no host readback yet, even though every issuer accepted its request.
	observer := seedScopedTokenSubject(t, h.store, h.tenant, "pool-reader", "identities:read", "connectors:read", "certs:read")
	const neighbor = "77777777-7777-4777-8777-777777777713"
	registerServedTenantID(t, h.servedHarness, neighbor, "pool-neighbor")
	stranger := seedScopedToken(t, h.store, neighbor, "identities:read", "connectors:read", "certs:read")
	for _, id := range []string{first, second, third} {
		path := "/api/v1/identities/" + id + "/application"
		code, raw := secretsReqKey(t, h.servedHarness, http.MethodGet, path, observer, "", nil)
		var v struct {
			Pool struct {
				ID       string `json:"id"`
				Verified int    `json:"verified"`
				CanRenew bool   `json:"can_renew"`
				Members  []struct {
					Identity string `json:"identity_id"`
					Target   string `json:"target_id"`
					State    string `json:"state"`
				} `json:"members"`
			} `json:"host_pool"`
		}
		if code != 200 || json.Unmarshal(raw, &v) != nil || v.Pool.ID != first || len(v.Pool.Members) != 3 || v.Pool.Verified != 0 || v.Pool.CanRenew {
			t.Fatalf("unverified pool: HTTP %d, members=%d, verified=%d", code, len(v.Pool.Members), v.Pool.Verified)
		}
		expected := map[string]string{first: hosts[0].ID, second: hosts[1].ID, third: hosts[2].ID}
		for _, m := range v.Pool.Members {
			if m.Identity == "" || m.Target == "" || expected[m.Identity] != m.Target || m.State == "verified" {
				t.Fatal("incorrect member or invented readback")
			}
			delete(expected, m.Identity)
		}
		if len(expected) != 0 || bytes.Contains(raw, []byte("/srv/orders/listener.key")) {
			t.Fatal("missing host or exposed key path")
		}
		code, raw = secretsReqKey(t, h.servedHarness, http.MethodGet, path, reader, "", nil)
		if code != 200 || bytes.Contains(raw, []byte(`"host_pool"`)) {
			t.Fatalf("reader without certificate access: HTTP %d", code)
		}
		code, raw = secretsReqKey(t, h.servedHarness, http.MethodGet, path, stranger, "", nil)
		if code != 404 || bytes.Contains(raw, []byte(first)) {
			t.Fatalf("neighbor saw host pool: HTTP %d", code)
		}
	}
	if count := eventCount(t, h.log, h.tenant, projections.EventIdentityCreated) - before; count != 3 {
		t.Fatalf("created %d identities", count)
	}
}
