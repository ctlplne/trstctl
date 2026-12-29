// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A wildcard name can be bound to a site: the request says that somebody
// accepted its reach, the listener is checked under one name below it, and the
// identity keeps the acceptance.
func TestEndpointBindingTakesTheWildcardAcknowledgement(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		withAgentChannel(d)
		d.AgentClaimableJobKinds = []string{"endpoint.renew"}
	})
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "connectors:write", "certs:issue", "certs:read")
	send := func(path string, request any, want int) []byte {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodPost, path, token, request)
		if code != want {
			t.Fatalf("POST %s: %d %s", path, code, body)
		}
		return body
	}
	var owner, target struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(send("/api/v1/owners", map[string]any{"kind": "workload", "name": "web"}, http.StatusCreated), &owner); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(send("/api/v1/connectors/targets", map[string]any{
		"name": "wildcard site", "connector": "nginx", "enabled": true,
		"config": map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": seedDestinationHost(t, h.store, h.tenant),
			"cert_path": "/app/tls/server.crt", "key_path": "/app/tls/server.key",
			"verify_address": "127.0.0.1:8443", "verify_server_name": "app.wild.example.com"},
	}, http.StatusCreated), &target); err != nil {
		t.Fatal(err)
	}
	const name, preview, create = "*.wild.example.com", "/api/v1/lifecycle/endpoint-bindings/preview", "/api/v1/lifecycle/endpoint-bindings"
	request := map[string]any{"owner_id": owner.ID, "identity_name": name, "target_id": target.ID,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "one certificate for the hosts"}
	if body := send(preview, request, http.StatusBadRequest); !strings.Contains(string(body), "wildcard_blast_radius_acknowledged=true") {
		t.Fatalf("the refusal does not say how to accept: %s", body)
	}
	request["wildcard_blast_radius_acknowledged"] = true
	var reviewed struct {
		RequestFingerprint string `json:"request_fingerprint"`
		Acknowledged       bool   `json:"wildcard_blast_radius_acknowledged"`
	}
	if err := json.Unmarshal(send(preview, request, http.StatusOK), &reviewed); err != nil || !reviewed.Acknowledged {
		t.Fatalf("review: %+v %v", reviewed, err)
	}
	request["preview_fingerprint"] = reviewed.RequestFingerprint
	send(create, request, http.StatusCreated)
	identity, found, err := h.store.FindIdentityByName(t.Context(), h.tenant, name)
	if err != nil || !found {
		t.Fatalf("identity: %v %v", found, err)
	}
	var attributes map[string]any
	if err := json.Unmarshal(identity.Attributes, &attributes); err != nil ||
		attributes["wildcard_blast_radius_acknowledged"] != true || attributes["validation_method"] != "dns-01" {
		t.Fatalf("the identity does not keep the acceptance: %s %v", identity.Attributes, err)
	}
	// A name that the wildcard does not cover is still refused.
	request["identity_name"] = "*.other.example.com"
	if body := send(preview, request, http.StatusConflict); !strings.Contains(string(body), "verify_server_name") {
		t.Fatalf("uncovered name: %s", body)
	}
}
