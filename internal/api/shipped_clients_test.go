// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Refusing an unknown field stopped the Kubernetes controller, which also sends its request
// as DER, from issuing anything. These are the requests of every client that ships with
// trstctl, field by field as its source writes them. A field that its operation does not
// take has to be named by the route, for the releases of that client that are in use.
func TestEveryShippedClientSendsFieldsItsOperationTakes(t *testing.T) {
	a := New(nil, nil, nil)
	routes := map[string]route{}
	for _, r := range a.routes() {
		routes[r.method+" "+strings.ReplaceAll(r.path, "...}", "}")] = r
	}
	const (
		k8s      = "internal/agent/k8s/signer.go"
		edge     = "cmd/trstctl-agent/edgeca.go"
		factory  = "cmd/trstctl-agent/factory.go"
		render   = "internal/agent/secretrender/secretrender.go"
		csi      = "internal/agent/csisecrets/driver.go"
		spire    = "internal/spireupstream/plugin.go"
		signing  = "clients/signing/trstctlsign/client.go"
		server   = "cmd/trstctl/connector.go"
		ssh      = "cmd/trstctl/ssh.go"
		sdk      = "clients/sdk/go/trstctl/resources.go"
		sdkWork  = "clients/sdk/go/trstctl/workloads.go"
		sdkStore = "clients/sdk/go/trstctl/secrets.go"
		action   = "clients/github-action/action.yml"
	)
	for _, c := range []struct{ source, method, path, body string }{
		{k8s, "POST", "/api/v1/ca/authorities/{id}/issue", `{"csr":"","csr_pem":"","ttl_seconds":1,"usages":[""]}`},
		{k8s, "POST", "/api/v1/ca/authorities/{id}/issue/evaluate", `{"csr_pem":"","ttl_seconds":1,"usages":[""]}`},
		{edge, "POST", "/api/v1/edge/delegations", `{"segment_id":"","ca_id":"","host":"","csr_der":"","attestation_credential_json":"","key_provider":"","ttl_seconds":1,"pkcs11_attestation_chain_der":[""]}`},
		{edge, "POST", "/api/v1/edge/delegations/{id}/reconcile", `{"host":"","certificates_pem":[""]}`},
		{factory, "POST", "/api/v1/edge/factory-batches/{id}/reconcile", `{"host":"","batch_id":"","certificates_pem":[""],"attestations":[{"certificate_sha256":"","csr_pem":"","credential":{}}]}`},
		{render, "POST", "/api/v1/secrets/deliveries", `{"consumer":"","state":"","secrets":[{"name":"","version":1}]}`},
		{render, "POST", "/api/v1/secrets/leases", `{"provider":"","role":"","ttl_seconds":1}`},
		{render, "POST", "/api/v1/secrets/leases/{lease_id}/renew", `{"extend_seconds":1}`},
		{csi, "POST", "/api/v1/secrets/login", `{"method":"","credential":"","replaces":""}`},
		{spire, "POST", "/api/v1/ca/authorities/{id}/intermediates/csr", `{"csr_pem":"","spec":{"common_name":"","permitted_dns_domains":[""],"max_path_len":0,"extended_key_usages":[""],"ttl_seconds":1,"signature_algorithm":""}}`},
		{signing, "POST", "/api/v1/code-signing/sign", `{"key_id":"","artifact_type":"","digest":""}`},
		{server, "POST", "/api/v1/connectors/targets", `{"name":"","connector":"","config":{}}`},
		{server, "PUT", "/api/v1/connectors/targets/{id}", `{"name":"","connector":"","config":{}}`},
		{server, "POST", "/api/v1/connectors/targets/{id}/deploy", `{"identity_id":"","reason":""}`},
		{server, "POST", "/api/v1/connectors/targets/{id}/contain", `{"target_revision":"","identity_id":"","expected_fingerprint":"","required_agent_id":"","preview_fingerprint":"","reason":""}`},
		{server, "POST", "/api/v1/identities/{id}/connector-target", `{"target_id":""}`},
		{ssh, "POST", "/api/v1/ssh/trust-rollouts", `{"source_id":"","target_hosts":[""],"candidate_ca_fingerprint":"","reload_command":"","health_command":"","rollback_plan":"","status":"","confirmed":true}`},
		{ssh, "POST", "/api/v1/ssh/certificates", `{"certificate_type":"","public_key":"","key_id":"","principals":[""],"ttl_seconds":1,"critical_options":{},"extensions":{}}`},
		{ssh, "POST", "/api/v1/ssh/certificates/revoke", `{"key_id":"","reason":"","serial":1}`},
		{ssh, "POST", "/api/v1/ssh/hosts/retire", `{"host":"","source_id":"","run_id":"","identity_id":"","reason":""}`},
		{ssh, "POST", "/api/v1/ssh/attested-user-certs", `{"method":"","payload_base64":"","public_key":"","key_id":"","ttl_seconds":1,"principals":[""],"source_addresses":[""],"force_command":"","approver":""}`},
		{sdk, "POST", "/api/v1/owners", `{"kind":"","name":"","email":""}`},
		{sdk, "POST", "/api/v1/identities", `{"kind":"","name":"","owner_id":"","issuer_id":"","attributes":{}}`},
		{sdk, "POST", "/api/v1/identities/{id}/transitions", `{"to":"","reason":""}`},
		{sdk, "POST", "/api/v1/identities/{id}/compromise/preview", `{"target_id":""}`},
		{sdk, "POST", "/api/v1/identities/{id}/compromise", `{"target_id":"","target_revision":"","target_name":"","connector":"","identity_id":"","expected_fingerprint":"","required_agent_id":"","expected_version":1,"preview_fingerprint":""}`},
		{sdkWork, "POST", "/api/v1/broker/agent-identities", `{"agent_id":"","method":"","payload_base64":"","public_key_pem":"","scopes":[""],"task_envelope_base64":"","ttl_seconds":1}`},
		{sdkWork, "POST", "/api/v1/ephemeral", `{"request_id":"","method":"","payload_base64":"","public_key_pem":"","ttl_seconds":1}`},
		{sdkWork, "POST", "/api/v1/ephemeral/{id}/approvals", `{"action":"","request_id":"","intent_digest":""}`},
		{sdkStore, "POST", "/api/v1/secrets/store", `{"name":"","value":""}`},
		{sdkStore, "PUT", "/api/v1/secrets/store/{name}", `{"value":""}`},
		{sdkStore, "POST", "/api/v1/secrets/pki", `{"common_name":"","ttl_seconds":1}`},
		{sdkStore, "POST", "/api/v1/certificates/bulk-revoke", `{"certificate_ids":[""],"reason":""}`},
		{action, "POST", "/api/v1/workloads/attested-issuance", `{"method":"","payload_base64":"","public_key_pem":"","ttl_seconds":1}`},
	} {
		t.Run(filepath.Base(c.source)+" "+c.path, func(t *testing.T) {
			r, served := routes[c.method+" "+c.path]
			if !served {
				t.Fatal("the API has no such operation")
			}
			source, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(c.source)))
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(c.body), &body); err != nil {
				t.Fatal(err)
			}
			for name := range body {
				if !strings.Contains(string(source), name) {
					t.Errorf("%s no longer sends %q; bring this list up to date", c.source, name)
				}
			}
			for _, unknown := range fieldsOutsideSchema(a.spec.Components.Schemas, a.spec.Components.Schemas[r.reqSchema], body, "") {
				if !slices.Contains(r.ignoredFields, unknown) {
					t.Errorf("%s sends %q, which %s %s refuses", c.source, unknown, c.method, c.path)
				}
			}
		})
	}
}

func fieldsOutsideSchema(schemas map[string]*Schema, schema *Schema, value any, at string) (unknown []string) {
	for schema != nil && schema.Ref != "" {
		schema = schemas[strings.TrimPrefix(schema.Ref, "#/components/schemas/")]
	}
	if schema == nil {
		return []string{at + "?"}
	}
	switch value := value.(type) {
	case map[string]any:
		if len(schema.Properties) == 0 {
			return nil
		}
		for name, item := range value {
			if schema.Properties[name] == nil {
				unknown = append(unknown, at+name)
				continue
			}
			unknown = append(unknown, fieldsOutsideSchema(schemas, schema.Properties[name], item, at+name+".")...)
		}
	case []any:
		for _, item := range value {
			unknown = append(unknown, fieldsOutsideSchema(schemas, schema.Items, item, at)...)
		}
	}
	return unknown
}

// The route that names a field still refuses the others.
func TestAnIgnoredFieldIsLeftOutAndNoOther(t *testing.T) {
	var got fieldsRequest
	var refused error
	handler := dropFields(func(name string) bool { return name == "csr" }, func(_ http.ResponseWriter, r *http.Request) { refused = decodeJSON(r, &got) })
	handler(httptest.NewRecorder(), fieldsBody(`{"name":"a","csr":"MII"}`))
	if refused != nil || got.Name != "a" {
		t.Fatalf("a field that released clients send: %+v %v", got, refused)
	}
	if handler(httptest.NewRecorder(), fieldsBody(`{"name":"a","csr":"MII","dry_run":true}`)); refused == nil || !strings.Contains(refused.Error(), `"dry_run"`) {
		t.Fatalf("an unknown field beside it = %v, want it refused", refused)
	}
}
