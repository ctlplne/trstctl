// SPDX-License-Identifier: BUSL-1.1

package native_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/native"
	"trstctl.com/trstctl/internal/connector/nginx"
	"trstctl.com/trstctl/internal/connector/nginx/nginxtest"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/secret"
)

func TestDecodeTargetRejectsUnknownAndInlineSecretFields(t *testing.T) {
	for _, raw := range []json.RawMessage{
		json.RawMessage(`{"endpoint":"https://example.com","username":"admin","password":"inline"}`),
		json.RawMessage(`{"endpoint":"https://example.com","username":"admin","password_ref":"secret://a","typo":true}`),
		json.RawMessage(`{"endpoint":"https://example.com","username":"admin","password_ref":"secret://a","cert_path":"/x"}`),
		json.RawMessage(`[]`),
	} {
		if _, err := native.DecodeTarget("a10", raw); err == nil {
			t.Fatalf("DecodeTarget accepted closed-schema violation: %s", raw)
		}
	}
	if _, err := native.DecodeTarget("unknown-family", json.RawMessage(`{}`)); err == nil {
		t.Fatal("DecodeTarget accepted an unknown family")
	}
}

// Every shipped family builds from a valid target, takes its credentials only
// through Require, and names the credential when one cannot be resolved.
func TestBuildEveryShippedFamily(t *testing.T) {
	targets := map[string]string{
		"nginx": `{"profile":"p","cert_path":"/c","key_path":"/k"}`, "apache": `{"profile":"p","cert_path":"/c","key_path":"/k"}`,
		"caddy": `{"profile":"p","cert_path":"/c","key_path":"/k"}`, "traefik": `{"profile":"p","cert_path":"/c","key_path":"/k"}`,
		"postgresql": `{"profile":"p","cert_path":"/c","key_path":"/k"}`, "mysql": `{"profile":"p","cert_path":"/c","key_path":"/k"}`,
		"rabbitmq": `{"profile":"p","cert_path":"/c","key_path":"/k"}`, "elasticsearch": `{"profile":"p","cert_path":"/c","key_path":"/k"}`,
		"tomcat":                  `{"profile":"p","cert_path":"/c","key_path":"/k"}`,
		"iis":                     `{"profile":"p","binding":"0.0.0.0:443","import_dir":"C:/import"}`,
		"haproxy":                 `{"profile":"p","crt_path":"/c.pem","config_path":"/h.cfg"}`,
		"postfix":                 `{"profile":"p","postfix_cert_path":"/pc","postfix_key_path":"/pk","dovecot_cert_path":"/dc","dovecot_key_path":"/dk"}`,
		"java-keystore":           `{"profile":"p","keystore_path":"/ks.jks","keystore_password_ref":"secret://ks","alias":"tls"}`,
		"envoy":                   `{"endpoint":"https://sds.example.com","secret_name":"tls","token_ref":"secret://envoy"}`,
		"a10":                     `{"endpoint":"https://a10.example.com","username":"admin","password_ref":"secret://a10"}`,
		"f5":                      `{"endpoint":"https://f5.example.com","client_ssl_profile":"cs","username":"admin","password_ref":"secret://f5"}`,
		"netscaler":               `{"endpoint":"https://ns.example.com","username":"admin","password_ref":"secret://ns"}`,
		"kemp":                    `{"endpoint":"https://kemp.example.com","token_ref":"secret://kemp"}`,
		"cisco":                   `{"endpoint":"https://cisco.example.com","username":"admin","password_ref":"secret://cisco"}`,
		"fortigate":               `{"endpoint":"https://fg.example.com","token_ref":"secret://fg"}`,
		"paloalto":                `{"endpoint":"https://pa.example.com","api_key_ref":"secret://pa"}`,
		"aws-acm":                 `{"endpoint":"https://acm.us-east-1.amazonaws.com","region":"us-east-1","access_key_id":"AKIDEXAMPLE","secret_access_key_ref":"secret://aws"}`,
		"azure-keyvault":          `{"endpoint":"https://vault.vault.azure.net","bearer_token_ref":"secret://az"}`,
		"gcp-certificate-manager": `{"endpoint":"https://certificatemanager.googleapis.com","project":"p","location":"global","bearer_token_ref":"secret://gcp"}`,
	}
	for family, raw := range targets {
		target, err := native.DecodeTarget(family, json.RawMessage(raw))
		if err != nil {
			t.Fatalf("%s: decode: %v", family, err)
		}
		var asked []string
		require := func(ref, label string) ([]byte, error) {
			asked = append(asked, ref)
			return []byte("credential-for-" + ref), nil
		}
		built, destroy, err := native.Build(family, target, require)
		if err != nil || built == nil {
			t.Fatalf("%s: build: %v", family, err)
		}
		for _, d := range destroy {
			d.Destroy()
		}
		if closer, ok := built.(interface{ Close() }); ok {
			closer.Close()
		}
		for _, ref := range asked {
			if !strings.Contains(raw, `"`+ref+`"`) {
				t.Fatalf("%s asked for %q, which its target does not name", family, ref)
			}
		}
		if strings.Contains(raw, "_ref") && len(asked) == 0 {
			t.Fatalf("%s names a credential reference but never resolved it", family)
		}
		refused := errors.New("store unavailable")
		if len(asked) > 0 {
			if _, _, err := native.Build(family, target, func(string, string) ([]byte, error) { return nil, refused }); !errors.Is(err, refused) {
				t.Fatalf("%s: a credential failure = %v, want it wrapped", family, err)
			}
		}
	}
}

// TestNginxTargetReexecutesOnlyWhenTheAgentAsksTPMO1L3: the agent's
// ReloadAction nginx-upgrade (a TPM-held key) builds an nginx connector that
// re-executes nginx instead of reloading it; without it, nginx reloads; and a
// tenant's nginx target_config cannot name a reload_action.
func TestNginxTargetReexecutesOnlyWhenTheAgentAsksTPMO1L3(t *testing.T) {
	_, cert, key, err := certtest.PrivateCAServer("nginx.test")
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(key)
	for _, tc := range []struct {
		action           string
		reexecs, reloads int
	}{{nginx.ReexecAction, 1, 0}, {"", 0, 1}} {
		built, _, err := native.Build("nginx", native.Target{Profile: "p", CertPath: "/c", KeyPath: "/k", ReloadAction: tc.action}, nil)
		if err != nil {
			t.Fatal(err)
		}
		srv := nginxtest.New("/c", "/k")
		t.Cleanup(srv.Close)
		if _, err := connector.Run(context.Background(), built, srv, connector.NewDeployment("web-1", cert, key)); err != nil {
			t.Fatal(err)
		}
		if srv.Reexecs() != tc.reexecs || srv.Reloads() != tc.reloads {
			t.Fatalf("reload_action %q: %d re-executions, %d reloads", tc.action, srv.Reexecs(), srv.Reloads())
		}
	}
	if _, err := native.DecodeTarget("nginx", json.RawMessage(`{"profile":"p","cert_path":"/c","key_path":"/k","reload_action":"nginx-upgrade"}`)); err == nil {
		t.Fatal("a tenant's nginx target_config named a reload_action")
	}
}

// N0027: the envoy target carries an enforced credential and an https rule.
func TestEnvoyTargetRequiresTokenAndHTTPSForRemoteEndpoints(t *testing.T) {
	for _, raw := range []string{
		`{"endpoint":"https://sds.example.com","secret_name":"tls"}`,
		`{"endpoint":"http://sds.example.com","secret_name":"tls","token_ref":"secret://e"}`,
		`{"endpoint":"http://192.0.2.10:9000","secret_name":"tls","token_ref":"secret://e","vantage":"network"}`,
		`{"endpoint":"https://sds.example.com","secret_name":"tls","token":"inline"}`,
	} {
		if _, err := native.DecodeTarget("envoy", json.RawMessage(raw)); err == nil {
			t.Errorf("DecodeTarget accepted %s", raw)
		}
		// Build enforces the same rule for targets that never passed DecodeTarget.
	}
	for _, target := range []native.Target{
		{Endpoint: "https://sds.example.com", SecretName: "tls"},
		{Endpoint: "http://sds.example.com", SecretName: "tls", TokenRef: "secret://e"},
	} {
		if _, _, err := native.Build("envoy", target, func(string, string) ([]byte, error) { return []byte("t"), nil }); err == nil {
			t.Errorf("Build accepted %+v", target)
		}
	}
	for _, raw := range []string{
		`{"endpoint":"https://sds.example.com","secret_name":"tls","token_ref":"secret://e"}`,
		`{"endpoint":"http://127.0.0.1:9000","secret_name":"tls"}`,
		`{"endpoint":"http://[::1]:9000","secret_name":"tls","vantage":"network"}`,
		`{"endpoint":"http://localhost:9000","secret_name":"tls","token_ref":"secret://e"}`,
	} {
		if _, err := native.DecodeTarget("envoy", json.RawMessage(raw)); err != nil {
			t.Errorf("DecodeTarget refused %s: %v", raw, err)
		}
	}
}

// The keys trstctl reads from any target (the listener it checks after a
// deploy) must not make the connector refuse the target: the control plane
// decodes the same configuration the verification sweep reads.
func TestDecodeTargetPassesOverPlatformKeys(t *testing.T) {
	const verified = `,"deployment_route":"web-prod","verify_address":"lb.example.com:443","verify_server_name":"lb.example.com",` +
		`"verify_private_egress_cidrs":["10.0.0.0/8"],"strict_chain":true,"observed_addresses":["203.0.113.7:443"]}`
	for family, raw := range map[string]string{
		"aws-acm":                 `{"endpoint":"https://acm.us-east-1.amazonaws.com","region":"us-east-1","access_key_id":"AKIDEXAMPLE","secret_access_key_ref":"secret://aws"}`,
		"azure-keyvault":          `{"endpoint":"https://vault.vault.azure.net","bearer_token_ref":"secret://az"}`,
		"gcp-certificate-manager": `{"endpoint":"https://certificatemanager.googleapis.com","project":"p","location":"global","bearer_token_ref":"secret://gcp"}`,
		"kemp":                    `{"endpoint":"https://kemp.example.com","token_ref":"secret://kemp"}`,
	} {
		plain, err := native.DecodeTarget(family, json.RawMessage(raw))
		if err != nil {
			t.Fatalf("%s: %v", family, err)
		}
		checked, err := native.DecodeTarget(family, json.RawMessage(strings.TrimSuffix(raw, "}")+verified))
		if err != nil {
			t.Fatalf("%s with a verified listener was refused: %v", family, err)
		}
		if !reflect.DeepEqual(plain, checked) {
			t.Fatalf("%s: the verification keys changed what the connector was given: %+v, want %+v", family, checked, plain)
		}
	}
	// Which agent carries the work is not the connector's to ignore.
	_, err := native.DecodeTarget("kemp", json.RawMessage(`{"endpoint":"https://kemp.example.com","token_ref":"secret://kemp","required_agent_id":"a"}`))
	if refusal, refused := connector.RefusedTargetConfig(err); !refused || !strings.Contains(refusal, "required_agent_id") {
		t.Fatalf("an agent assignment reached the control plane's connector: %v", err)
	}
}

func TestUnknownFieldNamesTheKeyNothingReads(t *testing.T) {
	config := map[string]any{"region": "us-east-1", "verify_address": "lb:443", "required_agent_id": "a", "allow_insecure_loopback": true, "zone": "x"}
	field, accepted := native.UnknownField("aws-acm", config)
	if field != "allow_insecure_loopback" || !slices.Contains(accepted, "listener_arn") || !slices.IsSorted(accepted) {
		t.Fatalf("unknown field = %q accepted = %v", field, accepted)
	}
	delete(config, "allow_insecure_loopback")
	delete(config, "zone")
	if field, _ := native.UnknownField("aws-acm", config); field != "" {
		t.Fatalf("a field trstctl reads was named unknown: %q", field)
	}
	// A family an agent carries keeps its own, wider schema.
	if field, _ := native.UnknownField("fortigate", map[string]any{"bind_to": "admin"}); field != "" {
		t.Fatalf("a relay field was named unknown: %q", field)
	}
}
