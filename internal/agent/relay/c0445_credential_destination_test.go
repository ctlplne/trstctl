// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/pluginhost"
)

// C0445: a request carrying the target's credential or the private key must use
// https and go only to the endpoint the target names; with none it is refused.
func TestC0445CredentialedRequestsAreBoundToTheTarget(t *testing.T) {
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	t.Cleanup(srv.Close)
	cfg := func(endpoint string) json.RawMessage {
		m := map[string]string{"username": "admin", "password_ref": "secret://lb-admin"} // #nosec G101 -- a reference name (CWE-798)
		if endpoint != "" {
			m["endpoint"] = endpoint
		}
		raw, _ := json.Marshal(m)
		return raw
	}
	call := func(endpoint string) relay.PluginCall {
		return relay.PluginCall{
			Intent:   relay.DeployIntent{Connector: "c", Target: "t", TargetConfig: cfg(endpoint)},
			Material: relay.Material{"secret://lb-admin": []byte("pw"), "credential.key_pem": []byte("KEY")},
			Client:   srv.Client(),
		}
	}
	host := strings.TrimPrefix(srv.URL, "https://")
	do := func(c relay.PluginCall, req pluginhost.HTTPRequest) error {
		_, err := relay.PluginHTTPDoerForTest(c)(context.Background(), req)
		return err
	}
	if err := do(call(host), pluginhost.HTTPRequest{Method: "GET", URL: srv.URL, Auth: "basic"}); err != nil {
		t.Fatalf("a credentialed request to the target's endpoint: %v", err)
	}
	before := hits
	if err := do(call(""), pluginhost.HTTPRequest{Method: "GET", URL: srv.URL, Auth: "basic"}); err == nil ||
		!strings.Contains(err.Error(), "needs the target's endpoint") {
		t.Errorf("a credentialed request with no endpoint configured: %v", err)
	}
	if err := do(call(""), pluginhost.HTTPRequest{Method: "PUT", URL: srv.URL, BodyInput: "private_key_pem"}); err == nil {
		t.Error("the private key was sent with no endpoint configured")
	}
	if err := do(call(host), pluginhost.HTTPRequest{Method: "GET", URL: "http://" + host, Auth: "basic"}); err == nil {
		t.Error("a credentialed request over plain http was sent")
	}
	if err := do(call(host), pluginhost.HTTPRequest{Method: "PUT", URL: "http://" + host, BodyInput: "private_key_pem"}); err == nil {
		t.Error("the private key was sent over plain http")
	}
	if err := do(call("other.example:443"), pluginhost.HTTPRequest{Method: "GET", URL: srv.URL, Auth: "basic"}); err == nil {
		t.Error("a credentialed request went to a host that is not the target's endpoint")
	}
	err := do(call("other.example:443"), pluginhost.HTTPRequest{Method: "PUT", URL: srv.URL, JSON: json.RawMessage(`{"k":{"$input":"private_key_pem"}}`)})
	if err == nil || !strings.Contains(err.Error(), "only to the target's endpoint") {
		t.Errorf("the private key to a host that is not the target's endpoint: %v", err)
	}
	if hits != before {
		t.Errorf("%d refused requests reached the server", hits-before)
	}
}
