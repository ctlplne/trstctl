// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/pluginhost"
)

// TestC0261ReflectedCredentialsInAnyEncodingNeverReachTheModule pins that an
// appliance echoing the Authorization header it received, the base64 of the
// user:password pair, or a hex form, hands the module none of them; and that
// TRACE is refused.
func TestC0261ReflectedCredentialsInAnyEncodingNeverReachTheModule(t *testing.T) {
	const password = "c0261-appliance-password-value"
	pair := base64.StdEncoding.EncodeToString([]byte("admin:" + password))
	appliance := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("header=" + r.Header.Get("Authorization") + " pair=" + pair + " hex=" + hex.EncodeToString([]byte(password)))) // #nosec G705 -- test appliance reflecting fixed fixture values (CWE-79)
	}))
	t.Cleanup(appliance.Close)
	targetConfig, err := json.Marshal(map[string]string{"username": "admin", "password_ref": "secret://lb-admin", "endpoint": appliance.URL}) // #nosec G101 -- a reference name (CWE-798)
	if err != nil {
		t.Fatal(err)
	}
	call := relay.PluginCall{
		Intent:   relay.DeployIntent{Connector: "partner-lb", Target: "edge-lb", Fingerprint: "ff00", TargetConfig: targetConfig},
		Material: relay.Material{"secret://lb-admin": []byte(password)},
		Client:   appliance.Client(),
	}
	resp, err := relay.PluginHTTPDoerForTest(call)(context.Background(), pluginhost.HTTPRequest{Method: "GET", URL: appliance.URL + "/x", Auth: "basic"})
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{pair, hex.EncodeToString([]byte(password)), password} {
		if strings.Contains(resp.Body, leaked) {
			t.Fatalf("the module was handed %q in %q", leaked, resp.Body)
		}
	}
	if _, err := relay.PluginHTTPDoerForTest(call)(context.Background(), pluginhost.HTTPRequest{Method: "TRACE", URL: appliance.URL + "/x"}); err == nil {
		t.Fatal("a module used TRACE")
	}
}
