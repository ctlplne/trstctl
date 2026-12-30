// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Exercise both host constructors. The management reader returns certificate
// metadata only, never the serving key.
func TestHostEnvoyManagementAccess(t *testing.T) {
	wasNative := relay.ConnectorIsolation() == connector.IsolationInProcess
	defer relay.SetConnectorsInProcess(wasNative)
	cert, key, fp := hostTestCredential(t)
	const ref = "secret://envoy/host"
	for _, native := range []bool{false, true} {
		relay.SetConnectorsInProcess(native)
		t.Run(relay.ConnectorIsolation(), func(t *testing.T) {
			wire := bytes.Repeat([]byte{'t'}, 32)
			m, destroy, err := relay.AdoptMaterial(map[string][]byte{ref: wire})
			if err != nil {
				t.Fatal(err)
			}
			defer destroy()
			if !bytes.Equal(wire, make([]byte, len(wire))) {
				t.Fatal("wire credential retained")
			}
			cfg := func(name string) relay.DeployIntent {
				config, err := json.Marshal(map[string]string{"endpoint": "http://127.0.0.1:19090", "secret_name": "edge", "token_ref": name})
				if err != nil {
					t.Fatal(err)
				}
				intent := relay.DeployIntent{Connector: "envoy", Target: "edge", Fingerprint: fp, TargetConfig: config}
				if name != "" {
					intent.CredentialRefs = []string{name}
				}
				return intent
			}
			var calls []string
			current := ""
			status := 200
			denyWrite := false
			tokenRequired := true
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls = append(calls, r.Method+" "+r.URL.Path)
				reply := func(code int, body string) *http.Response {
					return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
				}
				auth := r.Header.Get("Authorization")
				if tokenRequired && (!strings.HasPrefix(auth, "Bearer ") || !bytes.Equal([]byte(auth[len("Bearer "):]), m[ref])) {
					return reply(401, "private diagnostic"), nil
				}
				if !tokenRequired && auth != "" {
					t.Fatal("unexpected bearer credential")
				}
				if r.URL.Path != "/v1/sds/secrets/edge" {
					return reply(404, "wrong route"), nil
				}
				if status != 200 {
					response := reply(status, "private diagnostic")
					if status == 307 {
						response.Header.Set("Location", "/unexpected")
					}
					return response, nil
				}
				if r.Method == http.MethodPut {
					if denyWrite {
						return reply(403, "private diagnostic"), nil
					}
					current = fp
					return reply(204, ""), nil
				}
				if current == "" {
					return reply(404, "missing"), nil
				}
				return reply(200, `{"resources":[{"@type":"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret","name":"edge","fingerprint":"`+current+`"}]}`), nil
			})}
			check := func(intent relay.DeployIntent, material relay.Material, ready bool, want ...string) {
				t.Helper()
				calls = nil
				plan, err := relay.DryRunOnHost(t.Context(), client, connector.LocalOpsConfig{}, intent, material)
				report, _ := json.Marshal(plan)
				defer secret.Wipe(report)
				if err != nil || plan.Ready != ready || !slices.Equal(calls, want) || bytes.Contains(report, m[ref]) || bytes.Contains(report, []byte("private diagnostic")) {
					t.Errorf("dry run ready=%v calls=%v, want ready=%v calls=%v with safe diagnostics", plan.Ready, calls, ready, want)
				}
			}
			deploy := func(intent relay.DeployIntent, material relay.Material, ok bool, want ...string) {
				t.Helper()
				calls = nil
				payload := relay.Material{"credential.cert_pem": cert, "credential.key_pem": key}
				for name, b := range material {
					payload[name] = b
				}
				_, err := relay.ExecuteOnHost(t.Context(), connector.LocalOpsConfig{}, intent, payload, client)
				if (err == nil) != ok || !slices.Equal(calls, want) || (err != nil && (strings.Contains(err.Error(), "private diagnostic") || bytes.Contains([]byte(err.Error()), m[ref]))) {
					t.Errorf("deployment succeeded=%v calls=%v, want success=%v calls=%v", err == nil, calls, ok, want)
				}
			}
			const get = "GET /v1/sds/secrets/edge"
			const put = "PUT /v1/sds/secrets/edge"
			for _, bad := range []string{ref, "credential.key_pem", " "} {
				check(cfg(bad), nil, false)
				deploy(cfg(bad), nil, false)
			}
			for _, code := range []int{401, 403, 307} {
				status = code
				check(cfg(ref), m, false, get)
				deploy(cfg(ref), m, false, get)
			}
			status = 200
			check(cfg(ref), m, false, get)      // Missing secret cannot prove read access.
			deploy(cfg(ref), m, true, get, put) // First delivery can create it.
			check(cfg(ref), m, true, get)
			deploy(cfg(ref), m, true, get)
			current = strings.ToUpper(fp)
			deploy(cfg(ref), m, true, get)
			current = "unrecognized"
			check(cfg(ref), m, false, get)
			deploy(cfg(ref), m, false, get)
			current = strings.Repeat("0", 64)
			denyWrite = true
			check(cfg(ref), m, true, get) // A read cannot prove write access.
			deploy(cfg(ref), m, false, get, put)
			denyWrite = false
			deploy(cfg(ref), m, true, get, put)
			tokenRequired = false
			current = fp
			check(cfg(""), nil, true, get)
			deploy(cfg(""), nil, true, get)
		})
	}
}
