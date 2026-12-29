// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

// Exercise the shipped connector boundary. A generic sandbox refusal must
// not pass this test. The device has to observe the intended check.
func TestRelayRejectsUnverifiedChanges(t *testing.T) {
	for _, family := range []string{"paloalto", "f5", "gcp-certificate-manager"} {
		t.Run(family, func(t *testing.T) {
			var observed, unexpected atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch family {
				case "f5":
					if r.Method != http.MethodGet || r.URL.Path != "/mgmt/tm/ltm/profile/client-ssl/edge" {
						unexpected.Add(1)
					}
					observed.Add(1)
					_, _ = io.WriteString(w, `{"certKeyChain":[{"cert":"one.crt"},{"cert":"two.crt"}]}`)
				case "paloalto":
					// The parameters of an import are fields of its form.
					q := url.Values{"type": {r.FormValue("type")}, "action": {r.FormValue("action")}, "cmd": {r.FormValue("cmd")}}
					result := ""
					switch q.Get("type") {
					case "import":
					case "config":
						// The key in use is read before anything changes.
						if q.Get("action") == "show" || q.Get("action") == "get" {
							break
						}
						if q.Get("action") != "set" {
							unexpected.Add(1)
						}
					case "commit":
						if q.Get("action") != "partial" {
							unexpected.Add(1)
						}
						result = "<job>29</job>"
					case "op":
						if q.Get("cmd") != "<show><jobs><id>29</id></jobs></show>" {
							unexpected.Add(1)
						}
						observed.Add(1)
						result = "<job><id>29</id><status>FIN</status><result>FAIL</result><details>private-failure</details></job>"
					default:
						unexpected.Add(1)
					}
					_, _ = io.WriteString(w, `<response status="success"><result>`+result+`</result></response>`)
				case "gcp-certificate-manager":
					if r.Method != http.MethodPatch {
						unexpected.Add(1)
					}
					observed.Add(1)
					_, _ = io.WriteString(w, `{"name":"projects/lab/locations/global/operations/29","done":true,"error":{"code":7,"message":"private-failure"}}`)
				}
			}))
			defer srv.Close()
			certPEM, keyPEM, _ := hostTestCredential(t)
			const ref = "secret://edge-admin"
			target := relay.TargetConfig{Endpoint: srv.URL}
			switch family {
			case "f5":
				target.ClientSSLProfile = "edge"
				target.Username = "admin"
				target.PasswordRef = ref
			case "paloalto":
				target.APIKeyRef = ref
				target.SSLTLSProfile = "edge"
				target.CommitAdmin = "renewals"
			case "gcp-certificate-manager":
				target.Project = "lab"
				target.Location = "global"
				target.BearerTokenRef = ref
			}
			raw, err := json.Marshal(target)
			if err != nil {
				t.Fatal(err)
			}
			_, err = relay.Execute(context.Background(), srv.Client(), relay.DeployIntent{Connector: family, Target: "edge", Fingerprint: strings.Repeat("ab", 32), TargetConfig: raw}, relay.Material{ref: []byte(appliancePassword), "credential.cert_pem": certPEM, "credential.key_pem": keyPEM})
			if err == nil || observed.Load() != 1 || unexpected.Load() != 0 {
				t.Fatalf("checks=%d unexpected=%d failed=%t", observed.Load(), unexpected.Load(), err != nil)
			}
			if strings.Contains(err.Error(), "private-failure") || strings.Contains(err.Error(), appliancePassword) {
				t.Fatal("provider failure detail leaked through relay")
			}
		})
	}
}
