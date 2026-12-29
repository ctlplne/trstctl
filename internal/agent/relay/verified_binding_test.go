// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

func TestConnectionRequiresCompleteApplianceBinding(t *testing.T) {
	const ref = "secret://appliance-admin"
	for _, tc := range []struct {
		family, setting, path, good, bad, expected string
	}{
		{"cisco", "ise", "/api/v1/certs/system-certificate/node1", `{"response":[{"friendlyName":"one","usedBy":"Admin, EAP Authentication"}]}`, `{"response":[{"friendlyName":"one","usedBy":"Admin"},{"friendlyName":"two","usedBy":"EAP Authentication"}]}`, "admin, eap"},
		{"fortigate", "admin", "/api/v2/cmdb/system/global", `{"results":{"admin-server-cert":"one"}}`, `{"results":{"admin-server-cert":""}}`, "admin-server-cert"},
		{"fortigate", "ssl-vpn", "/api/v2/cmdb/vpn.ssl/settings", `{"results":{"servercert":"one"}}`, `{"results":{}}`, "SSL-VPN"},
	} {
		for _, ready := range []bool{false, true} {
			name := "incomplete"
			body := tc.bad
			if ready {
				name = "bound"
				body = tc.good
			}
			t.Run(tc.setting+"/"+name, func(t *testing.T) {
				var reads atomic.Int32
				s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodGet {
						t.Errorf("unexpected %s", r.Method)
						w.WriteHeader(http.StatusMethodNotAllowed)
						return
					}
					if r.URL.Path == "/" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					auth := r.Header.Get("Authorization") == "Bearer "+appliancePassword
					if tc.family == "cisco" {
						user, pwd, ok := r.BasicAuth()
						auth = ok && user == "operator" && pwd == appliancePassword
					}
					// The bound certificate is not in the HSM table.
					if auth && strings.Contains(r.URL.Path, "/hsm-local/") {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					if !auth || r.URL.Path != tc.path {
						t.Error("unexpected or unauthenticated request")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					reads.Add(1)
					_, _ = io.WriteString(w, body)
				}))
				defer s.Close()
				target := relay.TargetConfig{Endpoint: s.URL}
				if tc.family == "cisco" {
					target.Username = "operator"
					target.PasswordRef = ref
					target.NodeHostname = "node1"
					target.CertificateRoles = []string{"admin", "eap"}
				} else {
					target.TokenRef = ref
					target.BindTo = tc.setting
				}
				raw, err := json.Marshal(target)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := relay.DryRun(context.Background(), s.Client(), relay.DeployIntent{Connector: tc.family, Target: "edge", TargetConfig: raw}, relay.Material{ref: []byte(appliancePassword)})
				if err != nil || reads.Load() != 1 || plan.Ready != ready || (len(plan.WouldMutate) > 0) != ready {
					t.Fatalf("err=%v reads=%d ready=%t mutations=%d", err, reads.Load(), plan.Ready, len(plan.WouldMutate))
				}
				if ready && !strings.Contains(strings.Join(plan.WouldMutate, " "), tc.expected) {
					t.Errorf("plan omitted the actual binding %q", tc.expected)
				}
				if !ready && (len(plan.Steps) == 0 || plan.Steps[len(plan.Steps)-1].Name != "target-access" || plan.Steps[len(plan.Steps)-1].Status != relay.StepFailed) {
					t.Error("missing access failure")
				}
			})
		}
	}
}
