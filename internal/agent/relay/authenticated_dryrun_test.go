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

func TestDryRunChecksTheAuthenticatedRead(t *testing.T) {
	for _, family := range []string{"f5", "paloalto", "azure-keyvault", "gcp-certificate-manager"} {
		t.Run(family, func(t *testing.T) {
			var authorized, denied, changes atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				good := false
				reply := "{}"
				switch family {
				case "f5":
					keyRead := strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-key/")
					if r.Method != http.MethodGet || (r.URL.Path != "/mgmt/tm/ltm/profile/client-ssl/edge" && !keyRead) {
						changes.Add(1)
					}
					_, pwd, ok := r.BasicAuth()
					good = ok && pwd == appliancePassword
					reply = `{"certKeyChain":[{"cert":"old.crt","key":"old.key"}]}`
					if keyRead {
						reply = `{"securityType":"normal"}`
					}
				case "paloalto":
					q := r.URL.Query()
					if q.Get("type") != "config" || (q.Get("action") != "show" && q.Get("action") != "get") || r.URL.Path != "/api/" {
						changes.Add(1)
					}
					good = r.Header.Get("X-PAN-KEY") == appliancePassword
					reply = `<response status="success"><result><entry name="edge"><certificate>old</certificate></entry></result></response>`
					if strings.HasSuffix(q.Get("xpath"), "/private-key-on-hsm") { // no mark: the key is on the firewall
						reply = `<response status="success"><result></result></response>`
					} else if q.Get("action") == "get" { // the certificate objects
						reply = `<response status="success"><result><entry name="old"/></result></response>`
					}
				case "azure-keyvault", "gcp-certificate-manager":
					one := family == "azure-keyvault" && r.URL.Path == "/certificates/edge" // where the key is held
					if r.Method != http.MethodGet || (!strings.HasSuffix(r.URL.Path, "/certificates") && !one) {
						changes.Add(1)
					}
					good = r.Header.Get("Authorization") == "Bearer "+appliancePassword
					reply = `{"value":[],"certificates":[]}`
				}
				if !good {
					denied.Add(1)
					http.Error(w, "sensitive-example", http.StatusForbidden)
					return
				}
				authorized.Add(1)
				if r.URL.Path == "/certificates/edge" {
					http.Error(w, "{}", http.StatusNotFound)
					return
				}
				_, _ = io.WriteString(w, reply)
			}))
			defer s.Close()
			const ref = "secret://appliance-admin"
			target := relay.TargetConfig{Endpoint: s.URL}
			switch family {
			case "f5":
				target.Username = "admin"
				target.PasswordRef = ref
				target.ClientSSLProfile = "edge"
			case "paloalto":
				target.APIKeyRef = ref
				target.SSLTLSProfile = "edge"
				target.CommitAdmin = "renewals"
			case "azure-keyvault":
				target.BearerTokenRef = ref
			case "gcp-certificate-manager":
				target.BearerTokenRef = ref
				target.Project = "lab"
				target.Location = "global"
			}
			raw, err := json.Marshal(target)
			if err != nil {
				t.Fatal(err)
			}
			for _, valid := range []bool{false, true} {
				value := []byte("rejected-example")
				if valid {
					value = []byte(appliancePassword)
				}
				plan, err := relay.DryRun(context.Background(), s.Client(), relay.DeployIntent{Connector: family, Target: "edge", TargetConfig: raw}, relay.Material{ref: value})
				if err != nil || plan.Ready != valid || (len(plan.WouldMutate) > 0) != valid {
					t.Errorf("valid=%t ready=%t plan items=%d err=%v", valid, plan.Ready, len(plan.WouldMutate), err)
				}
				data, err := json.Marshal(plan)
				if err != nil || strings.Contains(string(data), "sensitive-example") || strings.Contains(string(data), appliancePassword) {
					t.Error("dry run exposed credentials or response details")
				}
				if family == "paloalto" && valid && !strings.Contains(strings.Join(plan.WouldMutate, " "), "partial commit") {
					t.Error("missing partial commit scope")
				}
			}
			reads := int32(1)
			switch family {
			case "f5", "azure-keyvault":
				reads = 2 // what is bound, and where the key that it serves is held
			case "paloalto":
				reads = 3 // the profile, the certificate objects, and where the key of the bound one is held
			}
			if denied.Load() != 1 || authorized.Load() != reads || changes.Load() != 0 {
				t.Fatalf("denied=%d authorized=%d unexpected requests=%d", denied.Load(), authorized.Load(), changes.Load())
			}
		})
	}
}
