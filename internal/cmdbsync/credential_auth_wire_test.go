// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// This is a real TLS/HTTP wire check, not a ServiceNow appliance qualification.
// Basic's reference reader/writer are net/http's stock BasicAuth/SetBasicAuth
// (RFC 7617 section 2). Token vectors use header-safe synthetic issued formats;
// accepting arbitrary JSON text does not promise vendor token compatibility.
func TestCredentialJSONReachesHTTPAuthenticationExactly(t *testing.T) {
	for _, protocol := range []struct {
		name string
		h2   bool
	}{
		{"HTTP1", false},
		{"HTTP2", true},
	} {
		for _, fixture := range []struct {
			name string
			auth string
			raw  []byte
			want []byte
		}{
			{"Basic plain", AuthBasic, []byte(`"fixture-only"`), []byte("fixture-only")},
			{"Basic ASCII escape", AuthBasic, []byte(`"fixture\u002donly"`), []byte("fixture-only")},
			{"Basic spaces quote slash colon", AuthBasic, []byte(`"  fixture \"quoted\" \\ path: only  "`), []byte(`  fixture "quoted" \ path: only  `)},
			{"Basic Unicode combining astral", AuthBasic, []byte(`"  fixtur\u00e9 e\u0301 \ud83d\udd10 only  "`), []byte("  fixturé e\u0301 🔐 only  ")},
			{"API key issued format", AuthAPIKey, []byte(`"synthetic.issued-token_fixture~only+/="`), []byte("synthetic.issued-token_fixture~only+/=")},
			{"Bearer issued format", AuthBearer, []byte(`"synthetic.issued-token_fixture~only+/="`), []byte("synthetic.issued-token_fixture~only+/=")},
		} {
			t.Run(protocol.name+"/"+fixture.name, func(t *testing.T) {
				const username = "fixture-integration"
				const sysID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
				const path = "/api/now/table/cmdb_ci_certificate/" + sysID
				var received, accepted atomic.Int32
				target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					received.Add(1)
					wantMajor := 1
					if protocol.h2 {
						wantMajor = 2
					}
					if r.Method != http.MethodGet || r.URL.Path != path || r.ProtoMajor != wantMajor {
						t.Errorf("unexpected method/path/protocol: %s %s %s", r.Method, r.URL.Path, r.Proto)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					valid := false
					switch fixture.auth {
					case AuthBasic:
						user, password, ok := r.BasicAuth()
						valid = ok && user == username && bytes.Equal([]byte(password), fixture.want) && len(r.Header.Values("Authorization")) == 1 && r.Header.Get("x-sn-apikey") == ""
					case AuthAPIKey:
						valid = bytes.Equal([]byte(r.Header.Get("x-sn-apikey")), fixture.want) && len(r.Header.Values("x-sn-apikey")) == 1 && r.Header.Get("Authorization") == ""
					case AuthBearer:
						valid = r.Header.Get("Authorization") == "Bearer "+string(fixture.want) && len(r.Header.Values("Authorization")) == 1 && r.Header.Get("x-sn-apikey") == ""
					}
					w.Header().Set("Content-Type", "application/json")
					if !valid {
						w.WriteHeader(http.StatusUnauthorized)
						_, _ = fmt.Fprint(w, `{"error":{"message":"User Not Authenticated","detail":"synthetic-wrong-only"}}`)
						return
					}
					accepted.Add(1)
					_, _ = fmt.Fprint(w, `{"result":{"sys_id":"`+sysID+`","name":"fixture"}}`)
				}))
				target.EnableHTTP2 = protocol.h2
				target.StartTLS()
				defer target.Close()
				wire := target.Client()
				wire.Timeout = 3 * time.Second
				defer wire.CloseIdleConnections()
				// First qualify the fixture with stock good and intentionally wrong
				// requests before trusting the product client's positive result.
				for _, good := range []bool{false, true} {
					value := []byte("synthetic-wrong-only")
					if good {
						value = fixture.want
					}
					req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target.URL+path, nil)
					if err != nil {
						t.Fatal(err)
					}
					switch fixture.auth {
					case AuthBasic:
						req.SetBasicAuth(username, string(value))
					case AuthAPIKey:
						req.Header.Set("x-sn-apikey", string(value))
					case AuthBearer:
						req.Header.Set("Authorization", "Bearer "+string(value))
					}
					response, err := wire.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_ = response.Body.Close()
					wantStatus := http.StatusUnauthorized
					if good {
						wantStatus = http.StatusOK
					}
					if response.StatusCode != wantStatus {
						t.Fatalf("stock reference status=%d, want %d", response.StatusCode, wantStatus)
					}
				}
				c := &client{http: wire, settings: Settings{URL: target.URL, Auth: fixture.auth, Username: username, Class: "cmdb_ci_certificate"}, credential: []byte("synthetic-wrong-only")}
				_, _, refused := c.get(t.Context(), sysID, []string{"sys_id", "name"})
				var refusal *callError
				if !errors.As(refused, &refusal) || refusal.status != http.StatusUnauthorized || !refusal.instance {
					t.Fatalf("wrong product credential did not receive an instance-wide 401 authentication refusal: %v", refused)
				}
				if strings.Contains(refused.Error(), "synthetic-wrong-only") || refused.Error() != "ServiceNow answered 401: User Not Authenticated. Check the integration account and its credential." {
					t.Fatal("authentication refusal changed the safe guidance or exposed upstream credential details")
				}
				secret.Wipe(c.credential)
				var decoded Credential
				if err := json.Unmarshal(fixture.raw, &decoded); err != nil {
					t.Fatalf("valid synthetic credential JSON rejected: %v", err)
				}
				defer secret.Wipe(decoded)
				c.credential = decoded
				row, found, err := c.get(t.Context(), sysID, []string{"sys_id", "name"})
				if err != nil || !found || row["sys_id"] != sysID || row["name"] != "fixture" {
					t.Fatalf("configured credential did not authenticate exact record read: found=%t err=%v", found, err)
				}
				if received.Load() != 4 || accepted.Load() != 2 {
					t.Fatalf("reference/product controls: received=%d accepted=%d, want 4/2", received.Load(), accepted.Load())
				}
			})
		}
	}
}
