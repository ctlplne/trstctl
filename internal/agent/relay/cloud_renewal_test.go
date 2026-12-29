// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

type oauthTransport func(*http.Request) (*http.Response, error)

func (f oauthTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCloudRenewalDoesNotReplayAnAcceptedWrite(t *testing.T) {
	for _, inProcess := range []bool{false, true} {
		relay.SetConnectorsInProcess(inProcess)
		t.Cleanup(func() { relay.SetConnectorsInProcess(false) })
		t.Run(relay.ConnectorIsolation(), testCloudRenewal)
	}
}
func testCloudRenewal(t *testing.T) {
	const ref = "secret://ops/renewal"
	const vault = "https://testvault.vault.azure.net"
	const google = "https://certificatemanager.googleapis.com"
	const scope = "/v1/projects/owned-project/locations/global"
	for _, tc := range []struct{ family, endpoint, issuer, credential string }{
		{"gcp-certificate-manager", google, "https://oauth2.googleapis.com/token", `{"project":"owned-project","location":"global","client_id":"sample.apps.googleusercontent.com","client_secret":"form&plus+","refresh_token":"renew=token"}`},
		{"azure-keyvault", vault, "https://login.microsoftonline.com/88a04298-9892-4598-89c7-4892d6212081/oauth2/v2.0/token", `{"vault":"testvault","tenant_id":"88a04298-9892-4598-89c7-4892d6212081","client_id":"b59109d1-31b5-461c-8e75-0cb6a51eca44","client_secret":"form&plus+"}`},
	} {
		t.Run(tc.family, func(t *testing.T) {
			googleCase := tc.endpoint == google
			config := map[string]string{"endpoint": tc.endpoint, "oauth_credentials_ref": ref}
			if googleCase {
				config["project"] = "owned-project"
				config["location"] = "global"
				config["poll_interval"] = "1ms"
			}
			raw, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			intent := relay.DeployIntent{Connector: tc.family, Target: "edge", TargetConfig: raw}
			material := relay.Material{ref: []byte(tc.credential), "credential.cert_pem": []byte(testCertPEM), "credential.key_pem": []byte(testKeyPEM)}
			var tokens, writes, polls int
			client := &http.Client{Transport: oauthTransport(func(r *http.Request) (*http.Response, error) {
				reply := func(code int, b string) (*http.Response, error) {
					return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(b)), Header: make(http.Header), Request: r}, nil
				}
				if r.URL.String() == tc.issuer {
					tokens++
					if r.Method != "POST" || r.Header.Get("Authorization") != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
						t.Error("incorrect exchange request")
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					_ = r.Body.Close()
					values, err := url.ParseQuery(string(body))
					if err != nil || values.Get("client_secret") != "form&plus+" || values.Get("client_id") == "" {
						t.Error("incorrect OAuth form")
					}
					if googleCase {
						if values.Get("refresh_token") != "renew=token" || values.Get("grant_type") != "refresh_token" {
							t.Error("wrong Google exchange")
						}
					} else if values.Get("scope") != "https://vault.azure.net/.default" || values.Get("grant_type") != "client_credentials" {
						t.Error("wrong Microsoft exchange")
					}
					if tokens == 1 {
						return reply(200, `{"access_token":"attempt-one","expires_in":3600,"token_type":"Bearer"}`)
					}
					return reply(200, `{"access_token":"attempt-two","expires_in":3600,"token_type":"Bearer"}`)
				}
				if r.URL.Scheme+"://"+r.URL.Host != tc.endpoint {
					t.Error("unapproved outgoing request")
					return reply(403, "")
				}
				expected := "Bearer attempt-one"
				if tokens == 2 {
					expected = "Bearer attempt-two"
				}
				if r.Header.Get("Authorization") != expected {
					t.Error("access token missing or stale")
				}
				if googleCase && r.Method == "PATCH" && r.URL.Path == scope+"/certificates/edge" {
					writes++
					return reply(200, `{"name":"projects/owned-project/locations/global/operations/task","done":false}`)
				}
				if googleCase && r.Method == "GET" && r.URL.Path == scope+"/operations/task" {
					polls++
					if polls == 1 {
						return reply(401, "expired")
					}
					return reply(200, `{"name":"projects/owned-project/locations/global/operations/task","done":true}`)
				}
				if !googleCase && r.Method == "GET" && r.URL.Path == "/certificates/edge" {
					return reply(404, "") // no certificate yet, so no key to keep
				}
				if !googleCase && r.Method == "POST" && r.URL.Path == "/certificates/edge/import" {
					writes++
					return reply(200, "{}")
				}
				t.Error("unexpected provider request")
				return reply(404, "")
			})}
			attempts := 1
			wantWrites, wantPolls := 1, 2
			if !googleCase {
				attempts = 2
				wantWrites, wantPolls = 2, 0
			}
			for i := 0; i < attempts; i++ {
				if _, err := relay.Execute(context.Background(), client, intent, material); err != nil {
					t.Fatal(err)
				}
			}
			if writes != wantWrites || polls != wantPolls || tokens != 2 {
				t.Fatalf("writes=%d polls=%d exchanges=%d", writes, polls, tokens)
			}
		})
	}
}

func TestCloudRenewalPreviewRejectsSignInPagesAndErrorObjects(t *testing.T) {
	for _, inProcess := range []bool{true, false} {
		relay.SetConnectorsInProcess(inProcess)
		t.Cleanup(func() { relay.SetConnectorsInProcess(false) })
		for _, tc := range []struct{ family, config, grant, valid string }{
			{"azure-keyvault", `{"endpoint":"https://testvault.vault.azure.net","oauth_credentials_ref":"secret://ops/grant"}`, `{"vault":"testvault","tenant_id":"88a04298-9892-4598-89c7-4892d6212081","client_id":"b59109d1-31b5-461c-8e75-0cb6a51eca44","client_secret":"test-app-value"}`, `{"value":[]}`},
			{"gcp-certificate-manager", `{"endpoint":"https://certificatemanager.googleapis.com","project":"shop","location":"global","oauth_credentials_ref":"secret://ops/grant"}`, `{"project":"shop","location":"global","client_id":"shop.apps.googleusercontent.com","client_secret":"sample","refresh_token":"test-only"}`, `{}`},
		} {
			t.Run(relay.ConnectorIsolation()+"/"+tc.family, func(t *testing.T) {
				for _, body := range []string{"<html>Please sign in</html>", `{"error":{"message":"private-example"}}`, `{"not_a_list":1}`, `{"certificates":[],"unreachable":["global"]}`, `{"value":[{}],"certificates":[{}]}`, `{"value":null,"certificates":null}`, tc.valid} {
					var exchanges, reads int
					client := &http.Client{Transport: oauthTransport(func(r *http.Request) (*http.Response, error) {
						data := "reachable"
						if r.Method == "GET" && r.URL.Path == "/certificates/edge" {
							return &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
						}
						switch {
						case r.URL.Host == "login.microsoftonline.com" || r.URL.Host == "oauth2.googleapis.com":
							exchanges++
							if r.Body != nil {
								_ = r.Body.Close()
							}
							data = `{"access_token":"preview","token_type":"Bearer","expires_in":300}`
						case r.Method != "GET":
							t.Error("preview changed the target")
						case strings.HasSuffix(r.URL.Path, "/certificates"):
							reads++
							if r.Header.Get("Authorization") != "Bearer preview" {
								t.Error("unauthorized list request")
							}
							data = body
						}
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(data)), Request: r}, nil
					})}
					plan, err := relay.DryRun(t.Context(), client, relay.DeployIntent{Connector: tc.family, Target: "edge", TargetConfig: []byte(tc.config)}, relay.Material{"secret://ops/grant": []byte(tc.grant)})
					raw, _ := json.Marshal(plan)
					if err != nil || plan.Ready != (body == tc.valid) || exchanges != 1 || reads != 1 || strings.Contains(string(raw), "private-example") {
						t.Errorf("valid list=%t ready=%t exchanges=%d reads=%d", body == tc.valid, plan.Ready, exchanges, reads)
					}
				}
			})
		}
	}
}
