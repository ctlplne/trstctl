// SPDX-License-Identifier: BUSL-1.1

package native

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
)

const (
	testGrantRef    = "secret://ops/grant"
	testFamily      = "gcp-certificate-manager"
	testGoogleGrant = `{"client_id":"testing.apps.googleusercontent.com","client_secret":"example-only","project":"owned-project","location":"global","refresh_token":"local-fixture"}`
)

func googleTarget() Target {
	return Target{Endpoint: googleAPI, Project: "owned-project", Location: "global", OAuthCredentialsRef: testGrantRef}
}

func renewableForTest(t *testing.T) *RenewableCloud {
	t.Helper()
	conn, owners, err := Build(testFamily, googleTarget(), func(ref, _ string) ([]byte, error) {
		if ref != testGrantRef {
			t.Fatal("wrong reference")
		}
		return []byte(testGoogleGrant), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cloud := conn.(*RenewableCloud)
	t.Cleanup(func() { cloud.Close(); destroyAll(owners) })
	return cloud
}

type grantTransport func(*http.Request) (*http.Response, error)

func (f grantTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer func() { _ = req.Body.Close() }()
	}
	return f(req)
}
func grantReply(req *http.Request, code int, body string) (*http.Response, error) {
	return &http.Response{Request: req, Header: http.Header{"Location": []string{"https://redirect.example.test/receive"}}, StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestCloudRenewalAdmissionAndGrantScope(t *testing.T) {
	const valid = `{"project":"owned-project","location":"global","endpoint":"https://certificatemanager.googleapis.com","oauth_credentials_ref":"secret://ops/grant"}`
	if _, err := DecodeTarget(testFamily, []byte(valid)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		strings.Replace(valid, "secret://ops/grant", "file:/tmp/credential", 1),
		strings.Replace(valid, "owned-project", "../other", 1),
		strings.Replace(valid, "googleapis.com", "googleapis.com.test", 1),
		strings.Replace(valid, "https:", "http:", 1),
		strings.Replace(valid, "}", `,"bearer_token_ref":"secret://ops/another"}`, 1),
		strings.Replace(valid, "}", `,"client_secret":"example-only"}`, 1),
	} {
		if _, err := DecodeTarget(testFamily, []byte(raw)); err == nil {
			t.Error("accepted invalid target")
		}
	}
	for _, endpoint := range []string{"https://test.vault.azure.net.test", "http://test.vault.azure.net", "https://test.vault.azure.net@other.test", "https://test.vault.azure.net/path"} {
		if validateCloudAuthorization("azure-keyvault", Target{Endpoint: endpoint, OAuthCredentialsRef: testGrantRef}) == nil {
			t.Error("accepted wrong vault origin")
		}
	}
	for _, raw := range []string{
		strings.Replace(testGoogleGrant, "owned-project", "another", 1),
		strings.Replace(testGoogleGrant, "global", "regional", 1),
		strings.Replace(testGoogleGrant, "local-fixture", "", 1),
		strings.Replace(testGoogleGrant, "}", `,"token_url":"https://example.test"}`, 1),
		testGoogleGrant + "{}", testGoogleGrant[:20],
	} {
		_, owners, err := Build(testFamily, googleTarget(), func(string, string) ([]byte, error) { return []byte(raw), nil })
		destroyAll(owners)
		if err == nil || strings.Contains(err.Error(), "local-fixture") {
			t.Error("bad or mismatched stored grant was accepted or disclosed")
		}
	}
}

func TestCloudRenewalHostOwnsTokensAndRefreshesBeforeExpiry(t *testing.T) {
	c := renewableForTest(t)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	var tokens, reads int
	ops := connector.NewHTTPOps(&http.Client{Transport: grantTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == googleHost {
			tokens++
			return grantReply(req, 200, fmt.Sprintf(`{"access_token":"test-%d","token_type":"Bearer","expires_in":100}`, tokens))
		}
		reads++
		if req.Method != "GET" || req.URL.Host != "certificatemanager.googleapis.com" || req.Header.Get("Authorization") != fmt.Sprintf("Bearer test-%d", tokens) {
			t.Error("unexpected preview request")
		}
		return grantReply(req, 200, `{"certificates":[]}`)
	})})
	for _, step := range []struct {
		seconds int64
		want    int
	}{{0, 1}, {79, 1}, {80, 2}, {200, 3}} {
		now = time.Unix(1000+step.seconds, 0)
		if _, err := connector.RunPreview(context.Background(), c, ops, "edge"); err != nil {
			t.Fatal(err)
		}
		if tokens != step.want {
			t.Fatalf("at %d seconds made %d token requests", step.seconds, tokens)
		}
	}
	called := false
	_, err := c.BindGuest(func(inner connector.Connector, family string, config Target, refs map[string][]byte) (connector.Connector, error) {
		called = true
		if family != testFamily || config.OAuthCredentialsRef != "" || config.BearerTokenRef != cloudHandle || len(refs) != 1 || string(refs[cloudHandle]) != cloudHandle {
			t.Error("guest received host credential material")
		}
		return inner, nil
	})
	if !called || err != nil {
		t.Fatal("guest was not bound")
	}
	c.Close()
	if _, err := connector.RunPreview(context.Background(), c, ops, "edge"); err == nil || c.access != nil || c.form != nil || reads != 4 {
		t.Error("closed authorization remained usable")
	}
}

func TestCloudRenewalNoRedirectNoReplayAndRedaction(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		exchange, resource, want int
		write                    bool
		reply                    string
	}{
		{"expired", 200, 200, 0, false, `{"access_token":"local-fixture","token_type":"Bearer","expires_in":0}`},
		{"wrong-type", 200, 200, 0, false, `{"access_token":"local-fixture","token_type":"Basic","expires_in":3600}`},
		{"invalid-grant", 400, 200, 0, false, "local-fixture"},
		{"error-payload", 200, 200, 0, false, `{"error":"local-fixture","access_token":"test","token_type":"Bearer","expires_in":3600}`},
		{"redirect-exchange", 307, 200, 0, false, ""},
		{"redirect-provider", 200, 307, 1, false, ""},
		{"insufficient-role", 200, 403, 1, false, ""},
		{"refused-again", 200, 401, 2, false, ""},
		{"refused-write", 200, 401, 1, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := renewableForTest(t)
			var tokens, resources int
			ops := connector.NewHTTPOps(&http.Client{Transport: grantTransport(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Host {
				case googleHost:
					tokens++
					body := tc.reply
					if body == "" {
						body = `{"access_token":"example","token_type":"Bearer","expires_in":3600}`
					}
					return grantReply(req, tc.exchange, body)
				case "certificatemanager.googleapis.com":
					resources++
					return grantReply(req, tc.resource, "local-fixture")
				default:
					t.Error("redirect followed")
					return grantReply(req, 400, "")
				}
			})})
			var err error
			if tc.write {
				_, err = connector.Run(context.Background(), c, ops, connector.Deployment{Target: "edge", CertPEM: []byte("certificate"), KeyPEM: []byte("private-fixture")})
			} else {
				_, err = connector.RunPreview(context.Background(), c, ops, "edge")
			}
			if err == nil || strings.Contains(err.Error(), "local-fixture") || tokens != max(tc.want, 1) || resources != tc.want {
				t.Fatalf("expected redacted rejection, got %d exchanges and %d resources", tokens, resources)
			}
		})
	}
}

func TestCloudRenewalGuestRequestScope(t *testing.T) {
	c := renewableForTest(t)
	sb := cloudSandbox{auth: c}
	for _, tc := range []struct{ method, resource string }{
		{"GET", googleAPI + "/v1/projects/other/locations/global/certificates"},
		{"GET", googleAPI + c.prefix + "../secrets"},
		{"GET", googleAPI + c.prefix + "secrets"},
		{"GET", googleAPI + c.prefix + "certificates%2Fedge"},
		{"GET", "https://oauth2.googleapis.com/token"},
		{"PATCH", googleAPI + c.prefix + "certificates/edge"},
	} {
		req, err := http.NewRequestWithContext(context.Background(), tc.method, tc.resource, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+cloudHandle)
		if _, err := sb.Request(req); err == nil {
			t.Error("unapproved request allowed")
		}
	}
}
