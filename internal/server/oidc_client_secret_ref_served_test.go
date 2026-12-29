// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// An operator gives a confidential OIDC client its secret by writing it to the
// workspace's own secret store and naming it in client_secret_ref. Until it is
// written, sign-in fails; a rotation takes effect at the next sign-in, with no
// restart.
func TestServedOIDCClientSecretComesFromTheSecretStore(t *testing.T) {
	const (
		clientID   = "trstctl-ui"
		secretName = "sso/oidc-client" // #nosec G101 -- the name a secret is stored under; no credential value present (CWE-798)
	)
	idp := newMockIdP(t, clientID)
	idp.registerUser("code-alice", "alice", map[string]any{"tenant": servedTestTenant})
	var accepted atomic.Value
	accepted.Store("first-client-secret")
	// The provider authenticates the client before it exchanges the code.
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("client_secret") != accepted.Load().(string) {
			http.Error(w, "invalid_client", http.StatusUnauthorized)
			return
		}
		idp.srv.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(tokens.Close)
	jwks := idp.jwksJSON(t)
	sessionSecret := filepath.Join(t.TempDir(), "session.secret")
	h := newOperatingServedHarness(t, config.Protocols{}, withProtectedSecretsEnabled(t, nil), func(d *Deps) {
		d.OIDC = config.OIDC{
			Enabled: true, Issuer: idp.issuer, ClientID: clientID,
			AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: tokens.URL + "/token",
			RedirectURI: "http://127.0.0.1:1/auth/callback", JWKSJSON: jwks,
			SessionSecretFile: sessionSecret, SessionTTL: "1h",
			TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"viewer"},
			ClientSecretTenant: servedTestTenant, ClientSecretRef: "secret://" + secretName,
		}
		d.AuthHTTPClient = tokens.Client()
	})
	signIn := func() int {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		get := func(target string) *http.Response {
			t.Helper()
			resp, err := client.Get(target)
			if err != nil {
				t.Fatal(err)
			}
			drainBody(resp)
			return resp
		}
		authorize, err := url.Parse(get(h.ts.URL + "/auth/login").Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		q := authorize.Query()
		q.Set("login_as", "code-alice")
		authorize.RawQuery = q.Encode()
		callback, err := url.Parse(get(authorize.String()).Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return get(h.ts.URL + "/auth/callback?" + callback.RawQuery).StatusCode
	}

	if code := signIn(); code != http.StatusBadGateway {
		t.Fatalf("sign-in before the client secret exists = %d, want 502", code)
	}
	token := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	if code, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", token,
		map[string]any{"name": secretName, "value": "first-client-secret"}); code != http.StatusCreated {
		t.Fatalf("store the client secret = %d body=%s", code, body)
	}
	if code := signIn(); code != http.StatusFound {
		t.Fatalf("sign-in with the stored client secret = %d, want 302", code)
	}

	accepted.Store("second-client-secret")
	if code := signIn(); code != http.StatusBadGateway {
		t.Fatalf("sign-in with the retired client secret = %d, want 502", code)
	}
	if code, body := secretsReq(t, h, http.MethodPut, "/api/v1/secrets/store/"+secretName, token,
		map[string]any{"value": "second-client-secret"}); code != http.StatusOK {
		t.Fatalf("rotate the client secret = %d body=%s", code, body)
	}
	if code := signIn(); code != http.StatusFound {
		t.Fatalf("sign-in after the rotation = %d, want 302 without a restart", code)
	}
}

// A private file needs no workspace, store or KEK, so single sign-on can be set
// up before the first start. A file others can read is refused.
func TestOIDCClientSecretFromAPrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oidc-client")
	write := func(value string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("client secret=1\r\n", 0o600)
	source, err := buildOIDCClientSecretSource(config.OIDC{ClientSecretRef: "file:" + path}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := source(context.Background())
	if err != nil || string(got) != "client secret=1" {
		t.Fatalf("file secret = %q/%v, want the value without its line break", got, err)
	}
	secret.Wipe(got)
	write("\n", 0o600)
	if _, err := source(context.Background()); err == nil || !strings.Contains(err.Error(), "empty secret") {
		t.Fatalf("empty file = %v, want a refusal that says so", err)
	}
	write("client-secret", 0o644) // #nosec G306 -- the unsafe mode is the case under test (CWE-276)
	if _, err := source(context.Background()); err == nil {
		t.Fatal("a secret file others can read was accepted")
	}
}
