// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// Whoever signs in through an identity provider has no member record. The key
// they make for themselves does no more than their last sign-in allowed, rests
// when that sign-in is old, and ends when the provider ends the person.
func TestServedOwnKeyFollowsItsPerson(t *testing.T) {
	ctx := context.Background()
	const tenantID, clientID = "5ec00000-0000-4000-8000-000000000008", "trstctl-ui"
	dsn := serverTestPostgresDSN(t)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	resetServerTestStore(t, st)
	idp := newMockIdP(t, clientID)
	idp.registerUser("code-bob", "bob", map[string]any{"groups": []string{"pki-operators"}, "sid": "s1"})
	idp.registerUser("code-bob-moved", "bob", map[string]any{"groups": []string{"everybody"}, "sid": "s2"})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + ln.Addr().String()
	srv := buildServer(t, ctx, dsn, config.OIDC{
		Enabled: true, Issuer: idp.issuer, ClientID: clientID, AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token",
		RedirectURI: baseURL + "/auth/callback", JWKSJSON: idp.jwksJSON(t), SessionSecretFile: t.TempDir() + "/session.secret", SessionTTL: "1h",
		GroupsClaim: "groups",
		TenantMappings: []config.TenantMapping{
			{Group: "pki-operators", TenantID: tenantID, Roles: []string{"operator"}},
			{Group: "everybody", TenantID: tenantID, Roles: []string{"viewer"}}},
	})
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	registerServerTestTenant(t, srv.store, srv.log, tenantID, "Leavers")
	ts := httptest.NewUnstartedServer(srv.Handler())
	_ = ts.Listener.Close()
	ts.Listener = ln
	ts.Start()
	t.Cleanup(ts.Close)

	signIn := func(code string) {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		servedOIDCLoginF263(t, baseURL, idp, jar, code)
	}
	makeKey := func(code, idem string) string {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		servedOIDCLoginF263(t, baseURL, idp, jar, code)
		body, _ := json.Marshal(map[string]any{"scopes": []string{"certs:issue", "certs:read"}})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/access/own-api-keys", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idem)
		base, _ := url.Parse(baseURL)
		for _, cookie := range jar.Cookies(base) {
			if cookie.Name == "trstctl_csrf" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		resp, err := (&http.Client{Jar: jar}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw := drainBody(resp)
		var key struct {
			Token string `json:"token"`
		}
		if resp.StatusCode != http.StatusCreated || json.Unmarshal(raw, &key) != nil || key.Token == "" {
			t.Fatalf("own key = %d %s", resp.StatusCode, raw)
		}
		return key.Token
	}
	call := func(key, path string) (int, string) {
		t.Helper()
		code, raw := doBearer(t, ts, http.MethodGet, path, key, "", nil)
		return code, string(raw)
	}
	const mine = "/api/v1/access/own-api-keys"
	admin := seedScopedTokenSubject(t, srv.store, tenantID, "access-admin", "*")
	listed := func() string {
		t.Helper()
		code, raw := call(admin, "/api/v1/access/api-tokens?subject=bob")
		if code != http.StatusOK {
			t.Fatalf("administrator's list = %d %s", code, raw)
		}
		return raw
	}

	key := makeKey("code-bob", "bobs-key")
	if code, raw := call(key, mine); code != http.StatusOK || strings.Contains(raw, "effective_scopes") {
		t.Fatalf("a fresh key = %d %s", code, raw)
	}

	// The provider moves the person to another group.
	signIn("code-bob-moved")
	if code, raw := call(key, mine); code != http.StatusOK || !strings.Contains(raw, `"effective_scopes":["certs:read"]`) {
		t.Fatalf("after the move the key = %d %s", code, raw)
	}
	if raw := listed(); !strings.Contains(raw, `"effective_scopes":["certs:read"]`) {
		t.Fatalf("administrator's list after the move = %s", raw)
	}

	// The last sign-in gets older than the organization allows.
	code, raw := doBearer(t, ts, http.MethodPut, "/api/v1/access/personal-keys", admin, "rest-after", map[string]any{"enabled": true, "max_lifetime_days": 30, "sign_in_days": 7})
	if code != http.StatusOK {
		t.Fatalf("set the rule = %d %s", code, raw)
	}
	age := func(days int) {
		t.Helper()
		if _, err := srv.store.SystemPool().Exec(ctx, `UPDATE sso_people SET last_signed_in_at = now() - make_interval(days => $2) WHERE tenant_id = $1`, tenantID, days); err != nil {
			t.Fatal(err)
		}
	}
	age(8)
	if code, raw := call(key, mine); code != http.StatusUnauthorized {
		t.Fatalf("a key whose person has not signed in for 8 days = %d %s", code, raw)
	}
	if raw := listed(); !strings.Contains(raw, `"rests_because":"sign_in_too_old"`) || !strings.Contains(raw, `"effective_scopes":[]`) {
		t.Fatalf("administrator's list of a resting key = %s", raw)
	}
	signIn("code-bob-moved")
	if code, raw := call(key, mine); code != http.StatusOK {
		t.Fatalf("after the next sign-in = %d %s", code, raw)
	}

	// A logout of one browser session leaves the key; one that names only the
	// person ends it.
	logout := func(claims map[string]any) {
		t.Helper()
		now := time.Now()
		for k, v := range map[string]any{"iss": idp.issuer, "aud": clientID, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}} {
			claims[k] = v
		}
		payload, _ := json.Marshal(claims)
		signed, err := idp.sk.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.PostForm(baseURL+"/auth/oidc/back-channel-logout", url.Values{"logout_token": {signed}})
		if err != nil {
			t.Fatal(err)
		}
		if raw := drainBody(resp); resp.StatusCode != http.StatusOK {
			t.Fatalf("back-channel logout = %d %s", resp.StatusCode, raw)
		}
	}
	logout(map[string]any{"sub": "bob", "sid": "s2", "jti": "one-session"})
	if code, raw := call(key, mine); code != http.StatusOK {
		t.Fatalf("after a logout of one session = %d %s", code, raw)
	}
	logout(map[string]any{"sub": "bob", "jti": "the-person"})
	if code, raw := call(key, mine); code != http.StatusUnauthorized {
		t.Fatalf("after the provider ended the person = %d %s", code, raw)
	}

	// An administrator removes the person: a new key ends too.
	// The provider refuses nothing newer than its own logout.
	time.Sleep(1100 * time.Millisecond)
	idp.registerUser("code-bob-again", "bob", map[string]any{"groups": []string{"pki-operators"}, "sid": "s3"})
	key = makeKey("code-bob-again", "bobs-second-key")
	code, raw = doBearer(t, ts, http.MethodPost, "/api/v1/access/members/bob/offboard", admin, "remove-bob", map[string]any{"reason": "left"})
	if code != http.StatusOK {
		t.Fatalf("remove the person = %d %s", code, raw)
	}
	if code, raw := call(key, mine); code != http.StatusUnauthorized {
		t.Fatalf("after the removal = %d %s", code, raw)
	}
}
