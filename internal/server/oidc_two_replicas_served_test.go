// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// routeTo sends every request to one replica, whatever host the URL names, as a
// load balancer would.
type routeTo struct{ addr string }

func (r routeTo) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Host = r.addr
	return http.DefaultTransport.RoundTrip(clone)
}

// A sign-in started on one replica finishes on the other, and the same answer
// is refused by both a second time. A person who signed in through the provider
// is listed with a recorded sign-in, an administrator ends their sessions on
// every replica, and removing their access also ends their API tokens.
func TestServedOIDCSignInAcrossTwoReplicasAndLeavers(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const (
		tenantID = "65000000-0000-4000-8000-000000000650"
		clientID = "trstctl-ui"
	)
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
	idp.registerUser("code-alice", "alice", map[string]any{"tenant": tenantID, "email": "alice@example.test", "name": "Alice Admin"})
	idp.registerUser("code-alice-2", "alice", map[string]any{"tenant": tenantID, "email": "alice@example.test", "name": "Alice Admin"})
	idp.registerUser("code-alice-3", "alice", map[string]any{"tenant": tenantID, "email": "alice@example.test", "name": "Alice Admin"})

	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseA, baseB := "http://"+lnA.Addr().String(), "http://"+lnB.Addr().String()
	secretFile := t.TempDir() + "/session.secret"
	oidc := config.OIDC{
		Enabled: true, Issuer: idp.issuer, ClientID: clientID,
		AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token",
		RedirectURI: baseA + "/auth/callback", JWKSJSON: idp.jwksJSON(t),
		SessionSecretFile: secretFile, SessionTTL: "1h",
		TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"admin"},
	}
	serve := func(ln net.Listener) (*Server, *httptest.Server) {
		srv := buildServer(t, ctx, dsn, oidc)
		t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
		ts := httptest.NewUnstartedServer(srv.Handler())
		_ = ts.Listener.Close()
		ts.Listener = ln
		ts.Start()
		t.Cleanup(ts.Close)
		return srv, ts
	}
	srvA, tsA := serve(lnA)
	registerServerTestTenant(t, srvA.store, srvA.log, tenantID, "Two replicas")
	_, tsB := serve(lnB)

	adminToken := seedServedAPIToken(t, ctx, srvA.store, tenantID, "people-admin", []string{"*"})

	// Start on A, finish on B.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	finish := func(login string) (callback string, first *http.Response) {
		t.Helper()
		resp, err := client.Get(baseA + "/auth/login")
		if err != nil {
			t.Fatal(err)
		}
		drainBody(resp)
		idpURL, _ := url.Parse(resp.Header.Get("Location"))
		q := idpURL.Query()
		q.Set("login_as", login)
		idpURL.RawQuery = q.Encode()
		resp, err = client.Get(idpURL.String())
		if err != nil {
			t.Fatal(err)
		}
		drainBody(resp)
		callback = resp.Header.Get("Location")
		onB := &http.Client{Jar: jar, Transport: routeTo{addr: lnB.Addr().String()}, CheckRedirect: client.CheckRedirect}
		first, err = onB.Get(callback)
		if err != nil {
			t.Fatal(err)
		}
		drainBody(first)
		return callback, first
	}
	callback, first := finish("code-alice")
	if first.StatusCode != http.StatusFound || strings.Contains(first.Header.Get("Location"), "error=") {
		t.Fatalf("callback on the other replica = %d to %q, want a session", first.StatusCode, first.Header.Get("Location"))
	}
	for name, base := range map[string]string{"A": baseA, "B": baseB} {
		if roles, _ := servedSessionMeF263(t, base, jar); !slices.Equal(roles, []string{"admin"}) {
			t.Fatalf("session on %s has roles %v, want [admin]", name, roles)
		}
	}

	// The same answer a second time is refused by both replicas.
	for name, addr := range map[string]string{"A": lnA.Addr().String(), "B": lnB.Addr().String()} {
		replay := &http.Client{Transport: routeTo{addr: addr}, CheckRedirect: client.CheckRedirect}
		req, _ := http.NewRequest(http.MethodGet, callback, nil)
		for _, c := range jarCookies(jar, baseA) {
			req.AddCookie(c)
		}
		resp, err := replay.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		drainBody(resp)
		for _, c := range resp.Cookies() {
			if strings.Contains(c.Name, "session") && c.Value != "" && c.MaxAge >= 0 {
				t.Fatalf("replica %s issued a session for an answer already used", name)
			}
		}
		if resp.StatusCode < 400 && !strings.Contains(resp.Header.Get("Location"), "error=") {
			t.Fatalf("replica %s answered a used sign-in with %d to %q, want a refusal", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// The person is listed, and the audit log shows the sign-in.
	code, body := doBearer(t, tsA, http.MethodGet, "/api/v1/access/sso-people", adminToken, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"subject":"alice"`) || !strings.Contains(string(body), `"display_name":"Alice Admin"`) ||
		!strings.Contains(string(body), `"roles_from":"group_rule"`) || !strings.Contains(string(body), `"has_open_session":true`) {
		t.Fatalf("people list = %d %s", code, body)
	}
	if code, body := doBearer(t, tsB, http.MethodGet, "/api/v1/audit/events?type=auth.sso.signin_succeeded", adminToken, "", nil); code != http.StatusOK || !strings.Contains(string(body), "auth.sso.signin_succeeded") {
		t.Fatalf("audit = %d %s", code, body)
	}

	// Ending sessions ends them on both replicas; the person can sign in again.
	if code, body := doBearer(t, tsA, http.MethodPost, "/api/v1/access/sso-people/alice/end-sessions", adminToken, "end-1", nil); code != http.StatusOK {
		t.Fatalf("end sessions = %d %s", code, body)
	}
	for name, base := range map[string]string{"A": baseA, "B": baseB} {
		resp, err := (&http.Client{Jar: jar}).Get(base + "/auth/me")
		if err != nil {
			t.Fatal(err)
		}
		drainBody(resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("session on %s after ending sessions = %d, want 401", name, resp.StatusCode)
		}
	}
	_, again := finish("code-alice-2")
	if again.StatusCode != http.StatusFound || strings.Contains(again.Header.Get("Location"), "error=") {
		t.Fatalf("sign-in after ending sessions = %d to %q", again.StatusCode, again.Header.Get("Location"))
	}

	// Removing access ends the session and the person's API tokens on both replicas.
	aliceToken := seedServedAPIToken(t, ctx, srvA.store, tenantID, "alice", []string{"*"})
	for name, ts := range map[string]*httptest.Server{"A": tsA, "B": tsB} {
		if code, _ := doBearer(t, ts, http.MethodGet, "/api/v1/access/members", aliceToken, "", nil); code != http.StatusOK {
			t.Fatalf("token on %s before removal = %d, want 200", name, code)
		}
	}
	if code, body := doBearer(t, tsB, http.MethodPost, "/api/v1/access/members/alice/offboard", adminToken, "offboard-1", map[string]any{"reason": "left"}); code != http.StatusOK ||
		!strings.Contains(string(body), `"revoked_token_count":1`) {
		t.Fatalf("offboard = %d %s", code, body)
	}
	for name, base := range map[string]string{"A": baseA, "B": baseB} {
		resp, err := (&http.Client{Jar: jar}).Get(base + "/auth/me")
		if err != nil {
			t.Fatal(err)
		}
		drainBody(resp)
		if resp.StatusCode == http.StatusOK {
			if roles, _ := servedSessionMeF263(t, base, jar); len(roles) != 0 {
				t.Fatalf("session on %s after removal holds roles %v", name, roles)
			}
		}
	}
	for name, ts := range map[string]*httptest.Server{"A": tsA, "B": tsB} {
		if code, _ := doBearer(t, ts, http.MethodGet, "/api/v1/access/members", aliceToken, "", nil); code != http.StatusUnauthorized {
			t.Fatalf("token on %s after removal = %d, want 401", name, code)
		}
	}
	// Signing in again gives no roles until the person is added as a member again.
	_, third := finish("code-alice-3")
	if third.StatusCode == http.StatusFound && !strings.Contains(third.Header.Get("Location"), "error=") {
		if roles, _ := servedSessionMeF263(t, baseB, jar); len(roles) != 0 {
			t.Fatalf("a removed person signed in with roles %v", roles)
		}
	}
}

func jarCookies(jar http.CookieJar, base string) []*http.Cookie {
	u, _ := url.Parse(base)
	return jar.Cookies(u)
}
