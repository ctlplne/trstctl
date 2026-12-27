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
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/eventstest"
	"trstctl.com/trstctl/internal/store"
)

// A member record is bound to the login source of the first sign-in for its
// subject. A session for the same subject string from another source receives
// none of the record's access; offboarding clears the binding; a record bound
// to a method that is no longer enabled moves to the one that signs in (C0065).
func TestServedMemberRecordIsBoundToItsLoginSourceC0065(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const (
		tenantID = "c0650000-0000-4000-8000-000000000065"
		clientID = "trstctl-ui"
	)
	dsn := serverTestPostgresDSN(t)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	resetServerTestStore(t, st)

	idp := newMockIdP(t, clientID)
	for _, sub := range []string{"alice", "moved", "newcomer"} {
		idp.registerUser("code-"+sub, sub, map[string]any{"tenant": tenantID})
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	baseURL := "http://" + ln.Addr().String()
	secretFile := t.TempDir() + "/session.secret"
	srv := buildServer(t, ctx, dsn, config.OIDC{
		Enabled: true, Issuer: idp.issuer, ClientID: clientID,
		AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token",
		RedirectURI: baseURL + "/auth/callback", JWKSJSON: idp.jwksJSON(t),
		SessionSecretFile: secretFile, SessionTTL: "1h",
		TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"viewer"},
	})
	defer func() { _ = srv.Shutdown(context.Background()) }()
	registerServerTestTenant(t, srv.store, srv.log, tenantID, "C0065 login source")
	ts := httptest.NewUnstartedServer(srv.Handler())
	_ = ts.Listener.Close()
	ts.Listener = ln
	ts.Start()
	defer ts.Close()

	adminScopes := []string{"access:write", "access:role.assign"}
	for _, p := range authz.BuiltinRoles()["auditor"].Permissions {
		adminScopes = append(adminScopes, string(p))
	}
	adminToken := seedServedAPIToken(t, ctx, srv.store, tenantID, "people-admin", adminScopes)
	upsertMember(t, ts, adminToken, "alice", []string{"auditor"})
	upsertMember(t, ts, adminToken, "moved", []string{"auditor"})
	bound := func(subject string) string {
		t.Helper()
		_, _, source, _, _, err := srv.store.MemberSessionAuthorityWithSource(ctx, tenantID, subject)
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
	if got := bound("alice"); got != "" {
		t.Fatalf("a member who has not signed in is bound to %q", got)
	}

	aliceJar, _ := cookiejar.New(nil)
	servedOIDCLoginF263(t, baseURL, idp, aliceJar, "code-alice")
	if got := bound("alice"); got != "oidc" {
		t.Fatalf("alice's record is bound to %q after an OIDC sign-in, want oidc", got)
	}
	if roles, _ := servedSessionMeF263(t, baseURL, aliceJar); !slices.Equal(roles, []string{"auditor"}) {
		t.Fatalf("alice's own session roles = %v, want [auditor]", roles)
	}
	// A subject with no member record is not bound and keeps its sign-in roles.
	newcomerJar, _ := cookiejar.New(nil)
	servedOIDCLoginF263(t, baseURL, idp, newcomerJar, "code-newcomer")
	if roles, _ := servedSessionMeF263(t, baseURL, newcomerJar); !slices.Equal(roles, []string{"viewer"}) {
		t.Fatalf("newcomer roles = %v, want [viewer]", roles)
	}

	// A session another login method minted for the same subject string. The
	// second method's own mapper gave it a role; alice's record gives it nothing.
	secret, err := loadOrCreateNamedSessionSecret("auth.oidc.session_secret_file", secretFile)
	if err != nil {
		t.Fatal(err)
	}
	issuer := newBrowserSessionIssuer(secret, time.Hour, srv.store)
	otherSource := func(subject string) http.CookieJar {
		t.Helper()
		token, err := issuer.IssueSignIn(ctx, auth.SignIn{Subject: subject, TenantID: tenantID,
			Roles: []string{"viewer"}, Source: "saml"})
		if err != nil {
			t.Fatal(err)
		}
		jar, _ := cookiejar.New(nil)
		u, _ := url.Parse(baseURL)
		jar.SetCookies(u, []*http.Cookie{{Name: "trstctl_session", Value: token, Path: "/"}}) // #nosec G124 -- test client cookie for the test's own plain-HTTP loopback server (CWE-614)
		return jar
	}
	// Control: such a session is valid and keeps its own roles where no
	// member record exists.
	if roles, _ := servedSessionMeF263(t, baseURL, otherSource("newcomer")); !slices.Equal(roles, []string{"viewer"}) {
		t.Fatalf("another source's session for a subject without a record has roles %v, want [viewer]", roles)
	}
	impostor := otherSource("alice")
	if roles, perms := servedSessionMeF263(t, baseURL, impostor); len(roles) != 0 || len(perms) != 0 {
		t.Fatalf("a session from another login source holds roles %v and permissions %v under alice's record", roles, perms)
	}
	if code := servedSessionGetF263(t, baseURL, impostor, "/api/v1/audit/events?limit=1"); code == http.StatusOK {
		t.Fatal("a session from another login source read the audit log under alice's member record")
	}
	if code := servedSessionGetF263(t, baseURL, aliceJar, "/api/v1/audit/events?limit=1"); code != http.StatusOK {
		t.Fatalf("alice's own session audit read = %d, want 200", code)
	}

	// Offboarding clears the binding, so the next sign-in after a rehire binds again.
	if code, body := doBearer(t, ts, http.MethodPost, "/api/v1/access/members/alice/offboard", adminToken, "offboard-alice",
		map[string]any{"reason": "C0065 rebinding"}); code != http.StatusOK {
		t.Fatalf("offboard alice = %d; body=%s", code, body)
	}
	if got := bound("alice"); got != "" {
		t.Fatalf("an offboarded record is still bound to %q", got)
	}
	// Her browser returns to the sign-in page, which says why; an API caller keeps the
	// exact refusal.
	if landed := browserLandsOn(t, baseURL, idp, "code-alice"); landed != "/login?error=access_removed" {
		t.Fatalf("an offboarded person's browser landed on %q", landed)
	}
	refusedJar, _ := cookiejar.New(nil)
	if refused := servedOIDCCallback(t, baseURL, idp, refusedJar, "code-alice"); refused.StatusCode != http.StatusConflict {
		t.Fatalf("an offboarded person's API sign-in = %d, want 409", refused.StatusCode)
	}

	// A record bound to a method that is no longer enabled moves to the method
	// that signs in. Only OIDC is enabled here.
	if err := srv.orch.BindMemberLoginSource(ctx, tenantID, "moved", "ldap", ""); err != nil {
		t.Fatal(err)
	}
	if got := bound("moved"); got != "ldap" {
		t.Fatalf("moved's record is bound to %q, want ldap", got)
	}
	movedJar, _ := cookiejar.New(nil)
	servedOIDCLoginF263(t, baseURL, idp, movedJar, "code-moved")
	if got := bound("moved"); got != "oidc" {
		t.Fatalf("moved's record is bound to %q after the only enabled method signed in, want oidc", got)
	}
	if roles, _ := servedSessionMeF263(t, baseURL, movedJar); !slices.Equal(roles, []string{"auditor"}) {
		t.Fatalf("moved's session roles = %v, want [auditor]", roles)
	}
}

// With two login methods enabled, a sign-in for a bound member from the other
// method is refused at sign-in, in both directions (C0065).
func TestServedSecondLoginMethodCannotSignInAsBoundMemberC0065(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	ctx := context.Background()
	const (
		tenantID = "c0650000-0000-4000-8000-000000000066"
		clientID = "trstctl-ui"
	)
	dsn := serverTestPostgresDSN(t)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	resetServerTestStore(t, st)
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		st.Close()
		t.Fatalf("open event log: %v", err)
	}
	idp := newMockIdP(t, clientID)
	for _, sub := range []string{"alice", "bob"} {
		idp.registerUser("code-"+sub, sub, map[string]any{"tenant": tenantID})
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	baseURL := "http://" + ln.Addr().String()
	srv, err := Build(ctx, Deps{
		Store: st, Log: log, AuthHTTPClient: &http.Client{Timeout: 5 * time.Second},
		OIDC: config.OIDC{
			Enabled: true, Issuer: idp.issuer, ClientID: clientID,
			AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token",
			RedirectURI: baseURL + "/auth/callback", JWKSJSON: idp.jwksJSON(t),
			SessionSecretFile: t.TempDir() + "/session.secret", SessionTTL: "1h",
			TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"viewer"},
		},
		// A stand-in sign-in way: any username signs in as that subject.
		TenantAuthFactory: func(editionseam.TenantAuthDeps) (editionseam.TenantAuthConfig, error) {
			return editionseam.TenantAuthConfig{Ways: []api.SignInWay{standInDirectoryWay(tenantID)}}, nil
		},
	})
	if err != nil {
		_ = log.Close()
		st.Close()
		t.Fatalf("build control plane: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	registerServerTestTenant(t, srv.store, srv.log, tenantID, "C0065 two methods")
	ts := httptest.NewUnstartedServer(srv.Handler())
	_ = ts.Listener.Close()
	ts.Listener = ln
	ts.Start()
	defer ts.Close()

	adminScopes := []string{"access:write", "access:role.assign"}
	for _, p := range authz.BuiltinRoles()["auditor"].Permissions {
		adminScopes = append(adminScopes, string(p))
	}
	adminToken := seedServedAPIToken(t, ctx, srv.store, tenantID, "people-admin", adminScopes)
	upsertMember(t, ts, adminToken, "alice", []string{"auditor"})
	upsertMember(t, ts, adminToken, "bob", []string{"auditor"})
	bound := func(subject string) string {
		t.Helper()
		_, _, source, _, _, err := srv.store.MemberSessionAuthorityWithSource(ctx, tenantID, subject)
		if err != nil {
			t.Fatal(err)
		}
		return source
	}
	directoryLogin := func(username string) (int, http.CookieJar) {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Post(baseURL+"/auth/ldap/login", "application/json",
			strings.NewReader(`{"username":"`+username+`","password":"correct horse"}`))
		if err != nil {
			t.Fatal(err)
		}
		drainBody(resp)
		return resp.StatusCode, jar
	}

	aliceJar, _ := cookiejar.New(nil)
	servedOIDCLoginF263(t, baseURL, idp, aliceJar, "code-alice")
	if code, _ := directoryLogin("alice"); code != http.StatusForbidden {
		t.Fatalf("directory sign-in as an OIDC-bound member = %d, want 403", code)
	}
	if got := bound("alice"); got != "oidc" {
		t.Fatalf("alice's record moved to %q", got)
	}

	code, bobJar := directoryLogin("bob")
	if code != http.StatusFound {
		t.Fatalf("first directory sign-in for an unbound member = %d, want 302", code)
	}
	if got := bound("bob"); got != "ldap" {
		t.Fatalf("bob's record is bound to %q, want ldap", got)
	}
	if roles, _ := servedSessionMeF263(t, baseURL, bobJar); !slices.Equal(roles, []string{"auditor"}) {
		t.Fatalf("bob's directory session roles = %v, want [auditor]", roles)
	}
	// The OIDC provider issuing subject "bob" is refused at the callback.
	jar, _ := cookiejar.New(nil)
	if resp := servedOIDCCallback(t, baseURL, idp, jar, "code-bob"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("OIDC callback for a directory-bound member = %d, want 403", resp.StatusCode)
	}
	if landed := browserLandsOn(t, baseURL, idp, "code-bob"); landed != "/login?error=other_sign_in_method" {
		t.Fatalf("the browser of a directory-bound member landed on %q", landed)
	}
	if code, _ := directoryLogin("carol"); code != http.StatusFound {
		t.Fatalf("directory sign-in for a subject with no member record = %d, want 302", code)
	}
}

// standInDirectoryWay signs in whoever names itself, as a directory would.
func standInDirectoryWay(tenantID string) api.SignInWay {
	return api.SignInWay{Name: "ldap", Routes: func(h api.SignInHost) map[string]http.HandlerFunc {
		return map[string]http.HandlerFunc{"POST /auth/ldap/login": func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Username string             `json:"username"`
				Password api.SignInPassword `json:"password"`
			}
			if err := api.DecodeSignInBody(w, r, &req); err != nil {
				h.Refuse(w, http.StatusBadRequest, "invalid sign-in request")
				return
			}
			defer req.Password.Wipe()
			h.IssueSession(w, r, api.BrowserSignIn{
				Claims:   auth.Claims{Subject: req.Username, Issuer: "ldap:ldaps://directory.example", Method: "ldap"},
				TenantID: tenantID, Roles: []string{"viewer"},
			})
		}}
	}}
}
