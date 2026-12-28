// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/store"
)

// askedProvider stands in for the identity providers as their discovery
// documents shape them: with or without a refresh token unless offline_access is
// asked for, replacing refresh tokens or not, answering invalid_grant, slow or down.
type askedProvider struct {
	srv *httptest.Server
	key *jose.SigningKey

	mu sync.Mutex
	// needsOffline: no refresh token without the offline_access scope.
	needsOffline bool
	// introspects: it publishes an introspection endpoint and no userinfo.
	introspects bool
	// rotates: a refresh token is good once; a second use ends the grant.
	rotates, down bool
	slow          time.Duration
	codes         map[string]*askedGrant
	refresh       map[string]*askedGrant
	access        map[string]*askedGrant
	used          map[string]bool
	gone          map[string]bool
	groups        map[string][]string
	reused        int
	asked         int
	serial        int
}

type askedGrant struct {
	subject, nonce, scope string
	dead                  bool
}

func newAskedProvider(t *testing.T) *askedProvider {
	t.Helper()
	key, err := jose.GenerateRSASigningKey("asked-idp")
	if err != nil {
		t.Fatal(err)
	}
	p := &askedProvider{key: key, codes: map[string]*askedGrant{}, refresh: map[string]*askedGrant{},
		access: map[string]*askedGrant{}, used: map[string]bool{}, gone: map[string]bool{}, groups: map[string][]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		document := map[string]any{"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize",
			"token_endpoint": p.srv.URL + "/token", "jwks_uri": p.srv.URL + "/keys", "userinfo_endpoint": p.srv.URL + "/userinfo",
			"backchannel_logout_supported": true}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.introspects {
			delete(document, "userinfo_endpoint")
			document["introspection_endpoint"] = p.srv.URL + "/introspect"
		}
		writeJSONTo(w, http.StatusOK, document)
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.Form.Get("client_secret") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		grant := p.access[r.Form.Get("token")]
		writeJSONTo(w, http.StatusOK, map[string]any{"active": grant != nil && !grant.dead && !p.gone[grant.subject]})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p.mu.Lock()
		p.serial++
		code := fmt.Sprintf("code-%d", p.serial)
		p.codes[code] = &askedGrant{subject: q.Get("login_as"), nonce: q.Get("nonce"), scope: q.Get("scope")}
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound) // #nosec G710 -- test redirect within its own local server (CWE-601)
	})
	mux.HandleFunc("/token", p.token)
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		grant := p.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		if p.down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		p.asked++
		if grant == nil || grant.dead || p.gone[grant.subject] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSONTo(w, http.StatusOK, map[string]any{"sub": grant.subject, "groups": p.groups[grant.subject]})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func writeJSONTo(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (p *askedProvider) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p.mu.Lock()
	slow, down := p.slow, p.down
	p.mu.Unlock()
	time.Sleep(slow)
	if down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var grant *askedGrant
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		grant = p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
	case "refresh_token":
		token := r.Form.Get("refresh_token")
		p.asked++
		grant = p.refresh[token]
		if grant != nil && p.used[token] {
			p.reused++
			grant.dead = true
		}
		if p.rotates {
			p.used[token] = true
		}
	}
	if grant == nil || grant.dead || p.gone[grant.subject] {
		writeJSONTo(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "Token is not active"})
		return
	}
	p.serial++
	access := fmt.Sprintf("access-secret-%d", p.serial)
	p.access[access] = grant
	now := time.Now()
	claims := map[string]any{"iss": p.srv.URL, "aud": "trstctl-ui", "sub": grant.subject, "exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(), "groups": p.groups[grant.subject], "name": grant.subject}
	if r.Form.Get("grant_type") == "authorization_code" {
		claims["nonce"] = grant.nonce
	}
	payload, _ := json.Marshal(claims)
	signed, err := p.key.Sign(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	answer := map[string]any{"id_token": signed, "access_token": access, "token_type": "Bearer", "expires_in": 3600}
	if !p.needsOffline || strings.Contains(grant.scope, "offline_access") {
		token := r.Form.Get("refresh_token")
		if token == "" || p.rotates {
			token = fmt.Sprintf("refresh-secret-%d", p.serial)
			p.refresh[token] = grant
		}
		answer["refresh_token"] = token
	}
	writeJSONTo(w, http.StatusOK, answer)
}

func (p *askedProvider) set(change func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change()
}

const askedTenant = "65000000-0000-4000-8000-000000000840"

type askedWorld struct {
	t          *testing.T
	ctx        context.Context
	dsn        string
	idp        *askedProvider
	servers    []*Server
	urls       []string
	adminToken string
}

func newAskedWorld(t *testing.T, shape func(*askedProvider)) *askedWorld {
	t.Helper()
	ctx := context.Background()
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
	idp := newAskedProvider(t)
	if shape != nil {
		shape(idp)
	}
	w := &askedWorld{t: t, ctx: ctx, dsn: dsn, idp: idp}
	jwks, err := idp.key.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	secretFile := t.TempDir() + "/session.secret"
	var listeners []net.Listener
	for range 2 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		w.urls = append(w.urls, "http://"+ln.Addr().String())
	}
	oidc := config.OIDC{Enabled: true, Issuer: idp.srv.URL, ClientID: "trstctl-ui",
		AuthEndpoint: idp.srv.URL + "/authorize", TokenEndpoint: idp.srv.URL + "/token",
		RedirectURI: w.urls[0] + "/auth/callback", ClientSecret: []byte("stand-in-client-secret"), JWKSJSON: string(jwks), SessionSecretFile: secretFile, SessionTTL: "1h",
		GroupsClaim: "groups",
		TenantMappings: []config.TenantMapping{
			{Group: "pki-admins", TenantID: askedTenant, Roles: []string{"admin"}},
			{Group: "auditors", TenantID: askedTenant, Roles: []string{"viewer"}},
		}}
	for i, ln := range listeners {
		kek, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x84}, 32))
		if err != nil {
			t.Fatal(err)
		}
		srv := buildServer(t, ctx, dsn, oidc, func(d *Deps) { d.KEK = kek })
		t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
		ts := httptest.NewUnstartedServer(srv.Handler())
		_ = ts.Listener.Close()
		ts.Listener = ln
		ts.Start()
		t.Cleanup(ts.Close)
		w.servers = append(w.servers, srv)
		if i == 0 {
			registerServerTestTenant(t, srv.store, srv.log, askedTenant, "Asked again")
		}
	}
	w.adminToken = seedServedAPIToken(t, ctx, w.servers[0].store, askedTenant, "people-admin", []string{"*"})
	return w
}

func (w *askedWorld) signIn(subject string) http.CookieJar {
	w.t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(w.urls[0] + "/auth/login")
	if err != nil {
		w.t.Fatal(err)
	}
	drainBody(resp)
	resp, err = client.Get(resp.Header.Get("Location") + "&login_as=" + subject)
	if err != nil {
		w.t.Fatal(err)
	}
	drainBody(resp)
	resp, err = client.Get(resp.Header.Get("Location"))
	if err != nil {
		w.t.Fatal(err)
	}
	drainBody(resp)
	if resp.StatusCode != http.StatusFound || strings.Contains(resp.Header.Get("Location"), "error=") {
		w.t.Fatalf("sign-in of %s = %d to %q", subject, resp.StatusCode, resp.Header.Get("Location"))
	}
	return jar
}

// me reads /auth/me on one replica.
func (w *askedWorld) me(replica int, jar http.CookieJar) (int, string) {
	w.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, w.urls[replica]+"/auth/me", nil)
	for _, c := range jarCookies(jar, w.urls[0]) {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	return resp.StatusCode, string(drainBody(resp))
}

func (w *askedWorld) sql(statement string) {
	w.t.Helper()
	conn, err := pgx.Connect(w.ctx, w.dsn)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = conn.Close(w.ctx) }()
	// A build without asking again has no such table, and the test goes on to
	// show what that build does.
	_, _ = conn.Exec(w.ctx, statement)
}

// pass lets the interval go by and runs the background asker of one replica.
func (w *askedWorld) pass(replica int) {
	w.t.Helper()
	w.sql(`UPDATE sign_in_tokens SET next_ask_at = now() - interval '1 second'`)
	w.run(replica)
}

func (w *askedWorld) run(replica int) {
	w.t.Helper()
	if asker, ok := any(w.servers[replica]).(interface{ AskDueSignInsOnce(context.Context) error }); ok {
		if err := asker.AskDueSignInsOnce(w.ctx); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *askedWorld) ownKey(jar http.CookieJar, idem string) string {
	w.t.Helper()
	code, body := mutateViaSession(w.t, w.urls[0], jar, http.MethodPost, "/api/v1/access/own-api-keys", []byte(`{"scopes":["certs:read"]}`), idem)
	var made struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &made); err != nil || code != http.StatusCreated || made.Token == "" {
		w.t.Fatalf("make own key = %d %s", code, body)
	}
	return made.Token
}

func (w *askedWorld) keyStatus(token string) int {
	w.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, w.urls[1]+"/api/v1/certificates", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	drainBody(resp)
	return resp.StatusCode
}

func (w *askedWorld) adminGet(path string) string { return w.adminGetFrom(0, path) }

func (w *askedWorld) adminGetFrom(replica int, path string) string {
	w.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, w.urls[replica]+path, nil)
	req.Header.Set("Authorization", "Bearer "+w.adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	body := string(drainBody(resp))
	if resp.StatusCode != http.StatusOK {
		w.t.Fatalf("GET %s = %d %s", path, resp.StatusCode, body)
	}
	return body
}

// A person deleted or disabled at the provider loses every session of that
// sign-in and their own keys rest, on every replica; a later sign-in wakes the
// keys; a changed group changes the roles; the token is nowhere in the clear.
func TestServedPersonGoneAtTheProviderIsGoneHere(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	w := newAskedWorld(t, func(p *askedProvider) { p.rotates = true })
	w.idp.set(func() { w.idp.groups["alice"], w.idp.groups["bob"] = []string{"pki-admins"}, []string{"pki-admins"} })
	alice, aliceElsewhere, bob := w.signIn("alice"), w.signIn("alice"), w.signIn("bob")
	aliceKey, bobKey := w.ownKey(alice, "key-alice"), w.ownKey(bob, "key-bob")

	// Both replicas ask at once; a replaced token is never sent twice.
	w.sql(`UPDATE sign_in_tokens SET next_ask_at = now() - interval '1 second'`)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); w.run(i) }()
	}
	wg.Wait()
	w.pass(1)
	w.idp.set(func() {
		if w.idp.reused != 0 || w.idp.asked < 6 {
			t.Errorf("asked %d times, %d old tokens sent again", w.idp.asked, w.idp.reused)
		}
	})

	// Out of the administrators' group: the roles change at that answer.
	w.idp.set(func() { w.idp.groups["bob"] = []string{"auditors"} })
	w.pass(0)
	if code, body := w.me(1, bob); code != http.StatusOK || !strings.Contains(body, `"roles":["viewer"]`) {
		t.Fatalf("after leaving the group, me = %d %s, want the viewer role alone", code, body)
	}

	w.idp.set(func() { w.idp.gone["alice"] = true })
	w.pass(1)
	for name, jar := range map[string]http.CookieJar{"first": alice, "second": aliceElsewhere} {
		for replica := range 2 {
			code, body := w.me(replica, jar)
			if code != http.StatusUnauthorized || !strings.Contains(body, "identity provider ended your access") {
				t.Fatalf("%s session on replica %d after deletion = %d %s", name, replica, code, body)
			}
		}
	}
	if code := w.keyStatus(aliceKey); code != http.StatusUnauthorized {
		t.Fatalf("the deleted person's own key answers %d, want 401", code)
	}
	if code := w.keyStatus(bobKey); code != http.StatusOK {
		t.Fatalf("another person's key answers %d, want 200", code)
	}
	people := w.adminGet("/api/v1/access/sso-people")
	if !strings.Contains(people, `"provider_answer":"refused"`) || !strings.Contains(people, `"provider_answer":"yes"`) {
		t.Fatalf("people = %s", people)
	}
	// Each replica of this test keeps an event log of its own: replica 1 asked.
	audit := w.adminGetFrom(1, "/api/v1/audit/events?type=auth.sso.provider_refused")
	if !strings.Contains(audit, "auth.sso.provider_refused") {
		t.Fatalf("no record of the refusal: %s", audit)
	}
	everything := w.adminGet("/api/v1/audit/events?limit=200") + w.adminGetFrom(1, "/api/v1/audit/events?limit=200") + people
	if strings.Contains(everything, "refresh-secret") || strings.Contains(everything, "access-secret") {
		t.Fatal("a provider token is readable")
	}
	conn, err := pgx.Connect(w.ctx, w.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(w.ctx) }()
	var clear, aliceRows int
	if err := conn.QueryRow(w.ctx, `SELECT count(*) FILTER (WHERE position('secret'::bytea in sealed) > 0),
		count(*) FILTER (WHERE method = 'oidc') FROM sign_in_tokens`).Scan(&clear, &aliceRows); err != nil {
		t.Fatal(err)
	}
	if clear != 0 || aliceRows != 1 {
		t.Fatalf("tokens stored in the clear: %d; tokens left: %d, want only the other person's", clear, aliceRows)
	}

	// Back at the provider, the person signs in again and their key wakes.
	w.idp.set(func() { delete(w.idp.gone, "alice") })
	if code := w.keyStatus(aliceKey); code != http.StatusUnauthorized {
		t.Fatalf("a resting key woke without a sign-in: %d", code)
	}
	w.signIn("alice")
	if code := w.keyStatus(aliceKey); code != http.StatusOK {
		t.Fatalf("key after a new sign-in = %d, want 200", code)
	}
}

// No answer is not a "no": the session goes on for the set time, then waits, and
// goes on again when the provider answers. A change asks before it is made.
func TestServedSilentProviderIsNotANo(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	w := newAskedWorld(t, nil)
	w.idp.set(func() { w.idp.groups["carol"] = []string{"pki-admins"} })
	carol := w.signIn("carol")
	key := w.ownKey(carol, "key-carol")

	w.idp.set(func() { w.idp.down = true })
	w.pass(0)
	if code, body := w.me(0, carol); code != http.StatusOK {
		t.Fatalf("just after the provider stopped answering: %d %s", code, body)
	}
	w.sql(`UPDATE sign_in_tokens SET silent_since = now() - interval '61 minutes'`)
	for replica := range 2 {
		if code, body := w.me(replica, carol); code != http.StatusServiceUnavailable || !strings.Contains(body, "has not answered") {
			t.Fatalf("after an hour without an answer, replica %d = %d %s", replica, code, body)
		}
	}
	if code := w.keyStatus(key); code != http.StatusOK {
		t.Fatalf("an unreachable provider rested a key: %d", code)
	}
	system := w.adminGet("/api/v1/platform/system")
	if !strings.Contains(system, `"silent_sign_ins":{"sessions":1`) {
		t.Fatalf("system health does not show the waiting session: %s", system)
	}
	w.idp.set(func() { w.idp.down = false })
	w.pass(1)
	if code, body := w.me(0, carol); code != http.StatusOK {
		t.Fatalf("after the provider answers again: %d %s", code, body)
	}

	// A change made with the session asks first, however recent the last answer.
	w.idp.set(func() { w.idp.gone["carol"] = true })
	w.sql(`UPDATE sign_in_tokens SET answered_at = answered_at - interval '30 seconds'`)
	code, body := mutateViaSession(t, w.urls[0], carol, http.MethodPost, "/api/v1/access/own-api-keys", []byte(`{"scopes":["certs:read"]}`), "key-after")
	if code != http.StatusUnauthorized {
		t.Fatalf("a change after the person was deleted = %d %s, want 401", code, body)
	}
	if code := w.keyStatus(key); code != http.StatusUnauthorized {
		t.Fatalf("key after the refusal = %d", code)
	}
}

// A provider that gives no refresh token without offline_access is asked at its
// userinfo endpoint with the session's access token.
func TestServedProviderWithoutRefreshTokenIsAskedAtUserinfo(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	w := newAskedWorld(t, func(p *askedProvider) { p.needsOffline = true })
	w.idp.set(func() { w.idp.groups["dave"] = []string{"pki-admins"} })
	dave := w.signIn("dave")
	w.pass(0)
	if code, body := w.me(0, dave); code != http.StatusOK {
		t.Fatalf("while the person is there: %d %s", code, body)
	}
	people := w.adminGet("/api/v1/access/sso-people")
	if !strings.Contains(people, `"provider_answer":"yes"`) {
		t.Fatalf("people = %s", people)
	}
	view := w.adminGet("/api/v1/access/sign-in-checks")
	if !strings.Contains(view, `"way":"userinfo"`) || !strings.Contains(view, `"asked_again":"works"`) {
		t.Fatalf("sign-in checks = %s", view)
	}
	w.idp.set(func() { w.idp.gone["dave"] = true })
	w.pass(1)
	if code, body := w.me(0, dave); code != http.StatusUnauthorized {
		t.Fatalf("after deletion: %d %s", code, body)
	}
}

// A provider with no refresh token and no userinfo is asked at introspection.
func TestServedProviderAskedAtIntrospection(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	w := newAskedWorld(t, func(p *askedProvider) { p.needsOffline, p.introspects = true, true })
	w.idp.set(func() { w.idp.groups["erin"] = []string{"pki-admins"} })
	erin := w.signIn("erin")
	view := w.adminGet("/api/v1/access/sign-in-checks")
	if !strings.Contains(view, `"way":"introspection"`) {
		t.Fatalf("sign-in checks = %s", view)
	}
	w.idp.set(func() { w.idp.gone["erin"] = true })
	w.pass(0)
	if code, body := w.me(1, erin); code != http.StatusUnauthorized {
		t.Fatalf("after deletion: %d %s", code, body)
	}

}

// The token endpoint of a refresh takes longer than the client waits.
func TestServedSlowProviderIsNotANo(t *testing.T) {
	if testing.Short() {
		t.Skip("starts an embedded PostgreSQL; skipped in -short")
	}
	slow := newAskedWorld(t, nil)
	slow.idp.set(func() { slow.idp.groups["frank"] = []string{"pki-admins"} })
	frank := slow.signIn("frank")
	slow.idp.set(func() { slow.idp.slow, slow.idp.gone["frank"] = 7*time.Second, true })
	slow.pass(0)
	if code, body := slow.me(0, frank); code != http.StatusOK {
		t.Fatalf("while the provider is slow: %d %s", code, body)
	}
	if people := slow.adminGet("/api/v1/access/sso-people"); !strings.Contains(people, `"provider_answer":"silent"`) {
		t.Fatalf("people = %s", people)
	}
	slow.idp.set(func() { slow.idp.slow = 0 })
	slow.pass(1)
	if code, body := slow.me(0, frank); code != http.StatusUnauthorized {
		t.Fatalf("once it answers: %d %s", code, body)
	}
}
