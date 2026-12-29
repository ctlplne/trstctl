// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantsignin"
)

// testIdP is an OpenID Connect provider that signs whatever claims the test sets for the
// next code exchange.
type testIdP struct {
	*httptest.Server
	mu     sync.Mutex
	claims map[string]any
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	jwk, err := crypto.PublicJWK(signer.Public(), "idp-k1")
	if err != nil {
		t.Fatal(err)
	}
	idp := &testIdP{}
	idp.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/jwks"})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(crypto.JWKS{Keys: []crypto.JWK{jwk}})
		case "/token":
			idp.mu.Lock()
			defer idp.mu.Unlock()
			token, err := crypto.SignJWT(signer, "idp-k1", idp.claims)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": token, "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	return idp
}

type takeOnLab struct {
	t       *testing.T
	st      *corestore.Store
	log     *events.Log
	orch    *orchestrator.Orchestrator
	signIns *SignIns
	url     string
	handler http.Handler
	shared  *testIdP
	keys    int
	mu      sync.Mutex
	proofs  map[string]string
	dns     *DNSNames
}

func newTakeOnLab(t *testing.T, customers ...string) *takeOnLab {
	t.Helper()
	ctx := t.Context()
	st, source := isolatedProviderSource(t)
	projection := NewAuthorityProjection(st)
	deps := server.Deps{Store: st, LicensedProjectionOptions: []projections.Option{projections.WithEventProjection(projection)}}
	// The source gives the server the keys that also check what is appended to its log.
	source.OpenForServer(t, &deps)
	log := deps.Log
	projection.log = log
	sink := NewEventMutationSink(log, projection)
	lab := &takeOnLab{t: t, st: st, log: log, shared: newTestIdP(t), proofs: map[string]string{}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lab.url = "http://" + listener.Addr().String()
	lic := providerLicense(t, 10)
	names := NewDNSNames(st, sink, lic, nil, server.IssuingCAID())
	lab.dns = names
	names.LookupTXT = func(_ context.Context, record string) ([]string, error) {
		lab.mu.Lock()
		defer lab.mu.Unlock()
		if value := lab.proofs[record]; value != "" {
			return []string{value}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: record, IsNotFound: true}
	}
	shared := config.OIDC{Enabled: true, Issuer: lab.shared.URL, ClientID: "trstctl", RedirectURI: lab.url + "/auth/callback",
		GroupsClaim: "groups", SessionSecretFile: filepath.Join(t.TempDir(), "session.secret"),
		TenantMappings: []config.TenantMapping{{Group: "house-admins", TenantID: corestore.ZeroUUID, Roles: []string{"admin"}}}}
	lab.signIns = NewSignIns(st, sink, lic, shared, "")
	ids := make([]string, 0, len(customers))
	for _, slug := range customers {
		ids = append(ids, CustomerID(slug))
	}
	deps.RecordedNames, deps.SignInSource, deps.OIDC, deps.PublicOrigin = names, lab.signIns, shared, lab.url
	deps.AuthLocal = config.AuthLocal{Enabled: true, MaxConcurrentHashes: 4}
	deps.AuthSessionSecretFile = shared.SessionSecretFile
	deps.AuthHTTPClient = lab.shared.Client() // trusts the certificate of every test identity provider
	deps.ProviderHandlerFactory = func(o *orchestrator.Orchestrator, services api.ProviderTenantServices) (http.Handler, error) {
		lab.orch = o
		return NewHandler(Config{
			License: lic, Store: NewPGStore(st), Mutations: sink, Names: names, SignIns: lab.signIns, TenantPermissions: NewPGStore(st),
			Invitations: services, Activity: NewEventLogActivitySource(log),
			Authenticator: stubAuth{accept: templateOperatorCredential},
			Delegations:   fullyDelegated("op-1", ids...),
			Templates:     TemplateDeps{Store: NewPGStore(st), Baselines: services, RegisterTenant: o.RegisterTenant},
		}), nil
	}
	srv, err := server.Build(ctx, deps)
	if err != nil {
		t.Fatal(err)
	}
	lab.handler = srv.Handler()
	web := &httptest.Server{Listener: listener, Config: &http.Server{Handler: lab.handler, ReadHeaderTimeout: time.Minute}}
	web.Start()
	t.Cleanup(func() { web.Close(); _ = srv.Shutdown(context.Background()) })
	for _, slug := range customers {
		lab.provider(http.MethodPost, "/provider/v1/tenants", ProvisionRequest{Slug: slug, Name: slug}, http.StatusCreated)
		if err := lab.orch.RegisterTenant(ctx, CustomerID(slug), slug, "register-"+slug); err != nil {
			t.Fatal(err)
		}
	}
	return lab
}

func (l *takeOnLab) provider(method, path string, body any, want int) string {
	l.t.Helper()
	l.keys++
	key := ""
	if method != http.MethodGet {
		key = "take-on-" + strings.Repeat("k", l.keys%7+1) + "-" + time.Now().Format("150405.000000000")
	}
	rec := templateRequest(l.t, l.handler, method, path, key, body)
	if rec.Code != want {
		l.t.Fatalf("%s %s = %d %s, want %d", method, path, rec.Code, rec.Body.String(), want)
	}
	return rec.Body.String()
}

// browser keeps cookies over plain http on the loopback listener.
type browser struct {
	lab     *takeOnLab
	cookies map[string]*http.Cookie
}

func (l *takeOnLab) browser() *browser { return &browser{lab: l, cookies: map[string]*http.Cookie{}} }

func (b *browser) do(method, path, body string, headers map[string]string) (int, string, http.Header) {
	b.lab.t.Helper()
	req := httptest.NewRequest(method, b.lab.url+path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:40000"
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	b.lab.handler.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
			continue
		}
		b.cookies[c.Name] = c
	}
	return rec.Code, rec.Body.String(), rec.Header()
}

// sso runs one sign-in at idp as a person in groups, and returns where the browser ends.
func (b *browser) sso(path string, idp *testIdP, subject string, groups ...string) (int, string) {
	b.lab.t.Helper()
	code, body, header := b.do(http.MethodGet, path, "", nil)
	to, err := url.Parse(header.Get("Location"))
	if code != http.StatusFound || err != nil || !strings.HasPrefix(header.Get("Location"), idp.URL+"/authorize") {
		b.lab.t.Fatalf("GET %s = %d %s %s, want a redirect to %s", path, code, header.Get("Location"), body, idp.URL)
	}
	now := time.Now()
	idp.mu.Lock()
	idp.claims = map[string]any{"iss": idp.URL, "aud": to.Query().Get("client_id"), "sub": subject, "groups": groups,
		"nonce": to.Query().Get("nonce"), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	idp.mu.Unlock()
	code, _, header = b.do(http.MethodGet, "/auth/callback?code=c&state="+url.QueryEscape(to.Query().Get("state")), "", nil)
	return code, header.Get("Location")
}

func (b *browser) tenant() (string, []string) {
	b.lab.t.Helper()
	code, body, _ := b.do(http.MethodGet, "/auth/me", "", nil)
	if code != http.StatusOK {
		return "", nil
	}
	var me struct {
		TenantID string   `json:"tenant_id"`
		Roles    []string `json:"roles"`
	}
	if err := json.Unmarshal([]byte(body), &me); err != nil {
		b.lab.t.Fatal(err)
	}
	return me.TenantID, me.Roles
}

func groupsOf(kind, issuer, group string) map[string]any {
	out := map[string]any{"kind": kind, "groups": []map[string]any{{"group": group, "roles": []string{"admin"}}}}
	if issuer != "" {
		out["issuer"], out["client_id"] = issuer, "trstctl"
	}
	return out
}

// A customer's sign-in is set up while the product runs: a draft is tested before it is
// switched on, two customers never share a way in, and a wrong setting signs nobody out.
func TestProviderSetsUpCustomerSignInWithoutARestart(t *testing.T) {
	lab := newTakeOnLab(t, "take-acme", "take-birch")
	acme, birch := CustomerID("take-acme"), CustomerID("take-birch")
	own := newTestIdP(t)
	path := func(id string) string { return "/provider/v1/tenants/" + id + "/sign-in" }

	// The server never calls its own machine for a customer.
	for _, inside := range []string{"http://127.0.0.1:9200", "http://localhost:8080", "ftp://idp.example.com", "https://"} {
		lab.provider(http.MethodPut, path(acme), groupsOf("own", inside, "acme-admins"), http.StatusBadRequest)
	}
	lab.provider(http.MethodPut, path(acme), groupsOf("own", own.URL, "acme-admins"), http.StatusOK)
	lab.provider(http.MethodPost, path(acme)+"/switch-on", nil, http.StatusConflict)
	// Another customer takes neither the same identity provider nor, later, the same group.
	lab.provider(http.MethodPut, path(birch), groupsOf("own", own.URL, "birch-admins"), http.StatusConflict)
	lab.provider(http.MethodPut, path(birch), groupsOf("own", lab.shared.URL, "birch-admins"), http.StatusConflict)
	lab.provider(http.MethodPut, path(birch), groupsOf("group", "", "house-admins"), http.StatusConflict)
	// A client secret goes only to the host that its name carries.
	bad := groupsOf("own", own.URL, "acme-admins")
	bad["client_secret_ref"] = "secret://database/password"
	lab.provider(http.MethodPut, path(acme), bad, http.StatusBadRequest)

	test := "/auth/login?organization=" + acme + "&test=1"
	weak := lab.browser()
	if _, to := weak.sso(test, own, "mallory", "staff"); !strings.HasSuffix(to, "test=failed") {
		t.Fatalf("a test by somebody who gets no role = %s", to)
	}
	lab.provider(http.MethodPost, path(acme)+"/switch-on", nil, http.StatusConflict)
	tester := lab.browser()
	if code, to := tester.sso(test, own, "alice", "acme-admins"); code != http.StatusSeeOther || !strings.HasSuffix(to, "test=passed") {
		t.Fatalf("a test by an administrator = %d %s", code, to)
	}
	if tenant, _ := tester.tenant(); tenant != "" {
		t.Fatal("a test sign-in opened a session")
	}
	lab.provider(http.MethodPost, path(acme)+"/switch-on", nil, http.StatusOK)

	alice := lab.browser()
	alice.sso("/auth/login?organization=take-acme", own, "alice", "acme-admins")
	if tenant, roles := alice.tenant(); tenant != acme || len(roles) != 1 || roles[0] != "admin" {
		t.Fatalf("alice signed in to %q with %v", tenant, roles)
	}
	// Whatever acme's identity provider says, it lets nobody into another customer.
	other := lab.browser()
	other.sso("/auth/login?organization="+acme, own, "eve", "birch-admins", "house-admins")
	if tenant, _ := other.tenant(); tenant != "" {
		t.Fatalf("acme's identity provider let somebody into %s", tenant)
	}

	// Birch signs in with a group of the shared identity provider.
	lab.provider(http.MethodPut, path(birch), groupsOf("group", "", "birch-admins"), http.StatusOK)
	lab.browser().sso("/auth/login?organization="+birch+"&test=1", lab.shared, "bruno", "birch-admins")
	lab.provider(http.MethodPost, path(birch)+"/switch-on", nil, http.StatusOK)
	bruno := lab.browser()
	bruno.sso("/auth/login", lab.shared, "bruno", "birch-admins")
	if tenant, _ := bruno.tenant(); tenant != birch {
		t.Fatalf("bruno signed in to %q, want birch", tenant)
	}

	// A wrong draft, and switching off, leave the people who are signed in where they are.
	// Acme's administrator is in, so its provider no longer decides who gets in.
	lab.provider(http.MethodPut, path(acme), groupsOf("own", "https://other.example.invalid", "x"), http.StatusForbidden)
	if err := lab.signIns.Save(t.Context(), acme, tenantsignin.Settings{Kind: tenantsignin.KindOwn, Issuer: "https://nothing.example.invalid",
		ClientID: "trstctl", Groups: []tenantsignin.Mapping{{Group: "x", Roles: []string{"admin"}}}}, "alice", "own-draft"); err != nil {
		t.Fatal(err)
	}
	again := lab.browser()
	again.sso("/auth/login?organization="+acme, own, "alice", "acme-admins")
	if tenant, _ := again.tenant(); tenant != acme {
		t.Fatal("a draft replaced the live sign-in")
	}
	// Nor does it switch the sign-in off: that is the same right. Acme's administrator does.
	lab.provider(http.MethodDelete, path(acme), nil, http.StatusForbidden)
	if err := lab.signIns.SwitchOff(t.Context(), acme, "alice", "own-off"); err != nil {
		t.Fatal(err)
	}
	if tenant, _ := alice.tenant(); tenant != acme {
		t.Fatal("switching the sign-in off signed a person out")
	}
	if code, _, _ := lab.browser().do(http.MethodGet, "/auth/login?organization="+acme+"&test=1&x=1", "", nil); code == http.StatusInternalServerError {
		t.Fatal("an unreachable draft broke the sign-in route")
	}

	// A lapsed license changes nothing that is switched on, and refuses a change.
	lapsed := NewSignIns(lab.st, nil, nil, lab.signIns.File, "")
	state, err := lapsed.State(t.Context(), birch)
	if err != nil || state.Live == nil {
		t.Fatalf("without a license the live sign-in is not read: %+v %v", state, err)
	}
	if err := lapsed.SwitchOff(t.Context(), birch, "bruno", "k"); err == nil || !strings.Contains(err.Error(), "license") {
		t.Fatalf("a change without a license = %v", err)
	}
}

// The provider makes one link for the first administrator of a customer that never had one.
// It can be withdrawn, works once, is in the customer's history, and no further link can be
// made when the administrator is in.
func TestProviderInvitesTheFirstAdministratorOnce(t *testing.T) {
	lab := newTakeOnLab(t, "take-cedar")
	cedar := CustomerID("take-cedar")
	path := "/provider/v1/tenants/" + cedar + "/administrator-invitation"
	invite := func(user string) (api.CustomerAdministratorLink, url.Values) {
		t.Helper()
		var link api.CustomerAdministratorLink
		if err := json.Unmarshal([]byte(lab.provider(http.MethodPost, path, AdministratorInvitationRequest{Username: user}, http.StatusCreated)), &link); err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(link.Link)
		if err != nil {
			t.Fatal(err)
		}
		fragment, err := url.ParseQuery(parsed.Fragment)
		if err != nil || fragment.Get("org") != cedar {
			t.Fatalf("link = %s", link.Link)
		}
		if left := time.Until(link.ExpiresAt); left < 71*time.Hour || left > 72*time.Hour {
			t.Fatalf("the link lasts %s", left)
		}
		return link, fragment
	}
	const passphrase = "correct horse battery staple"
	jane := lab.browser()
	post := func(path string, body map[string]string, key string) (int, string) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		code, out, _ := jane.do(http.MethodPost, path, string(raw), map[string]string{"Content-Type": "application/json", "Origin": lab.url, "Idempotency-Key": key})
		return code, out
	}
	accept := func(f url.Values, key string) (int, string) {
		return post("/auth/local/invitations/accept", map[string]string{"organization": f.Get("org"), "invitation_id": f.Get("invite"),
			"username": f.Get("user"), "code": f.Get("code"), "passphrase": passphrase}, key)
	}

	first, withdrawn := invite("jane.doe")
	lab.provider(http.MethodDelete, path+"/"+first.ID, nil, http.StatusOK)
	if code, out := accept(withdrawn, "accept-withdrawn"); code != http.StatusUnauthorized {
		t.Fatalf("a withdrawn link = %d %s", code, out)
	}
	_, spare := invite("spare.admin")
	_, link := invite("jane.doe")
	if code, out := accept(link, "accept-1"); code != http.StatusOK {
		t.Fatalf("accept = %d %s", code, out)
	}
	if code, out := accept(link, "accept-2"); code != http.StatusUnauthorized {
		t.Fatalf("a used link = %d %s", code, out)
	}
	if code, out := accept(spare, "accept-spare"); code != http.StatusUnauthorized {
		t.Fatalf("a second link after the administrator is in = %d %s", code, out)
	}
	if code, out := post("/auth/local/login", map[string]string{"organization": cedar, "username": "jane.doe", "passphrase": passphrase}, "login-1"); code != http.StatusOK {
		t.Fatalf("login = %d %s", code, out)
	}
	if tenant, roles := jane.tenant(); tenant != cedar || len(roles) != 1 || roles[0] != "admin" {
		t.Fatalf("jane is in %q with %v", tenant, roles)
	}
	lab.provider(http.MethodPost, path, AdministratorInvitationRequest{Username: "another.admin"}, http.StatusConflict)
	if got := lab.provider(http.MethodGet, path, nil, http.StatusOK); !strings.Contains(got, `"has_administrator":true`) {
		t.Fatalf("status = %s", got)
	}
	var actors []string
	if err := lab.log.Replay(t.Context(), 1, func(e events.Event) error {
		if e.TenantID == cedar && e.Type == "auth.local.provider_invitation.issued" && e.Actor != nil {
			actors = append(actors, e.Actor.Subject)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(actors) != 3 || !strings.HasPrefix(actors[0], "provider:") {
		t.Fatalf("the customer's history names who made the links: %v", actors)
	}
}

// A permitted name shows whether its TXT record is there. A provider may permit a name
// without it only with a reason; the customer's own request needs it.
func TestCustomerDomainProof(t *testing.T) {
	lab := newTakeOnLab(t, "take-dune")
	dune := CustomerID("take-dune")
	path := "/provider/v1/tenants/" + dune + "/dns-names"
	refused := lab.provider(http.MethodPost, path, map[string]string{"name": "dune.example.test"}, http.StatusConflict)
	record, value := proofRecord(dune, "dune.example.test")
	if !strings.Contains(refused, record) || !strings.Contains(refused, value) {
		t.Fatalf("the refusal does not say which record to publish: %s", refused)
	}
	got := lab.provider(http.MethodPost, path, map[string]string{"name": "dune.example.test", "reason_without_proof": "internal zone"}, http.StatusOK)
	if !strings.Contains(got, `"proven":false`) || !strings.Contains(got, `"unproven_reason":"internal zone"`) || !strings.Contains(got, `"proof_since"`) {
		t.Fatalf("permitted without proof = %s", got)
	}
	if _, other := proofRecord(corestore.ZeroUUID, "dune.example.test"); other == value {
		t.Fatal("the proof value is not bound to the customer")
	}
	publish := func(on bool) {
		lab.mu.Lock()
		defer lab.mu.Unlock()
		delete(lab.proofs, record)
		if on {
			lab.proofs[record] = value
		}
	}
	publish(true)
	if got = lab.provider(http.MethodPost, path+"/dune.example.test/check", nil, http.StatusOK); !strings.Contains(got, `"proven":true`) {
		t.Fatalf("checked with the record = %s", got)
	}
	publish(false)
	sweep := &DNSProofChecker{Names: lab.dns, Store: NewPGStore(lab.st)}
	if err := sweep.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got = lab.provider(http.MethodGet, path, nil, http.StatusOK); !strings.Contains(got, `"proven":false`) {
		t.Fatalf("the daily check did not notice the missing record: %s", got)
	}
}
