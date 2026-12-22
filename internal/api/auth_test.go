// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const (
	testTenant     = "11111111-1111-1111-1111-111111111111"
	testOIDCIssuer = "https://idp.example.test"
)

// providerEndpoints is a provider whose callbacks name it when issParameter is set.
func providerEndpoints(issParameter bool) func(context.Context) (string, bool, error) {
	return func(context.Context) (string, bool, error) {
		return "https://idp.example.test/authorize", issParameter, nil
	}
}

func authConfig() (api.AuthConfig, *auth.SessionIssuer) {
	sessions := auth.NewSessionIssuer([]byte("test-secret-0123456789abcdef0123"), time.Hour)
	cfg := api.AuthConfig{
		OIDCEndpoints:      providerEndpoints(false),
		ClientID:           "trstctl-ui",
		RedirectURI:        "https://app.example.test/auth/callback",
		DefaultTenant:      testTenant,
		AllowDefaultTenant: true,
		Exchange: func(_ context.Context, code, _ string) (string, error) {
			if code == "good-code" {
				return "id-token-good", nil
			}
			return "", errors.New("bad code")
		},
		VerifyIDToken: func(idToken, nonce string) (auth.Claims, error) {
			if idToken == "id-token-good" {
				return auth.Claims{Subject: "user-1", Email: "u@example.test", Nonce: nonce,
					Issuer: testOIDCIssuer, Audience: "trstctl-ui", IssuedAt: time.Now().Unix()}, nil
			}
			return auth.Claims{}, errors.New("bad id_token")
		},
		// Per-user → tenant mapping (TENANT-004): the callback now resolves the tenant
		// from claims rather than collapsing to DefaultTenant. Here every test user maps
		// to testTenant via the opt-in default, preserving the existing assertions while
		// exercising the new mapping seam.
		ResolveTenant: auth.TenantMapper{
			DefaultTenant: testTenant,
			DefaultRoles:  []string{"admin"},
			AllowDefault:  true,
		}.ResolveTenant,
		Sessions: sessions,
		// Production and the evaluation stack serve browser auth over TLS. Keep the
		// shared fixture on that path so existing tests continue to assert the
		// browser-enforced __Host- cookie contract.
		Secure: true,
	}
	return cfg, sessions
}

func authAPI(t *testing.T) (http.Handler, *auth.SessionIssuer) {
	t.Helper()
	cfg, sessions := authConfig()
	return api.New(nil, nil, nil, api.WithAuth(cfg)), sessions
}

func TestAuthMethodsReportsOnlyMountedBrowserLoginRoutes(t *testing.T) {
	t.Run("browser SSO disabled", func(t *testing.T) {
		h := api.New(nil, nil, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/methods", nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("auth methods = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
		var body map[string]bool
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode auth methods: %v", err)
		}
		if len(body) != 9 {
			t.Fatalf("auth methods fields = %v, want only oidc/saml/ldap/kerberos/ntlm/ldap_password_change/provider_plane/local_setup/local", body)
		}
		if _, ok := body["oidc"]; !ok {
			t.Fatalf("auth methods fields = %v, missing oidc", body)
		}
		if _, ok := body["kerberos"]; !ok {
			t.Fatalf("auth methods fields = %v, missing kerberos", body)
		}
		if _, ok := body["saml"]; !ok {
			t.Fatalf("auth methods fields = %v, missing saml", body)
		}
		if _, ok := body["ldap"]; !ok {
			t.Fatalf("auth methods fields = %v, missing ldap", body)
		}
		if _, ok := body["provider_plane"]; !ok {
			t.Fatalf("auth methods fields = %v, missing provider_plane", body)
		}
		if body["oidc"] || body["saml"] || body["ldap"] || body["provider_plane"] {
			t.Fatalf("disabled auth methods = %+v, want all false", body)
		}
	})

	t.Run("Provider plane attachment is a boolean-only public preflight", func(t *testing.T) {
		h := api.New(nil, nil, nil, api.WithProviderPlaneAvailable(true))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/methods", nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("auth methods = %d, want 200", rec.Code)
		}
		var body map[string]bool
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode auth methods: %v", err)
		}
		if !body["provider_plane"] {
			t.Fatalf("provider_plane = false, want true: %v", body)
		}
		if len(body) != 9 {
			t.Fatalf("auth methods leaked extra Provider metadata: %v", body)
		}
	})

	t.Run("OIDC login mounted", func(t *testing.T) {
		h, _ := authAPI(t)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/methods", nil))

		if rec.Code != http.StatusOK {
			t.Fatalf("auth methods = %d, want 200", rec.Code)
		}
		var body struct {
			OIDC bool `json:"oidc"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode auth methods: %v", err)
		}
		if !body.OIDC {
			t.Fatal("auth methods must advertise the mounted OIDC login")
		}
	})
}

func TestAuthLoginRedirectsToIdP(t *testing.T) {
	h, _ := authAPI(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))

	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://idp.example.test/authorize?") {
		t.Errorf("Location = %q, want the IdP authorize URL", loc)
	}
	if !strings.Contains(loc, "state=") || !strings.Contains(loc, "nonce=") || !strings.Contains(loc, "client_id=trstctl-ui") {
		t.Errorf("authorize URL missing params: %q", loc)
	}
	cookies := rec.Result().Cookies()
	var sawState, sawNonce bool
	for _, c := range cookies {
		if c.Name == "trstctl_oidc_state" {
			sawState = true
		}
		if c.Name == "trstctl_oidc_nonce" {
			sawNonce = true
		}
		if !c.HttpOnly {
			t.Errorf("cookie %s should be HttpOnly", c.Name)
		}
	}
	if !sawState || !sawNonce {
		t.Errorf("login must set state and nonce cookies")
	}
}

func TestAuthLoginUsesPKCES256(t *testing.T) {
	h, _ := authAPI(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))

	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d, want 302", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("code_challenge_method = %q, want S256", q.Get("code_challenge_method"))
	}
	challenge := q.Get("code_challenge")
	if challenge == "" {
		t.Fatal("authorization URL is missing code_challenge")
	}
	verifier := cookieValue(rec.Result().Cookies(), "trstctl_oidc_pkce")
	if verifier == "" {
		t.Fatal("login did not set the PKCE verifier cookie")
	}
	if got := auth.PKCEChallengeS256(verifier); got != challenge {
		t.Fatalf("code_challenge = %q, want challenge derived from verifier %q", challenge, got)
	}
}

func TestAuthCallbackEstablishesSession(t *testing.T) {
	var exchangedVerifier string
	cfg, sessions := authConfig()
	cfg.Exchange = func(_ context.Context, code, verifier string) (string, error) {
		exchangedVerifier = verifier
		if code == "good-code" {
			return "id-token-good", nil
		}
		return "", errors.New("bad code")
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	state := cookieValue(login.Result().Cookies(), "trstctl_oidc_state")
	nonce := cookieValue(login.Result().Cookies(), "trstctl_oidc_nonce")
	verifier := cookieValue(login.Result().Cookies(), "trstctl_oidc_pkce")
	preLogin := cookieValue(login.Result().Cookies(), "trstctl_oidc_prelogin")
	req := httptest.NewRequest(http.MethodGet, "/auth/callback?code=good-code&state="+url.QueryEscape(state), nil)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_prelogin", Value: preLogin}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_state", Value: state})       // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_nonce", Value: nonce})       // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_pkce", Value: verifier})     // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("callback = %d, want 302: %s", rec.Code, rec.Body.String())
	}
	var session string
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-trstctl_session" {
			session = c.Value
		}
	}
	if session == "" {
		t.Fatal("callback did not set a session cookie")
	}
	sess, err := sessions.Verify(session)
	if err != nil {
		t.Fatalf("session cookie does not verify: %v", err)
	}
	if sess.Subject != "user-1" || sess.TenantID != testTenant {
		t.Errorf("session = %+v", sess)
	}
	if exchangedVerifier != verifier {
		t.Fatalf("token exchange verifier = %q, want %q", exchangedVerifier, verifier)
	}
}

func TestAuthCallbackUsesPlainSessionCookieOnlyInExplicitPlaintextDevMode(t *testing.T) {
	cfg, sessions := authConfig()
	cfg.Secure = false
	h := api.New(nil, nil, nil, api.WithAuth(cfg))

	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	callback := callbackFromLogin(t, login.Result().Cookies(), "good-code")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, callback)

	if rec.Code != http.StatusFound {
		t.Fatalf("plaintext callback = %d, want 302: %s", rec.Code, rec.Body.String())
	}
	if got := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); got != "" {
		t.Fatal("plaintext callback emitted a browser-invalid __Host- session cookie")
	}
	plainSession := cookieValue(rec.Result().Cookies(), "trstctl_session")
	if plainSession == "" {
		t.Fatal("plaintext callback did not emit the development session cookie")
	}
	if _, err := sessions.Verify(plainSession); err != nil {
		t.Fatalf("plaintext development session cookie does not verify: %v", err)
	}

	me := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	me.AddCookie(&http.Cookie{Name: "trstctl_session", Value: plainSession}) // #nosec G124 -- explicit loopback-only plaintext development test (CWE-1004)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, me)
	if meRec.Code != http.StatusOK {
		t.Fatalf("plaintext session /auth/me = %d, want 200: %s", meRec.Code, meRec.Body.String())
	}
}

func TestAuthCallbackRejectsTamperedPKCEVerifier(t *testing.T) {
	var expectedChallenge string
	cfg, _ := authConfig()
	cfg.Exchange = func(_ context.Context, code, verifier string) (string, error) {
		if code == "good-code" && auth.PKCEChallengeS256(verifier) == expectedChallenge {
			return "id-token-good", nil
		}
		return "", errors.New("pkce verifier mismatch")
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	expectedChallenge = loc.Query().Get("code_challenge")
	preLogin := cookieValue(login.Result().Cookies(), "trstctl_oidc_prelogin")
	state := cookieValue(login.Result().Cookies(), "trstctl_oidc_state")
	nonce := cookieValue(login.Result().Cookies(), "trstctl_oidc_nonce")

	req := httptest.NewRequest(http.MethodGet, "/auth/callback?code=good-code&state="+url.QueryEscape(state), nil)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_prelogin", Value: preLogin})        // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_state", Value: state})              // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_nonce", Value: nonce})              // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_pkce", Value: "tampered-verifier"}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tampered PKCE verifier callback = %d, want 400", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-trstctl_session" && c.Value != "" {
			t.Fatal("tampered PKCE verifier established a session")
		}
	}
}

func TestAuthCallbackAcceptsMatchingPreLoginBinding(t *testing.T) {
	h, sessions := authAPI(t)
	login := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	loginReq.RemoteAddr = "203.0.113.10:1234"
	loginReq.Header.Set("User-Agent", "browser-a")
	h.ServeHTTP(login, loginReq)

	req := callbackFromLogin(t, login.Result().Cookies(), "good-code")
	req.RemoteAddr = "203.0.113.10:5678"
	req.Header.Set("User-Agent", "browser-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("matching callback = %d, want 302: %s", rec.Code, rec.Body.String())
	}
	if session := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); session == "" {
		t.Fatal("matching callback did not issue a session")
	} else if _, err := sessions.Verify(session); err != nil {
		t.Fatalf("session cookie does not verify: %v", err)
	}
}

func TestAuthCallbackRejectsPreLoginUserAgentMismatch(t *testing.T) {
	h, _ := authAPI(t)
	login := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	loginReq.RemoteAddr = "203.0.113.10:1234"
	loginReq.Header.Set("User-Agent", "browser-a")
	h.ServeHTTP(login, loginReq)

	req := callbackFromLogin(t, login.Result().Cookies(), "good-code")
	req.RemoteAddr = "203.0.113.10:5678"
	req.Header.Set("User-Agent", "browser-b")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("UA mismatch callback = %d, want 400", rec.Code)
	}
	if session := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); session != "" {
		t.Fatal("UA mismatch established a session")
	}
}

func TestAuthCallbackRejectsPreLoginIPMismatch(t *testing.T) {
	h, _ := authAPI(t)
	login := httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	loginReq.RemoteAddr = "203.0.113.10:1234"
	loginReq.Header.Set("User-Agent", "browser-a")
	h.ServeHTTP(login, loginReq)

	req := callbackFromLogin(t, login.Result().Cookies(), "good-code")
	req.RemoteAddr = "203.0.113.11:5678"
	req.Header.Set("User-Agent", "browser-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("IP mismatch callback = %d, want 400", rec.Code)
	}
	if session := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); session != "" {
		t.Fatal("IP mismatch established a session")
	}
}

func TestAuthCallbackRejectsWrongAuthorizationResponseIssuer(t *testing.T) {
	cfg, _ := authConfig()
	cfg.Issuer = "https://idp.example.test"
	cfg.OIDCEndpoints = providerEndpoints(true)
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))

	req := callbackFromLoginWithIss(t, login.Result().Cookies(), "good-code", "https://attacker.example.test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong iss callback = %d, want 400", rec.Code)
	}
	if session := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); session != "" {
		t.Fatal("wrong iss callback established a session")
	}
}

func TestAuthCallbackRejectsMissingAuthorizationResponseIssuer(t *testing.T) {
	cfg, _ := authConfig()
	cfg.Issuer = "https://idp.example.test"
	cfg.OIDCEndpoints = providerEndpoints(true)
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))

	req := callbackFromLogin(t, login.Result().Cookies(), "good-code")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing iss callback = %d, want 400", rec.Code)
	}
	if session := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); session != "" {
		t.Fatal("missing iss callback established a session")
	}
}

func TestAuthCallbackAcceptsMatchingAuthorizationResponseIssuer(t *testing.T) {
	cfg, sessions := authConfig()
	cfg.Issuer = "https://idp.example.test"
	cfg.OIDCEndpoints = providerEndpoints(true)
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))

	req := callbackFromLoginWithIss(t, login.Result().Cookies(), "good-code", "https://idp.example.test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("matching iss callback = %d, want 302: %s", rec.Code, rec.Body.String())
	}
	if session := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); session == "" {
		t.Fatal("matching iss callback did not issue a session")
	} else if _, err := sessions.Verify(session); err != nil {
		t.Fatalf("session cookie does not verify: %v", err)
	}
}

func TestAuthCallbackRejectsBadState(t *testing.T) {
	h, _ := authAPI(t)
	req := httptest.NewRequest(http.MethodGet, "/auth/callback?code=good-code&state=evil", nil)
	req.AddCookie(&http.Cookie{Name: "trstctl_oidc_state", Value: "s-123"}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004) (mismatch)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("mismatched state = %d, want 400", rec.Code)
	}
}

func TestSAMLACSRejectsMismatchedRelayState(t *testing.T) {
	cfg, _ := authConfig()
	called := false
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
		called = true
		return auth.Claims{}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))

	form := url.Values{"RelayState": {"attacker-state"}, "SAMLResponse": {"opaque"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "trstctl_saml_state", Value: "server-state"}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_saml_request_id", Value: "req-1"})   // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("SAML ACS mismatched RelayState = %d, want 400", rec.Code)
	}
	if called {
		t.Fatal("SAML response verifier was called before RelayState was validated")
	}
}

func TestSAMLSLORequiresIssuedLogoutContext(t *testing.T) {
	cfg, _ := authConfig()
	cfg.SAMLEnabled = true
	cfg.SAMLSingleLogout = true
	called := false
	cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error {
		called = true
		return nil
	}
	cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) {
		return auth.SAMLLogoutRequest{}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	form := url.Values{"RelayState": {"state"}, "SAMLResponse": {"message"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/saml/slo", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "trstctl_saml_logout_state=state; trstctl_saml_logout_request_id=request-id")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || called {
		t.Fatalf("unissued logout context = %d, verifier called %v", rec.Code, called)
	}
}

func TestSAMLSLOLimitsConcurrentValidation(t *testing.T) {
	cfg, _ := authConfig()
	cfg.SAMLEnabled = true
	cfg.SAMLSingleLogout = true
	cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error { return nil }
	entered := make(chan struct{}, 9)
	release := make(chan struct{})
	cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) {
		entered <- struct{}{}
		<-release
		return auth.SAMLLogoutRequest{}, errors.New("validation unavailable")
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	request := func() int {
		form := url.Values{"SAMLRequest": {"message"}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/slo", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	done := make(chan int, 8)
	defer func() {
		close(release)
		for i := 0; i < 8; i++ {
			<-done
		}
	}()
	for i := 0; i < 8; i++ {
		go func() { done <- request() }()
	}
	for i := 0; i < 8; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("SAML validation slot did not start")
		}
	}
	ninth := make(chan int, 1)
	go func() { ninth <- request() }()
	select {
	case code := <-ninth:
		if code != http.StatusTooManyRequests {
			t.Fatalf("full SAML validation pool = %d, want 429", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("full SAML validation pool did not reject promptly")
	}
}

func TestSAMLSLOBoundsQueryBeforeParsing(t *testing.T) {
	cfg, _ := authConfig()
	cfg.SAMLEnabled = true
	cfg.SAMLSingleLogout = true
	called := false
	cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error {
		called = true
		return nil
	}
	cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) {
		called = true
		return auth.SAMLLogoutRequest{}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	req := httptest.NewRequest(http.MethodGet, "/auth/saml/slo?SAMLResponse="+strings.Repeat("A", 385<<10), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("large logout query = %d, verifier called %v", rec.Code, called)
	}
}

func TestSAMLACSForwardsRequestIDForSPInitiatedState(t *testing.T) {
	cfg, _ := authConfig()
	var gotRequestIDs []string
	cfg.VerifySAMLResponse = func(_ *http.Request, possibleRequestIDs []string) (auth.Claims, error) {
		gotRequestIDs = append([]string(nil), possibleRequestIDs...)
		return auth.Claims{Subject: "saml-user", Email: "saml@example.test"}, nil
	}
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) {
		return testTenant, []string{"viewer"}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg))

	form := url.Values{"RelayState": {"server-state"}, "SAMLResponse": {"opaque"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "trstctl_saml_state", Value: "server-state"}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	req.AddCookie(&http.Cookie{Name: "trstctl_saml_request_id", Value: "req-1"})   // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("SAML ACS valid RelayState = %d, want 302: %s", rec.Code, rec.Body.String())
	}
	if len(gotRequestIDs) != 1 || gotRequestIDs[0] != "req-1" {
		t.Fatalf("SAML request IDs = %#v, want [req-1]", gotRequestIDs)
	}
	if session := cookieValue(rec.Result().Cookies(), "__Host-trstctl_session"); session == "" {
		t.Fatal("SAML ACS did not establish a session")
	}
}

func cookieValue(cookies []*http.Cookie, name string) string {
	for _, c := range cookies {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func callbackFromLogin(t *testing.T, cookies []*http.Cookie, code string) *http.Request {
	t.Helper()
	state := cookieValue(cookies, "trstctl_oidc_state")
	req := httptest.NewRequest(http.MethodGet, "/auth/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), nil)
	for _, name := range []string{"trstctl_oidc_prelogin", "trstctl_oidc_state", "trstctl_oidc_nonce", "trstctl_oidc_pkce"} {
		req.AddCookie(&http.Cookie{Name: name, Value: cookieValue(cookies, name)}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	}
	return req
}

func callbackFromLoginWithIss(t *testing.T, cookies []*http.Cookie, code, iss string) *http.Request {
	t.Helper()
	req := callbackFromLogin(t, cookies, code)
	q := req.URL.Query()
	q.Set("iss", iss)
	req.URL.RawQuery = q.Encode()
	return req
}

func TestAuthMeReturnsSessionPrincipal(t *testing.T) {
	h, sessions := authAPI(t)
	tok, err := sessions.Issue("user-1", testTenant, "u@example.test", []string{"viewer"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-trstctl_session", Value: tok}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("me = %d, want 200", rec.Code)
	}
	var body struct {
		Subject     string   `json:"subject"`
		TenantID    string   `json:"tenant_id"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode me body: %v", err)
	}
	if body.Subject != "user-1" || body.TenantID != testTenant {
		t.Errorf("me principal = subject %q tenant %q", body.Subject, body.TenantID)
	}
	if !testStringSetHas(body.Roles, "viewer") {
		t.Errorf("me roles = %v, want viewer", body.Roles)
	}
	for _, want := range []string{"certs:read", "discovery:read", "profiles:read"} {
		if !testStringSetHas(body.Permissions, want) {
			t.Errorf("me permissions = %v, want %q", body.Permissions, want)
		}
	}
	for _, denied := range []string{"audit:read", "certs:request"} {
		if testStringSetHas(body.Permissions, denied) {
			t.Errorf("me permissions = %v, did not want %q", body.Permissions, denied)
		}
	}
}

func TestAuthMeRejectsRevokedServerSideSession(t *testing.T) {
	h, sessions := authAPI(t)
	tok, err := sessions.Issue("user-1", testTenant, "u@example.test", []string{"viewer"})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Verify(tok)
	if err != nil {
		t.Fatalf("Verify before revoke: %v", err)
	}
	if err := sessions.RevokeContext(context.Background(), sess.TenantID, sess.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-trstctl_session", Value: tok}) // #nosec G124 -- test cookie against the test's own local server (CWE-1004)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("me with revoked session = %d, want 401", rec.Code)
	}
}

func TestAuthMeLocalizesProblemFromAcceptLanguage(t *testing.T) {
	h, _ := authAPI(t)
	req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
	req.Header.Set("Accept-Language", "es-ES, en;q=0.8")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("me without session = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("Content-Language"); got != "es-ES" {
		t.Fatalf("Content-Language = %q, want es-ES", got)
	}
	var body struct {
		Detail string `json:"detail"`
		Code   string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode problem body: %v", err)
	}
	if body.Code != "problem.auth.missing_or_invalid_tenant" {
		t.Fatalf("problem code = %q", body.Code)
	}
	if body.Detail != "Inicia sesión en la consola o envía un token de API de tu organización con Authorization: Bearer <token>." {
		t.Fatalf("localized detail = %q", body.Detail)
	}
}

func testStringSetHas(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestOIDCBackChannelLogoutRevokesSubjectSessions(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sk, err := jose.GenerateRSASigningKey("idp-bcl")
	if err != nil {
		t.Fatal(err)
	}
	cfg, sessions := authConfig()
	verifier := auth.OIDCLogoutVerifier{
		Issuer: testOIDCIssuer, ClientID: "trstctl-ui", Keys: sk.JWKS(),
		Replay: auth.NewLogoutReplayCache(), Now: func() time.Time { return now },
	}
	cfg.VerifyOIDCLogoutToken = verifier.Verify
	cfg.ReleaseOIDCLogoutJTI = verifier.Replay.Release
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	binding := auth.OIDCSessionBinding{Issuer: testOIDCIssuer, ClientID: "trstctl-ui", IssuedAt: now.Unix()}
	user1a, _ := sessions.IssueOIDCContext(context.Background(), "user-1", testTenant, "u1@example.test", []string{"viewer"}, binding)
	user1b, _ := sessions.IssueOIDCContext(context.Background(), "user-1", testTenant, "u1@example.test", []string{"viewer"}, binding)
	user2, _ := sessions.Issue("user-2", testTenant, "u2@example.test", []string{"viewer"})
	raw := logoutToken(t, sk, map[string]any{
		"iss": testOIDCIssuer, "aud": "trstctl-ui", "sub": "user-1", "jti": "logout-1",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, logoutRequest(raw))
	if rec.Code != http.StatusOK {
		t.Fatalf("back-channel logout = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	for _, tok := range []string{user1a, user1b} {
		if _, err := sessions.Verify(tok); !errors.Is(err, auth.ErrSessionRevoked) {
			t.Fatalf("subject session verify err = %v, want ErrSessionRevoked", err)
		}
	}
	if _, err := sessions.Verify(user2); err != nil {
		t.Fatalf("unrelated subject session was revoked: %v", err)
	}
}

func TestOIDCBackChannelLogoutRevokesClaimDerivedTenantSession(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sk, err := jose.GenerateRSASigningKey("idp-bcl-claim-tenant")
	if err != nil {
		t.Fatal(err)
	}
	cfg, sessions := authConfig()
	cfg.DefaultTenant = ""
	cfg.AllowDefaultTenant = false
	cfg.ClaimIsTenant = true
	cfg.TenantMappings = nil
	verifier := auth.OIDCLogoutVerifier{
		Issuer: testOIDCIssuer, ClientID: "trstctl-ui", Keys: sk.JWKS(),
		Replay: auth.NewLogoutReplayCache(), Now: func() time.Time { return now },
	}
	cfg.VerifyOIDCLogoutToken = verifier.Verify
	cfg.ReleaseOIDCLogoutJTI = verifier.Replay.Release
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	cookie, err := sessions.IssueOIDCContext(context.Background(), "claim-user", testTenant, "", []string{"viewer"},
		auth.OIDCSessionBinding{Issuer: testOIDCIssuer, ClientID: "trstctl-ui", IssuedAt: now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	raw := logoutToken(t, sk, map[string]any{
		"iss": testOIDCIssuer, "aud": "trstctl-ui", "sub": "claim-user", "jti": "logout-claim-tenant",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, logoutRequest(raw))
	if rec.Code != http.StatusOK {
		t.Fatalf("back-channel logout = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if _, err := sessions.Verify(cookie); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("claim-derived tenant session remains usable after acknowledged IdP logout: %v", err)
	}
}

func TestOIDCBackChannelLogoutKeepsSameSubjectNonOIDCSession(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sk, err := jose.GenerateRSASigningKey("idp-bcl-method-scope")
	if err != nil {
		t.Fatal(err)
	}
	cfg, sessions := authConfig()
	verifier := auth.OIDCLogoutVerifier{
		Issuer: testOIDCIssuer, ClientID: "trstctl-ui", Keys: sk.JWKS(),
		Replay: auth.NewLogoutReplayCache(), Now: func() time.Time { return now },
	}
	cfg.VerifyOIDCLogoutToken = verifier.Verify
	cfg.ReleaseOIDCLogoutJTI = verifier.Replay.Release
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	// IssueContext represents SAML/LDAP browser sessions, whose subject can
	// legitimately equal an OIDC subject in the same tenant.
	nonOIDC, err := sessions.Issue("shared-subject", testTenant, "", []string{"viewer"})
	if err != nil {
		t.Fatal(err)
	}
	raw := logoutToken(t, sk, map[string]any{
		"iss": testOIDCIssuer, "aud": "trstctl-ui", "sub": "shared-subject", "jti": "logout-method-scope",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, logoutRequest(raw))
	if rec.Code != http.StatusOK {
		t.Fatalf("back-channel logout = %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := sessions.Verify(nonOIDC); err != nil {
		t.Fatalf("OIDC assertion revoked unrelated auth-method session: %v", err)
	}
}

func TestOIDCBackChannelLogoutRejectsReplayAndForgery(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sk, err := jose.GenerateRSASigningKey("idp-bcl")
	if err != nil {
		t.Fatal(err)
	}
	other, err := jose.GenerateRSASigningKey("other")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := authConfig()
	verifier := auth.OIDCLogoutVerifier{
		Issuer: testOIDCIssuer, ClientID: "trstctl-ui", Keys: sk.JWKS(),
		Replay: auth.NewLogoutReplayCache(), Now: func() time.Time { return now },
	}
	cfg.VerifyOIDCLogoutToken = verifier.Verify
	cfg.ReleaseOIDCLogoutJTI = verifier.Replay.Release
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	raw := logoutToken(t, sk, map[string]any{
		"iss": testOIDCIssuer, "aud": "trstctl-ui", "sub": "user-1", "jti": "logout-replay",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
	first := httptest.NewRecorder()
	h.ServeHTTP(first, logoutRequest(raw))
	if first.Code != http.StatusOK {
		t.Fatalf("first back-channel logout = %d, want 200", first.Code)
	}
	replay := httptest.NewRecorder()
	h.ServeHTTP(replay, logoutRequest(raw))
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("replayed back-channel logout = %d, want 400", replay.Code)
	}
	forged := logoutToken(t, other, map[string]any{
		"iss": testOIDCIssuer, "aud": "trstctl-ui", "sub": "user-1", "jti": "logout-forged",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, logoutRequest(forged))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged back-channel logout = %d, want 401", rec.Code)
	}
}

func TestOIDCBackChannelLogoutStoreFailureKeepsExactAssertionRetryable(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sk, err := jose.GenerateRSASigningKey("idp-bcl-fault")
	if err != nil {
		t.Fatal(err)
	}
	store := &failingLogoutSessionStore{SessionStore: auth.NewMemorySessionStore(), failSubjectRevoke: true}
	sessions := auth.NewSessionIssuerWithStore([]byte("test-secret-0123456789abcdef0123"), time.Hour, time.Hour, store)
	cfg, _ := authConfig()
	cfg.Sessions = sessions
	verifier := auth.OIDCLogoutVerifier{
		Issuer: testOIDCIssuer, ClientID: "trstctl-ui", Keys: sk.JWKS(),
		Replay: auth.NewLogoutReplayCache(), Now: func() time.Time { return now },
	}
	cfg.VerifyOIDCLogoutToken = verifier.Verify
	cfg.ReleaseOIDCLogoutJTI = verifier.Replay.Release
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	cookie, err := sessions.IssueOIDCContext(context.Background(), "user-1", testTenant, "u@example.test", []string{"viewer"},
		auth.OIDCSessionBinding{Issuer: testOIDCIssuer, ClientID: "trstctl-ui", IssuedAt: now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	raw := logoutToken(t, sk, map[string]any{
		"iss": testOIDCIssuer, "aud": "trstctl-ui", "sub": "user-1", "jti": "logout-retry-after-store-fault",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
	first := httptest.NewRecorder()
	h.ServeHTTP(first, logoutRequest(raw))
	if first.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed back-channel logout = %d, want retryable 503", first.Code)
	}
	if _, err := sessions.Verify(cookie); err != nil {
		t.Fatalf("store fault unexpectedly revoked session: %v", err)
	}
	store.failSubjectRevoke = false
	second := httptest.NewRecorder()
	h.ServeHTTP(second, logoutRequest(raw))
	if second.Code != http.StatusOK {
		t.Fatalf("exact signed-token retry = %d, want 200", second.Code)
	}
	if _, err := sessions.Verify(cookie); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("successful retry left session usable: %v", err)
	}
}

func logoutToken(t *testing.T, sk *jose.SigningKey, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := sk.Sign(payload)
	if err != nil {
		t.Fatalf("sign logout token: %v", err)
	}
	return tok
}

func logoutRequest(raw string) *http.Request {
	body := strings.NewReader(url.Values{"logout_token": {raw}}.Encode())
	req := httptest.NewRequest(http.MethodPost, "/auth/oidc/back-channel-logout", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func TestAuthMeUnauthenticated(t *testing.T) {
	h, _ := authAPI(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/me", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("me without session = %d, want 401", rec.Code)
	}
}

func TestAuthLogoutClearsSession(t *testing.T) {
	h, _ := authAPI(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/auth/logout", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout = %d, want 204", rec.Code)
	}
	var clearedSession, clearedCSRF bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-trstctl_session" && c.MaxAge < 0 {
			clearedSession = true
		}
		if c.Name == "trstctl_csrf" && c.MaxAge < 0 {
			clearedCSRF = true
		}
	}
	if !clearedSession {
		t.Error("logout should clear the session cookie")
	}
	if !clearedCSRF {
		t.Error("logout should clear the CSRF cookie")
	}
}

type failingLogoutSessionStore struct {
	auth.SessionStore
	failGet           bool
	failRevoke        bool
	failSubjectRevoke bool
}

func (s *failingLogoutSessionStore) Get(ctx context.Context, tenantID, id string) (auth.SessionRecord, error) {
	if s.failGet {
		return auth.SessionRecord{}, errors.New("injected session read outage")
	}
	return s.SessionStore.Get(ctx, tenantID, id)
}

func (s *failingLogoutSessionStore) Revoke(ctx context.Context, tenantID, id string, at time.Time) error {
	if s.failRevoke {
		return errors.New("injected session revoke outage")
	}
	return s.SessionStore.Revoke(ctx, tenantID, id, at)
}

func (s *failingLogoutSessionStore) RevokeSubject(ctx context.Context, tenantID, subject string, at time.Time) error {
	if s.failSubjectRevoke {
		return errors.New("injected subject-session revoke outage")
	}
	return s.SessionStore.RevokeSubject(ctx, tenantID, subject, at)
}

func (s *failingLogoutSessionStore) RevokeOIDC(ctx context.Context, tenantID string, claims auth.LogoutTokenClaims, at time.Time) error {
	if s.failSubjectRevoke {
		return errors.New("injected OIDC-session revoke outage")
	}
	return s.SessionStore.RevokeOIDC(ctx, tenantID, claims, at)
}

func (s *failingLogoutSessionStore) LogoutOIDC(ctx context.Context, claims auth.LogoutTokenClaims, assertionHash string, at time.Time) error {
	if s.failSubjectRevoke {
		return errors.New("injected OIDC-session revoke outage")
	}
	return s.SessionStore.LogoutOIDC(ctx, claims, assertionHash, at)
}

func TestAuthLogoutStoreFailurePreservesRetryableCookie(t *testing.T) {
	for _, failure := range []string{"read", "revoke"} {
		t.Run(failure, func(t *testing.T) {
			store := &failingLogoutSessionStore{SessionStore: auth.NewMemorySessionStore()}
			sessions := auth.NewSessionIssuerWithStore([]byte("test-secret-0123456789abcdef0123"), time.Hour, time.Hour, store)
			cfg, _ := authConfig()
			cfg.Sessions = sessions
			h := api.New(nil, nil, nil, api.WithAuth(cfg))
			cookie, err := sessions.Issue("user-1", testTenant, "u@example.test", []string{"admin"})
			if err != nil {
				t.Fatal(err)
			}
			store.failGet = failure == "read"
			store.failRevoke = failure == "revoke"
			logout := func() *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
				req.AddCookie(&http.Cookie{Name: "__Host-trstctl_session", Value: cookie,
					Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				req.AddCookie(&http.Cookie{ // #nosec G124 -- test double-submit CSRF cookie must be JavaScript-readable, with Secure and SameSite set.
					Name: "trstctl_csrf", Value: "nonce-1",
					Path: "/", Secure: true, SameSite: http.SameSiteStrictMode})
				req.Header.Set("X-CSRF-Token", "nonce-1")
				h.ServeHTTP(rec, req)
				return rec
			}
			first := logout()
			if first.Code != http.StatusServiceUnavailable {
				t.Fatalf("failed logout = %d, want retryable 503", first.Code)
			}
			for _, cleared := range first.Result().Cookies() {
				if cleared.Name == "__Host-trstctl_session" && cleared.MaxAge < 0 {
					t.Fatal("failed logout cleared the only retryable browser cookie")
				}
			}
			store.failGet, store.failRevoke = false, false
			if _, err := sessions.Verify(cookie); err != nil {
				t.Fatalf("failed logout unexpectedly revoked the session: %v", err)
			}
			second := logout()
			if second.Code != http.StatusNoContent {
				t.Fatalf("recovered logout = %d, want 204", second.Code)
			}
			if _, err := sessions.Verify(cookie); !errors.Is(err, auth.ErrSessionRevoked) {
				t.Fatalf("recovered logout left cookie usable: %v", err)
			}
		})
	}
}

func TestAuthLogoutRequiresMatchingDoubleSubmitCSRF(t *testing.T) {
	h, sessions := authAPI(t)
	cookie, err := sessions.Issue("user-1", testTenant, "u@example.test", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	logout := func(csrfCookie, csrfHeader string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
		req.AddCookie(&http.Cookie{Name: "__Host-trstctl_session", Value: cookie,
			Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		if csrfCookie != "" {
			req.AddCookie(&http.Cookie{ // #nosec G124 -- test double-submit CSRF cookie must be JavaScript-readable, with Secure and SameSite set.
				Name: "trstctl_csrf", Value: csrfCookie,
				Path: "/", Secure: true, SameSite: http.SameSiteStrictMode})
		}
		if csrfHeader != "" {
			req.Header.Set("X-CSRF-Token", csrfHeader)
		}
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, tc := range []struct {
		name, csrfCookie, csrfHeader string
	}{
		{name: "missing both"},
		{name: "missing header", csrfCookie: "nonce-1"},
		{name: "wrong header", csrfCookie: "nonce-1", csrfHeader: "nonce-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := logout(tc.csrfCookie, tc.csrfHeader)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("cross-site logout = %d, want 403", rec.Code)
			}
			if _, err := sessions.Verify(cookie); err != nil {
				t.Fatalf("CSRF refusal revoked session: %v", err)
			}
		})
	}
	accepted := logout("nonce-1", "nonce-1")
	if accepted.Code != http.StatusNoContent {
		t.Fatalf("same-origin logout = %d, want 204", accepted.Code)
	}
	if _, err := sessions.Verify(cookie); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("accepted logout left cookie usable: %v", err)
	}
}
