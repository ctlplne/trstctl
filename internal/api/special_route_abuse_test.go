// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// The honeytoken detector inspects trst_ bearers even on public routes. An
// attacker who invents bearer values must not obtain unbounded DB lookups.
func TestPublicHoneyTokenProbeIsAbuseLimited(t *testing.T) {
	h := api.New(nil, nil, nil, api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
		Global: 10, PerSource: 1, PerToken: 10, PerTenant: 10,
	}))
	probe := func(withBearer bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
		r.RemoteAddr = "203.0.113.40:1234"
		if withBearer {
			r.Header.Set("Authorization", "Bearer trst_unknown-decoy-probe")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if got := probe(true).Code; got != http.StatusOK {
		t.Fatalf("first public token probe HTTP %d, want 200", got)
	}
	if got := probe(true).Code; got != http.StatusTooManyRequests {
		t.Fatalf("second public token probe HTTP %d, want 429", got)
	}
	if got := probe(false).Code; got != http.StatusOK {
		t.Fatalf("ordinary public OpenAPI read HTTP %d, want 200", got)
	}
}

func TestPublicCatalogTrafficKeepsSignInBudgetAvailable(t *testing.T) {
	cfg, _ := authConfig()
	h := api.New(nil, nil, nil, api.WithAuth(cfg), api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
		Global: 1, PerSource: 1, PerToken: 10, PerTenant: 10,
	}))
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/v1/editions", http.StatusOK},
		{"/auth/login", http.StatusFound},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.RemoteAddr = "203.0.113.42:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("GET %s = %d, want %d: %s", tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestSAMLLogoutBudgetKeepsSignInAvailable(t *testing.T) {
	cfg, _ := authConfig()
	cfg.SAMLEnabled = true
	cfg.SAMLSingleLogout = true
	cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error { return nil }
	cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) {
		return auth.SAMLLogoutRequest{}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg), api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
		Global: 1, PerSource: 1, PerToken: 10, PerTenant: 10,
	}))
	request := func(method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "203.0.113.43:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := request(http.MethodPost, "/auth/saml/slo"); got != http.StatusBadRequest {
		t.Fatalf("first logout request = %d, want 400", got)
	}
	if got := request(http.MethodPost, "/auth/saml/slo"); got != http.StatusTooManyRequests {
		t.Fatalf("second logout request = %d, want 429", got)
	}
	if got := request(http.MethodGet, "/auth/login"); got != http.StatusFound {
		t.Fatalf("sign-in after logout budget = %d, want 302", got)
	}
}

func TestPublicRouteSourceBudgetGroupsIPv6Subnet(t *testing.T) {
	h := api.New(nil, nil, nil, api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
		Global: 10, PerSource: 1, PerToken: 10, PerTenant: 10,
	}))
	for i, address := range []string{"[2001:db8:1:2::1]:1234", "[2001:db8:1:2::2]:5678"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/editions", nil)
		req.RemoteAddr = address
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := http.StatusOK
		if i == 1 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("request %d = %d, want %d: %s", i, rec.Code, want, rec.Body.String())
		}
	}
}

func TestSpecialAuthLoginRouteRateLimitedSEC002(t *testing.T) {
	cfg, _ := authConfig()
	h := api.New(nil, nil, nil,
		api.WithAuth(cfg),
		api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
			Window:            time.Minute,
			Global:            10,
			PerSource:         10,
			PreLoginGlobal:    1,
			PreLoginPerSource: 1,
		}),
	)

	first := httptest.NewRecorder()
	firstReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	firstReq.RemoteAddr = "203.0.113.10:1234"
	h.ServeHTTP(first, firstReq)
	if first.Code != http.StatusFound {
		t.Fatalf("first GET /auth/login = %d, want 302", first.Code)
	}
	if cookieValue(first.Result().Cookies(), "trstctl_oidc_prelogin") == "" {
		t.Fatal("first login did not create a bounded pre-login cookie")
	}

	second := httptest.NewRecorder()
	secondReq := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	secondReq.RemoteAddr = "203.0.113.11:1234"
	h.ServeHTTP(second, secondReq)
	assertSpecialTooManyRequests(t, second, "GET /auth/login")
	if cookieValue(second.Result().Cookies(), "trstctl_oidc_prelogin") != "" {
		t.Fatal("over-budget login created another pre-login cookie")
	}
}

func TestSpecialLDAPLoginRouteRateLimitedSEC002(t *testing.T) {
	cfg, _ := authConfig()
	cfg.LDAPEnabled = true
	ldapCalls := 0
	cfg.VerifyLDAPLogin = func(_ context.Context, username string, password []byte) (auth.Claims, error) {
		ldapCalls++
		return auth.Claims{Subject: username, Email: username + "@example.test"}, nil
	}
	h := api.New(nil, nil, nil,
		api.WithAuth(cfg),
		api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
			Window:            time.Minute,
			Global:            10,
			PerSource:         1,
			PreLoginGlobal:    10,
			PreLoginPerSource: 10,
		}),
	)

	body := []byte(`{"username":"alice","password":"correct horse"}`)
	first := httptest.NewRecorder()
	firstReq := httptest.NewRequest(http.MethodPost, "/auth/ldap/login", bytes.NewReader(body))
	firstReq.RemoteAddr = "203.0.113.20:1234"
	firstReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(first, firstReq)
	if first.Code != http.StatusFound {
		t.Fatalf("first POST /auth/ldap/login = %d, want 302: %s", first.Code, first.Body.String())
	}

	second := httptest.NewRecorder()
	secondReq := httptest.NewRequest(http.MethodPost, "/auth/ldap/login", bytes.NewReader(body))
	secondReq.RemoteAddr = "203.0.113.20:5678"
	secondReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(second, secondReq)
	assertSpecialTooManyRequests(t, second, "POST /auth/ldap/login")
	if ldapCalls != 1 {
		t.Fatalf("LDAP verifier calls = %d, want only the first request to bind", ldapCalls)
	}
}

func TestSpecialEnrollBootstrapRouteRateLimitedSEC002(t *testing.T) {
	enroller := &countingSpecialEnroller{}
	h := api.New(nil, nil, nil,
		api.WithAgentEnroller(enroller),
		api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
			Window:            time.Minute,
			Global:            10,
			PerSource:         10,
			PerToken:          1,
			PerTenant:         10,
			PreLoginGlobal:    10,
			PreLoginPerSource: 10,
		}),
	)

	body, _ := json.Marshal(map[string]string{
		"token": "bootstrap-token",
		"csr":   base64.StdEncoding.EncodeToString([]byte("csr-der")),
	})
	first := httptest.NewRecorder()
	firstReq := httptest.NewRequest(http.MethodPost, "/enroll/bootstrap", bytes.NewReader(body))
	firstReq.RemoteAddr = "203.0.113.30:1234"
	firstReq.Header.Set("Content-Type", "application/json")
	firstReq.Header.Set("X-Tenant-ID", testTenant)
	h.ServeHTTP(first, firstReq)
	if first.Code != http.StatusOK {
		t.Fatalf("first POST /enroll/bootstrap = %d, want 200: %s", first.Code, first.Body.String())
	}

	second := httptest.NewRecorder()
	secondReq := httptest.NewRequest(http.MethodPost, "/enroll/bootstrap", bytes.NewReader(body))
	secondReq.RemoteAddr = "203.0.113.31:1234"
	secondReq.Header.Set("Content-Type", "application/json")
	secondReq.Header.Set("X-Tenant-ID", testTenant)
	h.ServeHTTP(second, secondReq)
	assertSpecialTooManyRequests(t, second, "POST /enroll/bootstrap")
	if enroller.calls != 1 {
		t.Fatalf("bootstrap enroller calls = %d, want only the first request to reach enrollment", enroller.calls)
	}
}

type countingSpecialEnroller struct {
	calls int
}

func (e *countingSpecialEnroller) EnrollBootstrap(_ context.Context, _ []byte, _ []byte) ([]byte, error) {
	e.calls++
	return []byte("-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----\n"), nil
}

func (e *countingSpecialEnroller) CABundlePEM() []byte {
	return []byte("-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n")
}

func assertSpecialTooManyRequests(t *testing.T, rec *httptest.ResponseRecorder, route string) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("%s over budget = %d, want 429: %s", route, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got == "" {
		t.Fatalf("%s over budget missing Retry-After", route)
	}
}
