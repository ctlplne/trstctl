// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

func TestSAMLLogoutBudgetKeepsSignInAvailable(t *testing.T) {
	cfg, _ := authConfig()
	cfg.SAMLEnabled = true
	cfg.SAMLSingleLogout = true
	cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error { return nil }
	cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) {
		return auth.SAMLLogoutRequest{}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()), api.WithSpecialRouteAbuseLimits(api.SpecialRouteAbuseLimits{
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

func TestSpecialLDAPLoginRouteRateLimitedSEC002(t *testing.T) {
	cfg, _ := authConfig()
	cfg.LDAPEnabled = true
	ldapCalls := 0
	cfg.VerifyLDAPLogin = func(_ context.Context, username string, password []byte) (auth.Claims, error) {
		ldapCalls++
		return auth.Claims{Subject: username, Email: username + "@example.test"}, nil
	}
	h := api.New(nil, nil, nil,
		api.WithAuth(cfg.config()),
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
