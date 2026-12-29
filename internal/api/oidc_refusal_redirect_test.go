// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// A browser whose OIDC sign-in is refused is redirected to the sign-in page, which says why
// in words, without a session and without the reason or the person in the address.
func TestOIDCRefusalSendsABrowserToTheSignInPage(t *testing.T) {
	cases := map[string]struct {
		code, providerError string
		unmapped            bool
		want                string
		apiStatus           int
	}{
		"the provider refused": {code: "good-code", providerError: "access_denied", want: "sign_in_refused", apiStatus: http.StatusBadRequest},
		"the code is refused":  {code: "wrong-code", want: "sign_in_refused", apiStatus: http.StatusBadGateway},
		"no tenant for them":   {code: "good-code", unmapped: true, want: "tenant_access_not_configured", apiStatus: http.StatusForbidden},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, _ := authConfig()
			if tc.unmapped {
				cfg.ResolveTenant = func(auth.Claims) (string, []string, error) { return "", nil, auth.ErrNoTenant }
			}
			h := api.New(nil, nil, nil, api.WithAuth(cfg))
			answer := func(accept string) *httptest.ResponseRecorder {
				login := httptest.NewRecorder()
				h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
				req := callbackFromLogin(t, login.Result().Cookies(), tc.code)
				if tc.providerError != "" {
					q := req.URL.Query()
					q.Set("error", tc.providerError)
					req.URL.RawQuery = q.Encode()
				}
				req.Header.Set("Accept", accept)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec
			}
			browser := answer("text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
			if browser.Code != http.StatusSeeOther || browser.Header().Get("Location") != "/login?error="+tc.want ||
				browser.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("browser refusal = %d %q, want 303 to /login?error=%s", browser.Code, browser.Header().Get("Location"), tc.want)
			}
			for _, cookie := range browser.Result().Cookies() {
				if strings.Contains(cookie.Name, "session") && cookie.Value != "" {
					t.Fatalf("a refused sign-in set %s", cookie.Name)
				}
			}
			if caller := answer("application/json"); caller.Code != tc.apiStatus || caller.Header().Get("Location") != "" {
				t.Fatalf("API refusal = %d %s, want %d and the problem", caller.Code, caller.Body.String(), tc.apiStatus)
			}
		})
	}
}
