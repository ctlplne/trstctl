// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// A browser whose SAML answer is refused lands on the console's sign-in page
// with an explanation instead of a raw problem document; an API caller keeps
// the 401 problem. A user who maps to no tenant gets the tenant-access page.
func TestSAMLRefusalSendsABrowserToTheSignInPage(t *testing.T) {
	post := func(cfg authFixture, accept string) *httptest.ResponseRecorder {
		h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
		form := url.Values{"SAMLResponse": {"fixture-assertion"}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	cfg, _ := samlReturnConfig(t)
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
		return auth.Claims{}, errors.New("assertion audience does not match")
	}
	browser := post(cfg, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
	if browser.Code != http.StatusSeeOther || browser.Header().Get("Location") != "/login?error=sign_in_refused" {
		t.Fatalf("browser refusal = %d %q, want 303 to the sign-in page", browser.Code, browser.Header().Get("Location"))
	}
	if apiCaller := post(cfg, "application/json"); apiCaller.Code != http.StatusUnauthorized || !strings.Contains(apiCaller.Body.String(), "SAML response verification failed") {
		t.Fatalf("API refusal = %d %s, want the 401 problem", apiCaller.Code, apiCaller.Body.String())
	}
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) { return auth.Claims{Subject: "unmapped"}, nil }
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) { return "", nil, errors.New("no mapping") }
	if rec := post(cfg, "text/html"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?error=tenant_access_not_configured" {
		t.Fatalf("unmapped browser = %d %q, want the tenant-access page", rec.Code, rec.Header().Get("Location"))
	}
}
