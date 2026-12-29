// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

func TestSAMLACSRejectsMismatchedRelayState(t *testing.T) {
	cfg, _ := authConfig()
	called := false
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
		called = true
		return auth.Claims{}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))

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
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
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
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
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
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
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
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))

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
