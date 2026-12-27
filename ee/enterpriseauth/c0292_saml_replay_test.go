// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// C0292: the same signed SAML response mints one session, not one per post.
func TestC0292SAMLResponseIsAcceptedOnce(t *testing.T) {
	cfg, _ := authConfig()
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
		return auth.Claims{Subject: "saml-user", Email: "saml@example.test"}, nil
	}
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) {
		return testTenant, []string{"viewer"}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
	post := func(response string) int {
		form := url.Values{"SAMLResponse": {response}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("assertion-one"); code != http.StatusFound {
		t.Fatalf("first post = %d, want 302", code)
	}
	if code := post("assertion-one"); code != http.StatusUnauthorized {
		t.Fatalf("replayed post = %d, want 401", code)
	}
	if code := post("assertion-two"); code != http.StatusFound {
		t.Fatalf("a different response = %d, want 302", code)
	}
}

// C0292: the replay record is durable, so a second replica (or a restart)
// that shares the store refuses a response another instance already accepted.
func TestC0292SAMLResponseIsRefusedByAnotherInstanceSharingTheStore(t *testing.T) {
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
	build := func() http.Handler {
		cfg, _ := authConfig()
		cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
			return auth.Claims{Subject: "saml-user", Email: "saml@example.test"}, nil
		}
		cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) {
			return testTenant, []string{"viewer"}, nil
		}
		return api.New(st, orchestrator.NewMemoryIdempotency(), nil, api.WithAuth(cfg.config()))
	}
	post := func(h http.Handler, response string) int {
		form := url.Values{"SAMLResponse": {response}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post(build(), "durable-assertion"); code != http.StatusFound {
		t.Fatalf("first post = %d, want 302", code)
	}
	if code := post(build(), "durable-assertion"); code != http.StatusUnauthorized {
		t.Fatalf("replay on a second instance = %d, want 401", code)
	}
}

// C0292: the assertion ID is single-use, so a re-wrapped copy of a used
// assertion (different response bytes) is refused.
func TestC0292SAMLAssertionIDIsAcceptedOnce(t *testing.T) {
	cfg, _ := authConfig()
	cfg.VerifySAMLResponse = func(*http.Request, []string) (auth.Claims, error) {
		return auth.Claims{Subject: "saml-user", Email: "saml@example.test", Issuer: "idp", SAMLAssertionID: "_assertion-1"}, nil
	}
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) {
		return testTenant, []string{"viewer"}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
	post := func(response string) int {
		form := url.Values{"SAMLResponse": {response}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("wrapper-one"); code != http.StatusFound {
		t.Fatalf("first post = %d, want 302", code)
	}
	if code := post("wrapper-two"); code != http.StatusUnauthorized {
		t.Fatalf("same assertion in other bytes = %d, want 401", code)
	}
}
