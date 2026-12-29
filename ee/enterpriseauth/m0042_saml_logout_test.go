// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// M0042: a LogoutRequest ends only the sessions that existed when the IdP
// issued it, and its ID is honored once, so a replayed copy neither signs out a
// later sign-in nor passes again.
func TestM0042ReplayedSAMLLogoutRequestEndsNothingNew(t *testing.T) {
	cfg, sessions := authConfig()
	cfg.SAMLEnabled = true
	cfg.SAMLSingleLogout = true
	cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error { return nil }
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) { return testTenant, nil, nil }
	issued := time.Now().UTC()
	cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) {
		return auth.SAMLLogoutRequest{ID: "id-1", Issuer: "https://idp.example.test", NameID: "saml-user", IssueInstant: issued}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))

	before, err := sessions.IssueContext(t.Context(), "saml-user", testTenant, "u@example.test", []string{"viewer"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	issued = time.Now().UTC()
	time.Sleep(20 * time.Millisecond)
	after, err := sessions.IssueContext(t.Context(), "saml-user", testTenant, "u@example.test", []string{"viewer"})
	if err != nil {
		t.Fatal(err)
	}
	send := func() int {
		form := url.Values{"SAMLRequest": {"message"}}
		req := httptest.NewRequest(http.MethodPost, "/auth/saml/slo", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := send(); code >= 400 {
		t.Fatalf("first logout request = %d", code)
	}
	if _, err := sessions.VerifyContext(t.Context(), before); err == nil {
		t.Fatal("the session that existed at IssueInstant is still valid")
	}
	if _, err := sessions.VerifyContext(t.Context(), after); err != nil {
		t.Fatalf("a session created after IssueInstant was ended: %v", err)
	}
	if code := send(); code != http.StatusBadRequest {
		t.Fatalf("replayed logout request = %d, want 400", code)
	}
	if _, err := sessions.VerifyContext(t.Context(), after); err != nil {
		t.Fatalf("a replay ended the later session: %v", err)
	}
}

// M0042: a LogoutRequest that carries a SessionIndex ends only the session
// signed in under it; a session with no recorded index is still ended.
func TestM0042SAMLLogoutRequestNarrowsToSessionIndex(t *testing.T) {
	cfg, sessions := authConfig()
	cfg.SAMLEnabled = true
	cfg.SAMLSingleLogout = true
	cfg.VerifySAMLLogoutResponse = func(*http.Request, string) error { return nil }
	cfg.ResolveSAMLTenant = func(auth.Claims) (string, []string, error) { return testTenant, nil, nil }
	var index string
	cfg.VerifySAMLLogoutRequest = func(*http.Request) (auth.SAMLLogoutRequest, error) {
		return auth.SAMLLogoutRequest{ID: "id-" + index, Issuer: "https://idp.example.test", NameID: "saml-user",
			SessionIndex: index, IssueInstant: time.Now().UTC().Add(time.Minute)}, nil
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
	mint := func(idx string) string {
		t.Helper()
		tok, err := sessions.IssueSAMLContext(t.Context(), "saml-user", testTenant, "u@example.test", []string{"viewer"},
			auth.SAMLSessionBinding{NameID: "saml-user", SessionIndex: idx})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	one, two := mint("idx-1"), mint("idx-2")
	legacy, err := sessions.IssueContext(t.Context(), "saml-user", testTenant, "u@example.test", []string{"viewer"})
	if err != nil {
		t.Fatal(err)
	}
	index = "idx-1"
	req := httptest.NewRequest(http.MethodPost, "/auth/saml/slo", strings.NewReader(url.Values{"SAMLRequest": {"m"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code >= 400 {
		t.Fatalf("logout request = %d", rec.Code)
	}
	for name, tc := range map[string]struct {
		token string
		ended bool
	}{"named index": {one, true}, "other index": {two, false}, "no recorded index": {legacy, true}} {
		_, err := sessions.VerifyContext(t.Context(), tc.token)
		if (err != nil) != tc.ended {
			t.Fatalf("%s: ended=%v err=%v, want ended=%v", name, err != nil, err, tc.ended)
		}
	}
}
