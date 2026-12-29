// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
)

type signedOutWork struct {
	api.ProviderWorkService
	ended []api.ProviderLeaver
}

func (s *signedOutWork) EndProviderOperator(_ context.Context, _ string, leaver api.ProviderLeaver) (api.ProviderLeft, error) {
	s.ended = append(s.ended, leaver)
	return api.ProviderLeft{}, nil
}

// The identity provider's back-channel sign-out ends the person's Provider session and their
// work sessions in the customers; their host tokens are not a sign-in and stay.
func TestIdentityProviderSignOutEndsSessionAndWork(t *testing.T) {
	f := newOIDCFixture(t)
	var nonce string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		claims := f.baseClaims()
		claims["sub"], claims["aud"], claims["nonce"], claims["sid"], claims["iat"] = "kc-sub-1", "trstctl-provider", nonce, "idp-session-1", f.now.Unix()
		idToken, err := crypto.SignJWT(f.signer, "idp-k1", claims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken})
	}))
	t.Cleanup(idp.Close)
	login := NewOIDCLogin(OIDCLoginConfig{
		Verifier: OIDCAuthenticatorConfig{Issuer: "https://idp.provider.example", JWKS: f.auth.cfg.JWKS, RoleClaim: "groups",
			AdminValues: []string{"trstctl-admins"}, MFAClaim: "amr", MFAValues: []string{"mfa"}, Now: func() time.Time { return f.now }},
		AuthorizationEndpoint: "https://idp.provider.example/auth", TokenEndpoint: idp.URL + "/token",
		ClientID: "trstctl-provider", ClientSecret: []byte("client-secret"), RedirectURL: "https://provider.example/provider/v1/auth/oidc/callback",
		HTTPClient: idp.Client(), SessionSecret: []byte("0123456789abcdef0123456789abcdef"), Secure: true,
	})
	store := NewMemStore()
	if _, err := store.CreateTenant(t.Context(), Tenant{ID: "customer", Slug: "customer", Status: TenantActive}); err != nil {
		t.Fatal(err)
	}
	work := &signedOutWork{}
	h := NewHandler(Config{License: providerLicense(t, 10), Store: store, Work: work, Authenticator: AnyAuthenticator{login}, OIDCLogin: login})
	start := httptest.NewRecorder()
	h.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "/provider/v1/auth/oidc/login", nil))
	target, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	nonce = target.Query().Get("nonce")
	callback := httptest.NewRequest(http.MethodGet, "/provider/v1/auth/oidc/callback?code=c&state="+url.QueryEscape(target.Query().Get("state")), nil)
	for _, c := range start.Result().Cookies() {
		callback.AddCookie(c)
	}
	done := httptest.NewRecorder()
	h.ServeHTTP(done, callback)
	read := func() int {
		req := httptest.NewRequest(http.MethodGet, "/provider/v1/auth/session", nil)
		for _, c := range done.Result().Cookies() {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := read(); code != http.StatusOK {
		t.Fatalf("signed in = %d (callback %d)", code, done.Code)
	}
	signOut := func(issuer string) int {
		token, err := crypto.SignJWT(f.signer, "idp-k1", map[string]any{"iss": issuer, "aud": "trstctl-provider", "sub": "kc-sub-1",
			"sid": "idp-session-1", "jti": "logout-1", "iat": f.now.Unix(), "exp": f.now.Add(time.Minute).Unix(),
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/provider/v1/auth/oidc/back-channel-logout",
			strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := signOut("https://somebody.else.example"); code != http.StatusBadRequest || len(work.ended) != 0 || read() != http.StatusOK {
		t.Fatalf("a token of another issuer = %d, %d sessions ended", code, len(work.ended))
	}
	if code := signOut("https://idp.provider.example"); code != http.StatusOK {
		t.Fatalf("sign-out = %d", code)
	}
	if code := read(); code != http.StatusUnauthorized {
		t.Errorf("the Provider session after the sign-out = %d, want 401", code)
	}
	if len(work.ended) != 1 || work.ended[0].OperatorID != "kc-sub-1" || !work.ended[0].SignedOutOnly {
		t.Errorf("work sessions ended = %+v", work.ended)
	}
}
