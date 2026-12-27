// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// A person disabled at the identity provider loses their Provider session within the check's
// maximum age, without any directory push; a session whose check is missing is refused.
func TestProviderSessionEndsWhenTheIdentityProviderRefusesIt(t *testing.T) {
	f := newOIDCFixture(t)
	now := f.now
	var nonce string
	disabled, refreshed := false, 0
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") == "refresh_token" {
			refreshed++
			if disabled || r.PostForm.Get("refresh_token") != "refresh-1" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "a2"})
			return
		}
		claims := f.baseClaims()
		claims["sub"], claims["aud"], claims["nonce"] = "kc-sub-1", "trstctl-provider", nonce
		idToken, err := crypto.SignJWT(f.signer, "idp-k1", claims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "refresh_token": "refresh-1"})
	}))
	t.Cleanup(idp.Close)
	login := NewOIDCLogin(OIDCLoginConfig{
		Verifier: OIDCAuthenticatorConfig{Issuer: "https://idp.provider.example", JWKS: f.auth.cfg.JWKS, RoleClaim: "groups",
			AdminValues: []string{"trstctl-admins"}, MFAClaim: "amr", MFAValues: []string{"mfa"}, Now: func() time.Time { return now }},
		AuthorizationEndpoint: "https://idp.provider.example/auth", TokenEndpoint: idp.URL + "/token",
		ClientID: "trstctl-provider", ClientSecret: []byte("client-secret"), RedirectURL: "https://provider.example/provider/v1/auth/oidc/callback",
		HTTPClient: idp.Client(), SessionSecret: []byte("0123456789abcdef0123456789abcdef"), Secure: true,
	})
	h := NewHandler(Config{License: providerLicense(t, 10), Authenticator: AnyAuthenticator{login}, OIDCLogin: login})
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
	jar := map[string]*http.Cookie{}
	for _, c := range done.Result().Cookies() {
		jar[c.Name] = c
	}
	if done.Code != http.StatusFound || jar[providerCheckCookie] == nil || !jar[providerCheckCookie].HttpOnly {
		t.Fatalf("callback = %d %v", done.Code, jar)
	}
	read := func(without string) int {
		req := httptest.NewRequest(http.MethodGet, "/provider/v1/auth/session", nil)
		for name, c := range jar {
			if name != without {
				req.AddCookie(c)
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			jar[c.Name] = c
		}
		return rec.Code
	}
	if code := read(""); code != http.StatusOK || refreshed != 0 {
		t.Fatalf("a fresh session = %d after %d checks", code, refreshed)
	}
	if code := read(providerCheckCookie); code != http.StatusUnauthorized {
		t.Fatalf("a session without its check = %d", code)
	}
	now = now.Add(11 * time.Minute)
	if code := read(""); code != http.StatusOK || refreshed != 1 {
		t.Fatalf("a due check = %d after %d checks", code, refreshed)
	}
	disabled = true
	now = now.Add(11 * time.Minute)
	if code := read(""); code != http.StatusUnauthorized || refreshed != 2 {
		t.Fatalf("a disabled person = %d after %d checks", code, refreshed)
	}
}
