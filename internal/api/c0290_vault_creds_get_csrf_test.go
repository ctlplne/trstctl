// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0290VaultCredsGETRequiresCSRFForCookieSessions proves a GET that opens a
// dynamic-credential lease needs the double-submit token for a cookie session.
func TestC0290VaultCredsGETRequiresCSRFForCookieSessions(t *testing.T) {
	api, ran := c0059API(t, false)
	h := api.vaultStateChangingGET(api.vaultAuth(authz.SecretsWrite, func(w http.ResponseWriter, _ *http.Request) {
		*ran = true
		w.WriteHeader(http.StatusNoContent)
	}))
	newReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/v1/database/creds/app", nil)
		req.AddCookie(&http.Cookie{Name: api.browserSessionCookieName(), Value: "session", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		return req
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newReq())
	if rec.Code != http.StatusForbidden || *ran {
		t.Fatalf("cookie GET without CSRF: status %d, ran %v", rec.Code, *ran)
	}
	// A token caller is not cookie-driven and is unaffected.
	req := newReq()
	req.Header.Set("X-Vault-Token", "token-value")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !*ran {
		t.Fatalf("token caller refused: status %d", rec.Code)
	}
}
