// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// TestC0313LDAPLoginThrottlesFailedBindsPerAccount proves a guesser who rotates
// source addresses is still stopped after the account's failed-bind budget.
func TestC0313LDAPLoginThrottlesFailedBindsPerAccount(t *testing.T) {
	cfg, _ := authConfig()
	cfg.LDAPEnabled = true
	binds := 0
	cfg.VerifyLDAPLogin = func(context.Context, string, []byte) (auth.Claims, error) {
		binds++
		return auth.Claims{}, errors.New("bad credentials")
	}
	h := api.New(nil, nil, nil, api.WithAuth(cfg.config()))
	post := func(i int, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/auth/ldap/login", bytes.NewReader([]byte(`{"username":"`+user+`","password":"guess"}`)))
		req.RemoteAddr = fmt.Sprintf("203.0.113.%d:1234", i%250+1)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i := 0; i < 10; i++ {
		if rec := post(i, "Alice"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed bind %d = %d, want 401", i, rec.Code)
		}
	}
	if rec := post(11, " alice "); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" ||
		!bytes.Contains(rec.Body.Bytes(), []byte("too many failed sign-ins for this account")) {
		t.Fatalf("attempt past the account budget = %d %s, want 429 naming the account lock with Retry-After", rec.Code, rec.Body.String())
	}
	if binds != 10 {
		t.Fatalf("directory binds = %d, want 10 (the throttled attempt must not bind)", binds)
	}
	if rec := post(12, "bob"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a different account = %d, want 401", rec.Code)
	}
}
