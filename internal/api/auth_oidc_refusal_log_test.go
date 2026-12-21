// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// Blind trial 7: an OIDC sign-in with no tenant mapping ended at
// /login?error=tenant_access_not_configured with nothing in the server log.
// The log now names the refusal, the subject to map and the setting.
func TestOIDCUnmappedSignInIsLoggedWithTheFix(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	cfg, _ := authConfig()
	cfg.ResolveTenant = func(auth.Claims) (string, []string, error) { return "", nil, auth.ErrNoTenant }
	h := api.New(nil, nil, nil, api.WithAuth(cfg))
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	req := callbackFromLogin(t, login.Result().Cookies(), "good-code")
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("unmapped sign-in = %d", rec.Code)
	}
	line := logs.String()
	for _, want := range []string{"browser sign-in refused", "method=oidc", "subject", "auth.oidc.tenant_mappings"} {
		if !strings.Contains(line, want) {
			t.Fatalf("refusal log lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, "good-code") {
		t.Fatal("the refusal log carried the authorization code")
	}
}
