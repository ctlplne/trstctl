// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

func c0059API(t *testing.T, delegated bool) (*API, *bool) {
	t.Helper()
	const tenant = "11111111-1111-1111-1111-111111111111"
	role := authz.Role{Name: "secret-writer", Permissions: []authz.Permission{authz.SecretsWrite}}
	principal := authz.Principal{
		TenantID: tenant, Subject: "vault-automation", Delegated: delegated,
		Grants: []authz.Grant{{Role: role, Scope: authz.Scope{TenantID: tenant}}},
	}
	api := New(nil, nil, nil, WithRoles(role), WithPrincipalResolver(func(*http.Request) (authz.Principal, error) {
		return principal, nil
	}))
	ran := new(bool)
	return api, ran
}

// TestC0059VaultShimRefusesDelegatedTokenMutation proves a retained cross-subject
// token cannot change state through the Vault-compatible routes.
func TestC0059VaultShimRefusesDelegatedTokenMutation(t *testing.T) {
	api, ran := c0059API(t, true)
	h := api.vaultAuth(authz.SecretsWrite, func(w http.ResponseWriter, _ *http.Request) {
		*ran = true
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/sys/leases/renew", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || *ran {
		t.Fatalf("delegated shim write: status %d, handler ran %v: %s", rec.Code, *ran, rec.Body.String())
	}
}

// TestC0059VaultShimEnforcesCSRFForCookieSessions proves a cookie-session write
// without the double-submit token is refused on the shim as on the REST routes.
func TestC0059VaultShimEnforcesCSRFForCookieSessions(t *testing.T) {
	api, ran := c0059API(t, false)
	h := api.vaultAuth(authz.SecretsWrite, func(w http.ResponseWriter, _ *http.Request) {
		*ran = true
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/sys/leases/renew", strings.NewReader(`{}`))
	req.AddCookie(&http.Cookie{Name: api.browserSessionCookieName(), Value: "session", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || *ran || !strings.Contains(rec.Body.String(), "CSRF") {
		t.Fatalf("cookie shim write without CSRF: status %d, handler ran %v: %s", rec.Code, *ran, rec.Body.String())
	}
}

// TestC0059ProtocolMutationRefusesDelegatedTokens proves the raw protocol
// mutation routes (SSH issuance and revocation) apply the delegated-token
// refusal the REST routes apply.
func TestC0059ProtocolMutationRefusesDelegatedTokens(t *testing.T) {
	api, ran := c0059API(t, true)
	h := api.ProtocolMutation(authz.SecretsWrite, func(_ context.Context, _ string, _ *http.Request) (int, any, error) {
		*ran = true
		return http.StatusOK, map[string]string{}, nil
	})
	req := httptest.NewRequest(http.MethodPost, "/ssh/issue", strings.NewReader(`{}`))
	req.Header.Set("Idempotency-Key", "k1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || *ran {
		t.Fatalf("delegated protocol mutation: status %d, ran %v: %s", rec.Code, *ran, rec.Body.String())
	}
}
