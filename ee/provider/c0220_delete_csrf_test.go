// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// sessionAuth authenticates every request as a browser-session operator.
type sessionAuth struct{}

func (sessionAuth) AuthenticateOperator(*http.Request) (Operator, bool) {
	return Operator{ID: "op-admin", Email: "admin@provider.example", Role: OperatorAdmin, Ceiling: OperatorAdmin, MFA: true, Session: "session-c0220"}, true
}

func TestC0220SessionDeleteRequiresCSRF(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	access := &customRolesStore{aud58AccessStore: newAUD58AccessStore(), roles: map[string]ProviderRole{}}
	sink := &customRolesSink{aud58MutationSink: aud58MutationSink{store: access.aud58AccessStore}, roles: access}
	h := NewHandler(Config{
		License: providerLicense(t, 10), Mutations: sink, Access: access, Delegations: access, Authenticator: sessionAuth{},
		Clock: func() time.Time { return now },
	})
	paths := []string{"/provider/v1/roles/scratch", "/provider/v1/tenants/00000000-0000-0000-0000-000000000001/billing-companies/psa"}
	for _, path := range paths {
		req := httptest.NewRequest(http.MethodDelete, path, nil)
		req.Header.Set("Idempotency-Key", "c0220-"+path)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("session DELETE %s without CSRF = %d %s, want 403", path, rec.Code, rec.Body.String())
		}
		req = httptest.NewRequest(http.MethodDelete, path, nil)
		req.Header.Set("Idempotency-Key", "c0220-ok-"+path)
		req.AddCookie(&http.Cookie{Name: providerCSRFCookie, Value: "tok", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.Header.Set(providerCSRFHeader, "tok")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if path == paths[0] && rec.Code == http.StatusForbidden {
			t.Fatalf("session DELETE %s with CSRF = 403 %s", path, rec.Body.String())
		}
	}
}
