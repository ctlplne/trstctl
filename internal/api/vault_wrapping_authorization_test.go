// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestVaultWrappingAndCubbyholeRequireSecretsPermission(t *testing.T) {
	restricted := authz.Role{Name: "certificate-reader", Permissions: []authz.Permission{authz.CertsRead}}
	h := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver(), WithRoles(restricted))
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/sys/wrapping/wrap", `{}`},
		{http.MethodPost, "/v1/sys/wrapping/lookup", `{"token":"trstw_abc"}`},
		{http.MethodPost, "/v1/sys/wrapping/unwrap", `{"token":"trstw_abc"}`},
		{http.MethodGet, "/v1/cubbyhole/note", ""},
		{http.MethodPut, "/v1/cubbyhole/note", `{}`},
		{http.MethodDelete, "/v1/cubbyhole/note", ""},
		{"LIST", "/v1/cubbyhole/note", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		req.Header.Set("X-Tenant-ID", vaultCompleteTenantA)
		req.Header.Set("X-Subject", "reader")
		req.Header.Set("X-Roles", "certificate-reader")
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != http.StatusForbidden {
			t.Errorf("%s %s status = %d, want 403", tc.method, tc.path, res.Code)
		}
	}
}
