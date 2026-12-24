// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestRevocationNoticesAreListedAndRideWithAnIssuingAnswer(t *testing.T) {
	role := authz.Role{Name: "reader", Permissions: []authz.Permission{authz.CertsRead}}
	notice := "Certificates from CAs you create in trstctl name no address; set ca.hierarchy_revocation_base_url."
	handler := New(nil, orchestrator.NewMemoryIdempotency(), nil, WithInsecureHeaderResolver(), WithRoles(role), WithRevocationNotices([]string{notice}))
	do := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
		req.Header.Set("X-Subject", "reader")
		req.Header.Set("X-Roles", "reader")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	list := do(http.MethodGet, "/api/v1/certificates/revocation-notices")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "ca.hierarchy_revocation_base_url") {
		t.Fatalf("list = %d %s; want the notice", list.Code, list.Body.String())
	}
	for _, path := range []string{"/api/v1/identities", "/api/v1/ca/authorities/x/issue"} {
		if got := do(http.MethodPost, path).Header().Get("Trstctl-Notice"); got != notice {
			t.Errorf("POST %s: Trstctl-Notice = %q; want the notice", path, got)
		}
	}
	if got := do(http.MethodGet, "/api/v1/certificates/revocation-notices").Header().Get("Trstctl-Notice"); got != "" {
		t.Errorf("a read carried the notice: %q", got)
	}
}
