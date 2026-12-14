// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

func TestOperatorGetsScopedPermissionRecovery(t *testing.T) {
	for _, tc := range []struct{ language, want string }{
		{"en-US", "administrator"},
		{"es-ES", "administrador"},
	} {
		t.Run(tc.language, func(t *testing.T) {
			a := New(nil, nil, nil)
			a.principal = func(*http.Request) (authz.Principal, error) {
				return authz.Principal{TenantID: "11111111-1111-4111-8111-111111111111", Subject: "inventory-reader"}, nil
			}
			request := httptest.NewRequest(http.MethodGet, "/api/v1/certificates", nil)
			request.Header.Set("Accept-Language", tc.language)
			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, request)
			var denial struct {
				Code, Detail       string
				RequiredPermission string `json:"required_permission"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &denial); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Language") != tc.language || denial.Code != "problem.auth.permission_required" ||
				denial.RequiredPermission != "certs:read" || !strings.Contains(denial.Detail, "certs:read") || !strings.Contains(denial.Detail, tc.want) {
				t.Fatalf("HTTP %d, language %q, permission guidance %+v", rec.Code, rec.Header().Get("Content-Language"), denial)
			}
		})
	}
}

func TestComputedRoutePermissionGivesTaskGuidance(t *testing.T) {
	for _, perm := range []authz.Permission{authz.ApprovalsReview, authz.SecretsMembersManage, authz.SecretsSessionSelf, authz.MCPTools} {
		p := deniedRoutePermission(perm)
		if !localizeProblemResponse(httptest.NewRecorder(), p) || p.Extensions["required_permission"] != nil || p.Extensions["code"] != "problem.auth.scoped_access_required" ||
			strings.Contains(p.Detail, string(perm)) || !strings.Contains(p.Detail, "administrator") {
			t.Fatalf("computed predicate filtered incorrectly for %q: %+v", perm, p)
		}
	}
}
