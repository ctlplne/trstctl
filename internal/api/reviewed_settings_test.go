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

// A second operator in the same tenant can sign in while a review is open.
// Reject the stale assertion before reading a passphrase or consulting a receipt.
func TestReviewedSettingsChangedAccount(t *testing.T) {
	a := New(nil, nil, nil)
	const tenant = "11111111-1111-4111-8111-111111111111"
	for _, endpoint := range []struct {
		method  string
		path    string
		handler http.HandlerFunc
	}{
		{"PUT", "/api/v1/provider-access/policy", a.putProviderAccessPolicy},
		{"POST", "/api/v1/provider-access/consents/grant", a.consentProviderAccess},
		{"PUT", "/api/v1/tenant/provider-permissions", a.putProviderPermissions},
		{"POST", "/api/v1/auth/local/passphrase", a.changeLocalPassphrase},
	} {
		t.Run(endpoint.path, func(t *testing.T) {
			for _, tc := range []struct {
				name     string
				subjects []string
				status   int
			}{
				{"different account", []string{"prior%2Breviewer"}, http.StatusConflict},
				{"duplicate", []string{"current%2Breviewer", "prior%2Breviewer"}, http.StatusBadRequest},
				{"invalid encoding", []string{"%ZZ"}, http.StatusBadRequest},
			} {
				t.Run(tc.name, func(t *testing.T) {
					req := httptest.NewRequest(endpoint.method, endpoint.path, nil)
					req = req.WithContext(context.WithValue(req.Context(), principalCtxKey, authz.Principal{Subject: "current+reviewer", TenantID: tenant}))
					req.Header.Set("X-Tenant-ID", tenant)
					for _, s := range tc.subjects {
						req.Header.Add("X-Trstctl-Expected-Subject", s)
					}
					response := httptest.NewRecorder()
					endpoint.handler(response, req)
					if response.Code != tc.status {
						t.Fatalf("review check returned %d, want %d", response.Code, tc.status)
					}
					if tc.status == http.StatusBadRequest && !strings.Contains(response.Body.String(), "X-Trstctl-Expected-Subject") {
						t.Fatal("handler reached a different request check before validating the account")
					}
				})
			}
		})
	}
}
