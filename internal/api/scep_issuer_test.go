// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
)

// The SCEP check says which CA answers: the one that signs the devices, or the built-in issuing CA,
// and why the built-in one answers when the profile wanted a managed CA.
func TestSCEPIssuerSaysWhichCAAnswersAndWhy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		posture    api.SCEPIssuerPosture
		wantCA     string
		wantDetail string
	}{
		{"managed", api.SCEPIssuerPosture{Served: true, Managed: true}, "managed", "comes from the CA that signs your devices"},
		{"constraints", api.SCEPIssuerPosture{Served: true, Fallback: "constraints"}, "built_in", "constraints of the CA that signs your devices refuse it"},
		{"signing", api.SCEPIssuerPosture{Served: true, Fallback: "signing"}, "built_in", "could not sign it"},
		{"built in", api.SCEPIssuerPosture{Served: true}, "built_in", "comes from the platform issuing CA"},
		{"not served", api.SCEPIssuerPosture{}, "built_in", "not served"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := api.New(nil, nil, nil, api.WithInsecureHeaderResolver(),
				api.WithSCEPIssuerPosture(func(context.Context, string) api.SCEPIssuerPosture { return tc.posture }))
			req := httptest.NewRequest(http.MethodGet, "/api/v1/protocols/scep/issuer", nil)
			req.Header.Set("X-Tenant-ID", cmpQualificationTenant)
			req.Header.Set("X-Subject", "operator-a")
			req.Header.Set("X-Roles", "admin")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			var got api.SCEPIssuer
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("status %d (%v) body=%s", rec.Code, err, rec.Body.String())
			}
			if got.CA != tc.wantCA || got.Served != tc.posture.Served || got.Fallback != tc.posture.Fallback || !strings.Contains(got.Detail, tc.wantDetail) {
				t.Fatalf("answer %+v; want CA %s and detail containing %q", got, tc.wantCA, tc.wantDetail)
			}
		})
	}
}

// A token that may not issue is refused with 403, which names the missing permission, and never
// with 401, when it asks the CA to judge a request.
func TestEvaluatingALeafWithoutTheRightToIssueNamesThePermission(t *testing.T) {
	handler := api.New(nil, nil, nil, api.WithInsecureHeaderResolver())
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ca/authorities/11111111-1111-4111-8111-111111111111/issue/evaluate", strings.NewReader(`{}`))
	req.Header.Set("X-Tenant-ID", cmpQualificationTenant)
	req.Header.Set("X-Subject", "csr-approver")
	req.Header.Set("X-Roles", "viewer")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "requires certs:issue") {
		t.Fatalf("status %d body=%s; want 403 naming certs:issue", rec.Code, rec.Body.String())
	}
}
