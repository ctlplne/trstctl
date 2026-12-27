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

func TestManagedTenantBrowserCannotOmitReviewedAccount(t *testing.T) {
	a := New(nil, nil, nil)
	providerTenantID := "11111111-1111-4111-8111-111111111111"
	a.managedOfferingProviderTenantID = providerTenantID
	for _, authorization := range []string{"", "Bearer non-secret-fixture"} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/managed-offering/tenants", nil)
		r = r.WithContext(context.WithValue(r.Context(), principalCtxKey,
			authz.Principal{Subject: "provider-operator", TenantID: providerTenantID}))
		r.Header.Set("Authorization", authorization)
		// The normal route guard authenticates before this handler. Presence of
		// the browser cookie requires a reviewed account even if another auth
		// header is also present; an old browser must reload, not mutate blindly.
		r.AddCookie(&http.Cookie{Name: a.browserSessionCookieName(), Value: "synthetic-session", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		w := httptest.NewRecorder()
		a.provisionManagedTenant(w, r)
		if w.Code != http.StatusConflict {
			t.Fatalf("browser without reviewed account = %d, want 409", w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/managed-offering/tenants", nil)
	if err := a.checkManagedTenantReviewedAccount(r); err != nil {
		t.Fatalf("non-browser caller must retain normal authentication path: %v", err)
	}
}

// The refusal comes first: the API here has no idempotency store, so reserving a key would fail.
func TestProvisioningAManagedCustomerWithoutALicenseStartsNothing(t *testing.T) {
	a := New(nil, nil, nil)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/managed-offering/tenants", strings.NewReader(`{}`))
	r.Header.Set("Idempotency-Key", "provision-without-license")
	w := httptest.NewRecorder()
	a.provisionManagedTenant(w, r)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "Provider plane needs a Provider license.") {
		t.Fatalf("unlicensed provisioning = %d %s, want the license refusal", w.Code, w.Body.String())
	}
}

func TestSwitchingHandoffRequiresReviewedAccountToMatch(t *testing.T) {
	a := New(nil, nil, nil)
	const tenant = "11111111-1111-4111-8111-111111111111"
	for _, handler := range []http.HandlerFunc{a.cutOverSwitchingWave, a.resumeSwitchingWave, a.rollbackSwitchingWave} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/switching/waves/fixture", nil)
		r = r.WithContext(context.WithValue(r.Context(), principalCtxKey, authz.Principal{Subject: "current-operator", TenantID: tenant}))
		r.Header.Set("X-Tenant-ID", tenant)
		r.Header.Set("X-Trstctl-Expected-Subject", "previous-operator")
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != http.StatusConflict {
			t.Fatalf("account changed since review: HTTP %d", w.Code)
		}
	}
}
