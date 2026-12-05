// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An operator whose role carries brand:write but not Provider-admin authority
// cannot bind or change a customer's custom domain, because nothing proves who
// owns the host name. The same operator still edits the other brand fields
// around a domain an admin bound (C0221).
func TestC0221CustomDomainBindingNeedsProviderAdmin(t *testing.T) {
	store := NewMemStore()
	now := fixedClock()()
	if _, err := store.CreateTenant(context.Background(), Tenant{ID: "tenant-alpha", Slug: "alpha", Name: "alpha",
		Status: TenantActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	access := &customRolesStore{aud58AccessStore: newAUD58AccessStore(), roles: map[string]ProviderRole{
		"brander": {Name: "brander", Permissions: []Permission{PermBrandWrite}},
	}}
	brands := &memBrandStore{}
	delegations := append(fullyDelegated("op-admin", "tenant-alpha"), fullyDelegated("op-brand", "tenant-alpha")...)
	h := NewHandler(Config{
		License: providerLicense(t, 10), Store: store, Audit: &captureAudit{}, Clock: fixedClock(),
		Authenticator: headerAuth{}, Access: access, Delegations: delegations, Brands: brands,
	})
	put := func(operator, role, body string) *httptest.ResponseRecorder {
		t.Helper()
		revision := `"0"`
		if current, _ := brands.TenantBrand(context.Background(), "tenant-alpha"); current != nil {
			revision = `"` + current.Revision + `"`
		}
		req := httptest.NewRequest(http.MethodPut, "/provider/v1/tenants/tenant-alpha/brand", strings.NewReader(body))
		req.Header.Set("X-Test-Operator", operator)
		req.Header.Set("X-Test-Role", role)
		req.Header.Set("If-Match", revision)
		req.Header.Set("Idempotency-Key", "c0221:"+operator+":"+body)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := put("op-brand", "brander", `{"product_name":"Acme","custom_domain":"certs.acme.example"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("brand:write operator binding a domain = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if rec := put("op-brand", "brander", `{"product_name":"Acme"}`); rec.Code != http.StatusNoContent {
		t.Fatalf("brand:write operator saving a brand with no domain = %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("op-admin", "admin", `{"product_name":"Acme","custom_domain":"certs.acme.example"}`); rec.Code != http.StatusNoContent {
		t.Fatalf("admin binding a domain = %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("op-brand", "brander", `{"product_name":"Acme Trust","custom_domain":"CERTS.acme.example"}`); rec.Code != http.StatusNoContent {
		t.Fatalf("brand:write operator keeping the bound domain = %d %s", rec.Code, rec.Body.String())
	}
	if rec := put("op-brand", "brander", `{"product_name":"Acme Trust","custom_domain":"login.other.example"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("brand:write operator changing the domain = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if current, _ := brands.TenantBrand(context.Background(), "tenant-alpha"); current == nil ||
		current.CustomDomain != "certs.acme.example" || current.ProductName != "Acme Trust" {
		t.Fatalf("stored brand = %+v, want the admin's domain and the operator's product name", current)
	}
}
