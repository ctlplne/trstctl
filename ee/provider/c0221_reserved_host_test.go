// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// TestC0221BrandDomainCannotTakeTheDeploymentsOwnHost proves a customer brand cannot bind
// a host name the deployment serves its own console and sign-in on, however it is cased
// or written in the configured URL, while another domain still binds.
func TestC0221BrandDomainCannotTakeTheDeploymentsOwnHost(t *testing.T) {
	store := NewMemStore()
	now := fixedClock()()
	if _, err := store.CreateTenant(context.Background(), Tenant{ID: "tenant-alpha", Slug: "alpha", Name: "alpha",
		Status: TenantActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		License: providerLicense(t, 10), Store: store, Audit: &captureAudit{}, Clock: fixedClock(),
		Authenticator: stubAuth{accept: "Bearer real-credential"}, Delegations: fullyDelegated("op-1", "tenant-alpha"),
		Brands:             &memBrandStore{},
		ReservedBrandHosts: []string{"https://Console.Example.org:8443/auth/saml/acs", "", "login.example.org"},
	})
	path := "/provider/v1/tenants/tenant-alpha/brand"
	for _, host := range []string{"console.example.org", "CONSOLE.example.org", "login.example.org"} {
		res := providerRequest(t, h, http.MethodPut, path, `{"product_name":"x","custom_domain":"`+host+`"}`)
		if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "brand_domain_reserved") {
			t.Errorf("custom_domain %q = %d/%s, want 400 brand_domain_reserved", host, res.Code, res.Body.String())
		}
	}
	ok := providerRequest(t, h, http.MethodPut, path, `{"product_name":"x","custom_domain":"certs.acme.example"}`)
	if ok.Code != http.StatusNoContent {
		t.Fatalf("ordinary domain = %d/%s", ok.Code, ok.Body.String())
	}
}
