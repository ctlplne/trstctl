// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// C0223: binding a customer to an organization in a billing or RMM target
// decides whose devices that customer's operators reach, and nothing in the
// target proves the organization is the customer's. An operator who holds
// billing:write and a delegation for the customer cannot bind it; the binding
// also needs operators:admin.
func TestBillingCompanyBindingNeedsOperatorsAdminC0223(t *testing.T) {
	now := time.Date(2026, 12, 3, 5, 0, 0, 0, time.UTC)
	access := &customRolesStore{aud58AccessStore: newAUD58AccessStore(), roles: map[string]ProviderRole{
		"biller":       {Name: "biller", Permissions: []Permission{PermBillingWrite, PermRMMWrite}},
		"biller-admin": {Name: "biller-admin", Permissions: []Permission{PermBillingWrite, PermOperatorsAdmin}},
	}}
	customers := NewMemStore()
	if _, err := customers.CreateTenant(t.Context(), Tenant{
		ID: "customer", Slug: "customer", Name: "Customer", Status: TenantActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	sink := &customRolesSink{aud58MutationSink: aud58MutationSink{store: access.aud58AccessStore}, roles: access}
	h := NewHandler(Config{License: providerLicense(t, 10), Store: customers, Mutations: sink, Access: access,
		Delegations: fullyDelegated("biller", "customer"), Authenticator: headerAuth{}, Clock: func() time.Time { return now }})
	put := func(role string, n int) int {
		req := httptest.NewRequest(http.MethodPut, "/provider/v1/tenants/customer/billing-companies/psa", strings.NewReader(`{"external_company_id":"42"}`))
		req.Header.Set("X-Test-Operator", "biller")
		req.Header.Set("X-Test-Role", role)
		req.Header.Set("X-Test-Ceiling", "admin")
		req.Header.Set("Idempotency-Key", fmt.Sprintf("c0223-%d", n))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := put("biller", 1); code != http.StatusForbidden {
		t.Fatalf("an operator without operators:admin bound a company: HTTP %d", code)
	}
	// With operators:admin the request passes the permission checks and
	// reaches the target lookup (none is configured here).
	if code := put("biller-admin", 2); code != http.StatusNotFound {
		t.Fatalf("an operator with operators:admin: HTTP %d, want 404 for the unknown target", code)
	}
}
