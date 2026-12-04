// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0340BulkheadCountersAreCoarseForNonAdmins proves a tenant principal
// without the all-permission role gets pressure bands, not process counters.
func TestC0340BulkheadCountersAreCoarseForNonAdmins(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	exact := bulkheadPoolStats{Name: "api", Workers: 8, Capacity: 100, Queued: 60, Submitted: 400, Completed: 370, Rejected: 5, Panicked: 1, Saturation: 60}
	got := coarseBulkheadPoolStats(exact)
	if got.Submitted != 0 || got.Completed != 0 || got.Rejected != 0 || got.Panicked != 0 || got.Queued != 0 || got.Saturation != 50 || got.Name != "api" {
		t.Fatalf("coarse view leaks counters: %+v", got)
	}
	req := func(perms ...authz.Permission) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		return r.WithContext(context.WithValue(r.Context(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "s",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}}))
	}
	if bulkheadExactCountersAllowed(req(authz.AccessRead)) {
		t.Fatal("access:read alone must not see exact counters")
	}
	if !bulkheadExactCountersAllowed(req(authz.Wildcard)) {
		t.Fatal("the all-permission admin keeps exact counters")
	}
}

// TestC0340DedicatedPlatformPermissionSeesExactCounters proves the dedicated
// permission, not access:read or the cli role, is what opens exact counters.
func TestC0340DedicatedPlatformPermissionSeesExactCounters(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	req := func(perms ...authz.Permission) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		return r.WithContext(context.WithValue(r.Context(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "s",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}}))
	}
	if !bulkheadExactCountersAllowed(req(authz.AccessRead, authz.OperationsPlatformRead)) {
		t.Fatal("operations:platform.read must see exact counters")
	}
	if bulkheadExactCountersAllowed(req(authz.AccessRead, authz.CertsRead)) {
		t.Fatal("other permissions must not see exact counters")
	}
	if authz.BuiltinRoles()["cli"].Allows(authz.OperationsPlatformRead) {
		t.Fatal("the machine cli role must not hold the platform permission")
	}
	if !authz.BuiltinRoles()["operator"].Allows(authz.OperationsPlatformRead) {
		t.Fatal("the operator role must hold the platform permission")
	}
}
