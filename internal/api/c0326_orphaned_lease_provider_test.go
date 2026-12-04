// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0326LeaseWithUnconfiguredProviderFailsClosed proves a lease whose
// provider is gone from the configuration answers as a missing lease unless
// the caller holds access:write, so a restricted environment is never skipped.
func TestC0326LeaseWithUnconfiguredProviderFailsClosed(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	a := New(nil, nil, nil)
	a.secrets = &secretsService{}
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "s",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	for _, write := range []bool{false, true} {
		err := a.requireDynamicLeaseProvider(as(authz.SecretsRead, authz.SecretsWrite), tenant, "removed-provider", write)
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusNotFound {
			t.Fatalf("write=%v: err = %v, want 404", write, err)
		}
		if err := a.requireDynamicLeaseProvider(as(authz.AccessWrite), tenant, "removed-provider", write); err != nil {
			t.Fatalf("write=%v: access:write holder refused: %v", write, err)
		}
	}
}
