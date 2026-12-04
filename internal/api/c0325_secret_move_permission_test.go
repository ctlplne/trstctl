// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0325SecretMoveNeedsSecretsRead proves a discovery:write principal
// without secrets:read cannot probe for a secret name and version.
func TestC0325SecretMoveNeedsSecretsRead(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	scope := authz.Scope{TenantID: tenant}
	grant := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "s",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: scope}}})
	}
	err := requireSecretsReadForMove(grant(authz.DiscoveryWrite), tenant)
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("err = %v, want 403", err)
	}
	if err := requireSecretsReadForMove(context.Background(), tenant); err == nil {
		t.Fatal("no principal must be refused")
	}
	if err := requireSecretsReadForMove(grant(authz.DiscoveryWrite, authz.SecretsRead), tenant); err != nil {
		t.Fatalf("secrets:read holder refused: %v", err)
	}
}
