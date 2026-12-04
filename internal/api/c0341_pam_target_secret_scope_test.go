// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0341PAMTargetSecretScopeAppliesToEveryTargetType proves a registrar who
// cannot read the named account secret is refused for a vaulted ssh target as
// it already was for a webconsole one.
func TestC0341PAMTargetSecretScopeAppliesToEveryTargetType(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	const accountRef = "prod/db-admin"
	scope := authz.Scope{TenantID: tenant}
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "registrar",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: scope}}})
	}
	a := New(nil, nil, nil)
	for _, targetType := range []string{"webconsole", "ssh", "rdp", "database"} {
		body := pamTargetRequest{TargetType: targetType, AccountSecret: accountRef}
		err := a.requirePAMTargetSecretScope(as(authz.AccessWrite), tenant, body)
		if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
			t.Errorf("%s: err = %v, want 403", targetType, err)
		}
		if err := a.requirePAMTargetSecretScope(as(authz.AccessWrite, authz.SecretsRead), tenant, body); err != nil {
			t.Errorf("%s: a secrets:read registrar was refused: %v", targetType, err)
		}
	}
	if err := a.requirePAMTargetSecretScope(as(authz.AccessWrite), tenant, pamTargetRequest{TargetType: "ssh"}); err != nil {
		t.Errorf("a target without an account secret was refused: %v", err)
	}
}
