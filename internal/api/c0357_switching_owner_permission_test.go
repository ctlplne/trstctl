// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/switchkit"
)

// TestC0357SwitchingImportCreatingOwnersNeedsOwnersWrite proves a certs:write
// principal cannot create owner records through a switching import.
func TestC0357SwitchingImportCreatingOwnersNeedsOwnersWrite(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "importer",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	create := []switchkit.OwnerMatch{{Email: "a@example.com", Create: true}}
	matched := []switchkit.OwnerMatch{{Email: "a@example.com", OwnerID: "o1"}}
	err := requireOwnersWriteForSwitchingOwners(as(authz.CertsWrite), tenant, create)
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("certs:write creating owners = %v, want 403", err)
	}
	if err := requireOwnersWriteForSwitchingOwners(as(authz.CertsWrite), tenant, matched); err != nil {
		t.Fatalf("matching only existing owners refused: %v", err)
	}
	if err := requireOwnersWriteForSwitchingOwners(as(authz.CertsWrite, authz.OwnersWrite), tenant, create); err != nil {
		t.Fatalf("owners:write refused: %v", err)
	}
}
