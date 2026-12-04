// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// TestC0346OnlyCreatorOrAccessAdminReassessesAMigration proves another
// secrets:write holder cannot replace a run's assessment.
func TestC0346OnlyCreatorOrAccessAdminReassessesAMigration(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	as := func(subject string, perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: subject,
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	run := store.SecretMigration{CreatedBy: "alice"}
	err := requireMigrationReassessor(as("mallory", authz.SecretsWrite), tenant, run)
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("err = %v, want 403", err)
	}
	if err := requireMigrationReassessor(as("alice", authz.SecretsWrite), tenant, run); err != nil {
		t.Fatalf("the creator was refused: %v", err)
	}
	if err := requireMigrationReassessor(as("admin", authz.SecretsWrite, authz.AccessWrite), tenant, run); err != nil {
		t.Fatalf("an access:write holder was refused: %v", err)
	}
	if err := requireMigrationReassessor(as("", authz.SecretsWrite), tenant, store.SecretMigration{}); err == nil {
		t.Fatal("an empty subject matched an empty creator")
	}
}
