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

// TestC0346PermissionsRouteRequiresThePlanDigest proves the apply route's
// contract names the reviewed plan and the CLI sends a body for it.
func TestC0346PermissionsRouteRequiresThePlanDigest(t *testing.T) {
	var apply *route
	routes := (&API{}).secretMigrationRoutes()
	for i := range routes {
		if routes[i].opID == "applySecretMigrationPermissions" {
			apply = &routes[i]
		}
	}
	if apply == nil || apply.reqSchema != "SecretMigrationPermissionsRequest" {
		t.Fatalf("apply route = %+v, want a SecretMigrationPermissionsRequest body", apply)
	}
	schema := secretMigrationSchemas()["SecretMigrationPermissionsRequest"]
	if schema == nil || len(schema.Required) != 1 || schema.Required[0] != "plan_digest" {
		t.Fatalf("schema = %+v, want plan_digest required", schema)
	}
}
