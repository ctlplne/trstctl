// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0382AnnotationWriteBackNeedsConnectorsWrite proves ingest cannot set up a
// provider write-back for a caller without connectors:write.
func TestC0382AnnotationWriteBackNeedsConnectorsWrite(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "scanner",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	err := requireConnectorsWriteForAnnotation(as(authz.SecretsWrite), tenant)
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("secrets:write only = %v, want 403", err)
	}
	if err := requireConnectorsWriteForAnnotation(as(authz.SecretsWrite, authz.ConnectorsWrite), tenant); err != nil {
		t.Fatalf("connectors:write refused: %v", err)
	}
	if err := New(nil, nil, nil).requireAnnotationAllowed(as(authz.SecretsWrite), tenant, "x", nil); err != nil {
		t.Fatalf("no annotation block was refused: %v", err)
	}
}
