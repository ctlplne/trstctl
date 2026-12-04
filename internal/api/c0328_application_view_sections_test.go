// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0328ApplicationViewSectionsFollowTheirOwnPermissions proves a caller
// holding identities:read alone is not allowed the owner, profile, destination,
// renewal, alert or approval sections, and that no principal fails closed.
func TestC0328ApplicationViewSectionsFollowTheirOwnPermissions(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "s",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	sections := []authz.Permission{authz.OwnersRead, authz.ProfilesRead, authz.ConnectorsRead, authz.LifecycleRead, authz.NotificationsRead, authz.ApprovalsReview}
	reader := as(authz.IdentitiesRead)
	for _, perm := range sections {
		if applicationSectionAllowed(reader, tenant, perm) {
			t.Errorf("identities:read alone was allowed %s", perm)
		}
		held := perm
		if perm == authz.ApprovalsReview {
			held = authz.AccessApprove // a computed predicate: any approver permission satisfies it
		}
		if !applicationSectionAllowed(as(authz.IdentitiesRead, held), tenant, perm) {
			t.Errorf("a holder of %s was refused", perm)
		}
		if applicationSectionAllowed(context.Background(), tenant, perm) {
			t.Errorf("no principal was allowed %s", perm)
		}
	}
}
