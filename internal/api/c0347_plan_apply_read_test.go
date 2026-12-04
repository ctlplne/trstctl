// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0347PlanApplyNeedsSecretsRead proves a write-only principal cannot reach
// the apply path whose stale answer carries the whole plan.
func TestC0347PlanApplyNeedsSecretsRead(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	as := func(perms ...authz.Permission) context.Context {
		return context.WithValue(context.Background(), principalCtxKey, authz.Principal{TenantID: tenant, Subject: "ci",
			Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: perms}, Scope: authz.Scope{TenantID: tenant}}}})
	}
	err := requireSecretsReadForPlanApply(as(authz.SecretsWrite), tenant, "applying a promotion")
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("write-only = %v, want 403", err)
	}
	if err := requireSecretsReadForPlanApply(as(authz.SecretsWrite, authz.SecretsRead), tenant, "applying a promotion"); err != nil {
		t.Fatalf("read+write refused: %v", err)
	}
	found := map[string]bool{}
	for _, rt := range New(nil, nil, nil).routes() {
		if rt.opID == "applySecretPromotion" || rt.opID == "applySecretScopedSync" {
			found[rt.opID] = len(rt.alsoRequires) == 1 && rt.alsoRequires[0].Permission == authz.SecretsRead
		}
	}
	if !found["applySecretPromotion"] || !found["applySecretScopedSync"] {
		t.Fatalf("routes do not document secrets:read: %v", found)
	}
}
