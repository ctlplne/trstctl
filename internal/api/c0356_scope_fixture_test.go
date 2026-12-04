// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const restrictedPrefix = "shop/prod/"

// scopeFixture holds a tenant with one restricted secret environment
// ("shop/prod") and one open one ("shop/dev").
type scopeFixture struct {
	a      *API
	tenant string
}

func newScopeFixture(t *testing.T) scopeFixture {
	t.Helper()
	st, log := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	tenant := guuid.NewString()
	orch := orchestrator.NewOrchestrator(log, st, nil)
	if err := orch.RegisterTenant(ctx, tenant, "Scope fixture", "scope-fixture"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return st.ApplySecretProjectCreatedTx(ctx, tx, tenant,
			store.SecretProject{Slug: "shop", Name: "Shop", OwnerID: "owner", CreatedBy: "owner", CreatedAt: now},
			[]store.SecretProjectEnvironment{
				{Project: "shop", Slug: "dev", Name: "dev", Position: 0},
				{Project: "shop", Slug: "prod", Name: "prod", Restricted: true, Position: 1},
			}, 1)
	})
	if err != nil {
		t.Fatal(err)
	}
	return scopeFixture{a: New(st, nil, orch), tenant: tenant}
}

// reader is a tenant principal holding secrets:read and secrets:write who is
// not a member of the restricted environment.
func (f scopeFixture) reader() context.Context {
	return context.WithValue(context.Background(), principalCtxKey, authz.Principal{
		TenantID: f.tenant, Subject: "outsider",
		Grants: []authz.Grant{{Role: authz.Role{Name: "r", Permissions: []authz.Permission{authz.SecretsRead, authz.SecretsWrite}}, Scope: authz.Scope{TenantID: f.tenant}}},
	})
}
