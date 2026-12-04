// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// TestN0107SecretSyncRemoteKeyIsBoundToItsEnvironment proves a caller outside
// a restricted environment cannot sync a secret onto a key that lives in it.
func TestN0107SecretSyncRemoteKeyIsBoundToItsEnvironment(t *testing.T) {
	st, log := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	tenantID := guuid.NewString()
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(ctx, tenantID, "Sync scope", "sync-scope"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return st.ApplySecretProjectCreatedTx(ctx, tx, tenantID,
			store.SecretProject{Slug: "pay", Name: "Pay", CreatedBy: "admin", CreatedAt: now},
			[]store.SecretProjectEnvironment{{Slug: "prod", Name: "Prod", Restricted: true}}, 1)
	}); err != nil {
		t.Fatal(err)
	}
	a := New(st, nil, nil)
	principal := authz.Principal{TenantID: tenantID, Subject: "mallory"}
	caller := context.WithValue(context.Background(), principalCtxKey, principal)
	err := a.requireSyncRemoteKeyScope(caller, tenantID, secretSyncRequest{Name: "dev/app/token", Target: "t", RemoteKey: "pay/prod/db-password"})
	if ae, ok := err.(*apiError); !ok || ae.status != http.StatusForbidden {
		t.Fatalf("remote_key in a restricted environment: err = %v, want 403", err)
	}
	if err := a.requireSyncRemoteKeyScope(caller, tenantID, secretSyncRequest{Name: "dev/app/token", Target: "t", RemoteKey: "elsewhere/key"}); err != nil {
		t.Fatalf("remote_key outside any restricted environment was refused: %v", err)
	}
}
