// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"

	guuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// TestC0507ScopedSyncAuthorMustStillHoldSecretsRead proves a definition whose
// author lost secrets:read (or never had a standing record) is not reconciled.
func TestC0507ScopedSyncAuthorMustStillHoldSecretsRead(t *testing.T) {
	st, log := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	tenantID := guuid.NewString()
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(ctx, tenantID, "Author", "author"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for subject, roles := range map[string][]string{"keeper": {"operator"}, "auditor": {"auditor"}} {
			if err := st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{
				TenantID: tenantID, Subject: subject, Roles: roles, Source: "test", Status: "active", CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a := New(st, nil, nil)
	status, reason, _ := a.reconcileScopedSync(ctx, tenantID, store.SecretScopedSync{DefinedBy: "gone"})
	if status != "blocked" || reason == "" {
		t.Fatalf("offboarded or unknown author: status %q, want blocked", status)
	}
	if holds, err := a.authorHoldsSecretsRead(ctx, tenantID, "keeper"); err != nil || !holds {
		t.Fatalf("operator member holds secrets:read = %v, %v", holds, err)
	}
	if holds, err := a.authorHoldsSecretsRead(ctx, tenantID, "auditor"); err != nil || holds {
		t.Fatalf("auditor member holds secrets:read = %v, %v; want false", holds, err)
	}
	if holds, _ := a.authorHoldsSecretsRead(ctx, tenantID, ""); holds {
		t.Fatal("a definition with no recorded author was treated as authorized")
	}
}

// TestC0507AuthorStandingAuthorityChangesTheScopeDigest proves losing
// secrets:read changes the author's scope digest, so the definition re-plans.
func TestC0507AuthorStandingAuthorityChangesTheScopeDigest(t *testing.T) {
	st, log := newTenantLifecycleProjectionStore(t)
	ctx := t.Context()
	tenantID := guuid.NewString()
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(ctx, tenantID, "Author", "author"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	setRole := func(role string) {
		t.Helper()
		if err := st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			return st.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{
				TenantID: tenantID, Subject: "keeper", Roles: []string{role}, Source: "test", Status: "active", CreatedAt: now, UpdatedAt: now,
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	a := New(st, nil, nil)
	d := store.SecretScopedSync{DefinedBy: "keeper", SourcePrefix: "app"}
	setRole("operator")
	before, err := a.scopedSyncAuthorScopeDigest(ctx, tenantID, d)
	if err != nil {
		t.Fatal(err)
	}
	setRole("auditor")
	after, err := a.scopedSyncAuthorScopeDigest(ctx, tenantID, d)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("author scope digest did not change when the author lost secrets:read")
	}
}
