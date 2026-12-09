// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestTenantSetupChoicesSurviveSnapshotRestore(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	seedTwoTenants(t, s)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyTenantRenamedTx(ctx, tx, tenantA, "Platform team"); err != nil {
			return err
		}
		if err := s.ApplySetupGuideCompletionTx(ctx, tx, tenantA, true); err != nil {
			return err
		}
		return s.ApplyKeyBackupConfirmedTx(ctx, tx, tenantA)
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.WriteReadModelSnapshots(ctx); err != nil || n != 2 {
		t.Fatalf("write snapshots = %d: %v", n, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM tenant_setup_preferences WHERE tenant_id=$1", tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error {
		_, err := s.RestoreSnapshotsTx(ctx, tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	a, err := s.TenantSetupChecklistFor(ctx, tenantA)
	if err != nil || a.OrganizationName != "Platform team" || !a.OrganizationNamed || !a.GuideComplete || !a.KeyBackupConfirmed {
		t.Fatalf("restored setup = %+v: %v", a, err)
	}
	b, err := s.TenantSetupChecklistFor(ctx, tenantB)
	if err != nil || b.OrganizationName == a.OrganizationName || b.OrganizationNamed || b.GuideComplete || b.KeyBackupConfirmed {
		t.Fatalf("neighbor setup = %+v: %v", b, err)
	}
}
