// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestStagedCAOrderRetainsSourceAndOwnerAcrossSnapshotRestore(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	id := uuid(tenantA, 1404)
	order := store.SwitchingAccountOrder{RunID: uuid(tenantA, 820), OrderID: "10", Fingerprint: strings.Repeat("a1", 32), OwnerID: uuid(tenantA, 1410)}
	for _, tenant := range []string{tenantA, tenantB} {
		header := store.SwitchingImport{ID: id, Name: "Staged order", Format: "trstctl.switching-export/v1", RowsTotal: 1, Counts: map[string]int{"mapped": 1}, GapCounts: map[string]int{}, CreatedAt: time.Now().UTC()}
		if tenant == tenantA {
			header.AccountOrder = &order
		}
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error { return s.ApplySwitchingImportStartedTx(ctx, tx, tenant, header, 1) }); err != nil {
			t.Fatal(err)
		}
	}
	if count, err := s.WriteReadModelSnapshots(ctx); err != nil || count != 2 {
		t.Fatalf("snapshot count=%d: %v", count, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM switching_imports WHERE tenant_id=$1 AND id=$2`, tenantA, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	staged, err := s.GetSwitchingImport(ctx, tenantA, id)
	if err != nil || staged.AccountOrder == nil || *staged.AccountOrder != order {
		t.Fatalf("restored order=%+v: %v", staged.AccountOrder, err)
	}
	ordinary, err := s.GetSwitchingImport(ctx, tenantB, id)
	if err != nil || ordinary.AccountOrder != nil {
		t.Fatalf("neighbor's ordinary import acquired source authority: %+v %v", ordinary.AccountOrder, err)
	}
}
