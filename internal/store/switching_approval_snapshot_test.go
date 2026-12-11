// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

func TestSwitchingCutoverApprovalSurvivesSnapshotRestore(t *testing.T) {
	s := newStore(t)
	seedTwoTenants(t, s)
	ctx := t.Context()
	id := uuid(tenantA, 1400)
	yes, no := true, false
	source := switchkit.SourceRoute{PolicyNamed: true, CAAccountNamed: true, Policy: "Buyer edge", CAAccount: "External issuer account", DeploymentTarget: "Payments east"}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		header := store.SwitchingImport{ID: id, Name: "Reviewed handoff", Format: "trstctl.switching-export/v1",
			RowsTotal: 4, Counts: map[string]int{"mapped": 3, "withheld": 1}, GapCounts: map[string]int{}, CreatedAt: time.Now().UTC()}
		if err := s.ApplySwitchingImportStartedTx(ctx, tx, tenantA, header, 1); err != nil {
			return err
		}
		var rows []store.SwitchingImportRow
		for i, rule := range []*bool{&yes, &no, nil} {
			rows = append(rows, store.SwitchingImportRow{Row: i + 1, Outcome: "mapped", Gaps: []string{}, SANs: []string{}, Endpoints: []string{}, CutoverApprovalRequired: rule})
		}
		rows[0].SourceRoute = &source
		rows = append(rows, store.SwitchingImportRow{Row: 4, Outcome: "withheld", Reason: "Source reports revoked", Gaps: []string{}, SANs: []string{}, Endpoints: []string{}})
		return s.ApplySwitchingImportRowsRecordedTx(ctx, tx, tenantA, id, rows, 2)
	}); err != nil {
		t.Fatal(err)
	}
	if count, err := s.WriteReadModelSnapshots(ctx); err != nil || count != 2 {
		t.Fatalf("capture import rules: count %d, err %v", count, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM switching_import_rows WHERE tenant_id=$1 AND import_id=$2", tenantA, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSwitchingImportRows(ctx, tenantA, id, "", "", 0, 10)
	if err != nil || len(rows) != 4 {
		t.Fatalf("restored %d rules: %v", len(rows), err)
	}
	if rows[3].Outcome != "withheld" || rows[3].Reason != "Source reports revoked" || rows[3].AppliedAt != nil {
		t.Fatal("restore made an ineligible source row actionable")
	}
	if rows[0].SourceRoute == nil || *rows[0].SourceRoute != source || rows[1].SourceRoute != nil || rows[2].SourceRoute != nil {
		t.Fatal("restore lost a named renewal route or assigned it to an unrelated certificate")
	}
	if rows[0].CutoverApprovalRequired == nil || !*rows[0].CutoverApprovalRequired || rows[1].CutoverApprovalRequired == nil || *rows[1].CutoverApprovalRequired || rows[2].CutoverApprovalRequired != nil {
		t.Fatal("restore changed a required, optional or unspecified rule")
	}
}
