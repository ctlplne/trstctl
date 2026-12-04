// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// TestC0060SubjectExportCapsRowsPerCategory proves a subject that matches more
// than store.PrivacyExportRowCap rows of one category returns only the cap and
// names the category in Truncated.
func TestC0060SubjectExportCapsRowsPerCategory(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Fixture tenant"}); err != nil {
		t.Fatal(err)
	}
	const subject = "c0060-capped-subject"
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO owners (tenant_id, id, kind, name, email, created_at)
			SELECT $1, gen_random_uuid(), 'person', $2, 'c0060-' || g || '@example.test', now()
			  FROM generate_series(1, 1005) AS g`, tenantA, subject)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	export, err := st.SelectPrivacySubjectExport(ctx, tenantA, subject)
	if err != nil {
		t.Fatal(err)
	}
	if len(export.Owners) != store.PrivacyExportRowCap || export.Counts["owners"] != store.PrivacyExportRowCap {
		t.Fatalf("owners returned = %d, want the cap %d", len(export.Owners), store.PrivacyExportRowCap)
	}
	if len(export.Truncated) != 1 || export.Truncated[0] != "owners" {
		t.Fatalf("truncated = %v, want [owners]", export.Truncated)
	}
}
