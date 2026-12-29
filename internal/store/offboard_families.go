// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// familyTenantTables are the tenant tables that core families create in their own
// migration series (agent delegation, decommission, succession, reconcile) and no
// projection of theirs erases. A deployment has them when it attaches the family.
// Children come before the tables they point to.
var familyTenantTables = []string{
	"agent_revocation_effects", "agent_revocation_jobs", "agent_revocation_pending",
	"agent_revocation_directives", "agent_attestation_bindings", "agent_refusal_records",
	"agent_issuances", "agent_delegation_records", "decommission_fail_closed_keys",
	"succession_record_conflicts", "xrec_remediation_receipts", "xrec_remediation_authorizations",
}

// eraseFamilyTablesTx deletes the tenant's rows from the family tables that this
// database has, on the offboard's own tenant transaction, and checks that none
// remain.
func eraseFamilyTablesTx(ctx context.Context, tx pgx.Tx, tenantID string, att *TenantDeletionAttestation) error {
	for _, table := range familyTenantTables {
		var present bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&present); err != nil {
			return fmt.Errorf("store: offboard inspect %s: %w", table, err)
		}
		if !present {
			continue
		}
		// Row-level security confines this to the tenant; the predicate says so
		// too. The names come only from the list above.
		tag, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE tenant_id = $1", tenantID)
		if err != nil {
			return fmt.Errorf("store: offboard delete from %s: %w", table, err)
		}
		var remaining int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id = $1", tenantID).Scan(&remaining); err != nil {
			return fmt.Errorf("store: offboard verify %s: %w", table, err)
		}
		if remaining != 0 {
			att.Residue[table] = remaining
			return fmt.Errorf("store: offboard incomplete: %d row(s) remain in %s for tenant %s", remaining, table, tenantID)
		}
		att.Deleted[table] = int(tag.RowsAffected())
		att.Total += int(tag.RowsAffected())
	}
	return nil
}
