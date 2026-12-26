// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// CountTenantRecords counts the tenant's rows in every table that names a
// tenant, the editions' tables included. It reads no content. It is what an
// erasure receipt states, taken while the tenant is closed.
func (s *Store) CountTenantRecords(ctx context.Context, tenantID string) (map[string]int, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("store: counting tenant records requires a tenant id")
	}
	rows, err := s.poolFor(ctx).Query(ctx, `SELECT c.relname FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = current_schema()
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
		WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition ORDER BY c.relname`)
	if err != nil {
		return nil, fmt.Errorf("store: list tenant tables: %w", err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("store: list tenant tables: %w", err)
	}
	out := map[string]int{}
	for _, table := range tables {
		var count int
		//trstctl:system-query — cross-tenant by design: counts the rows of one explicit tenant_id in each catalog table for its erasure receipt.
		query := "SELECT count(*) FROM " + pgx.Identifier{table}.Sanitize() + " WHERE tenant_id = $1"
		if err := s.poolFor(ctx).QueryRow(ctx, query, tenantID).Scan(&count); err != nil {
			return nil, fmt.Errorf("store: count %s: %w", table, err)
		}
		if count > 0 {
			out[table] = count
		}
	}
	return out, nil
}
