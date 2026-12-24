// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

const addedColumnTenant = "66690000-0000-4000-8000-000000000001"

// addedColumnKeepsRows proves that a migration which only adds a column leaves the rows that a
// table held before as they were, and that such a row claims nothing in the new column. Each seed
// is one statement with the tenant as its only parameter.
func addedColumnKeepsRows(t *testing.T, version int, table, column, want string, seeds ...string) {
	t.Helper()
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, version)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range append([]string{`SELECT set_config('trstctl.tenant_id',$1,true)`}, seeds...) {
		if _, err := tx.Exec(ctx, seed, addedColumnTenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	rows := fmt.Sprintf(`SELECT (to_jsonb(r)-'%s')::text FROM %s r ORDER BY 1`, column, table)
	count, sum := checksumQuery(t, ctx, pool, rows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rows); count == 0 || n != count || after != sum {
		t.Errorf("%04d changed %s: %d/%s before, %d/%s after", version, table, count, sum, n, after)
	}
	var values string
	if err := pool.QueryRow(ctx, fmt.Sprintf(`SELECT string_agg(DISTINCT coalesce(%s::text, 'null'), ',') FROM %s`, column, table)).Scan(&values); err != nil || strings.TrimSpace(values) != want {
		t.Errorf("rows from before %04d hold %q in %s (%v), want %q", version, values, column, err, want)
	}
}

// 0662 keeps the reviewed settings of a ceremony. One from before it holds none, and is judged by
// its purpose alone.
func TestMigration0662KeepsCeremonies(t *testing.T) {
	addedColumnKeepsRows(t, 662, "ca_key_ceremonies", "reviewed", "",
		`INSERT INTO ca_key_ceremonies (id, tenant_id, purpose, threshold, status, created_at)
		 VALUES ('66690000-0000-4000-8000-0000000000c1', $1, 'create-root:sha256:one', 2, 'pending', '2026-12-01T00:00:00Z')`)
}
