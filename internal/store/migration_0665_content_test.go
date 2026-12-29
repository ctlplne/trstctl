// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 0665 remembers when a tenant administrator added a project member as an exception. Members from
// before it keep their grants and are marked as ordinary ones.
func TestMigration0665KeepsProjectMembersAsOrdinaryGrants(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 665)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "67000000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range []string{
		`SELECT set_config('trstctl.tenant_id',$1,true)`,
		`INSERT INTO secret_project_members (tenant_id, project, subject, role, environments, granted_by, granted_at, event_sequence)
		 VALUES ($1, 'pay', 'alice', 'developer', ARRAY['prod'], 'ana', '2026-12-01T00:00:00Z', 7)`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const members = `SELECT (to_jsonb(m)-ARRAY['granted_via','grant_reason'])::text FROM secret_project_members m ORDER BY subject`
	count, sum := checksumQuery(t, ctx, pool, members)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, got := checksumQuery(t, ctx, pool, members); count != 1 || n != count || got != sum {
		t.Errorf("0665 changed a member: %d/%s before, %d/%s after", count, sum, n, got)
	}
	var ordinary bool
	if err := pool.QueryRow(ctx, `SELECT granted_via='' AND grant_reason='' FROM secret_project_members WHERE tenant_id=$1`, tenant).Scan(&ordinary); err != nil || !ordinary {
		t.Errorf("a member from before the migration reads as an exception: %v %v", ordinary, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE secret_project_members SET granted_via='anything' WHERE tenant_id=$1`, tenant); err == nil {
		t.Error("the table accepts a grant mark that is not known")
	}
}
