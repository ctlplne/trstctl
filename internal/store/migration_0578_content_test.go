// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigration0578KeepsCeremonyApprovalsAndMarksNoneSoleOperator is 0578's
// N-1 -> N content case: every ceremony approval recorded before it keeps its
// values exactly and is not a single-operator approval, since an opener could
// not approve their own ceremony then.
func TestMigration0578KeepsCeremonyApprovalsAndMarksNoneSoleOperator(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 578)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "57800000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	for _, seed := range []string{
		`INSERT INTO ca_key_ceremonies (id, tenant_id, purpose, opener, threshold, status)
		 VALUES ('57800000-0000-4000-8000-0000000000a1', $1, 'create_root:one', 'ana', 2, 'pending')`,
		`INSERT INTO ca_ceremony_approvals (tenant_id, ceremony_id, custodian, approved_at, approval_event_id, approval_event_sequence)
		 VALUES ($1, '57800000-0000-4000-8000-0000000000a1', 'ben', '2026-12-01T00:05:00Z', 'evt-ben', 11)`,
		`INSERT INTO ca_ceremony_approvals (tenant_id, ceremony_id, custodian, approved_at, approval_event_id, approval_event_sequence)
		 VALUES ($1, '57800000-0000-4000-8000-0000000000a1', 'cy', '2026-12-01T00:10:00Z', 'evt-cy', 12)`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed a pre-0578 ceremony approval: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const rows = `SELECT tenant_id::text, ceremony_id::text, custodian, approved_at, approval_event_id, approval_event_sequence
		FROM ca_ceremony_approvals ORDER BY custodian`
	count, sum := checksumQuery(t, ctx, pool, rows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rows); count != 2 || n != count || after != sum {
		t.Fatalf("0578 changed ceremony approvals: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var sole int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ca_ceremony_approvals WHERE sole_operator`).Scan(&sole); err != nil {
		t.Fatal(err)
	}
	if sole != 0 {
		t.Fatalf("after 0578, %d earlier approvals are single-operator approvals; want none", sole)
	}
}
