// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigration0580KeepsAccessChangeDecisionsAndMarksNoneSoleOperator is 0580's N-1 -> N
// content case: every access change decision recorded before it keeps its values
// exactly and is not a single-operator approval, since a requester could not
// approve their own request then.
func TestMigration0580KeepsAccessChangeDecisionsAndMarksNoneSoleOperator(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 580)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "58000000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	for _, seed := range []string{
		`INSERT INTO access_change_requests (tenant_id, id, requested_action, requester_subject, nhi_id, nhi_kind, display_name,
		   resource, entitlement, change_ref, reason, status, required_approvals, approval_count)
		 VALUES ($1, '58000000-0000-4000-8000-0000000000a1', 'grant', 'ana', 'app:one', 'oauth_app', 'one', 'repo', 'write', 'chg-1', 'need', 'approved', 1, 1)`,
		`INSERT INTO access_change_request_decisions (tenant_id, request_id, approver_subject, decision, reason, decided_at)
		 VALUES ($1, '58000000-0000-4000-8000-0000000000a1', 'ben', 'approved', 'ok', '2026-12-01T00:05:00Z')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed a pre-0580 access change decision: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const rows = `SELECT tenant_id::text, request_id::text, approver_subject, decision, reason, decision_evidence_refs, decided_at
		FROM access_change_request_decisions ORDER BY approver_subject`
	count, sum := checksumQuery(t, ctx, pool, rows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rows); count != 1 || n != count || after != sum {
		t.Fatalf("0580 changed access change decisions: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var sole int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM access_change_request_decisions WHERE sole_operator`).Scan(&sole); err != nil {
		t.Fatal(err)
	}
	if sole != 0 {
		t.Fatalf("after 0580, %d earlier decisions are single-operator approvals; want none", sole)
	}
}
