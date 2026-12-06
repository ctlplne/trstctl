// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigration0577KeepsDecisionsAndMarksNoneSoleOperator is 0577's N-1 -> N
// content case: every approval decision recorded before it keeps its values
// exactly and is not a single-operator approval, since a requester could not
// approve their own request then.
func TestMigration0577KeepsDecisionsAndMarksNoneSoleOperator(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 577)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "57700000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	for _, seed := range []string{
		`INSERT INTO operation_approval_requests (tenant_id, id, intent_digest, resource_kind, resource_id, resource_name, action,
		   requester, from_state, to_state, target_version, reason, required_approvals, status, created_at, updated_at, expires_at)
		 VALUES ($1, '57700000-0000-4000-8000-0000000000a1', 'sha256:one', 'identity', '57700000-0000-4000-8000-0000000000b1', 'api.example.test', 'issue',
		   'ana', 'requested', 'issued', 0, 'first issue', 2, 'approved', '2026-12-01T00:00:00Z', '2026-12-01T00:10:00Z', '2026-12-02T00:00:00Z')`,
		`INSERT INTO operation_approval_decisions (tenant_id, request_id, intent_digest, approver, decision, reason, event_id, decided_at)
		 VALUES ($1, '57700000-0000-4000-8000-0000000000a1', 'sha256:one', 'ben', 'approve', '', '57700000-0000-4000-8000-0000000000e1', '2026-12-01T00:05:00Z')`,
		`INSERT INTO operation_approval_decisions (tenant_id, request_id, intent_digest, approver, decision, reason, event_id, decided_at)
		 VALUES ($1, '57700000-0000-4000-8000-0000000000a1', 'sha256:one', 'cy', 'approve', 'checked', '57700000-0000-4000-8000-0000000000e2', '2026-12-01T00:10:00Z')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed a pre-0577 approval decision: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const rows = `SELECT tenant_id::text, request_id::text, intent_digest, approver, decision, reason, event_id::text, decided_at
		FROM operation_approval_decisions ORDER BY approver`
	count, sum := checksumQuery(t, ctx, pool, rows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rows); count != 2 || n != count || after != sum {
		t.Fatalf("0577 changed approval decisions: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var sole int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM operation_approval_decisions WHERE sole_operator`).Scan(&sole); err != nil {
		t.Fatal(err)
	}
	if sole != 0 {
		t.Fatalf("after 0577, %d earlier decisions are single-operator approvals; want none", sole)
	}
}
