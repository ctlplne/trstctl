// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigration0582KeepsEmergencyRowsAndMarksNoneSoleOperator is 0582's
// N-1 -> N content case: every emergency responder and emergency grant
// recorded before it keeps its values exactly and is not a single-operator
// record, since nobody could name themself or review their own grant then.
func TestMigration0582KeepsEmergencyRowsAndMarksNoneSoleOperator(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 582)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "58400000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	for _, seed := range []string{
		`INSERT INTO pam_emergency_responders (tenant_id, subject, set_by, set_at)
		 VALUES ($1, 'ben', 'ana', '2026-12-01T00:00:00Z')`,
		`INSERT INTO pam_emergency_grants (tenant_id, session_id, responder, reason, target_type, target_id, role, opened_at, expires_at, review_status)
		 VALUES ($1, '58400000-0000-4000-8000-0000000000a1', 'ben', 'outage', 'postgres', 'orders', 'admin', '2026-12-01T01:00:00Z', '2026-12-01T02:00:00Z', 'pending')`,
		`INSERT INTO pam_emergency_grants (tenant_id, session_id, responder, reason, target_type, target_id, role, opened_at, expires_at, review_status, reviewer, review_outcome, review_notes, reviewed_at)
		 VALUES ($1, '58400000-0000-4000-8000-0000000000a2', 'ben', 'outage', 'postgres', 'orders', 'admin', '2026-12-01T03:00:00Z', '2026-12-01T04:00:00Z', 'reviewed', 'ana', 'justified', 'ok', '2026-12-01T05:00:00Z')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed a pre-0582 emergency row: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const responders = `SELECT tenant_id::text, subject, set_by, set_at FROM pam_emergency_responders ORDER BY subject`
	const grants = `SELECT tenant_id::text, session_id::text, responder, reason, target_type, target_id, role, opened_at, expires_at,
		review_status, reviewer, review_outcome, review_notes, reviewed_at, notified_approvers FROM pam_emergency_grants ORDER BY session_id`
	rc, rs := checksumQuery(t, ctx, pool, responders)
	gc, gs := checksumQuery(t, ctx, pool, grants)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, responders); rc != 1 || n != rc || after != rs {
		t.Fatalf("0582 changed emergency responders: %d/%s before, %d/%s after", rc, rs, n, after)
	}
	if n, after := checksumQuery(t, ctx, pool, grants); gc != 2 || n != gc || after != gs {
		t.Fatalf("0582 changed emergency grants: %d/%s before, %d/%s after", gc, gs, n, after)
	}
	var sole int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM pam_emergency_responders WHERE sole_operator)
		+ (SELECT count(*) FROM pam_emergency_grants WHERE review_sole_operator)`).Scan(&sole); err != nil {
		t.Fatal(err)
	}
	if sole != 0 {
		t.Fatalf("after 0582, %d earlier emergency rows are single-operator records; want none", sole)
	}
}
