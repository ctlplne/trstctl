// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigration0583KeepsRulesAndStandingApprovalsAndMarksNoneSoleOperator is
// 0583's N-1 -> N content case: every automatic review rule and bundle
// standing approval saved before it keeps its values exactly and is not
// marked single-operator, since neither could approve its author's own run
// then.
func TestMigration0583KeepsRulesAndStandingApprovalsAndMarksNoneSoleOperator(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 583)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "58500000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	for _, seed := range []string{
		`INSERT INTO pam_auto_approval_rules (tenant_id, id, name, applies_to, target_types, target_ids, folders, requester_roles,
		   window_days, window_start, window_end, time_zone, ticket_pattern, max_ttl_seconds, enabled, revision, saved_by, saved_at)
		 VALUES ($1, '58500000-0000-4000-8000-0000000000a1', 'night shift', '{session}', '{postgres}', '{}', '{}', '{}',
		   '{}', '', '', '', '', 3600, true, 1, 'ana', '2026-12-01T00:00:00Z')`,
		`INSERT INTO access_bundles (tenant_id, id, name, permissions, max_run_ttl_seconds, revision, created_by, created_at, updated_at, event_sequence)
		 VALUES ($1, '58500000-0000-4000-8000-0000000000b1', 'ops', '{access:read}', 3600, 1, 'ana', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 1)`,
		`INSERT INTO access_bundle_standing_approvals (tenant_id, id, bundle_id, target_type, target_id, role, reason, granted_by, granted_at, expires_at, event_sequence)
		 VALUES ($1, '58500000-0000-4000-8000-0000000000c1', '58500000-0000-4000-8000-0000000000b1', 'postgres', 'orders', 'admin', 'on call', 'ana',
		   '2026-12-01T00:00:00Z', '2026-12-30T00:00:00Z', 2)`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed a pre-0583 row: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const rules = `SELECT tenant_id::text, id::text, name, applies_to, target_types, max_ttl_seconds, enabled, revision, saved_by, saved_at, deleted_at
		FROM pam_auto_approval_rules ORDER BY id`
	const approvals = `SELECT tenant_id::text, id::text, bundle_id::text, target_type, target_id, role, reason, granted_by, granted_at, expires_at,
		revoked_at, revoked_by, revoke_reason, approvals, last_approved_at, event_sequence FROM access_bundle_standing_approvals ORDER BY id`
	rc, rs := checksumQuery(t, ctx, pool, rules)
	ac, as := checksumQuery(t, ctx, pool, approvals)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rules); rc != 1 || n != rc || after != rs {
		t.Fatalf("0583 changed automatic review rules: %d/%s before, %d/%s after", rc, rs, n, after)
	}
	if n, after := checksumQuery(t, ctx, pool, approvals); ac != 1 || n != ac || after != as {
		t.Fatalf("0583 changed standing approvals: %d/%s before, %d/%s after", ac, as, n, after)
	}
	var sole int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM pam_auto_approval_rules WHERE sole_operator)
		+ (SELECT count(*) FROM access_bundle_standing_approvals WHERE sole_operator)`).Scan(&sole); err != nil {
		t.Fatal(err)
	}
	if sole != 0 {
		t.Fatalf("after 0583, %d earlier rows are single-operator records; want none", sole)
	}
}
