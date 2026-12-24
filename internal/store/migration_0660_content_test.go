// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 0660 remembers why an approval request ended and who made a token on the host. Rows from before
// it keep everything and claim neither.
func TestMigration0660KeepsApprovalsAndTokensAndNamesNobody(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 660)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "66600000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range []string{
		`SELECT set_config('trstctl.tenant_id',$1,true)`,
		`INSERT INTO operation_approval_requests (tenant_id, id, intent_digest, resource_kind, resource_id, resource_name, action,
		   requester, from_state, to_state, target_version, reason, required_approvals, status, created_at, updated_at, expires_at)
		 VALUES ($1, '66600000-0000-4000-8000-0000000000a1', 'sha256:one', 'identity', '66600000-0000-4000-8000-0000000000b1', 'api.example.test', 'issue',
		   'ana', 'requested', 'issued', 0, 'first issue', 2, 'superseded', '2026-12-01T00:00:00Z', '2026-12-01T00:10:00Z', '2026-12-02T00:00:00Z')`,
		`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, scopes, minted_by)
		 VALUES ('66600000-0000-4000-8000-0000000000c1', $1, 'pre-660', 'pipeline', ARRAY['certs:read'], 'ana')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const (
		approvals = `SELECT (to_jsonb(r)-'ended_reason')::text FROM operation_approval_requests r ORDER BY id`
		issued    = `SELECT (to_jsonb(t)-ARRAY['made_on_host_by','made_on_host_by_ref','made_on_host'])::text FROM api_tokens t ORDER BY id`
	)
	approvalCount, approvalSum := checksumQuery(t, ctx, pool, approvals)
	tokenCount, tokenSum := checksumQuery(t, ctx, pool, issued)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, sum := checksumQuery(t, ctx, pool, approvals); approvalCount != 1 || n != approvalCount || sum != approvalSum {
		t.Errorf("0660 changed an approval request: %d/%s before, %d/%s after", approvalCount, approvalSum, n, sum)
	}
	if n, sum := checksumQuery(t, ctx, pool, issued); tokenCount != 1 || n != tokenCount || sum != tokenSum {
		t.Errorf("0660 changed a token: %d/%s before, %d/%s after", tokenCount, tokenSum, n, sum)
	}
	var unknown bool
	if err := pool.QueryRow(ctx, `SELECT r.ended_reason='' AND t.made_on_host_by='' AND t.made_on_host_by_ref='' AND t.made_on_host=''
		FROM operation_approval_requests r JOIN api_tokens t ON t.tenant_id=r.tenant_id WHERE r.tenant_id=$1`, tenant).Scan(&unknown); err != nil || !unknown {
		t.Errorf("a row from before the migration names a reason or a person: %v %v", unknown, err)
	}
}

// 0661 remembers whether an only operator's decision covered a signing request. A request from
// before it covers nothing that the column claims.
func TestMigration0661KeepsApprovalsAndClaimsNoStanding(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 661)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "66610000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range []string{
		`SELECT set_config('trstctl.tenant_id',$1,true)`,
		`INSERT INTO operation_approval_requests (tenant_id, id, intent_digest, resource_kind, resource_id, resource_name, action,
		   requester, from_state, to_state, target_version, reason, required_approvals, status, created_at, updated_at, expires_at)
		 VALUES ($1, '66610000-0000-4000-8000-0000000000a1', 'sha256:one', 'identity', '66610000-0000-4000-8000-0000000000b1', 'api.example.test', 'issue',
		   'ana', 'requested', 'issued', 0, 'first issue', 1, 'approved', '2026-12-01T00:00:00Z', '2026-12-01T00:10:00Z', '2026-12-02T00:00:00Z')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const approvals = `SELECT (to_jsonb(r)-'intake_standing')::text FROM operation_approval_requests r ORDER BY id`
	count, sum := checksumQuery(t, ctx, pool, approvals)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, approvals); count != 1 || n != count || after != sum {
		t.Errorf("0661 changed an approval request: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var standing string
	if err := pool.QueryRow(ctx, `SELECT intake_standing FROM operation_approval_requests WHERE tenant_id=$1`, tenant).Scan(&standing); err != nil || standing != "" {
		t.Errorf("a request from before the migration claims the standing %q (%v)", standing, err)
	}
}
