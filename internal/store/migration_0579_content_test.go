// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigration0579KeepsIssuanceRequestsAndMarksNoneSoleOperator is 0579's N-1 -> N
// content case: every issuance request recorded before it keeps its values
// exactly and is not a single-operator decision, since a requester could not
// decide their own request then.
func TestMigration0579KeepsIssuanceRequestsAndMarksNoneSoleOperator(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 579)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "57900000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO issuance_requests
		   (id, tenant_id, subject, profile, issuer_source, issuer_id, issuer_name, csr_pem, requester, justification,
		    origin, ticket_ref, ticket_source, status, decided_by, decision_reason, decided_at, expires_at, created_at)
		 VALUES ('57900000-0000-4000-8000-0000000000a1', $1, 'api.example.test', 'web', 'platform', 'trstctl-issuing-ca', 'built-in', '', 'ana', 'need it',
		   'api', '', '', 'approved', 'ben', 'ok', '2026-12-01T00:05:00Z', '2026-12-02T00:00:00Z', '2026-12-01T00:00:00Z')`, tenant); err != nil {
		t.Fatalf("seed a pre-0579 issuance request: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const rows = `SELECT tenant_id::text, id::text, subject, requester, status, decided_by, decision_reason, decided_at
		FROM issuance_requests ORDER BY id`
	count, sum := checksumQuery(t, ctx, pool, rows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, rows); count != 1 || n != count || after != sum {
		t.Fatalf("0579 changed issuance requests: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var sole int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM issuance_requests WHERE sole_operator`).Scan(&sole); err != nil {
		t.Fatal(err)
	}
	if sole != 0 {
		t.Fatalf("after 0579, %d earlier requests are single-operator decisions; want none", sole)
	}
}
