// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestMigration0584KeepsTokensAndMarksThemApiOrigin is 0584's N-1 -> N content
// case: every API token minted before the origin column keeps its values
// exactly and reads as api-origin until a rebuild derives the real origin.
func TestMigration0584KeepsTokensAndMarksThemApiOrigin(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 584)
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
		`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, scopes, minted_by)
		 VALUES ('58400000-0000-4000-8000-0000000000a1', $1, 'hash-a', 'bootstrap-admin', '{access:read}', 'trstctl:local-token-create')`,
		`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, scopes, minted_by)
		 VALUES ('58400000-0000-4000-8000-0000000000a2', $1, 'hash-b', 'alice', '{*}', 'alice')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed a pre-0584 token: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const tokens = `SELECT tenant_id::text, id::text, token_hash, subject, scopes, minted_by, minted_via, revoked_at
		FROM api_tokens ORDER BY id`
	n, sum := checksumQuery(t, ctx, pool, tokens)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if m, after := checksumQuery(t, ctx, pool, tokens); n != 2 || m != n || after != sum {
		t.Fatalf("0584 changed API tokens: %d/%s before, %d/%s after", n, sum, m, after)
	}
	var notAPI int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE origin <> 'api'`).Scan(&notAPI); err != nil {
		t.Fatal(err)
	}
	if notAPI != 0 {
		t.Fatalf("after 0584, %d earlier tokens carry a non-api origin; want none", notAPI)
	}
}
