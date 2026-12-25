// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 0673 limits a token to one authority and one rule. A token from before it has no limit, and
// keeps what it had.
func TestMigration0673KeepsTokensWithoutALimit(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 673)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "66730000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range []string{
		`SELECT set_config('trstctl.tenant_id',$1,true)`,
		`INSERT INTO api_tokens (id, tenant_id, token_hash, subject, scopes, minted_by)
		 VALUES ('66730000-0000-4000-8000-0000000000c1', $1, 'pre-673', 'cluster-issuer', ARRAY['certs:issue'], 'ana')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const tokens = `SELECT (to_jsonb(t)-ARRAY['limit_authority_id','limit_profile_name'])::text FROM api_tokens t ORDER BY id` // #nosec G101 -- a statement that reads the test's own rows (CWE-798)
	count, sum := checksumQuery(t, ctx, pool, tokens)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, tokens); count != 1 || n != count || after != sum {
		t.Errorf("0673 changed a token: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var free bool
	if err := pool.QueryRow(ctx, `SELECT limit_authority_id = '' AND limit_profile_name = '' FROM api_tokens WHERE tenant_id = $1`, tenant).Scan(&free); err != nil || !free {
		t.Errorf("a token from before the migration carries a limit (%v)", err)
	}
}
