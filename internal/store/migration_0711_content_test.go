// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 0711 keeps the page where a CA says why it asks for a renewal. What was read from a CA
// before it stays as it was, without such a page.
func TestMigration0711KeepsRenewalWindows(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 711)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "67110000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range []string{
		`SELECT set_config('trstctl.tenant_id',$1,true)`,
		`INSERT INTO tenants (tenant_id, name) VALUES ($1, 'windows')`,
		`INSERT INTO certificates (id, tenant_id, subject, fingerprint) VALUES ('67110000-0000-4000-8000-0000000000c1', $1, 'shop.example.test', repeat('a', 64))`,
		`INSERT INTO acme_upstream_ari (tenant_id, certificate_id, authority_id, certificate_id_ari, fingerprint, status, window_start, window_end, updated_at, fetched_at, next_poll_at,
		    failure_count, error_class, event_sequence, provenance)
		 VALUES ($1, '67110000-0000-4000-8000-0000000000c1', 'upstream', 'aki.serial', repeat('a', 64), 'ready', now(), now() + interval '1 day', now(), now(), now() + interval '6 hours',
		    0, '', 7, 'issuer_key_id')`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const windows = `SELECT (to_jsonb(w)-'explanation_url')::text FROM acme_upstream_ari w ORDER BY certificate_id`
	count, sum := checksumQuery(t, ctx, pool, windows)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, windows); count != 1 || n != count || after != sum {
		t.Errorf("0711 changed a renewal window: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var page string
	if err := pool.QueryRow(ctx, `SELECT explanation_url FROM acme_upstream_ari WHERE tenant_id = $1`, tenant).Scan(&page); err != nil || page != "" {
		t.Errorf("a window from before the migration names the page %q (%v)", page, err)
	}
}
