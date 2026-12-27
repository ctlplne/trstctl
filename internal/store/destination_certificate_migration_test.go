// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Neither migration rewrites a row: a job that was queued before has no refusal of its own,
// and nobody has answered about any destination's certificate.
func TestMigrations0724And0725StartJobsAndDestinationsWithoutAnAnswer(t *testing.T) {
	ctx := t.Context()
	prefix, refusal := splitMigrationsAtVersion(t, 724)
	_, answer := splitMigrationsAtVersion(t, 725)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	applyMigrationFiles(t, ctx, pool, prefix)
	if _, err := pool.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key)
		VALUES ($1, 'endpoint.renew', '{}', 'before-0724')`, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_targets (id, tenant_id, name, type, config, revision_id)
		VALUES (gen_random_uuid(), $1, 'before', 'nginx', '{}', gen_random_uuid())`, tenantA); err != nil {
		t.Fatal(err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{refusal, answer})
	var reason, sha string
	var wordOnly bool
	if err := pool.QueryRow(ctx, `SELECT agent_refusal FROM outbox WHERE tenant_id = $1 AND idempotency_key = 'before-0724'`,
		tenantA).Scan(&reason); err != nil || reason != "" {
		t.Fatalf("refusal = %q %v", reason, err)
	}
	if err := pool.QueryRow(ctx, `SELECT answered_certificate_sha256, answered_word_only FROM deployment_targets WHERE tenant_id = $1`,
		tenantA).Scan(&sha, &wordOnly); err != nil || sha != "" || wordOnly {
		t.Fatalf("answer = %q %v %v", sha, wordOnly, err)
	}
}
