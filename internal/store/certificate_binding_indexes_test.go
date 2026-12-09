// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOutboxReceiverKeyIndexUpgradesLongAndDuplicateHistory(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 603)
	if !target.noTx {
		t.Fatal("the retained outbox index requires a concurrent build")
	}
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	var key string
	if err := pool.QueryRow(ctx, `SELECT string_agg(gen_random_uuid()::text, '') FROM generate_series(1,256)`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id,name) VALUES ($1,'outbox upgrade')`, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO outbox (tenant_id,destination,idempotency_key,payload)
			VALUES ($1,'ca.issue',$2,'{}'), ($1,'webhook',$2,'{}')`, tenant, key); err != nil {
			t.Fatal(err)
		}
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target, target})
	for _, tenant := range []string{tenantA, tenantB} {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id=$1 AND idempotency_key=$2`,
			tenant, key).Scan(&count); err != nil || count != 2 {
			t.Fatalf("retained receiver keys = %d, err = %v", count, err)
		}
	}
}

func TestCertificateBindingIndexesUpgradeRetainedLongKeys(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 600)
	if !target.noTx {
		t.Fatal("the binding indexes on populated tables require a concurrent build")
	}
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	// Historical receiver keys can exceed a btree entry even after compression.
	// Both customers deliberately used the same long key in different lanes.
	var key string
	if err := pool.QueryRow(ctx, `SELECT string_agg(gen_random_uuid()::text, '') FROM generate_series(1,256)`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (tenant_id,name) VALUES ($1,'binding upgrade')`, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO outbox (tenant_id,destination,idempotency_key,payload)
			VALUES ($1,'ca.renew',$2,'{}')`, tenant, key); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO identity_transitions
			(tenant_id,identity_id,seq,event_type,from_state,to_state,occurred_at,idempotency_key)
			VALUES ($1,gen_random_uuid(),1,'identity.renewing','deployed','renewing',now(),$2)`, tenant, key); err != nil {
			t.Fatal(err)
		}
	}
	// Replay the file in case the process lost its migration receipt after DDL.
	applyMigrationFiles(t, ctx, pool, []migrationFile{target, target})
	for _, tenant := range []string{tenantA, tenantB} {
		var jobs, transitions int
		if err := pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM outbox WHERE tenant_id=$1 AND destination='ca.renew' AND idempotency_key=$2),
			(SELECT count(*) FROM identity_transitions WHERE tenant_id=$1 AND event_type='identity.renewing' AND idempotency_key=$2)`,
			tenant, key).Scan(&jobs, &transitions); err != nil || jobs != 1 || transitions != 1 {
			t.Fatalf("retained jobs=%d transitions=%d: %v", jobs, transitions, err)
		}
	}
	var usable int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_index i
		JOIN pg_class c ON c.oid=i.indexrelid
		WHERE i.indisready AND i.indisvalid AND c.relname IN ('identity_transitions_binding_key_idx',
		'outbox_ca_binding_key_idx','outbox_host_binding_job_idx','identities_x509_binding_text_idx')`).Scan(&usable); err != nil || usable != 4 {
		t.Fatalf("usable binding indexes=%d: %v", usable, err)
	}
}
