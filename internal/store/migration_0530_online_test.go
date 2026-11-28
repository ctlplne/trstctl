// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"trstctl.com/trstctl/internal/store"
)

func TestMigration0530PreparesTenantPrimaryKeyConcurrently(t *testing.T) {
	body, err := os.ReadFile("migrations/0530_notification_routing_tenant_identity.sql")
	if err != nil {
		t.Fatal(err)
	}
	execution, err := store.OnlineMigrationExecutionSQLForTest("0530_notification_routing_tenant_identity.sql", body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(execution, "CREATE UNIQUE INDEX CONCURRENTLY notification_routing_policies_tenant_primary_uq") ||
		!strings.Contains(execution, "PRIMARY KEY USING INDEX notification_routing_policies_tenant_primary_uq") ||
		!strings.Contains(execution, "-- online-safe:") {
		t.Fatalf("migration lacks the bounded online attachment plan: %q", execution)
	}
}

func TestMigration0530ResumesPreparedTenantPrimaryKey(t *testing.T) {
	for _, phase := range []string{"index ready", "key attached"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			prefix, _ := splitMigrationsAtVersion(t, 530)
			dsn := createFreshMigrationDatabase(t)
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			applyMigrationFiles(t, ctx, pool, prefix)
			if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (
			 version bigint PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now(), name text, checksum text)`); err != nil {
				t.Fatal(err)
			}
			for _, migration := range prefix {
				if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version,name,checksum) VALUES ($1,$2,$3)`,
					migration.version, migration.name, normalizedMigrationDigest([]byte(migration.body))); err != nil {
					t.Fatal(err)
				}
			}
			seedNotificationRoutingPolicyMetadataContent(t, ctx, pool)
			if _, err := pool.Exec(ctx, `CREATE UNIQUE INDEX CONCURRENTLY notification_routing_policies_tenant_primary_uq
				ON public.notification_routing_policies (tenant_id,id)`); err != nil {
				t.Fatal(err)
			}
			if phase == "key attached" {
				if _, err := pool.Exec(ctx, `ALTER TABLE public.notification_routing_policies
					DROP CONSTRAINT notification_routing_policies_pkey,
					DROP CONSTRAINT notification_routing_policies_tenant_id_id_key,
					ADD CONSTRAINT notification_routing_policies_pkey
					PRIMARY KEY USING INDEX notification_routing_policies_tenant_primary_uq`); err != nil {
					t.Fatal(err)
				}
			}
			migrated, err := store.Open(ctx, dsn)
			if err != nil {
				t.Fatalf("resume prepared primary key: %v", err)
			}
			t.Cleanup(migrated.Close)
			if err := migrated.Migrate(ctx); err != nil {
				t.Fatalf("complete prepared primary key: %v", err)
			}
			sharedID := uuid(tenantA, 62)
			if _, err := pool.Exec(ctx, `INSERT INTO notification_routing_policies
				(id,tenant_id,name,channels_by_severity,default_channels,created_at,updated_at)
				VALUES ($1,$2,'independent route','{}'::jsonb,'[]'::jsonb,now(),now())`, sharedID, tenantB); err != nil {
				t.Fatalf("tenant-local key was not attached: %v", err)
			}
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_routing_policies
				WHERE id=$1 AND tenant_id IN ($2,$3)`, sharedID, tenantA, tenantB).Scan(&count); err != nil || count != 2 {
				t.Fatalf("resumed tenant identities: count=%d err=%v", count, err)
			}
			var execution string
			if err := pool.QueryRow(ctx, `SELECT execution_plan FROM schema_migrations WHERE version=530`).Scan(&execution); err != nil || execution != "historical-online-v1" {
				t.Fatalf("online execution ledger: plan=%q err=%v", execution, err)
			}
		})
	}
}
