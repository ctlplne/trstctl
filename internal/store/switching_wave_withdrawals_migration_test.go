// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMigration0637PreservesUnknownWithdrawalCounts(t *testing.T) {
	const stable = `SELECT (to_jsonb(w) - 'rollback_withdrawn')::text FROM switching_waves w ORDER BY tenant_id,id`
	const batch = "06370000-0000-4000-8000-000000000001"
	const wave = "06370000-0000-4000-8000-000000000002"
	runPopulatedDefaultMigrationHarness(t, 637, stable, func(ctx context.Context, pool *pgxpool.Pool) {
		for _, tenant := range []string{tenantA, tenantB} {
			if _, err := pool.Exec(ctx, `INSERT INTO switching_imports
      (tenant_id,id,name,format,preview_digest,rows_total,status,created_at,event_sequence)
      VALUES ($1,$2,'inventory','csv','reviewed',1,'completed',now(),1)`, tenant, batch); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO switching_waves
      (tenant_id,id,import_id,name,status,preview_digest,rows_total,created_at,rolled_back_at,event_sequence)
      VALUES ($1,$2,$3,'trial','rolled_back','approved',1,now(),now(),3)`, tenant, wave, batch); err != nil {
				t.Fatal(err)
			}
		}
	}, func(ctx context.Context, pool *pgxpool.Pool, _ int) {
		for _, tenant := range []string{tenantA, tenantB} {
			var count *int
			if err := pool.QueryRow(ctx, `SELECT rollback_withdrawn FROM switching_waves WHERE tenant_id=$1 AND id=$2`, tenant, wave).Scan(&count); err != nil || count != nil {
				t.Fatalf("legacy rollback must not gain a measurement on upgrade: %v", err)
			}
		}
	})
}
