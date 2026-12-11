// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Historical issuer_id values are inventory metadata. Upgrading a database
// must never promote those values into active signing authority selections.
func TestMigration0609PreservesHistoricalWaveAuthority(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, import_id::text, name, status, issuer_id,
		preview_digest, rows_total, created_by, created_at::text, rolled_back_at::text,
		rolled_back_by, rollback_reason, event_sequence FROM switching_waves ORDER BY tenant_id, id`
	const batch = "06090000-0000-4000-8000-000000000001"
	const wave = "06090000-0000-4000-8000-000000000002"
	runPopulatedDefaultMigrationHarness(t, 609, stable, func(ctx context.Context, pool *pgxpool.Pool) {
		for _, tenant := range []string{tenantA, tenantB} {
			_, err := pool.Exec(ctx, `INSERT INTO switching_imports
				(tenant_id,id,name,format,preview_digest,rows_total,status,created_at,event_sequence)
				VALUES ($1,$2,'certificates','json','import-digest',1,'completed',now(),1)`, tenant, batch)
			if err != nil {
				t.Fatal(err)
			}
			_, err = pool.Exec(ctx, `INSERT INTO switching_waves
				(tenant_id,id,import_id,name,status,issuer_id,preview_digest,rows_total,created_at,event_sequence)
				VALUES ($1,$2,$3,'first wave','cut_over','predecessor-issuer','wave-digest',1,now(),2)`, tenant, wave, batch)
			if err != nil {
				t.Fatal(err)
			}
		}
	}, func(ctx context.Context, pool *pgxpool.Pool, _ int) {
		for _, tenant := range []string{tenantA, tenantB} {
			var source, authority string
			err := pool.QueryRow(ctx, `SELECT authority_source,authority_id FROM switching_waves
				WHERE tenant_id=$1 AND id=$2`, tenant, wave).Scan(&source, &authority)
			if err != nil || source != "" || authority != "" {
				t.Fatalf("legacy wave acquired a signing authority %q/%q: %v", source, authority, err)
			}
		}
	})
}

// Old receipts did not record the reviewed routing request. They must never
// acquire a fabricated continuation during an upgrade or from another tenant.
func TestMigration0610PreservesHistoricalWaveReview(t *testing.T) {
	const stable = `SELECT tenant_id::text, id::text, import_id::text, name, preview_digest, authority_source, authority_id
        FROM switching_waves ORDER BY tenant_id, id`
	const batch = "06100000-0000-4000-8000-000000000001"
	const wave = "06100000-0000-4000-8000-000000000002"
	runPopulatedDefaultMigrationHarness(t, 610, stable, func(ctx context.Context, pool *pgxpool.Pool) {
		for _, tenant := range []string{tenantA, tenantB} {
			if _, err := pool.Exec(ctx, `INSERT INTO switching_imports (tenant_id,id,name,format,preview_digest,rows_total,status,created_at,event_sequence)
                VALUES($1,$2,'inventory','csv','export',1,'completed',now(),1)`, tenant, batch); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO switching_waves (tenant_id,id,import_id,name,status,preview_digest,rows_total,created_at,event_sequence,authority_source,authority_id)
                VALUES($1,$2,$3,'review','cut_over','old-digest',1,now(),2,'external','previous-ca')`, tenant, wave, batch); err != nil {
				t.Fatal(err)
			}
		}
	}, func(ctx context.Context, pool *pgxpool.Pool, _ int) {
		for _, tenant := range []string{tenantA, tenantB} {
			var legacy bool
			if err := pool.QueryRow(ctx, `SELECT reviewed_assignments IS NULL AND handoff_completed_at IS NULL FROM switching_waves WHERE tenant_id=$1 AND id=$2`, tenant, wave).Scan(&legacy); err != nil || !legacy {
				t.Fatalf("historical wave gained a reviewed request or completion: %v %v", legacy, err)
			}
		}
	})
}
