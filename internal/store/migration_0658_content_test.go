// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 0658, 0659 and 0664 add facts to certificates and to the cryptographic inventory: key size,
// signature algorithm, the profile of an enrollment, and who last saw an asset. Rows from before keep every value they had,
// and start with these unknown.
func TestMigrations0658And0659KeepRowsAndStartWithUnknownFacts(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 658)
	_, next := splitMigrationsAtVersion(t, 659)
	_, profile := splitMigrationsAtVersion(t, 664)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const tenant = "65800000-0000-4000-8000-000000000001"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range []string{
		`SELECT set_config('trstctl.tenant_id',$1,true)`,
		`INSERT INTO certificates(id,tenant_id,subject,sans,issuer,serial,fingerprint,key_algorithm,source,created_at)
			VALUES('65800000-0000-4000-8000-0000000000c1',$1,'CN=pre-658.example.test',ARRAY['pre-658.example.test'],'CN=CA','01','pre-658','RSA','discovery:network','2026-12-01T00:00:00Z')`,
		`INSERT INTO crypto_assets(id,tenant_id,signature,kind,location,algorithm,key_bits,strength,created_at,event_sequence,is_active)
			VALUES('65800000-0000-4000-8000-0000000000a1',$1,'certificate-key|app.example:443','certificate-key','app.example:443','RSA',1024,'weak','2026-12-01T00:00:00Z',7,true)`,
	} {
		if _, err := tx.Exec(ctx, seed, tenant); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const certificates = `SELECT (to_jsonb(c)-ARRAY['key_bits','signature_algorithm','issuance_profile'])::text FROM certificates c ORDER BY id`
	const assets = `SELECT (to_jsonb(a)-ARRAY['observed_by','last_observed_at'])::text FROM crypto_assets a ORDER BY id`
	certificateCount, certificateSum := checksumQuery(t, ctx, pool, certificates)
	assetCount, assetSum := checksumQuery(t, ctx, pool, assets)

	applyMigrationFiles(t, ctx, pool, []migrationFile{target, next, profile})

	if n, sum := checksumQuery(t, ctx, pool, certificates); certificateCount != 1 || n != certificateCount || sum != certificateSum {
		t.Errorf("a migration changed a certificate: %d/%s before, %d/%s after", certificateCount, certificateSum, n, sum)
	}
	if n, sum := checksumQuery(t, ctx, pool, assets); assetCount != 1 || n != assetCount || sum != assetSum {
		t.Errorf("a migration changed an asset: %d/%s before, %d/%s after", assetCount, assetSum, n, sum)
	}
	var unknown bool
	if err := pool.QueryRow(ctx, `SELECT c.key_bits=0 AND c.signature_algorithm='' AND c.issuance_profile='' AND a.observed_by='' AND a.last_observed_at IS NULL
		FROM certificates c JOIN crypto_assets a ON a.tenant_id=c.tenant_id WHERE c.tenant_id=$1`, tenant).Scan(&unknown); err != nil || !unknown {
		t.Errorf("a row from before the migrations claims facts that nobody saw: %v %v", unknown, err)
	}
}
