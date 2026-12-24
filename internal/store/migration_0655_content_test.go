// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 0655, 0656 and 0659 add facts to certificates and to the cryptographic inventory: key size,
// signature algorithm, the profile of an enrollment, and who last saw an asset. Rows from before keep every value they had,
// and start with these unknown.
func TestMigrations0655And0656KeepRowsAndStartWithUnknownFacts(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 655)
	_, next := splitMigrationsAtVersion(t, 656)
	_, profile := splitMigrationsAtVersion(t, 659)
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
			VALUES('65800000-0000-4000-8000-0000000000c1',$1,'CN=pre-655.example.test',ARRAY['pre-655.example.test'],'CN=CA','01','pre-655','RSA','discovery:network','2026-12-01T00:00:00Z')`,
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

// 0657 remembers in which urgency a message named a finding. A finding from before was named
// by nobody as far as the column knows, and keeps everything else.
func TestMigration0657KeepsFindingsAndStartsWithNoneReported(t *testing.T) {
	ctx := context.Background()
	prefix, target := splitMigrationsAtVersion(t, 657)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)

	const (
		tenant = "66000000-0000-4000-8000-000000000001"
		source = "66000000-0000-4000-8000-0000000000b1"
		run    = "66000000-0000-4000-8000-0000000000b2"
	)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`SELECT set_config('trstctl.tenant_id',$1,true)`, []any{tenant}},
		{`INSERT INTO discovery_sources(tenant_id,id,kind,name,created_at,updated_at) VALUES($1,$2,'network','edge',now(),now())`, []any{tenant, source}},
		{`INSERT INTO discovery_runs(tenant_id,id,source_id,status,created_at) VALUES($1,$2,$3,'succeeded',now())`, []any{tenant, run, source}},
		{`INSERT INTO discovery_findings(tenant_id,id,source_id,run_id,kind,ref,provenance,fingerprint,risk_score,metadata,discovered_at)
			VALUES($1,'66000000-0000-4000-8000-0000000000f1',$2,$3,'x509_certificate','app.example:443','network-relay:edge:app.example:443','ab',90,'{}',now())`, []any{tenant, source, run}},
	} {
		if _, err := tx.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	const findings = `SELECT (to_jsonb(f)-'alert_reported')::text FROM discovery_findings f ORDER BY id`
	count, sum := checksumQuery(t, ctx, pool, findings)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if n, after := checksumQuery(t, ctx, pool, findings); count != 1 || n != count || after != sum {
		t.Errorf("0657 changed a finding: %d/%s before, %d/%s after", count, sum, n, after)
	}
	var reported string
	if err := pool.QueryRow(ctx, `SELECT alert_reported FROM discovery_findings WHERE tenant_id=$1`, tenant).Scan(&reported); err != nil || reported != "" {
		t.Errorf("a finding from before the migration counts as reported in %q (%v)", reported, err)
	}
}
