// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Retain old team receipts verbatim. Backfill only an opted-in, unanswered
// warning for the exact tenant, command and active certificate.
func TestMigration0628RecognizesOnlyMissingPersonalContact(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 628)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const tenant = "62800000-0000-4000-8000-000000000001"
	const other = "62800000-0000-4000-8000-000000000002"
	const leaf = "62800000-0000-4000-8000-0000000000c1"
	const alert = `{"kind":"certificate.expiry","detail":"certificate expiring within the alert window. No eligible personal contact. Check owner attestation, active members, permitted domains and backups."}`
	for _, id := range []string{tenant, other} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, id); err != nil {
			t.Fatal(err)
		}
		if id == tenant {
			if _, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,not_after)
 VALUES ($2,$1,'leaf','first',now()+interval '1 day'),
 ('62800000-0000-4000-8000-0000000000c2',$1,'disabled','second',now()+interval '1 day'),
 ('62800000-0000-4000-8000-0000000000c3',$1,'expired','third',now()-interval '1 day'),
 ('62800000-0000-4000-8000-0000000000c4',$1,'already','fourth',now()+interval '1 day')`, tenant, leaf); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO outbox(tenant_id,destination,idempotency_key,payload)
 VALUES ($1,'notification.expiry','expiry:62800000-0000-4000-8000-0000000000c2','{"detail":"certificate expiring within the alert window"}'),
 ($1,'notification.expiry','expiry:62800000-0000-4000-8000-0000000000c3',$2),
 ($1,'notification.expiry','expiry:62800000-0000-4000-8000-0000000000c4',$2),
 ($1,'notification.expiry_owner','expiry-person:62800000-0000-4000-8000-0000000000c4','{}'),
 ($1,'notification.expiry','expiry-unanswered:62800000-0000-4000-8000-0000000000c1',$2)`, id, []byte(alert)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO outbox(tenant_id,destination,idempotency_key,payload,status,delivered_at)
 VALUES ($1,'notification.expiry',$2,$3,'delivered',now())`, id, "expiry:"+leaf, []byte(alert)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	const snapshot = `SELECT id,tenant_id::text,destination,idempotency_key,encode(payload,'hex'),status,created_at,delivered_at FROM outbox ORDER BY id`
	n, digest := checksumQuery(t, ctx, pool, snapshot)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if after, sum := checksumQuery(t, ctx, pool, snapshot); n != 7 || after != n || sum != digest {
		t.Fatal("original outbox receipts changed during upgrade")
	}
	var total, exact int
	if err := pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE tenant_id=$1 AND expiry_certificate_id=$2 AND expiry_contact_checked_at=created_at)
 FROM outbox WHERE expiry_contact_checked_at IS NOT NULL`, tenant, leaf).Scan(&total, &exact); err != nil {
		t.Fatal(err)
	}
	if total != 1 || exact != 1 {
		t.Fatalf("pending warnings=%d eligible=%d, want one exact warning", total, exact)
	}
}
