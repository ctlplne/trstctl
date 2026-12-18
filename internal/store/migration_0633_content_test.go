// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Only a retained, linked final warning on a live leaf may start watching
// for a change of owner. Preserve the original delivery and response history.
func TestMigration0633KeepsUnansweredExpiryHistory(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 633)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const tenant = "63300000-0000-4000-8000-000000000001"
	const other = "63300000-0000-4000-8000-000000000002"
	const identity = "63300000-0000-4000-8000-000000000010"
	const live = "63300000-0000-4000-8000-0000000000c1"
	const expired = "63300000-0000-4000-8000-0000000000c2"
	const unrelated = "63300000-0000-4000-8000-0000000000c3"
	for _, id := range []string{tenant, other} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, id); err != nil {
			t.Fatal(err)
		}
		for _, leaf := range []string{live, expired, unrelated} {
			origin := "expiry-backup:" + leaf + ":1"
			warning := "expiry-unanswered:" + leaf
			if _, err := tx.Exec(ctx, `INSERT INTO outbox(tenant_id,destination,idempotency_key,payload,status,delivered_at)
 VALUES ($1,'notification.expiry',$2,'{"detail":"prior team warning"}','delivered',now())`, id, warning); err != nil {
				t.Fatal(err)
			}
			if id != tenant {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO certificates(id,tenant_id,subject,fingerprint,not_after)
 VALUES ($2,$1,'leaf',$3,now()+CASE WHEN $4 THEN interval '-1 day' ELSE interval '1 day' END)`, id, leaf, "fp-"+leaf, leaf == expired); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO outbox(tenant_id,destination,idempotency_key,payload,status,delivered_at,expiry_certificate_id,expiry_identity_id,expiry_owner_since_seq)
 VALUES ($1,'notification.expiry_owner',$2,'{"detail":"prior personal request"}','delivered',now(),$3,$4,33)`, id, origin, leaf, identity); err != nil {
				t.Fatal(err)
			}
			if leaf == unrelated {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO notification_responses(tenant_id,notice_key,certificate_id,owner_id,state,decided_at,actor_ref,next_key,last_event_sequence)
 VALUES ($1,$2,$3,'63300000-0000-4000-8000-000000000011','exhausted',now(),'',$4,45)`, id, origin, leaf, warning); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	const snapshot = `SELECT id,tenant_id::text,destination,idempotency_key,encode(payload,'hex'),status,created_at,delivered_at FROM outbox ORDER BY id`
	const decisions = `SELECT tenant_id::text,notice_key,certificate_id::text,owner_id::text,state,decided_at,actor_ref,next_key,last_event_sequence FROM notification_responses ORDER BY tenant_id,notice_key`
	n, digest := checksumQuery(t, ctx, pool, snapshot)
	count, history := checksumQuery(t, ctx, pool, decisions)
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	if after, sum := checksumQuery(t, ctx, pool, snapshot); n != 9 || after != n || digest != sum {
		t.Fatal("original delivery evidence changed")
	}
	if after, sum := checksumQuery(t, ctx, pool, decisions); count != 2 || after != count || history != sum {
		t.Fatal("original decisions changed")
	}
	var total, exact int
	if err := pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE o.tenant_id=$1 AND o.expiry_certificate_id=$2 AND o.expiry_identity_id=$3
 AND o.expiry_owner_since_seq=33 AND o.expiry_contact_checked_at=d.decided_at AND o.idempotency_key=$4)
 FROM outbox o LEFT JOIN notification_responses d ON d.tenant_id=o.tenant_id AND d.next_key=o.idempotency_key
 WHERE o.expiry_contact_checked_at IS NOT NULL`, tenant, live, identity, "expiry-unanswered:"+live).Scan(&total, &exact); err != nil {
		t.Fatal(err)
	}
	if total != 1 || exact != 1 {
		t.Fatalf("armed %d warnings, %d exact, want one eligible final warning", total, exact)
	}
}
