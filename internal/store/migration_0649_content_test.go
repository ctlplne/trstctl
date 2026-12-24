// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Certificates that a protocol client replaced before the projection began to supersede them
// are superseded once, at the recording of the first certificate that replaced them, even if that
// one was revoked since. A revoked one stays revoked, and what another tenant, another protocol,
// a crypto migration or nobody renews is left alone.
func TestMigration0649SupersedesWhatItsClientReplaced(t *testing.T) {
	ctx := t.Context()
	prefix, target := splitMigrationsAtVersion(t, 649)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	const tenant = "64900000-0000-4000-8000-000000000001"
	const other = "64900000-0000-4000-8000-000000000002"
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	hours := func(h int) time.Time { return base.Add(time.Duration(h) * time.Hour) }
	n := 0
	name := "device"
	insert := func(tenantID, label, source, key, status string, start, recorded int, provenance string) {
		t.Helper()
		n++
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenantID); err != nil {
			t.Fatal(err)
		}
		fingerprint := fmt.Sprintf("%064x", n)
		if _, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, sans, fingerprint, source, issuance_idempotency_key, status, not_before, not_after, created_at)
			VALUES ($1, $2, '', ARRAY[$10||'.example.test'], $3, $4, $5, $6, $7, $8, $9)`,
			fmt.Sprintf("64900000-0000-4000-8000-%012d", n), tenantID, fingerprint, source, key, status, hours(start), hours(start+72), hours(recorded), name); err != nil {
			t.Fatal(err)
		}
		if provenance != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO kubernetes_certificate_provenance
				(tenant_id, cluster_id, namespace, request_name, request_uid, certificate_name, certificate_uid, fingerprint, controller_id, report_id, observed_at, event_sequence)
				VALUES ($1, 'sha256:'||repeat('b', 64), 'default', 'request', $2, 'cert', $3, $4, gen_random_uuid(), gen_random_uuid(), $5, 1)`,
				tenantID, "uid-"+label, provenance, fingerprint, hours(recorded)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[string]string{}
	add := func(tenantID, label, source, key, status string, start, recorded int, provenance string) {
		insert(tenantID, label, source, key, status, start, recorded, provenance)
		ids[label] = fmt.Sprintf("64900000-0000-4000-8000-%012d", n)
	}
	add(tenant, "revoked", "protocol:est", "protocol-issue:est:0", "revoked", -120, -120, "")
	add(tenant, "first", "protocol:est", "protocol-issue:est:1", "active", -100, -100, "")
	add(tenant, "second", "protocol:est", "protocol-issue:est:2", "active", -52, -52, "")
	add(tenant, "third", "protocol:est", "protocol-issue:est:3", "active", -4, -4, "")
	add(tenant, "scep", "protocol:scep", "protocol-issue:scep:1", "active", -100, -100, "")
	add(tenant, "manual", "protocol:est", "", "active", -100, -100, "")
	add(tenant, "attested", "protocol:est", "attested-issue:1", "active", -100, -100, "")
	add(other, "other-tenant", "protocol:est", "protocol-issue:est:9", "active", -100, -100, "")
	add(tenant, "k-old", "issued", "", "active", -60, -60, "object")
	add(tenant, "k-new", "issued", "", "active", -10, -9, "object")
	name = "other" // the same protocol, another device; its successor was revoked
	add(tenant, "other-old", "protocol:est", "protocol-issue:est:5", "active", -100, -100, "")
	add(tenant, "other-new", "protocol:est", "protocol-issue:est:6", "revoked", -30, -30, "")
	name = "site" // a crypto migration's certificate replaces nothing by its name
	add(tenant, "site-old", "protocol:acme", "protocol-issue:acme:7", "active", -100, -100, "")
	add(tenant, "site-migrated", "protocol:acme", "protocol-issue:pqc-migration:run:asset", "active", -30, -30, "")
	// The tenant's certificates were all written in order, up to sequence 7.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE certificate_metadata_watermarks SET latest_sequence = 7, unknown_write = false WHERE tenant_id = $1`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	applyMigrationFiles(t, ctx, pool, []migrationFile{target})
	for label, want := range map[string]struct {
		status string
		at     *time.Time
	}{
		"revoked": {"revoked", nil}, "first": {"superseded", ptr(hours(-52))}, "second": {"superseded", ptr(hours(-4))}, "third": {"active", nil},
		"scep": {"active", nil}, "manual": {"active", nil}, "attested": {"active", nil}, "other-tenant": {"active", nil},
		"k-old": {"superseded", ptr(hours(-9))}, "k-new": {"active", nil},
		"other-old": {"superseded", ptr(hours(-30))}, "other-new": {"revoked", nil}, "site-old": {"active", nil}, "site-migrated": {"active", nil},
	} {
		var status string
		var at *time.Time
		if err := pool.QueryRow(ctx, `SELECT status, renewed_at FROM certificates WHERE id = $1`, ids[label]).Scan(&status, &at); err != nil {
			t.Fatal(err)
		}
		if status != want.status || (want.at == nil) != (at == nil) || (at != nil && !at.Equal(*want.at)) {
			t.Errorf("%s: status %s renewed %v; want %s renewed %v", label, status, at, want.status, want.at)
		}
	}
	var latest int64
	var unknown bool
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT latest_sequence, unknown_write FROM certificate_metadata_watermarks WHERE tenant_id = $1`, tenant).Scan(&latest, &unknown); err != nil || latest != 7 || unknown {
		t.Errorf("the tenant's certificate order is %d, unknown %t, %v; want it untouched", latest, unknown, err)
	}
}

func ptr[T any](v T) *T { return &v }
