// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// A signature names its key in a column of its own, so that the signatures of one key are
// found without reading every stored answer. Signatures from before get it from their answer,
// and so does a row that a writer which knows nothing of the column stores afterwards.
func TestMigration0741RecordsTheKeyOfEverySignature(t *testing.T) {
	ctx := t.Context()
	prefix, column := splitMigrationsAtVersion(t, 741)
	_, index := splitMigrationsAtVersion(t, 742)
	pool, err := pgxpool.New(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	applyMigrationFiles(t, ctx, pool, prefix)
	insert := func(tenant, operation string, response []byte) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO code_signing_operations (tenant_id, operation_id, idempotency_key, mode, request_hash,
			sealed_command, status, response, command_outbox_id, created_at, updated_at)
			VALUES ($1, $2, $2, 'key', 'h', '\x01', 'completed', $3, 1, now(), now())`, tenant, operation, response); err != nil {
			t.Fatal(err)
		}
	}
	insert(tenantA, "before", []byte(`{"key_id":"release"}`))
	insert(tenantB, "before", []byte(`{"key_id":"other"}`))
	insert(tenantA, "unreadable", []byte{0xff, 0x00})
	applyMigrationFiles(t, ctx, pool, []migrationFile{column, index})
	insert(tenantA, "after", []byte(`{"key_id":"release"}`))
	if _, err := pool.Exec(ctx, `UPDATE code_signing_operations SET response = $1 WHERE operation_id = 'unreadable'`,
		[]byte(`{"key_id":"late"}`)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ tenant, operation, key string }{
		{tenantA, "before", "release"}, {tenantB, "before", "other"}, {tenantA, "after", "release"}, {tenantA, "unreadable", "late"},
	} {
		var got string
		if err := pool.QueryRow(ctx, `SELECT coalesce(key_id, '') FROM code_signing_operations WHERE tenant_id = $1 AND operation_id = $2`,
			want.tenant, want.operation).Scan(&got); err != nil || got != want.key {
			t.Errorf("key of %s/%s = %q (%v), want %q", want.tenant, want.operation, got, err, want.key)
		}
	}
}
