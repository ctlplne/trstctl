// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

func TestTenantMemberProjectionLockUsesSeparateKeySpace(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		member := store.TenantMember{
			TenantID: tenantA, Subject: "member-lock-space@example.test",
			Source: "test", CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
		if err := s.ApplyTenantMemberUpsertedTx(ctx, tx, member); err != nil {
			return err
		}
		var separateLocks int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks
			WHERE locktype = 'advisory' AND pid = pg_backend_pid()
			  AND mode = 'ExclusiveLock' AND granted AND objsubid = 2`).Scan(&separateLocks); err != nil {
			return err
		}
		if separateLocks != 1 {
			t.Fatalf("tenant member projection locks in separate key space = %d, want 1", separateLocks)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
