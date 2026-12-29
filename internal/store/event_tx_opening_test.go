// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The transaction of an event has its history barrier, its commit lock and its owner's
// marker from its BEGIN on, and binding an owner to it asks PostgreSQL nothing.
func TestAnEventTransactionOpensWithItsLocks(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const tenant = "5b000000-0000-4000-8000-0000000000a1"
	if err := s.WithTenantEvent(t.Context(), tenant, func(ctx context.Context, tx pgx.Tx) error {
		var locks int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND mode = 'ShareLock'
			AND (classid::bigint << 32) + objid::bigint = ANY($1)`, []int64{store.HistoryRewriteBarrierAdvisoryLockKey, store.KeyStateCommitLockKeyForTest}).Scan(&locks); err != nil {
			return err
		}
		if locks != 2 {
			t.Errorf("the transaction holds %d of its two locks", locks)
		}
		tracer.take()
		owned, err := s.BindKeyStateOwnerTx(ctx, tx, tenant, store.KeyStateShared)
		if err != nil {
			return err
		}
		if sent := tracer.take(); len(sent) != 0 {
			t.Errorf("binding the owner sent %q", sent)
		}
		if err := s.RequireKeyStateOwnerTx(owned, tx, tenant, store.KeyStateShared); err != nil {
			t.Errorf("the owner bound at the BEGIN: %v", err)
		}
		again, err := s.BindKeyStateOwnerTx(ctx, tx, tenant, store.KeyStateShared)
		if err != nil {
			return err
		}
		if err := s.RequireKeyStateOwnerTx(again, tx, tenant, store.KeyStateShared); err != nil {
			t.Errorf("the second owner: %v", err)
		}
		if err := s.RequireKeyStateOwnerTx(owned, tx, tenant, store.KeyStateShared); !errors.Is(err, store.ErrKeyStateOwnerUnavailable) {
			t.Errorf("the first owner after the second was bound: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// While the log is cut over, the transaction begins without the barrier and gives up where it
// needs it, with the error that says so.
func TestAnEventTransactionDuringACutover(t *testing.T) {
	_ = newStore(t)
	tracer := &setupTracer{}
	s, err := store.Open(t.Context(), testDSN, store.WithQueryTracer(tracer))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cutover, err := s.SystemPool().Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer cutover.Release()
	if _, err := cutover.Exec(t.Context(), `SELECT pg_advisory_lock($1)`, store.HistoryRewriteBarrierAdvisoryLockKey); err != nil {
		t.Fatal(err)
	}
	const tenant = "5b000000-0000-4000-8000-0000000000a2"
	tracer.take()
	ran := false
	err = s.WithTenantEvent(t.Context(), tenant, func(ctx context.Context, tx pgx.Tx) error {
		ran = true
		if begins := slices.DeleteFunc(tracer.take(), func(sql string) bool { return !strings.HasPrefix(sql, "BEGIN") }); len(begins) != 2 {
			t.Errorf("the transaction began %d times: %q", len(begins), begins)
		}
		if _, err := s.BindKeyStateOwnerTx(ctx, tx, tenant, store.KeyStateShared); err != nil {
			t.Errorf("bind an owner without the opening: %v", err)
		}
		return store.NewHistoryRewriteCoordinator(s).WithRead(ctx, func(context.Context) error { return nil })
	})
	if !ran || !errors.Is(err, store.ErrPrivacyHistoryOperationActive) {
		t.Fatalf("an event during a cutover: ran %v, %v; want it refused by name", ran, err)
	}
	if _, err := cutover.Exec(t.Context(), `SELECT pg_advisory_unlock($1)`, store.HistoryRewriteBarrierAdvisoryLockKey); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenantEvent(t.Context(), tenant, func(ctx context.Context, _ pgx.Tx) error {
		return store.NewHistoryRewriteCoordinator(s).WithRead(ctx, func(context.Context) error { return nil })
	}); err != nil {
		t.Fatalf("an event after the cutover: %v", err)
	}
}
