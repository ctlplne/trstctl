// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
)

// The periodic sweep of an outbox with nothing to claim asks PostgreSQL once and leaves
// the delivery workers alone. A row that waits, or that a stopped worker left claimed,
// brings the whole sweep back.
func TestTheSweepOfAnIdleOutboxClaimsNothing(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	ctx := t.Context()
	const destination = "test.idle-outbox"
	set := func(sql string) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	set(`UPDATE outbox SET status='delivered', delivered_at=now() WHERE status<>'delivered'`)
	sweeps := func() (submitted int64) {
		t.Helper()
		total := func() (n int64) {
			for _, family := range outboxDispatchFamilies {
				if pool := h.srv.bulk.Pool(family.pool); pool != nil && family.eventKeyKind != 2 {
					stats := pool.Stats()
					n += stats.Submitted + stats.Rejected
				}
			}
			return n
		}
		before := total()
		h.srv.sweepOutbox(ctx)
		return total() - before
	}
	if h.srv.bulk.Pool(bulkhead.SubsystemOutbox) == nil {
		t.Fatal("the harness has no delivery workers")
	}
	if n := sweeps(); n != 0 {
		t.Errorf("the sweep of an idle outbox started %d claims", n)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := h.srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: h.tenant, Destination: destination,
			IdempotencyKey: "idle-sweep", Payload: []byte(`{}`)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := sweeps(); n < int64(len(outboxDispatchFamilies))-2 {
		t.Errorf("a waiting row brought back only %d claims", n)
	}
	for _, row := range []struct {
		state, sql string
		open       bool
	}{
		{"claimed", `UPDATE outbox SET status='processing', lease_until=now()+interval '1 hour' WHERE destination='` + destination + `'`, false},
		{"abandoned", `UPDATE outbox SET status='processing', lease_until=now()-interval '1 second' WHERE destination='` + destination + `'`, true},
		{"failed", `UPDATE outbox SET status='failed', lease_until=NULL WHERE destination='` + destination + `'`, false},
	} {
		time.Sleep(200 * time.Millisecond) // the claims of the sweep before
		set(row.sql)
		if open, err := h.srv.outbox.HasOpenWork(ctx); err != nil || open != row.open {
			t.Errorf("a %s row leaves the outbox open=%t (%v), want %t", row.state, open, err, row.open)
		}
	}
}
