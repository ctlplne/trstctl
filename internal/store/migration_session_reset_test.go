// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"trstctl.com/trstctl/internal/store"
)

// The migration runner's session settings (no statement timeout, a 60 s
// idle-in-transaction bound) stay with the runner: no pooled connection carries
// them afterwards. A full restore's long transaction on that connection was
// killed by the idle bound (SQLSTATE 25P03).
func TestMigrationReturnsItsConnectionWithThePoolsSettings(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, createFreshMigrationDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	pool := s.SystemPool()
	held := make([]*pgxpool.Conn, 0)
	defer func() {
		for _, c := range held {
			c.Release()
		}
	}()
	for i := int32(0); i < pool.Stat().TotalConns(); i++ {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
		var idle, statement string
		if err := conn.QueryRow(ctx, "SELECT current_setting('idle_in_transaction_session_timeout'), current_setting('statement_timeout')").Scan(&idle, &statement); err != nil {
			t.Fatal(err)
		}
		if idle != "0" || statement == "0" {
			t.Fatalf("pooled connection %d kept the migration session: idle_in_transaction_session_timeout=%s statement_timeout=%s", i, idle, statement)
		}
	}
}
