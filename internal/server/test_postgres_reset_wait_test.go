// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestServerFixtureResetIdentifiesALockedTable(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	pool := st.SystemPool()
	if _, err := pool.Exec(ctx, "CREATE TABLE fixture_reset_wait(id int)"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Exec(ctx, "DROP TABLE fixture_reset_wait"); err != nil {
			t.Error(err)
		}
	}()
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, "LOCK TABLE fixture_reset_wait IN ACCESS SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	reset, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reset.Rollback(ctx) }()
	pid := reset.Conn().PgConn().PID()
	waiter, cancel := context.WithTimeout(ctx, 5*time.Second)
	result := make(chan error, 1)
	go func() { result <- resetServerTestRelations(waiter, reset, "fixture_reset_wait") }()
	defer func() {
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "lock fixture tables (count=1)") {
			t.Errorf("locked reset returned %v", err)
		}
	}()
	// Wait for PostgreSQL itself to register the blocker before sampling it.
	for {
		var blocked bool
		if err := pool.QueryRow(waiter, "SELECT $2::integer=ANY(pg_blocking_pids($1))",
			pid, holder.Conn().PgConn().PID()).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if sample := fixtureResetWait(waiter, pool, pid); sample != "backend state=active wait=Lock/relation blockers=1" {
		t.Errorf("blocked fixture sample = %q", sample)
	}
}
