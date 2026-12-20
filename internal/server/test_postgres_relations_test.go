// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// resetServerTestRelations preserves TRUNCATE RESTART IDENTITY CASCADE for
// the package fixture. Replacing an empty heap and rebuilding all its indexes
// burns I/O on each new test. Under the same exclusive locks, an empty heap
// without an owned sequence or TRUNCATE trigger is already in its reset state.
func resetServerTestRelations(ctx context.Context, tx pgx.Tx, roots string) error {
	return resetFixtureRelations(ctx, tx, roots, false)
}

// Only the package's disposable database opts into all tenant tables. A
// targeted reset of a named fixture must stay within that table's closure.
func resetFixtureRelations(ctx context.Context, tx pgx.Tx, roots string, allTenantTables bool) error {
	names := strings.Split(roots, ",")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	var ids []uint32
	var locks string
	// Enumerate the full dependency closure first. A nullable child may hold
	// data when its parent is empty, and partitions participate in a truncate.
	err := tx.QueryRow(ctx, `WITH RECURSIVE edges(parent,child) AS (
		SELECT confrelid,conrelid FROM pg_constraint WHERE contype='f'
		UNION ALL SELECT inhparent,inhrelid FROM pg_inherits
	), covered(id) AS (
		SELECT name::regclass::oid FROM unnest($1::text[]) AS roots(name)
		UNION
		SELECT c.oid FROM pg_class c
		JOIN pg_namespace n ON n.oid=c.relnamespace
		JOIN pg_attribute a ON a.attrelid=c.oid
		WHERE $2 AND n.nspname IN ('public','trstctl_recovery') AND c.relkind IN ('r','p')
		AND a.attname='tenant_id' AND a.attnum>0 AND NOT a.attisdropped
		UNION SELECT edges.child FROM covered JOIN edges ON edges.parent=covered.id
	)
	SELECT array_agg(c.oid ORDER BY c.oid),
		string_agg(format('%I.%I',n.nspname,c.relname),',' ORDER BY c.oid)
	FROM covered JOIN pg_class c ON c.oid=covered.id JOIN pg_namespace n ON n.oid=c.relnamespace`, names, allTenantTables).Scan(&ids, &locks)
	if err != nil {
		return fmt.Errorf("resolve fixture tables: %w", err)
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE "+locks+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		return fmt.Errorf("lock fixture tables (count=%d): %w", len(ids), err)
	}
	// This query runs after acquiring the locks. Physical zero length is an
	// exact emptiness check on a PostgreSQL heap, independent of ANALYZE.
	var needed string
	err = tx.QueryRow(ctx, `SELECT coalesce(string_agg(format('%I.%I',n.nspname,c.relname),',' ORDER BY c.oid),'')
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE c.oid=ANY($1::oid[]) AND (c.relkind<>'r' OR pg_relation_size(c.oid)>0 OR EXISTS (
			SELECT 1 FROM pg_depend d JOIN pg_class seq ON seq.oid=d.objid AND seq.relkind='S'
			WHERE d.refclassid='pg_class'::regclass AND d.classid='pg_class'::regclass
			AND d.refobjid=c.oid AND d.deptype IN ('a','i')
		) OR EXISTS (
			SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND (t.tgtype::integer & 32)<>0
		))`, ids).Scan(&needed)
	if err != nil {
		return fmt.Errorf("inspect %d locked fixture tables: %w", len(ids), err)
	}
	if needed == "" {
		return nil
	}
	if _, err := tx.Exec(ctx, "TRUNCATE "+needed+" RESTART IDENTITY CASCADE"); err != nil {
		return fmt.Errorf("truncate fixture tables: %w", err)
	}
	return nil
}

// watchFixtureReset samples the resetting PostgreSQL backend halfway through
// its deadline. Cancellation removes that backend's wait from pg_stat_activity,
// so collecting this only after a timeout would lose the blocking evidence.
func watchFixtureReset(ctx context.Context, pool *pgxpool.Pool, pid uint32, after time.Duration) func() string {
	done := make(chan string, 1)
	timer := time.AfterFunc(after, func() {
		probe, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		done <- fixtureResetWait(probe, pool, pid)
	})
	return func() string {
		if timer.Stop() {
			return ""
		}
		return <-done
	}
}

func fixtureResetWait(ctx context.Context, pool *pgxpool.Pool, pid uint32) string {
	var state, kind, event string
	var blockers int
	err := pool.QueryRow(ctx, `SELECT state, coalesce(wait_event_type,''), coalesce(wait_event,''),
        cardinality(pg_blocking_pids(pid)) FROM pg_stat_activity
        WHERE pid=$1 AND datname=current_database()`, pid).Scan(&state, &kind, &event, &blockers)
	if err != nil {
		return fmt.Sprintf("backend wait sample unavailable: %v", err)
	}
	return fmt.Sprintf("backend state=%s wait=%s/%s blockers=%d", state, kind, event, blockers)
}
