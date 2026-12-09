// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// resetServerTestRelations preserves TRUNCATE RESTART IDENTITY CASCADE for
// the package fixture. Replacing an empty heap and rebuilding all its indexes
// burns I/O on each new test. Under the same exclusive locks, an empty heap
// without an owned sequence or TRUNCATE trigger is already in its reset state.
func resetServerTestRelations(ctx context.Context, tx pgx.Tx, roots string) error {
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
		UNION SELECT edges.child FROM covered JOIN edges ON edges.parent=covered.id
	)
	SELECT array_agg(c.oid ORDER BY c.oid),
		string_agg(format('%I.%I',n.nspname,c.relname),',' ORDER BY c.oid)
	FROM covered JOIN pg_class c ON c.oid=covered.id JOIN pg_namespace n ON n.oid=c.relnamespace`, names).Scan(&ids, &locks)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE "+locks+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		return err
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
	if err != nil || needed == "" {
		return err
	}
	_, err = tx.Exec(ctx, "TRUNCATE "+needed+" RESTART IDENTITY CASCADE")
	return err
}
