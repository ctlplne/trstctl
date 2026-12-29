// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Who may decide.
//
// Where two people decide, a command that gives, widens or accepts a right to decide checks
// what it would do and writes it under one lock of the organization, in one transaction.
// Without the lock, a grant and a redefinition of the same role each look before the other is
// written, and both find nothing to ask. A grant counts as written from the moment its
// command is recorded, although the member record follows later.
//
// Order of locks: first the locks of the members that the command is about, then this one.
// Whoever holds this one takes no member lock, so two commands cannot wait for each other.
// Nothing that issues or renews a certificate takes it.

// LockWhoMayDecideTx makes tx wait for its turn and holds the turn until tx ends.
func (s *Store) LockWhoMayDecideTx(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "who-may-decide\x1f"+tenantID); err != nil {
		return fmt.Errorf("store: take turns about who may decide: %w", err)
	}
	return nil
}

// RoleReachTx counts the people a change of the role reaches: those who hold it, and those
// whose grant of it is recorded and not yet in the member record.
func (s *Store) RoleReachTx(ctx context.Context, tx pgx.Tx, tenantID, role string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM (`+roleHoldersSQL+`) AS holders WHERE holders.tenant_id = $1) +
		(SELECT count(*) FROM tenant_member_upsert_commands c
		  WHERE c.tenant_id = $1 AND c.status = 'pending'
		    AND convert_from(c.event_payload, 'UTF8')::jsonb -> 'roles' ? $2::text
		    AND c.subject_ref <> ALL(ARRAY(SELECT m.subject_ref FROM tenant_members m
		          WHERE m.tenant_id = $1 AND $2 = ANY(m.roles) AND m.status <> 'offboarded')))`,
		tenantID, role).Scan(&n)
	return n, err
}
