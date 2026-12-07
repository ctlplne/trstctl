// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

// Roles that let a member look but not operate. A member holding only these
// is not a second operator.
var singleOperatorObserverRoles = []string{"viewer", "auditor"}

// SingleOperatorStandingTx reports whether subject may approve their own
// request: the tenant has turned single-operator mode on, and no other active
// member holds a role that can operate the tenant, and the tenant does not
// run zero-trust approval mode. A second operator ends the
// standing by existing; nothing has to be switched off.
func (s *Store) SingleOperatorStandingTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) (bool, error) {
	if subject == "" {
		return false, nil
	}
	// A tenant in zero-trust approval mode has no single-operator standing,
	// whatever its setting says: its approvals come from its own approver.
	if s.TenantApprovalPinned(tenantID) {
		return false, nil
	}
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT enabled FROM tenant_single_operator WHERE tenant_id = $1`, tenantID).Scan(&enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || !enabled {
		return false, err
	}
	rows, err := tx.Query(ctx, `
		SELECT subject FROM tenant_members
		 WHERE tenant_id = $1 AND status <> 'offboarded'
		   AND EXISTS (SELECT 1 FROM unnest(roles) AS r WHERE r <> ALL($2::text[]))
		 ORDER BY subject LIMIT 3`, tenantID, singleOperatorObserverRoles)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var other string
		if err := rows.Scan(&other); err != nil {
			return false, err
		}
		if !authz.SameApprovalPrincipal(subject, other) {
			return false, nil
		}
	}
	return true, rows.Err()
}

// SingleOperatorStanding is SingleOperatorStandingTx in its own tenant read.
func (s *Store) SingleOperatorStanding(ctx context.Context, tenantID, subject string) (bool, error) {
	var standing bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		standing, err = s.SingleOperatorStandingTx(ctx, tx, tenantID, subject)
		return err
	})
	return standing, err
}
