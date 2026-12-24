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

// operatorsSQL selects the people who can operate tenant $1: its members, and those whose last
// sign-in through an identity provider gave them a role, unless a member record decides their
// rights: it names a role or offboards them, as effectiveBrowserRoles reads it. $2 lists built-in
// roles that do not count. A role of the tenant's own does not count while each of its permissions reads or is
// one of $3 (authz.ObserverPermissions): somebody who asks for certificates or answers notices
// could not decide a request that waits, so waiting for them would never end. A role that this
// tenant does not define counts.
var operatorsSQL = `
	SELECT m.subject FROM tenant_members m
	 WHERE m.tenant_id = $1 AND m.status <> 'offboarded' AND ` + rolesOperateSQL("m.roles") + `
	UNION
	SELECT p.subject FROM sso_people p
	 WHERE p.tenant_id = $1 AND p.roles_from = 'group_rule' AND ` + rolesOperateSQL("p.roles") + `
	   AND NOT EXISTS (SELECT 1 FROM tenant_members m WHERE m.tenant_id = $1 AND m.subject = p.subject
	         AND (m.status = 'offboarded' OR EXISTS (SELECT 1 FROM unnest(m.roles) AS named WHERE btrim(named) <> '')))`

func rolesOperateSQL(roles string) string {
	return `EXISTS (SELECT 1 FROM unnest(` + roles + `) AS held WHERE held <> ALL($2::text[])
	     AND NOT EXISTS (SELECT 1 FROM tenant_custom_roles own
	           WHERE own.tenant_id = $1 AND own.name = held AND own.deleted_at IS NULL
	             AND NOT EXISTS (SELECT 1 FROM unnest(own.permissions) AS allowed
	                   WHERE allowed !~ '[:.]read$' AND allowed <> ALL($3::text[]))))`
}

// SingleOperatorStandingTx reports whether subject may approve their own
// request: the tenant has turned single-operator mode on, and nobody else
// holds a role that can operate the tenant (operatorsSQL), and the tenant does not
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
	return onlyOperatorTx(ctx, tx, tenantID, subject)
}

// onlyOperatorTx reports whether nobody else holds a role that can operate the tenant,
// whatever its setting says.
func onlyOperatorTx(ctx context.Context, tx pgx.Tx, tenantID, subject string) (bool, error) {
	rows, err := tx.Query(ctx, operatorsSQL+` ORDER BY subject LIMIT 3`, tenantID, singleOperatorObserverRoles, authz.ObserverPermissions())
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

// OnlyOperator reports whether subject is the only one who can operate the tenant. Such a
// person needs single-operator mode for every approval of their own requests, and an
// installation that never turned it on has to be told so.
func (s *Store) OnlyOperator(ctx context.Context, tenantID, subject string) (bool, error) {
	if subject == "" {
		return false, nil
	}
	var only bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		only, err = onlyOperatorTx(ctx, tx, tenantID, subject)
		return err
	})
	return only, err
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

// SingleOperatorDiagnosis says why a tenant gives subject no single-operator standing.
type SingleOperatorDiagnosis struct {
	// Enabled is the tenant's setting.
	Enabled bool
	// ZeroTrust is true while the tenant's approvals come from its own approver.
	ZeroTrust bool
	// Operators are the subjects of the active members who can operate the tenant, the
	// first few by name.
	Operators []string
	// SubjectOperates is true when subject is one of them.
	SubjectOperates bool
}

// DiagnoseSingleOperator reads what a refusal of subject's single-operator mark has to say:
// the setting, and who can operate the tenant.
func (s *Store) DiagnoseSingleOperator(ctx context.Context, tenantID, subject string) (SingleOperatorDiagnosis, error) {
	d := SingleOperatorDiagnosis{ZeroTrust: s.TenantApprovalPinned(tenantID)}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT enabled FROM tenant_single_operator WHERE tenant_id = $1`, tenantID).Scan(&d.Enabled); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := tx.Query(ctx, operatorsSQL+` ORDER BY subject LIMIT 4`, tenantID, singleOperatorObserverRoles, authz.ObserverPermissions())
		if err != nil {
			return err
		}
		d.Operators, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	for _, operator := range d.Operators {
		if authz.SameApprovalPrincipal(subject, operator) {
			d.SubjectOperates = true
		}
	}
	return d, err
}
