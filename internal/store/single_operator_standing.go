// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
)

// operatorsSQL selects the people who hold a right in tenant $1: its members, and those whose
// last sign-in through an identity provider gave them a role, unless a member record decides
// their rights: it names a role or offboards them, as effectiveBrowserRoles reads it. $2 lists
// the built-in roles that lack the right. A role of the tenant's own holds it when one of its
// permissions is in $3 (authz.PermissionsGranting). A role that this tenant does not define
// counts, so that a request waits for somebody who might be able to decide it.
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
	             AND NOT own.permissions && $3::text[]))`
}

// othersWhoHoldTx lists, by subject, the first few people besides subject who hold right in the
// tenant. Subject under another name is not another person, and however many such names there
// are, they never hide somebody else: the rows are read until enough other people are found.
func othersWhoHoldTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, right authz.Permission, few int) ([]string, error) {
	rows, err := tx.Query(ctx, operatorsSQL+` ORDER BY subject`, tenantID, authz.BuiltinRolesLacking(right), authz.PermissionsGranting(right))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	others := []string{}
	for len(others) < few && rows.Next() {
		var holder string
		if err := rows.Scan(&holder); err != nil {
			return nil, err
		}
		if !authz.SameApprovalPrincipal(subject, holder) {
			others = append(others, holder)
		}
	}
	return others, rows.Err()
}

// holdersTx lists, by subject, the first limit people who hold right in the tenant.
func holdersTx(ctx context.Context, tx pgx.Tx, tenantID string, right authz.Permission, limit int) ([]string, error) {
	rows, err := tx.Query(ctx, operatorsSQL+` ORDER BY subject LIMIT $4`, tenantID, authz.BuiltinRolesLacking(right), authz.PermissionsGranting(right), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// singleOperatorModeTx reports whether the tenant's single-operator mode is on and applies. A
// tenant in zero-trust approval mode has no single-operator standing, whatever its setting
// says: its approvals come from its own approver.
func (s *Store) singleOperatorModeTx(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	if s.TenantApprovalPinned(tenantID) {
		return false, nil
	}
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT enabled FROM tenant_single_operator WHERE tenant_id = $1`, tenantID).Scan(&enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return enabled, err
}

// SingleOperatorStandingTx reports whether subject may approve their own request of this
// kind: the tenant has turned single-operator mode on, and nobody else holds the right that
// decides the kind (authz.ApprovalKind), and the tenant does not run zero-trust approval
// mode. A second person who holds the right ends the standing by existing; nothing has to be
// switched off. A person who holds other rights only does not.
func (s *Store) SingleOperatorStandingTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, kind authz.ApprovalKind) (bool, error) {
	if subject == "" {
		return false, nil
	}
	on, err := s.singleOperatorModeTx(ctx, tx, tenantID)
	if err != nil || !on {
		return false, err
	}
	return s.onlyDeciderTx(ctx, tx, tenantID, subject, kind)
}

// RequestSingleOperatorStandingTx is SingleOperatorStandingTx for one request.
// A change under a restricted secret project environment is decided only by
// those who may write there, so a person who is not a member does not end the
// standing of the one who is.
func (s *Store) RequestSingleOperatorStandingTx(ctx context.Context, tx pgx.Tx, subject string, r OperationApprovalRequest) (bool, error) {
	// A reviewer leaving after a request was opened must never let the
	// requester authorize continuous exports to ServiceNow alone.
	if r.ResourceKind == "cmdb_sync_instance" && r.Action == "enable" {
		return false, nil
	}
	kind := authz.ApprovalKindOf(r.ResourceKind, r.Action)
	name, secret := approvalresource.SecretName(r.ResourceKind, r.ResourceID, r.EvidenceRefs)
	parts := strings.SplitN(name, "/", 3)
	if !secret || len(parts) < 3 {
		return s.SingleOperatorStandingTx(ctx, tx, r.TenantID, subject, kind)
	}
	var restricted bool
	err := tx.QueryRow(ctx, `SELECT restricted FROM secret_project_environments
		 WHERE tenant_id = $1 AND project = $2 AND slug = $3`, r.TenantID, parts[0], parts[1]).Scan(&restricted)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !restricted) {
		return s.SingleOperatorStandingTx(ctx, tx, r.TenantID, subject, kind)
	}
	if err != nil {
		return false, err
	}
	on, err := s.singleOperatorModeTx(ctx, tx, r.TenantID)
	if err != nil || !on || subject == "" || kind.Right() == "" {
		return false, err
	}
	rows, err := tx.Query(ctx, `SELECT subject FROM secret_project_members
		 WHERE tenant_id = $1 AND project = $2 AND role = ANY($4::text[])
		   AND (cardinality(coalesce(environments, '{}')) = 0 OR $3 = ANY(environments))`,
		r.TenantID, parts[0], parts[1], []string{SecretProjectRoleDeveloper, SecretProjectRoleAdmin})
	if err != nil {
		return false, err
	}
	writers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	removed, err := s.removedWritersTx(ctx, tx, r.TenantID, parts[0], parts[1], subject)
	if err != nil {
		return false, err
	}
	writers = append(writers, removed...)
	holders, err := othersWhoHoldTx(ctx, tx, r.TenantID, subject, kind.Right(), math.MaxInt32)
	if err != nil {
		return false, err
	}
	return !slices.ContainsFunc(holders, func(holder string) bool { return slices.Contains(writers, holder) }), nil
}

// removedWritersTx lists the people whom subject took out of the writers of an
// environment within the last thirty days, by themselves or with a token or a run of
// their own.
func (s *Store) removedWritersTx(ctx context.Context, tx pgx.Tx, tenantID, project, environment, subject string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT subject, removed_by FROM secret_project_removed_writers
		 WHERE tenant_id = $1 AND project = $2 AND removed_at > $4
		   AND (cardinality(environments) = 0 OR $3 = ANY(environments))`,
		tenantID, project, environment, time.Now().UTC().Add(-removedWriterStanding))
	if err != nil {
		return nil, err
	}
	type removal struct{ Subject, RemovedBy string }
	removals, err := pgx.CollectRows(rows, pgx.RowToStructByPos[removal])
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, r := range removals {
		own, err := s.OwnRequestTx(ctx, tx, tenantID, r.RemovedBy, subject)
		if err != nil {
			return nil, err
		}
		if own {
			removed = append(removed, r.Subject)
		}
	}
	return removed, nil
}

// onlyDeciderTx reports whether nobody else holds the right that decides kind, or lost it by
// subject's hand (formerDecidersTx), whatever the tenant's setting says. Nobody is the only one for a kind that has no right.
func (s *Store) onlyDeciderTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, kind authz.ApprovalKind) (bool, error) {
	if kind.Right() == "" {
		return false, nil
	}
	others, err := othersWhoHoldTx(ctx, tx, tenantID, subject, kind.Right(), 1)
	if err != nil || len(others) > 0 {
		return false, err
	}
	former, err := s.formerDecidersTx(ctx, tx, tenantID, subject, kind)
	return err == nil && len(former) == 0, err
}

// OnlyOperator reports whether subject is the only one who can decide requests of this kind.
// Such a person needs single-operator mode for every approval of their own requests, and an
// installation that never turned it on has to be told so.
func (s *Store) OnlyOperator(ctx context.Context, tenantID, subject string, kind authz.ApprovalKind) (bool, error) {
	if subject == "" {
		return false, nil
	}
	var only bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		only, err = s.onlyDeciderTx(ctx, tx, tenantID, subject, kind)
		return err
	})
	return only, err
}

// OthersWhoDecide lists the first few people besides subject whom the tenant knows and who can
// decide requests of this kind. Somebody who has never signed in is not known yet.
func (s *Store) OthersWhoDecide(ctx context.Context, tenantID, subject string, kind authz.ApprovalKind, few int) ([]string, error) {
	var others []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		others, err = othersWhoHoldTx(ctx, tx, tenantID, subject, kind.Right(), few)
		return err
	})
	return others, err
}

// SingleOperatorStanding is SingleOperatorStandingTx in its own tenant read.
func (s *Store) SingleOperatorStanding(ctx context.Context, tenantID, subject string, kind authz.ApprovalKind) (bool, error) {
	var standing bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		standing, err = s.SingleOperatorStandingTx(ctx, tx, tenantID, subject, kind)
		return err
	})
	return standing, err
}

// KindStanding says, for one kind of request, whether the caller stands alone now and who
// else can decide it.
type KindStanding struct {
	Kind authz.ApprovalKind
	// Alone is SingleOperatorStandingTx for the caller.
	Alone bool
	// Others are the first few people besides the caller who can decide the kind, by name.
	Others []string
}

// SingleOperatorStandings reads the standing of subject for every kind of request, in one
// tenant read. Kinds that one right decides are read once.
func (s *Store) SingleOperatorStandings(ctx context.Context, tenantID, subject string) ([]KindStanding, error) {
	var out []KindStanding
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		on, err := s.singleOperatorModeTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		byRight := map[authz.Permission][]string{}
		for _, kind := range authz.ApprovalKinds() {
			others, read := byRight[kind.Right()]
			if !read {
				if others, err = othersWhoHoldTx(ctx, tx, tenantID, subject, kind.Right(), 3); err != nil {
					return err
				}
				byRight[kind.Right()] = others
			}
			former, err := s.formerDecidersTx(ctx, tx, tenantID, subject, kind)
			if err != nil {
				return err
			}
			out = append(out, KindStanding{Kind: kind, Alone: on && subject != "" && len(others) == 0 && len(former) == 0, Others: others})
		}
		return nil
	})
	return out, err
}

// SingleOperatorDiagnosis says why a tenant gives subject no single-operator standing.
type SingleOperatorDiagnosis struct {
	// Enabled is the tenant's setting.
	Enabled bool
	// ZeroTrust is true while the tenant's approvals come from its own approver.
	ZeroTrust bool
	// Operators are the subjects of the active members who can decide the kind of request,
	// the first few by name.
	Operators []string
	// SubjectOperates is true when subject is one of them.
	SubjectOperates bool
}

// DiagnoseSingleOperator reads what a refusal of subject's single-operator mark has to say:
// the setting, and who can decide requests of this kind.
func (s *Store) DiagnoseSingleOperator(ctx context.Context, tenantID, subject string, kind authz.ApprovalKind) (SingleOperatorDiagnosis, error) {
	d := SingleOperatorDiagnosis{ZeroTrust: s.TenantApprovalPinned(tenantID)}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT enabled FROM tenant_single_operator WHERE tenant_id = $1`, tenantID).Scan(&d.Enabled); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var err error
		d.Operators, err = holdersTx(ctx, tx, tenantID, kind.Right(), 4)
		return err
	})
	for _, operator := range d.Operators {
		if authz.SameApprovalPrincipal(subject, operator) {
			d.SubjectOperates = true
		}
	}
	return d, err
}

// ApproversBesides lists everybody who could approve a request of subject now: the people the
// tenant knows who hold the right of this kind, and the subjects of its usable API tokens
// that carry it. A token that subject minted for another name is subject's own.
func (s *Store) ApproversBesides(ctx context.Context, tenantID, subject string, kind authz.ApprovalKind) ([]string, error) {
	var others []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		people, err := othersWhoHoldTx(ctx, tx, tenantID, subject, kind.Right(), math.MaxInt32)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT subject FROM api_tokens
			 WHERE tenant_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
			   AND scopes && $2::text[] AND NOT (coalesce(delegated, false) AND minted_by = $3) ORDER BY 1`,
			tenantID, authz.PermissionsGranting(kind.Right()), subject)
		if err != nil {
			return err
		}
		tokens, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, holder := range tokens {
			known := slices.ContainsFunc(people, func(person string) bool { return authz.SameApprovalPrincipal(person, holder) })
			if !known && !authz.SameApprovalPrincipal(subject, holder) {
				people = append(people, holder)
			}
		}
		others = people
		return err
	})
	return others, err
}
