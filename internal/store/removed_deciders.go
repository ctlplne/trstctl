// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

// noteRemovedSQL adds what one actor took from one person to what that actor took before.
const noteRemovedSQL = `
	ON CONFLICT (tenant_id, subject, removed_by) DO UPDATE
	   SET removed_at = EXCLUDED.removed_at, event_sequence = EXCLUDED.event_sequence,
	       roles = ARRAY(SELECT DISTINCT unnest(kept.roles || EXCLUDED.roles) ORDER BY 1),
	       permissions = ARRAY(SELECT DISTINCT unnest(kept.permissions || EXCLUDED.permissions) ORDER BY 1)
	 WHERE kept.event_sequence < EXCLUDED.event_sequence`

// removedByNobodyKnown stands for a removal that names no actor. It is in the namespace of
// the control plane (auth.ReservedSubjectPrefix), so no person has this name. Such a removal
// counts as done by everybody.
const removedByNobodyKnown = "trstctl:unnamed-remover"

// NoteRemovedRolesTx records the roles that a member event takes from subject. next are the
// roles that stay. It runs before the event changes the member.
func (s *Store) NoteRemovedRolesTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, next []string, by string, at time.Time, sequence uint64) error {
	if sequence == 0 {
		return nil
	}
	if by == "" {
		by = removedByNobodyKnown
	}
	if next == nil {
		next = []string{}
	}
	_, err := tx.Exec(ctx, `
		WITH taken AS (
			SELECT held.role, own.permissions AS own
			  FROM tenant_members m
			 CROSS JOIN LATERAL unnest(m.roles) AS held(role)
			  LEFT JOIN tenant_custom_roles own
			    ON own.tenant_id = $1 AND own.name = held.role AND own.deleted_at IS NULL
			 WHERE m.tenant_id = $1 AND m.subject = $2 AND m.status <> 'offboarded'
			   AND m.last_event_sequence < $6::bigint AND held.role <> ALL($3::text[]))
		INSERT INTO tenant_removed_deciders AS kept (tenant_id, subject, removed_by, removed_at, roles, permissions, event_sequence)
		SELECT $1, $2, $4, $5,
		       ARRAY(SELECT role FROM taken WHERE own IS NULL),
		       ARRAY(SELECT DISTINCT p FROM taken, unnest(taken.own) AS p),
		       $6::bigint
		 WHERE EXISTS (SELECT 1 FROM taken)`+noteRemovedSQL,
		tenantID, subject, next, by, at.UTC(), int64(sequence)) // #nosec G115 -- event sequences fit int64 (CWE-190)
	return err
}

// NoteRemovedRolePermissionsTx records what a change of a custom role takes from the people
// who hold it. next are the permissions the role keeps. It runs before the role changes.
func (s *Store) NoteRemovedRolePermissionsTx(ctx context.Context, tx pgx.Tx, tenantID, role string, next []string, by string, at time.Time, sequence uint64) error {
	if sequence == 0 {
		return nil
	}
	if by == "" {
		by = removedByNobodyKnown
	}
	if next == nil {
		next = []string{}
	}
	_, err := tx.Exec(ctx, `
		WITH lost AS (
			SELECT ARRAY(SELECT p FROM unnest(own.permissions) AS p WHERE p <> ALL($3::text[])) AS permissions
			  FROM tenant_custom_roles own
			 WHERE own.tenant_id = $1 AND own.name = $2 AND own.deleted_at IS NULL AND own.event_sequence < $6::bigint),
		holders AS (`+roleHoldersSQL+`)
		INSERT INTO tenant_removed_deciders AS kept (tenant_id, subject, removed_by, removed_at, roles, permissions, event_sequence)
		SELECT $1, holders.subject, $4, $5, '{}', lost.permissions, $6::bigint
		  FROM holders, lost WHERE cardinality(lost.permissions) > 0`+noteRemovedSQL,
		tenantID, role, next, by, at.UTC(), int64(sequence)) // #nosec G115 -- event sequences fit int64 (CWE-190)
	return err
}

// roleHoldersSQL selects the people in tenant $1 who hold role $2: members, and those whose
// last sign-in through an identity provider gave it, unless a member record decides.
const roleHoldersSQL = `
	SELECT m.tenant_id, m.subject FROM tenant_members m
	 WHERE m.tenant_id = $1 AND $2 = ANY(m.roles) AND m.status <> 'offboarded'
	UNION
	SELECT p.tenant_id, p.subject FROM sso_people p
	 WHERE p.tenant_id = $1 AND p.roles_from = 'group_rule' AND $2 = ANY(p.roles)
	   AND NOT EXISTS (SELECT 1 FROM tenant_members m WHERE m.tenant_id = $1 AND m.subject = p.subject
	         AND (m.status = 'offboarded' OR EXISTS (SELECT 1 FROM unnest(m.roles) AS named WHERE btrim(named) <> '')))`

// countsFormerDeciders names the kinds of request that change who may decide, what decides,
// or what stands as evidence. For these a person whom the requester took the right from
// still counts.
func countsFormerDeciders(kind authz.ApprovalKind) bool {
	switch kind {
	case authz.ApprovalAccessChanges, authz.ApprovalPolicyRules, authz.ApprovalPrivacyErasure, authz.ApprovalEvidenceControls:
		return true
	}
	return false
}

// formerDecidersTx lists the people from whom subject took the right that decides kind
// within the last thirty days, by themselves or with a token or a run of their own.
func (s *Store) formerDecidersTx(ctx context.Context, tx pgx.Tx, tenantID, subject string, kind authz.ApprovalKind) ([]string, error) {
	right := kind.Right()
	if subject == "" || right == "" || !countsFormerDeciders(kind) {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT r.subject, r.removed_by FROM tenant_removed_deciders r
		 WHERE r.tenant_id = $1 AND r.removed_at > $4
		   AND (`+rolesOperateSQL("r.roles")+` OR r.permissions && $3::text[])
		 ORDER BY r.subject`,
		tenantID, authz.BuiltinRolesLacking(right), authz.PermissionsGranting(right), time.Now().UTC().Add(-removedWriterStanding))
	if err != nil {
		return nil, err
	}
	type removal struct{ Subject, RemovedBy string }
	removals, err := pgx.CollectRows(rows, pgx.RowToStructByPos[removal])
	if err != nil {
		return nil, err
	}
	var former []string
	for _, r := range removals {
		own := r.RemovedBy == removedByNobodyKnown
		if !own {
			if own, err = s.OwnRequestTx(ctx, tx, tenantID, r.RemovedBy, subject); err != nil {
				return nil, err
			}
		}
		if own && !authz.SameApprovalPrincipal(subject, r.Subject) && !slices.Contains(former, r.Subject) {
			former = append(former, r.Subject)
		}
	}
	return former, nil
}

// OthersWhoCouldDecide is OthersWhoDecide with the people whom subject took the right from.
func (s *Store) OthersWhoCouldDecide(ctx context.Context, tenantID, subject string, kind authz.ApprovalKind, few int) ([]string, error) {
	var others []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		if others, err = othersWhoHoldTx(ctx, tx, tenantID, subject, kind.Right(), few); err != nil {
			return err
		}
		former, err := s.formerDecidersTx(ctx, tx, tenantID, subject, kind)
		for _, person := range former {
			if !slices.Contains(others, person) {
				others = append(others, person)
			}
		}
		return err
	})
	return others, err
}
