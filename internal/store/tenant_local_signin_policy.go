// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
)

type LocalSigninPolicy struct {
	Enabled bool
	// LastDisabledID is the last disable event's opaque ID. Re-enabling keeps
	// it, so a signed cookie issued before the disable never regains access.
	LastDisabledID string
}

func (s *Store) LocalSigninPolicyFor(ctx context.Context, tenantID string) (LocalSigninPolicy, error) {
	var p LocalSigninPolicy
	err := s.tenantQueryRow(ctx, tenantID, `SELECT enabled,last_disabled_id FROM tenant_local_signin_policy WHERE tenant_id=$1`, []any{tenantID}, func(row pgx.Row) error {
		return row.Scan(&p.Enabled, &p.LastDisabledID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalSigninPolicy{Enabled: true}, nil
	}
	return p, err
}

// LockLocalSigninSettingTx serializes the first change too, when no row
// exists to lock yet. The event and its projection commit under this fence.
func (s *Store) LockLocalSigninSettingTx(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	policy, err := s.LockLocalSigninPolicyTx(ctx, tx, tenantID)
	return policy.Enabled, err
}

// LockLocalSigninPolicyTx returns the enabled setting and the last disabling
// event under one fence, including for a tenant that still uses the default.
func (s *Store) LockLocalSigninPolicyTx(ctx context.Context, tx pgx.Tx, tenantID string) (LocalSigninPolicy, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "local-signin-policy/"+tenantID); err != nil {
		return LocalSigninPolicy{}, err
	}
	var policy LocalSigninPolicy
	err := tx.QueryRow(ctx, `SELECT enabled,last_disabled_id FROM tenant_local_signin_policy WHERE tenant_id=$1`, tenantID).Scan(&policy.Enabled, &policy.LastDisabledID)
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalSigninPolicy{Enabled: true}, nil
	}
	return policy, err
}

func (s *Store) ApplyLocalSigninPolicyTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string, seq uint64, enabled bool) error {
	if eventID == "" {
		return errors.New("store: local sign-in policy change needs its source event")
	}
	_, err := tx.Exec(ctx, `INSERT INTO tenant_local_signin_policy AS current
		(tenant_id,enabled,last_disabled_id,event_sequence,last_disabled_sequence)
		VALUES ($1,$2,CASE WHEN $2 THEN '' ELSE $3 END,$4,CASE WHEN $2 THEN 0 ELSE $4::bigint END)
		ON CONFLICT(tenant_id) DO UPDATE SET
		  enabled=CASE WHEN EXCLUDED.event_sequence > current.event_sequence THEN EXCLUDED.enabled ELSE current.enabled END,
		  event_sequence=GREATEST(current.event_sequence,EXCLUDED.event_sequence),
		  last_disabled_id=CASE WHEN NOT EXCLUDED.enabled AND (current.last_disabled_id='' OR EXCLUDED.last_disabled_sequence > current.last_disabled_sequence)
		                        THEN EXCLUDED.last_disabled_id ELSE current.last_disabled_id END,
		  last_disabled_sequence=GREATEST(current.last_disabled_sequence,EXCLUDED.last_disabled_sequence)
		WHERE EXCLUDED.event_sequence > current.event_sequence
		   OR (NOT EXCLUDED.enabled AND (current.last_disabled_id='' OR EXCLUDED.last_disabled_sequence > current.last_disabled_sequence))`, tenantID, enabled, eventID, seq)
	return err
}

var ErrLocalSigninDisabled = errors.New("local sign-in is disabled or its policy changed during sign-in")

var ErrLocalSigninBackupAdmin = errors.New("sign in once as another active administrator through a configured identity provider before disabling local sign-in")

// CheckLocalSigninBackupAdminTx takes the member command lock before the final
// read. A reserved offboard or demotion cannot count as recovery access.
func (s *Store) CheckLocalSigninBackupAdminTx(ctx context.Context, tx pgx.Tx, tenantID, actor string, sources []string) error {
	for _, source := range sources {
		if !ValidMemberLoginSource(source) || source == "local" {
			return ErrLocalSigninBackupAdmin
		}
	}
	if actor == "" || len(sources) == 0 {
		return ErrLocalSigninBackupAdmin
	}
	rows, err := tx.Query(ctx, `SELECT subject FROM tenant_members m
		WHERE m.tenant_id=$1 AND status='active' AND 'admin'=ANY(roles) AND login_source=ANY($2::text[])
		AND NOT EXISTS(SELECT 1 FROM tenant_member_offboard_commands c WHERE c.tenant_id=m.tenant_id AND c.subject_ref=m.subject_ref AND c.status='pending')
		AND NOT EXISTS(SELECT 1 FROM tenant_member_upsert_commands c WHERE c.tenant_id=m.tenant_id AND c.subject_ref=m.subject_ref AND c.status='pending')
		ORDER BY subject`, tenantID, sources)
	if err != nil {
		return err
	}
	backup := ""
	for rows.Next() {
		var candidate string
		if err := rows.Scan(&candidate); err != nil {
			rows.Close()
			return err
		}
		if !authz.SameEmergencyPrincipal(actor, candidate) {
			backup = candidate
			break
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if backup == "" {
		return ErrLocalSigninBackupAdmin
	}
	// Use the same lock order as multi-subject token and membership commands.
	subjects := []string{actor, backup}
	slices.Sort(subjects)
	for _, subject := range subjects {
		if err := s.LockTenantMemberSubjectTx(ctx, tx, tenantID, subject); err != nil {
			return err
		}
	}
	var eligible bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_members m
		WHERE m.tenant_id=$1 AND m.subject=$2 AND m.status='active' AND 'admin'=ANY(m.roles) AND m.login_source=ANY($3::text[])
		AND NOT EXISTS(SELECT 1 FROM tenant_member_offboard_commands c WHERE c.tenant_id=m.tenant_id AND c.subject_ref=m.subject_ref AND c.status='pending')
		AND NOT EXISTS(SELECT 1 FROM tenant_member_upsert_commands c WHERE c.tenant_id=m.tenant_id AND c.subject_ref=m.subject_ref AND c.status='pending')
		FOR SHARE OF m)`, tenantID, backup, sources).Scan(&eligible)
	if err != nil {
		return err
	}
	if !eligible {
		return ErrLocalSigninBackupAdmin
	}
	return nil
}
