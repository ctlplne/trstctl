// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"
	"trstctl.com/trstctl/internal/accessweb"

	"github.com/jackc/pgx/v5"
)

var ErrPAMTargetNotFound = errors.New("store: PAM target not found")

type PAMTarget struct {
	AllowPersonalSessions                bool
	TenantID, TargetType, ID, ProviderID string
	AllowedRoles                         []string
	Host                                 string
	Port                                 int
	Principals                           []string
	Enabled                              bool
	RegisteredBy                         string
	RegisteredAt                         time.Time
	DisabledBy, DisabledReason           string
	DisabledAt                           *time.Time
	// GatewayAgentID (A254) names the gateway-role agent that serves this
	// target and GatewayAddress where clients reach it (host:port); a session
	// to the target is delivered through that gateway only.
	GatewayAgentID, GatewayAddress string
	// HostKeyFingerprints (A254) pin the SSH host keys a gateway accepts from
	// an SSH target (SHA256:...).
	HostKeyFingerprints []string
	// AccountSecret (A261) names the application secret holding the vaulted
	// account a database target's sessions sign in as; empty leases per
	// session.
	AccountSecret string
	// Folder (A261 part 3) names the folder the target belongs to, whose
	// access template its requests take; empty for none.
	Folder string
	// Web (A273) is a web console target's route; nil for other types.
	Web *accessweb.Route
	// Revision counts the target's saves; UpdatedAt is the last change after
	// registration, nil for a target never changed.
	Revision  int64
	UpdatedAt *time.Time
}

const pamTargetColumns = `tenant_id::text, target_type, id, provider_id, allowed_roles,
    host, port, principals, enabled, registered_by, registered_at,
    disabled_by, disabled_reason, disabled_at, COALESCE(gateway_agent_id::text, ''), gateway_address, host_key_fingerprints, account_secret, folder, web_route, COALESCE(allow_personal_sessions, false), COALESCE(revision, 1), updated_at`

func scanPAMTarget(row pgx.Row) (PAMTarget, error) {
	var rec PAMTarget
	var web []byte
	err := row.Scan(&rec.TenantID, &rec.TargetType, &rec.ID, &rec.ProviderID,
		&rec.AllowedRoles, &rec.Host, &rec.Port, &rec.Principals, &rec.Enabled,
		&rec.RegisteredBy, &rec.RegisteredAt, &rec.DisabledBy, &rec.DisabledReason, &rec.DisabledAt,
		&rec.GatewayAgentID, &rec.GatewayAddress, &rec.HostKeyFingerprints, &rec.AccountSecret, &rec.Folder, &web, &rec.AllowPersonalSessions, &rec.Revision, &rec.UpdatedAt)
	if err != nil {
		return rec, err
	}
	rec.Web, err = decodeWebRoute(web)
	return rec, err
}

func (s *Store) ApplyPAMTargetRegisteredTx(ctx context.Context, tx pgx.Tx, rec PAMTarget) error {
	web, err := encodeWebJSON(rec.Web)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO pam_targets
        (tenant_id, target_type, id, provider_id, allowed_roles, host, port,
         principals, enabled, registered_by, registered_at, gateway_agent_id, gateway_address, host_key_fingerprints, account_secret, folder, web_route, allow_personal_sessions)
		 VALUES ($1::uuid,$2,$3,$4,COALESCE($5::text[], '{}'::text[]),$6,$7,
		         COALESCE($8::text[], '{}'::text[]),true,$9,$10,NULLIF($11,'')::uuid,$12,COALESCE($13::text[], '{}'::text[]),$14,$15,$16::jsonb,$17)
        ON CONFLICT (tenant_id,target_type,id) DO NOTHING`,
		rec.TenantID, rec.TargetType, rec.ID, rec.ProviderID, rec.AllowedRoles,
		rec.Host, rec.Port, rec.Principals, rec.RegisteredBy, rec.RegisteredAt, rec.GatewayAgentID, rec.GatewayAddress, rec.HostKeyFingerprints,
		rec.AccountSecret, rec.Folder, web, rec.AllowPersonalSessions)
	return err
}

// ApplyPAMTargetUpdatedTx projects pam.target.updated: every setting that can
// change, replaced at once. The last credential check says nothing about a
// different provider or account, so it goes with them.
func (s *Store) ApplyPAMTargetUpdatedTx(ctx context.Context, tx pgx.Tx, rec PAMTarget) error {
	web, err := encodeWebJSON(rec.Web)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM pam_account_health h USING pam_targets t
		WHERE h.tenant_id = $1::uuid AND h.target_type = $2 AND h.target_id = $3
		  AND t.tenant_id = h.tenant_id AND t.target_type = h.target_type AND t.id = h.target_id
		  AND (t.provider_id <> $4 OR t.account_secret <> $5)`,
		rec.TenantID, rec.TargetType, rec.ID, rec.ProviderID, rec.AccountSecret); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE pam_targets SET provider_id=$4, allowed_roles=COALESCE($5::text[], '{}'::text[]), host=$6, port=$7,
		principals=COALESCE($8::text[], '{}'::text[]), gateway_agent_id=NULLIF($9,'')::uuid, gateway_address=$10,
		host_key_fingerprints=COALESCE($11::text[], '{}'::text[]), account_secret=$12, folder=$13, web_route=$14::jsonb,
		allow_personal_sessions=$15, revision=$16, updated_at=$17
		WHERE tenant_id=$1::uuid AND target_type=$2 AND id=$3`,
		rec.TenantID, rec.TargetType, rec.ID, rec.ProviderID, rec.AllowedRoles, rec.Host, rec.Port, rec.Principals,
		rec.GatewayAgentID, rec.GatewayAddress, rec.HostKeyFingerprints, rec.AccountSecret, rec.Folder, web,
		rec.AllowPersonalSessions, rec.Revision, rec.UpdatedAt)
	return err
}

// PAMTargetInUse reports whether a session is still open on the target or a
// credential of its account is still checked out.
func (s *Store) PAMTargetInUse(ctx context.Context, tenantID, targetType, id string) (bool, error) {
	var inUse bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_sessions
			WHERE tenant_id=$1::uuid AND target_type=$2 AND target_id=$3 AND status = ANY($4))
			OR EXISTS (SELECT 1 FROM pam_checkouts
			WHERE tenant_id=$1::uuid AND target_type=$2 AND target_id=$3 AND status='revealed')`,
			tenantID, targetType, id,
			[]string{"active", PAMSessionStatusRevoking, PAMSessionStatusRevocationFailed}).Scan(&inUse)
	})
	return inUse, err
}

// ApplyPAMTargetFolderSetTx projects pam.target.folder_set: a registered
// target moved into a folder, or out of one (folder empty).
func (s *Store) ApplyPAMTargetFolderSetTx(ctx context.Context, tx pgx.Tx, tenantID, targetType, id, folder string) error {
	_, err := tx.Exec(ctx, `UPDATE pam_targets SET folder = $4 WHERE tenant_id = $1::uuid AND target_type = $2 AND id = $3`,
		tenantID, targetType, id, folder)
	return err
}

func (s *Store) ApplyPAMTargetDisabledTx(ctx context.Context, tx pgx.Tx, tenantID, targetType, id, actor, reason string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_targets SET enabled=false, disabled_by=$4,
        disabled_reason=$5, disabled_at=$6 WHERE tenant_id=$1::uuid AND target_type=$2 AND id=$3 AND enabled=true`,
		tenantID, targetType, id, actor, reason, at)
	return err
}

func (s *Store) GetPAMTarget(ctx context.Context, tenantID, targetType, id string) (PAMTarget, error) {
	var rec PAMTarget
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var scanErr error
		rec, scanErr = scanPAMTarget(tx.QueryRow(ctx,
			`SELECT `+pamTargetColumns+` FROM pam_targets WHERE tenant_id=$1::uuid AND target_type=$2 AND id=$3`,
			tenantID, targetType, id))
		return scanErr
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMTarget{}, ErrPAMTargetNotFound
	}
	return rec, err
}

func (s *Store) ListPAMTargets(ctx context.Context, tenantID string) ([]PAMTarget, error) {
	var out []PAMTarget
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pamTargetColumns+` FROM pam_targets WHERE tenant_id=$1::uuid ORDER BY target_type,id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, err := scanPAMTarget(rows)
			if err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}
