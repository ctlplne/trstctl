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
}

const pamTargetColumns = `tenant_id::text, target_type, id, provider_id, allowed_roles,
    host, port, principals, enabled, registered_by, registered_at,
    disabled_by, disabled_reason, disabled_at, COALESCE(gateway_agent_id::text, ''), gateway_address, host_key_fingerprints, account_secret, folder, web_route, COALESCE(allow_personal_sessions, false)`

func scanPAMTarget(row pgx.Row) (PAMTarget, error) {
	var rec PAMTarget
	var web []byte
	err := row.Scan(&rec.TenantID, &rec.TargetType, &rec.ID, &rec.ProviderID,
		&rec.AllowedRoles, &rec.Host, &rec.Port, &rec.Principals, &rec.Enabled,
		&rec.RegisteredBy, &rec.RegisteredAt, &rec.DisabledBy, &rec.DisabledReason, &rec.DisabledAt,
		&rec.GatewayAgentID, &rec.GatewayAddress, &rec.HostKeyFingerprints, &rec.AccountSecret, &rec.Folder, &web, &rec.AllowPersonalSessions)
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
