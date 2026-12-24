// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"trstctl.com/trstctl/internal/accessrules"
	"trstctl.com/trstctl/internal/accessweb"

	"github.com/jackc/pgx/v5"
)

const (
	PAMSessionStatusExpired          = "expired"
	PAMSessionStatusRevoking         = "revoking"
	PAMSessionStatusRevoked          = "revoked"
	PAMSessionStatusRevocationFailed = "revocation_failed"
)

// PAMSession is the event-sourced read-model row for one just-in-time privileged
// access session. It stores metadata and backend revoke handles only; response
// credentials are intentionally absent.
type PAMSession struct {
	TenantID                 string
	ID                       string
	TargetType               string
	TargetID                 string
	Role                     string
	Status                   string
	Subject                  string
	RequestedBy              string
	Reason                   string
	AttestationID            string
	Attestation              json.RawMessage
	BackendRef               string
	SSHKeyID                 string
	SSHSerial                uint64
	IdempotencyKey           string
	Audit                    json.RawMessage
	StartedAt                time.Time
	ExpiresAt                time.Time
	EndedAt                  *time.Time
	RevocationRequestedBy    string
	RevocationReason         string
	RevocationRequestedAt    *time.Time
	RevocationIdempotencyKey string
	RevocationFailure        string
	RevocationFailedAt       *time.Time
	// ApprovalRequestID is the operation approval the activation consumed (G1).
	// Sessions projected before migration 0355 read "".
	ApprovalRequestID string
	// ApprovalLink says how that link is known (G1-L6): PAMApprovalLinkRecorded,
	// PAMApprovalLinkDerived, or "" (unrecorded: the started event predates the
	// link and no activation named an approval).
	ApprovalLink string
	// Delivery (A254) is "direct" (the requester received the credential) or
	// "gateway" (only the named gateway ever holds it). GatewayTicketDigest is
	// the SHA-256 of the one-time ticket the requester holds; the ticket itself
	// is never stored.
	Delivery            string
	GatewayAgentID      string
	GatewayTicketDigest string
	// SSHPrincipal (A254) is the login a gateway SSH session's certificate
	// names; the gateway's key is certified when it claims the session.
	SSHPrincipal string
	// GatewayEndedAt and GatewayEnded (A255) are the gateway's own report
	// that the session ended (deadline or recalled).
	GatewayEndedAt *time.Time
	GatewayEnded   string
	CommandPolicy  *accessrules.Policy
	// WebSignIn (A273) is the web console sign-in the session's reviewers
	// approved.
	WebSignIn *accessweb.SignIn
	// AccountRotationProvider (A273-O4) is the in-place account provider a
	// web console session's target names: the console's account rotates
	// through it once after the session ends.
	AccountRotationProvider string
}

// ApplyPAMSessionStartedTx projects a pam.session.started event. Replays are
// idempotent on (tenant_id,id).
func (s *Store) ApplyPAMSessionStartedTx(ctx context.Context, tx pgx.Tx, p PAMSession) error {
	policyJSON, err := encodePAMCommandPolicy(p.CommandPolicy, p.TargetType)
	if err != nil {
		return err
	}
	webJSON, err := encodeWebJSON(p.WebSignIn)
	if err != nil {
		return err
	}
	if p.Audit == nil {
		p.Audit = json.RawMessage(`{}`)
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO pam_sessions
		        (tenant_id, id, target_type, target_id, role, status, subject,
		         requested_by, reason, attestation_id, backend_ref, ssh_key_id,
		         ssh_serial, idempotency_key, audit, attestation, started_at, expires_at, ended_at,
		         approval_request_id, delivery, gateway_agent_id, gateway_ticket_digest, ssh_principal, command_policy, web_sign_in,
		         account_rotation_provider, approval_link)
		 VALUES ($1, $2, $3, $4, $5, $6, $7,
		         $8, $9, $10, $11, $12,
		         $13, $14, $15::jsonb, $16::jsonb, $17, $18, $19,
		         $20, $21, NULLIF($22,'')::uuid, $23, $24, $25::jsonb, $26::jsonb,
		         $27, NULLIF($28, ''))
		 ON CONFLICT (tenant_id, id) DO UPDATE
		    SET target_type = EXCLUDED.target_type,
		        target_id = EXCLUDED.target_id,
		        role = EXCLUDED.role,
		        status = EXCLUDED.status,
		        subject = EXCLUDED.subject,
		        requested_by = EXCLUDED.requested_by,
		        reason = EXCLUDED.reason,
		        attestation_id = EXCLUDED.attestation_id,
		        backend_ref = EXCLUDED.backend_ref,
		        ssh_key_id = EXCLUDED.ssh_key_id,
		        ssh_serial = EXCLUDED.ssh_serial,
		        idempotency_key = EXCLUDED.idempotency_key,
		        audit = EXCLUDED.audit,
		        attestation = EXCLUDED.attestation,
		        started_at = EXCLUDED.started_at,
		        expires_at = EXCLUDED.expires_at,
		        ended_at = EXCLUDED.ended_at,
		        approval_request_id = EXCLUDED.approval_request_id,
		        delivery = EXCLUDED.delivery,
		        gateway_agent_id = EXCLUDED.gateway_agent_id,
		        gateway_ticket_digest = EXCLUDED.gateway_ticket_digest,
		        ssh_principal = EXCLUDED.ssh_principal,
 command_policy = EXCLUDED.command_policy,
		        web_sign_in = EXCLUDED.web_sign_in,
		        account_rotation_provider = EXCLUDED.account_rotation_provider,
		        approval_link = EXCLUDED.approval_link`,
		p.TenantID, p.ID, p.TargetType, p.TargetID, p.Role, p.Status, p.Subject,
		p.RequestedBy, p.Reason, p.AttestationID, p.BackendRef, p.SSHKeyID,
		int64(p.SSHSerial), p.IdempotencyKey, jsonbOrEmpty(p.Audit), p.Attestation, p.StartedAt, p.ExpiresAt, p.EndedAt,
		p.ApprovalRequestID, pamDelivery(p.Delivery), p.GatewayAgentID, p.GatewayTicketDigest, p.SSHPrincipal, policyJSON, webJSON,
		p.AccountRotationProvider, p.ApprovalLink) // #nosec G115 -- event sequence/count fits int64 by construction; the column is a Postgres bigint (CWE-190)
	return err
}

// PAMSessionAccountRotation is an ended web console session whose console
// account still rotates through its provider (A273-O4). The account secret is
// the session's role.
type PAMSessionAccountRotation struct {
	TenantID, ID, TargetType, TargetID string
	AccountSecret, Provider            string
	StartedAt                          time.Time
	EndedAt                            time.Time
}

// ListPAMSessionsAwaitingAccountRotation gives each tenant a bounded share of
// one worker pass. The cursor moves around the tenant ring between passes.
func (s *Store) ListPAMSessionsAwaitingAccountRotation(ctx context.Context, now time.Time, afterTenant string, limit int) ([]PAMSessionAccountRotation, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — the cross-tenant system expiry worker selects a bounded fair queue by tenant_id; per-session retry writes and rotation events stay under each tenant's RLS context.
		`SELECT t.tenant_id::text, p.id::text, p.target_type, p.target_id, p.role,
		       p.account_rotation_provider, p.started_at, p.ended_at
		  FROM tenants t
		 CROSS JOIN LATERAL (
		    SELECT p.id, p.target_type, p.target_id, p.role,
		           p.account_rotation_provider, p.started_at, p.ended_at
		      FROM pam_sessions p
		      LEFT JOIN pam_account_rotation_retries r
		        ON r.tenant_id=p.tenant_id AND r.session_id=p.id
		     WHERE p.tenant_id=t.tenant_id AND p.account_rotation_provider <> ''
		       AND p.account_rotation_command_id = '' AND p.ended_at IS NOT NULL
		       AND (r.next_attempt_at IS NULL OR r.next_attempt_at <= $1)
		     ORDER BY p.ended_at, p.id
		     LIMIT 5
		 ) p
		 ORDER BY (t.tenant_id::text > $2) DESC, t.tenant_id, p.ended_at, p.id
		 LIMIT $3`, now, afterTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMSessionAccountRotation
	for rows.Next() {
		var r PAMSessionAccountRotation
		if err := rows.Scan(&r.TenantID, &r.ID, &r.TargetType, &r.TargetID, &r.AccountSecret, &r.Provider, &r.StartedAt, &r.EndedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordPAMSessionAccountRotationRetry schedules a failed queue attempt.
// This is worker scheduling state, separate from the event-sourced session.
func (s *Store) RecordPAMSessionAccountRotationRetry(ctx context.Context, tenantID, sessionID string, now time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO pam_account_rotation_retries
			(tenant_id,session_id,attempts,next_attempt_at)
			VALUES($1,$2,1,$3::timestamptz + interval '1 minute')
			ON CONFLICT (tenant_id,session_id) DO UPDATE
			SET attempts=LEAST(pam_account_rotation_retries.attempts+1,7),
			    next_attempt_at=$3::timestamptz + interval '1 minute' *
			        (1 << LEAST(pam_account_rotation_retries.attempts,6))`, tenantID, sessionID, now)
		return err
	})
}

// ApplyPAMSessionAccountRotationQueuedTx records the rotation a session's end
// queued for its console account (A273-O4). The first recorded command stays;
// projection also clears the worker's retry schedule.
func (s *Store) ApplyPAMSessionAccountRotationQueuedTx(ctx context.Context, tx pgx.Tx, tenantID, id, commandID string) error {
	if commandID == "" {
		return errors.New("store: an account rotation names its command")
	}
	_, err := tx.Exec(ctx, `UPDATE pam_sessions SET account_rotation_command_id = $3
		WHERE tenant_id = $1 AND id = $2 AND account_rotation_command_id = ''`, tenantID, id, commandID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM pam_account_rotation_retries
		WHERE tenant_id=$1 AND session_id=$2`, tenantID, id)
	return err
}

// ApplyPAMSessionExpiredTx projects pam.session.expired by closing the read model
// row. Replays are idempotent: an already-ended session keeps the same end time.
func (s *Store) ApplyPAMSessionExpiredTx(ctx context.Context, tx pgx.Tx, tenantID, id string, endedAt time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE pam_sessions
		    SET status = $3,
		        ended_at = coalesce(ended_at, $4)
		  WHERE tenant_id = $1 AND id = $2 AND status = 'active'`,
		tenantID, id, PAMSessionStatusExpired, endedAt)
	return err
}

// These transitions project immutable events. A terminal state cannot be
// overwritten by a delayed worker or a replayed request.
func (s *Store) ApplyPAMSessionRevocationRequestedTx(ctx context.Context, tx pgx.Tx, tenantID, id, actor, reason, key string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_sessions
	    SET status = $3, revocation_requested_by = $4,
	        revocation_reason = $5, revocation_requested_at = $6,
	        revocation_idempotency_key = $7, revocation_failure = '', revocation_failed_at = NULL
	  WHERE tenant_id = $1 AND id = $2 AND status IN ('active', 'revocation_failed')`,
		tenantID, id, PAMSessionStatusRevoking, actor, reason, at, key)
	return err
}

func (s *Store) ApplyPAMSessionRevocationFailedTx(ctx context.Context, tx pgx.Tx, tenantID, id, key, failure string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_sessions
	    SET status = $4, revocation_failure = $5, revocation_failed_at = $6
	  WHERE tenant_id = $1 AND id = $2 AND revocation_idempotency_key = $3 AND status = 'revoking'`,
		tenantID, id, key, PAMSessionStatusRevocationFailed, failure, at)
	return err
}

func (s *Store) ApplyPAMSessionRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, id string, endedAt time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_sessions
	    SET status = $3, ended_at = coalesce(ended_at, $4)
	  WHERE tenant_id = $1 AND id = $2 AND status = 'revoking'`,
		tenantID, id, PAMSessionStatusRevoked, endedAt)
	return err
}

// GetPAMSession returns one tenant-scoped PAM session metadata row.
func (s *Store) GetPAMSession(ctx context.Context, tenantID, id string) (PAMSession, error) {
	var out PAMSession
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx,
			`SELECT tenant_id::text, id::text, target_type, target_id, role, status,
			        subject, requested_by, reason, attestation_id, backend_ref, ssh_key_id,
			        ssh_serial, idempotency_key, audit, attestation, started_at, expires_at, ended_at,
			        revocation_requested_by, revocation_reason, revocation_requested_at,
		        revocation_idempotency_key, revocation_failure, revocation_failed_at,
		        delivery, COALESCE(gateway_agent_id::text, ''), gateway_ticket_digest, ssh_principal,
		        gateway_ended_at, gateway_ended, command_policy, COALESCE(approval_request_id::text, ''), web_sign_in
			   FROM pam_sessions
			  WHERE tenant_id = $1 AND id = $2`,
			tenantID, id)
		return scanPAMSession(row, &out)
	})
	return out, err
}

// ListPAMSessions lists tenant-scoped PAM sessions newest-first.
// Allow one lookahead row beyond the API page size of 100.
func (s *Store) ListPAMSessions(ctx context.Context, tenantID string, limit int, before *time.Time, beforeID string) ([]PAMSession, error) {
	if limit <= 0 || limit > 101 {
		limit = 101
	}
	var out []PAMSession
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, id::text, target_type, target_id, role, status,
			        subject, requested_by, reason, attestation_id, backend_ref, ssh_key_id,
			        ssh_serial, idempotency_key, audit, attestation, started_at, expires_at, ended_at,
			        revocation_requested_by, revocation_reason, revocation_requested_at,
		        revocation_idempotency_key, revocation_failure, revocation_failed_at,
		        delivery, COALESCE(gateway_agent_id::text, ''), gateway_ticket_digest, ssh_principal,
		        gateway_ended_at, gateway_ended, command_policy, COALESCE(approval_request_id::text, ''), web_sign_in
			   FROM pam_sessions
			  WHERE tenant_id = $1
			    AND ($3::timestamptz IS NULL OR (started_at, id) < ($3, NULLIF($4, '')::uuid))
			  ORDER BY started_at DESC, id DESC
			  LIMIT $2`,
			tenantID, limit, before, beforeID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PAMSession
			if err := scanPAMSession(rows, &p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// ListLivePAMSessionsRequestedBy lists a tenant's active sessions that one of
// the requesters opened, oldest first (A257): Q4's one-call revoke of an
// agent's identity ends the sessions the agent opened, itself or through an
// access bundle run.
func (s *Store) ListLivePAMSessionsRequestedBy(ctx context.Context, tenantID string, requesters []string, limit int) ([]PAMSession, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	var out []PAMSession
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT tenant_id::text, id::text, target_type, target_id, role, status,
			        subject, requested_by, reason, attestation_id, backend_ref, ssh_key_id,
			        ssh_serial, idempotency_key, audit, attestation, started_at, expires_at, ended_at,
			        revocation_requested_by, revocation_reason, revocation_requested_at,
		        revocation_idempotency_key, revocation_failure, revocation_failed_at,
		        delivery, COALESCE(gateway_agent_id::text, ''), gateway_ticket_digest, ssh_principal,
		        gateway_ended_at, gateway_ended, command_policy, COALESCE(approval_request_id::text, ''), web_sign_in
			   FROM pam_sessions
			  WHERE tenant_id = $1 AND status = 'active' AND requested_by = ANY($2::text[])
			  ORDER BY started_at, id
			  LIMIT $3`,
			tenantID, requesters, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p PAMSession
			if err := scanPAMSession(rows, &p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// ListDuePAMSessions returns active sessions whose backend grant should be expired.
func (s *Store) ListDuePAMSessions(ctx context.Context, now time.Time, limit int) ([]PAMSession, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant system expiry worker scans every tenant for active PAM sessions due to be closed; it returns no credential material, and each follow-up mutation appends a tenant_id-scoped pam.session.expired event.
		`SELECT tenant_id::text, id::text, target_type, target_id, role, status,
		        subject, requested_by, reason, attestation_id, backend_ref, ssh_key_id,
		        ssh_serial, idempotency_key, audit, attestation, started_at, expires_at, ended_at,
		        revocation_requested_by, revocation_reason, revocation_requested_at,
		        revocation_idempotency_key, revocation_failure, revocation_failed_at,
		        delivery, COALESCE(gateway_agent_id::text, ''), gateway_ticket_digest, ssh_principal,
		        gateway_ended_at, gateway_ended, command_policy, COALESCE(approval_request_id::text, ''), web_sign_in
		   FROM pam_sessions
		  WHERE status = $1 AND expires_at <= $2
		  ORDER BY expires_at ASC, tenant_id, id
		  LIMIT $3`,
		"active", now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMSession
	for rows.Next() {
		var p PAMSession
		if err := scanPAMSession(rows, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// The system worker scans only revoking sessions. It never treats a queued
// external call as target completion.
func (s *Store) ListRevokingPAMSessions(ctx context.Context, limit int) ([]PAMSession, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant PAM revocation worker scans only revoking metadata; follow-up calls and events use each row's tenant_id.
		`SELECT tenant_id::text, id::text, target_type, target_id, role, status,
		        subject, requested_by, reason, attestation_id, backend_ref, ssh_key_id,
		        ssh_serial, idempotency_key, audit, attestation, started_at, expires_at, ended_at,
		        revocation_requested_by, revocation_reason, revocation_requested_at,
		        revocation_idempotency_key, revocation_failure, revocation_failed_at,
		        delivery, COALESCE(gateway_agent_id::text, ''), gateway_ticket_digest, ssh_principal,
		        gateway_ended_at, gateway_ended, command_policy, COALESCE(approval_request_id::text, ''), web_sign_in
		   FROM pam_sessions WHERE status = 'revoking'
		  ORDER BY revocation_requested_at, tenant_id, id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMSession
	for rows.Next() {
		var p PAMSession
		if err := scanPAMSession(rows, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

type pamScanner interface {
	Scan(...any) error
}

func scanPAMSession(row pamScanner, out *PAMSession) error {
	var serial int64
	var policyJSON, webJSON []byte
	if err := row.Scan(
		&out.TenantID, &out.ID, &out.TargetType, &out.TargetID, &out.Role, &out.Status,
		&out.Subject, &out.RequestedBy, &out.Reason, &out.AttestationID, &out.BackendRef, &out.SSHKeyID,
		&serial, &out.IdempotencyKey, &out.Audit, &out.Attestation, &out.StartedAt, &out.ExpiresAt, &out.EndedAt,
		&out.RevocationRequestedBy, &out.RevocationReason, &out.RevocationRequestedAt,
		&out.RevocationIdempotencyKey, &out.RevocationFailure, &out.RevocationFailedAt,
		&out.Delivery, &out.GatewayAgentID, &out.GatewayTicketDigest, &out.SSHPrincipal, &out.GatewayEndedAt, &out.GatewayEnded, &policyJSON,
		&out.ApprovalRequestID, &webJSON,
	); err != nil {
		if err == pgx.ErrNoRows {
			return pgx.ErrNoRows
		}
		return err
	}
	if serial < 0 {
		return fmt.Errorf("store: pam session %s has negative ssh serial", out.ID)
	}
	out.SSHSerial = uint64(serial)
	policy, err := decodePAMCommandPolicy(policyJSON, out.TargetType)
	if err != nil {
		return err
	}
	out.CommandPolicy = policy
	out.WebSignIn, err = decodeWebSignIn(webJSON)
	return err
}

// pamDelivery names a session's delivery; sessions projected before A254 were
// all direct.
func pamDelivery(d string) string {
	if d == "" {
		return "direct"
	}
	return d
}

// RecallPAMGatewayJob withdraws a gateway session's job (A254): its gateway's
// next lease extension is refused, so it closes the session's connections and
// wipes the credential. Recalling an already finished job changes nothing.
func (s *Store) RecallPAMGatewayJob(ctx context.Context, tenantID, sessionID, destination, idempotencyKey string, at time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox
		    SET status = $5, agent_recalled_at = COALESCE(agent_recalled_at, $4), last_error = 'session revoked',
		        worker_id = NULL, lease_until = NULL
		  WHERE tenant_id = $1 AND destination = $2 AND idempotency_key = $3
		    AND status IN ('pending', 'processing') AND delivered_at IS NULL AND claim_completed_at IS NULL`,
			tenantID, destination, idempotencyKey, at.UTC(), OutboxStatusCancelled)
		return err
	})
}

// PAMGatewayJobPending reports whether a gateway session's job exists and no
// gateway has claimed it yet. A session without a job reports false.
func (s *Store) PAMGatewayJobPending(ctx context.Context, tenantID, idempotencyKey string) (bool, error) {
	pending := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM outbox
			 WHERE tenant_id = $1 AND idempotency_key = $2 AND claimed_by_agent_id IS NULL
			   AND required_agent_role = 'gateway' AND status = 'pending' AND delivered_at IS NULL)`,
			tenantID, idempotencyKey).Scan(&pending)
	})
	return pending, err
}

// ListActiveGatewayPAMSessions lists one page of active gateway-delivered
// sessions across tenants, for the expiry worker's gateway-health check.
// Tenants are interleaved and the caller walks pages by offset (C0502), so no
// tenant's sessions keep another tenant's out of the pass.
func (s *Store) ListActiveGatewayPAMSessions(ctx context.Context, now time.Time, limit, offset int) ([]PAMSession, error) {
	return s.listActiveGatewayPAMSessions(ctx, now, limit, offset, false)
}

// ListPAMGatewaySessionsForJobRepair excludes the database sessions whose
// start projection already commits their job. They cannot fill the repair page.
func (s *Store) ListPAMGatewaySessionsForJobRepair(ctx context.Context, now time.Time, limit, offset int) ([]PAMSession, error) {
	return s.listActiveGatewayPAMSessions(ctx, now, limit, offset, true)
}

func (s *Store) listActiveGatewayPAMSessions(ctx context.Context, now time.Time, limit, offset int, jobRepair bool) ([]PAMSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	var out []PAMSession
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant system worker: the PAM expiry worker checks every tenant's active gateway sessions for a queued job and a live gateway, as it lists due sessions across tenants (ListDuePAMSessions); each job is then queued and each revocation recorded under its own tenant's RLS context.
		`SELECT tenant_id::text, id::text, target_type, target_id, expires_at,
		        COALESCE(gateway_agent_id::text, ''), gateway_ticket_digest, ssh_principal, command_policy, web_sign_in
		   FROM (
		     SELECT p.*, row_number() OVER (PARTITION BY p.tenant_id ORDER BY p.expires_at, p.id) AS tenant_rank
		       FROM pam_sessions p
		      WHERE p.delivery = 'gateway' AND p.status = 'active' AND p.expires_at > $1
		        AND (NOT $3::bool OR p.target_type NOT IN ('postgres', 'mongodb', 'mysql'))) ranked
		  ORDER BY tenant_rank, tenant_id, id
		  LIMIT $2 OFFSET $4`, now.UTC(), limit, jobRepair, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p PAMSession
		var policyJSON, webJSON []byte
		if err := rows.Scan(&p.TenantID, &p.ID, &p.TargetType, &p.TargetID, &p.ExpiresAt, &p.GatewayAgentID, &p.GatewayTicketDigest, &p.SSHPrincipal, &policyJSON, &webJSON); err != nil {
			return nil, err
		}
		if p.WebSignIn, err = decodeWebSignIn(webJSON); err != nil {
			return nil, err
		}
		p.Delivery = "gateway"
		policy, err := decodePAMCommandPolicy(policyJSON, p.TargetType)
		if err != nil {
			return nil, err
		}
		p.CommandPolicy = policy
		out = append(out, p)
	}
	return out, rows.Err()
}

// ApplyPAMSessionGatewayEndedTx projects pam.session.gateway_ended: the
// first report of the session's end is kept.
func (s *Store) ApplyPAMSessionGatewayEndedTx(ctx context.Context, tx pgx.Tx, tenantID, id, ended string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_sessions SET gateway_ended_at = $3, gateway_ended = $4
	  WHERE tenant_id = $1 AND id = $2 AND gateway_ended_at IS NULL`, tenantID, id, at, ended)
	return err
}
