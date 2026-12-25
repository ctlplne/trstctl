// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrPAMCheckoutNotFound is a check-out that does not exist.
var ErrPAMCheckoutNotFound = errors.New("store: PAM check-out not found")

// PAMCheckout is a vaulted account's check-out (A261 part 2): revealed once to
// its requester, ended by check-in or its deadline with the rotation that
// retires the revealed credential. It never holds the credential.
type PAMCheckout struct {
	// TenantID is set only by the expiry worker's cross-tenant list.
	TenantID                   string
	RequestID                  string
	TargetType, TargetID       string
	ProviderID                 string
	AccountSecret              string
	SecretVersion              int
	RequestedBy, Reason        string
	ApprovalRequestID          string
	RevealedAt, ExpiresAt      time.Time
	Status                     string
	EndedAt                    *time.Time
	EndedBy, RotationCommandID string
}

const pamCheckoutColumns = `request_id::text, target_type, target_id, provider_id, account_secret, secret_version, requested_by, reason,
    approval_request_id::text, revealed_at, expires_at, status, ended_at, ended_by, rotation_command_id`

func scanPAMCheckout(row pgx.Row) (PAMCheckout, error) {
	var c PAMCheckout
	err := row.Scan(&c.RequestID, &c.TargetType, &c.TargetID, &c.ProviderID, &c.AccountSecret, &c.SecretVersion, &c.RequestedBy, &c.Reason,
		&c.ApprovalRequestID, &c.RevealedAt, &c.ExpiresAt, &c.Status, &c.EndedAt, &c.EndedBy, &c.RotationCommandID)
	return c, err
}

// ApplyPAMCheckoutRevealedTx projects pam.checkout.revealed. Replaying it
// changes nothing.
func (s *Store) ApplyPAMCheckoutRevealedTx(ctx context.Context, tx pgx.Tx, tenantID string, c PAMCheckout) error {
	_, err := tx.Exec(ctx, `INSERT INTO pam_checkouts (tenant_id, request_id, target_type, target_id, provider_id, account_secret, secret_version,
	        requested_by, reason, approval_request_id, revealed_at, expires_at, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'revealed') ON CONFLICT (tenant_id, request_id) DO NOTHING`,
		tenantID, c.RequestID, c.TargetType, c.TargetID, c.ProviderID, c.AccountSecret, c.SecretVersion, c.RequestedBy, c.Reason, c.ApprovalRequestID,
		c.RevealedAt.UTC(), c.ExpiresAt.UTC())
	return err
}

// ApplyPAMCheckoutEndedTx projects pam.checkout.ended: checked in or expired,
// with the rotation queued to retire the revealed credential.
func (s *Store) ApplyPAMCheckoutEndedTx(ctx context.Context, tx pgx.Tx, tenantID, requestID, status, actor, rotationCommandID string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE pam_checkouts SET status = $3, ended_at = $4, ended_by = $5, rotation_command_id = $6
		WHERE tenant_id = $1 AND request_id = $2 AND status = 'revealed'`, tenantID, requestID, status, at.UTC(), actor, rotationCommandID)
	return err
}

// GetPAMCheckout returns a check-out.
func (s *Store) GetPAMCheckout(ctx context.Context, tenantID, requestID string) (PAMCheckout, error) {
	var c PAMCheckout
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		c, err = scanPAMCheckout(tx.QueryRow(ctx, `SELECT `+pamCheckoutColumns+` FROM pam_checkouts WHERE tenant_id = $1 AND request_id = $2`,
			tenantID, requestID))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PAMCheckout{}, ErrPAMCheckoutNotFound
	}
	c.TenantID = tenantID
	return c, err
}

// CheckoutEndsWithRotation reports whether a check-out ended with this rotation: it retires a
// credential that was shown to somebody.
func (s *Store) CheckoutEndsWithRotation(ctx context.Context, tenantID, rotationCommandID string) (bool, error) {
	var ends bool
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pam_checkouts
			WHERE tenant_id = $1 AND rotation_command_id = $2)`, tenantID, rotationCommandID).Scan(&ends)
	})
	return ends, err
}

// ListPAMCheckoutsNotRetired lists ended check-outs whose credential may still sign in: every
// rotation of the account since it was shown ended, and none of them replaced it. The wait
// before the next try doubles with each one, from ten minutes to a day. A secret that somebody
// has changed by hand since is left alone. Each tenant gets a share of one pass.
func (s *Store) ListPAMCheckoutsNotRetired(ctx context.Context, now time.Time, afterTenant string, limit int) ([]PAMCheckout, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — a cross-tenant read by design: the check-out worker finds every tenant's ended check-outs whose rotation did not retire what was shown (tenant_id, request and target; no credential); each rotation then runs under that check-out's own tenant's RLS context.
		`SELECT c.tenant_id::text, `+pamCheckoutColumns+` FROM tenants t
		  CROSS JOIN LATERAL (
		    SELECT c.* FROM pam_checkouts c
		      JOIN secret_store k ON k.tenant_id = c.tenant_id AND k.name = c.account_secret
		     CROSS JOIN LATERAL (
		       SELECT count(*) AS tries, bool_or(r.phase = 'completed') AS retired,
		              bool_or(r.phase NOT IN ('completed', 'failed', 'rolled_back', 'rollback_failed', 'retire_pending')) AS running,
		              max(r.terminal_at) AS last_end,
		              max(GREATEST(r.expected_version, r.result_version, r.restored_version)) AS version
		         FROM secret_static_rotation_commands r
		        WHERE r.tenant_id = c.tenant_id AND r.secret_key = c.account_secret AND r.created_at >= c.revealed_at
		     ) r
		     WHERE c.tenant_id = t.tenant_id AND c.status IN ('checked_in', 'expired') AND r.tries > 0
		       AND NOT r.retired AND NOT r.running AND k.version <= GREATEST(c.secret_version, r.version)
		       AND r.last_end + LEAST(interval '10 minutes' * (1 << LEAST(r.tries - 1, 8)::int), interval '24 hours') <= $1
		     ORDER BY c.ended_at, c.request_id LIMIT 5
		  ) c
		  ORDER BY (c.tenant_id::text > $2) DESC, c.tenant_id, c.ended_at, c.request_id LIMIT $3`, now.UTC(), afterTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDuePAMCheckoutRows(rows)
}

// ListPAMCheckouts lists the tenant's check-outs, newest first.
func (s *Store) ListPAMCheckouts(ctx context.Context, tenantID string, limit int) ([]PAMCheckout, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	var out []PAMCheckout
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pamCheckoutColumns+` FROM pam_checkouts WHERE tenant_id = $1
			ORDER BY revealed_at DESC, request_id LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanPAMCheckout(rows)
			if err != nil {
				return err
			}
			c.TenantID = tenantID
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// ListDuePAMCheckouts lists every tenant's revealed check-outs past their
// deadline, for the expiry worker.
func (s *Store) ListDuePAMCheckouts(ctx context.Context, now time.Time, limit int) ([]PAMCheckout, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — a cross-tenant read by design: the check-out expiry worker finds every tenant's revealed check-outs past their deadline (tenant_id, request and target; no credential), and each rotation and its event then run under that check-out's own tenant's RLS context.
		`SELECT tenant_id::text, `+pamCheckoutColumns+` FROM pam_checkouts WHERE status = 'revealed' AND expires_at <= $1
		  ORDER BY expires_at, tenant_id, request_id LIMIT $2`, now.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDuePAMCheckoutRows(rows)
}

// ListDuePAMCheckoutsAfter continues a bounded expiry sweep past the last row
// attempted, even when that row stayed revealed because its rotation failed.
// The worker retains this cursor across ticks so a large bad prefix cannot
// permanently hide later tenants or accounts.
func (s *Store) ListDuePAMCheckoutsAfter(ctx context.Context, now time.Time, after *PAMCheckout, limit int) ([]PAMCheckout, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	var expiresAt, tenantID, requestID any
	if after != nil {
		expiresAt, tenantID, requestID = after.ExpiresAt.UTC(), after.TenantID, after.RequestID
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — a bounded cross-tenant expiry scan; each row is processed under its own tenant's RLS context.
		`SELECT tenant_id::text, `+pamCheckoutColumns+` FROM pam_checkouts
		  WHERE status = 'revealed' AND expires_at <= $1
		    AND ($2::timestamptz IS NULL OR (expires_at, tenant_id, request_id) > ($2, $3::uuid, $4::uuid))
		  ORDER BY expires_at, tenant_id, request_id LIMIT $5`, now.UTC(), expiresAt, tenantID, requestID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDuePAMCheckoutRows(rows)
}

// ListDuePAMCheckoutsFair takes at most perTenant rows from each tenant for
// this tick's first page. A tenant with many unendable rows cannot fill the
// whole page and hide another tenant's newly overdue credential.
func (s *Store) ListDuePAMCheckoutsFair(ctx context.Context, now time.Time, limit, perTenant int) ([]PAMCheckout, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	if perTenant <= 0 || perTenant > 50 {
		perTenant = 25
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant fair expiry selection by design; the lateral index seek bounds each registered tenant's sample before ranking, and every effect runs in its own tenant RLS context. The raw cursor also scans orphan rows.
		`WITH sample AS (
		   SELECT c.* FROM tenants t
		   CROSS JOIN LATERAL (
		     SELECT * FROM pam_checkouts c
		      WHERE c.tenant_id = t.tenant_id AND c.status = 'revealed' AND c.expires_at <= $1
		      ORDER BY c.expires_at, c.request_id LIMIT $2
		   ) c
		 ), due AS (
		   SELECT *, ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY expires_at, request_id) AS tenant_rank FROM sample
		 )
		 SELECT tenant_id::text, `+pamCheckoutColumns+` FROM due
		 ORDER BY tenant_rank, expires_at, tenant_id, request_id LIMIT $3`, now.UTC(), perTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDuePAMCheckoutRows(rows)
}

func scanDuePAMCheckoutRows(rows pgx.Rows) ([]PAMCheckout, error) {
	var out []PAMCheckout
	for rows.Next() {
		var c PAMCheckout
		if err := rows.Scan(&c.TenantID, &c.RequestID, &c.TargetType, &c.TargetID, &c.ProviderID, &c.AccountSecret, &c.SecretVersion, &c.RequestedBy,
			&c.Reason, &c.ApprovalRequestID, &c.RevealedAt, &c.ExpiresAt, &c.Status, &c.EndedAt, &c.EndedBy, &c.RotationCommandID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
