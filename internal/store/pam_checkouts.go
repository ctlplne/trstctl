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
	// ShownRef and RetryRotationID are set only by ListPAMCheckoutsNotRetired:
	// the account reference that was live at the reveal, when a rotation names
	// it, and the rotation whose retirement of it can be tried again.
	ShownRef, RetryRotationID string
	// SecretChanged says, in the same list, that somebody has changed or deleted
	// the stored secret by hand since the reveal.
	SecretChanged bool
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

// shownRotationRefSQL selects the account reference that was live when the
// check-out c was revealed, as the newest rotation from before the reveal left
// it: the published or restored account when that rotation wrote the version that
// was shown, else what its phase says. It selects no row, or NULL, when no
// rotation names the account.
const shownRotationRefSQL = `SELECT NULLIF(CASE
	         WHEN p.result_version > 0 AND p.result_version = c.secret_version THEN p.new_ref
	         WHEN p.restored_version > 0 AND p.restored_version = c.secret_version THEN p.old_ref
	         WHEN p.phase IN ('completed', 'retire_pending') THEN p.new_ref
	         WHEN p.phase = 'rollback_failed' THEN ''
	         ELSE p.old_ref
	       END, 'none') AS ref
	  FROM (SELECT * FROM secret_static_rotation_commands p
	         WHERE p.tenant_id = c.tenant_id AND p.secret_key = c.account_secret AND p.provider = c.provider_id
	           AND p.created_at < c.revealed_at
	         ORDER BY p.created_at DESC, p.id DESC LIMIT 1) p`

// endsShownAccessSQL says that the rotation r, when it completed, ended what the
// check-out c showed: it retired that account, or it changed it in place after
// the reveal. shown.ref is NULL when nothing names the account; every rotation
// since the reveal then counts.
const endsShownAccessSQL = `r.tenant_id = c.tenant_id AND r.secret_key = c.account_secret AND r.terminal_at >= c.revealed_at
	 AND (shown.ref IS NULL AND r.created_at >= c.revealed_at
	      OR r.provider = c.provider_id AND (r.old_ref = shown.ref
	         OR r.result_version > c.secret_version AND (r.single_phase_acknowledged OR r.new_ref = shown.ref)))`

// RevealedRotationReference returns the account reference that was live when a
// check-out was revealed, or "" when no rotation names it.
func (s *Store) RevealedRotationReference(ctx context.Context, tenantID, providerID, key string,
	revealedAt time.Time, revealedVersion int) (string, error) {
	var ref string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce((SELECT shown.ref FROM
			(SELECT $1::uuid AS tenant_id, $2::text AS provider_id, $3::text AS account_secret,
			        $4::timestamptz AS revealed_at, $5::integer AS secret_version) c
			LEFT JOIN LATERAL (`+shownRotationRefSQL+`) shown ON true
			WHERE c.tenant_id = $1::uuid), '')`,
			tenantID, providerID, key, revealedAt.UTC(), revealedVersion).Scan(&ref)
	})
	return ref, err
}

// ListPAMCheckoutsNotRetired lists ended check-outs whose credential may still sign in: no
// rotation that completed since the reveal retired the account that was shown or changed it
// in place, and no rotation of the secret runs. The wait before the next try doubles with
// each one, from ten minutes to a day. A check-out whose secret somebody has changed or
// deleted by hand since is listed and marked: no rotation may write over that, and a person
// has to look at the target. Each tenant gets five of one pass; those rows come last, and the
// order of the others changes, so that rows which only a person can settle do not keep the
// rest out.
func (s *Store) ListPAMCheckoutsNotRetired(ctx context.Context, now time.Time, afterTenant string, limit int) ([]PAMCheckout, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — a cross-tenant read by design: the check-out worker finds every tenant's ended check-outs whose rotation did not retire what was shown (tenant_id, request, target and account reference; no credential); each rotation then runs under that check-out's own tenant's RLS context.
		`SELECT c.tenant_id::text, `+pamCheckoutColumns+`, c.shown_ref, c.retry_rotation_id, c.secret_changed FROM tenants t
		  CROSS JOIN LATERAL (
		    SELECT c.*, coalesce(shown.ref, '') AS shown_ref, coalesce(held.id::text, '') AS retry_rotation_id,
		           (k.name IS NULL OR k.created_at > c.revealed_at OR k.version > GREATEST(c.secret_version, since.version)) AS secret_changed
		      FROM pam_checkouts c
		      LEFT JOIN secret_store k ON k.tenant_id = c.tenant_id AND k.name = c.account_secret
		      LEFT JOIN LATERAL (`+shownRotationRefSQL+`) shown ON true
		      LEFT JOIN LATERAL (
		        SELECT r.id, r.retire_attempt, r.created_at, r.terminal_at FROM secret_static_rotation_commands r
		         WHERE r.phase = 'retire_pending' AND `+endsShownAccessSQL+`
		         ORDER BY r.created_at DESC, r.id DESC LIMIT 1
		      ) held ON true
		     CROSS JOIN LATERAL (
		       SELECT count(*) + coalesce(sum(r.retire_attempt), 0) AS tries, max(r.terminal_at) AS last_end,
		              max(GREATEST(r.expected_version, r.result_version, r.restored_version)) AS version
		         FROM secret_static_rotation_commands r
		        WHERE r.tenant_id = c.tenant_id AND r.secret_key = c.account_secret AND r.created_at >= c.revealed_at
		     ) since
		     WHERE c.tenant_id = t.tenant_id AND c.status IN ('checked_in', 'expired') AND since.tries > 0
		       AND NOT EXISTS (SELECT 1 FROM secret_static_rotation_commands r WHERE r.phase = 'completed' AND `+endsShownAccessSQL+`)
		       AND NOT EXISTS (SELECT 1 FROM secret_static_rotation_commands r
		            WHERE r.tenant_id = c.tenant_id AND r.secret_key = c.account_secret
		              AND r.phase NOT IN ('completed', 'failed', 'rolled_back', 'rollback_failed', 'retire_pending'))
		       AND GREATEST(since.last_end, held.terminal_at) + LEAST(interval '10 minutes' * (1 << LEAST(since.tries - 1
		             + CASE WHEN held.created_at < c.revealed_at THEN held.retire_attempt ELSE 0 END, 8)::int), interval '24 hours') <= $1
		     ORDER BY (held.id IS NULL AND (k.name IS NULL OR k.created_at > c.revealed_at OR k.version > GREATEST(c.secret_version, since.version))),
		              md5(c.request_id::text || $1::text) LIMIT 5
		  ) c
		  ORDER BY (c.tenant_id::text > $2) DESC, c.tenant_id, c.ended_at, c.request_id LIMIT $3`, now.UTC(), afterTenant, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PAMCheckout
	for rows.Next() {
		var c PAMCheckout
		if err := rows.Scan(&c.TenantID, &c.RequestID, &c.TargetType, &c.TargetID, &c.ProviderID, &c.AccountSecret, &c.SecretVersion, &c.RequestedBy,
			&c.Reason, &c.ApprovalRequestID, &c.RevealedAt, &c.ExpiresAt, &c.Status, &c.EndedAt, &c.EndedBy, &c.RotationCommandID,
			&c.ShownRef, &c.RetryRotationID, &c.SecretChanged); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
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

// ListPAMCheckoutsOfTarget lists the check-outs of one account that were open
// at some time between from and to, the oldest first, at most limit.
func (s *Store) ListPAMCheckoutsOfTarget(ctx context.Context, tenantID, targetType, targetID string, from, to time.Time, limit int) (out []PAMCheckout, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+pamCheckoutColumns+` FROM pam_checkouts
			WHERE tenant_id = $1 AND target_type = $2 AND target_id = $3 AND revealed_at <= $5 AND expires_at >= $4
			ORDER BY revealed_at, request_id LIMIT $6`, tenantID, targetType, targetID, from.UTC(), to.UTC(), limit)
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
