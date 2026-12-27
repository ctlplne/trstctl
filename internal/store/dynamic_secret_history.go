// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// DynamicLeaseReceipt is deliberately limited to fields useful for locating a
// request. Never read provider material, backend references or retry keys here.
type DynamicLeaseReceipt struct {
	ID               string                        `json:"id"`
	Provider         string                        `json:"provider"`
	Role             string                        `json:"role"`
	State            DynamicSecretLeaseState       `json:"state"`
	RequestedAt      time.Time                     `json:"requested_at"`
	ExpiresAt        time.Time                     `json:"expires_at"`
	RevocationStatus DynamicSecretRevocationStatus `json:"revocation_status"`
	// LastFailureCause says why the provider has not issued the lease yet:
	// target_unreachable, target_certificate_untrusted, target_refused_sign_in
	// or target_refused_change. Empty when no attempt failed for such a cause.
	LastFailureCause string `json:"last_failure_cause,omitempty"`
}

// DynamicLeaseIssueFailureCause reads the closed cause of the last failed
// attempt to issue a pending lease, or "".
func (s *Store) DynamicLeaseIssueFailureCause(ctx context.Context, tenantID, leaseID string) (string, error) {
	var class string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
  SELECT COALESCE(x.last_error, '')
    FROM dynamic_secret_leases l
    JOIN outbox x ON x.tenant_id = l.tenant_id AND x.id = l.issue_outbox_id
   WHERE l.tenant_id = $1 AND l.id = $2 AND l.state = 'pending'`, tenantID, leaseID).Scan(&class)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return StaticRotationCauseOfClass(class), err
}

// DynamicLeaseIssueRefusal is what the provider answered to a lease that it has not issued.
func (s *Store) DynamicLeaseIssueRefusal(ctx context.Context, tenantID, leaseID string) (OutboxRefusal, error) {
	var outboxID int64
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT issue_outbox_id FROM dynamic_secret_leases
			WHERE tenant_id = $1 AND id = $2 AND issue_outbox_id IS NOT NULL`, tenantID, leaseID).Scan(&outboxID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || outboxID == 0 {
		return OutboxRefusal{}, err
	}
	return s.OutboxRefusalByID(ctx, tenantID, outboxID)
}

// DynamicLeaseRevocationProgress says how a lease whose revocation has not
// finished stands: how often the provider was tried, the closed cause of the
// last failure and when the next try is. It reports nothing for a lease whose
// revocation is not waiting.
type DynamicLeaseRevocationProgress struct {
	Attempts      int
	LastCause     string
	NextAttemptAt *time.Time
}

// DynamicLeaseRevocationProgressOf reads the progress of a lease's revocation.
func (s *Store) DynamicLeaseRevocationProgressOf(ctx context.Context, tenantID, leaseID string) (DynamicLeaseRevocationProgress, error) {
	var progress DynamicLeaseRevocationProgress
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var class string
		var next time.Time
		err := tx.QueryRow(ctx, `
  SELECT x.attempts, COALESCE(x.last_error, ''), x.next_attempt_at
    FROM dynamic_secret_leases l
    JOIN outbox x ON x.tenant_id = l.tenant_id AND x.id = l.revoke_outbox_id
   WHERE l.tenant_id = $1 AND l.id = $2 AND l.revocation_status = 'pending' AND x.delivered_at IS NULL`,
			tenantID, leaseID).Scan(&progress.Attempts, &class, &next)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		progress.LastCause = StaticRotationCauseOfClass(class)
		progress.NextAttemptAt = &next
		return nil
	})
	return progress, err
}

// ListRequestedDynamicLeases orders by the immutable issue command time.
// The lease's issued_at moves when a pending provider request completes.
// Filtering before pagination prevents hidden providers from taking up slots.
func (s *Store) ListRequestedDynamicLeases(ctx context.Context, tenantID, subject string, providers []string, excludedRole string, before time.Time, beforeID string, limit int) ([]DynamicLeaseReceipt, error) {
	if tenantID == "" || subject == "" || excludedRole == "" || limit < 1 || limit > 101 || before.IsZero() != (beforeID == "") {
		return nil, errors.New("store: incomplete dynamic lease history scope or invalid page")
	}
	out := make([]DynamicLeaseReceipt, 0, limit)
	if len(providers) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
  SELECT l.id,l.provider,l.role,l.state,o.created_at,l.expires_at,l.revocation_status,
         CASE WHEN l.state='pending' THEN COALESCE((SELECT x.last_error FROM outbox x WHERE x.tenant_id=l.tenant_id AND x.id=l.issue_outbox_id),'') ELSE '' END
    FROM dynamic_secret_leases l
    JOIN application_secret_tenant_epochs e
      ON e.tenant_id=l.tenant_id AND e.epoch_id::text=l.tenant_epoch
    JOIN dynamic_secret_operations o
      ON o.tenant_id=l.tenant_id AND o.tenant_epoch=l.tenant_epoch
     AND o.operation_id='issue:' || l.id AND o.lease_id=l.id AND o.action='issue'
   WHERE l.tenant_id = $1 AND l.requested_by = $2 AND l.requested_by <> ''
     AND hashtextextended(l.requested_by,0)=hashtextextended($2,0)
     AND l.provider=ANY($3::text[]) AND l.role<>$4
     AND ($6::text='' OR (o.created_at,l.id)<($5::timestamptz,$6::text))
   ORDER BY o.created_at DESC,l.id DESC LIMIT $7`, tenantID, subject, providers, excludedRole, before, beforeID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item DynamicLeaseReceipt
			var class string
			if err := rows.Scan(&item.ID, &item.Provider, &item.Role, &item.State, &item.RequestedAt, &item.ExpiresAt, &item.RevocationStatus, &class); err != nil {
				return err
			}
			item.LastFailureCause = StaticRotationCauseOfClass(class)
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}
