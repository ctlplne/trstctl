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
  SELECT l.id,l.provider,l.role,l.state,o.created_at,l.expires_at,l.revocation_status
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
			if err := rows.Scan(&item.ID, &item.Provider, &item.Role, &item.State, &item.RequestedAt, &item.ExpiresAt, &item.RevocationStatus); err != nil {
				return err
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}
