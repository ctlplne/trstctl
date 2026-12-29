// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// IdentityServingTargets names, in order, up to limit destinations that
// received a certificate of the identity and whose newest receipt for it is a
// delivery. Those are the sites that keep serving the certificate until
// another one replaces it.
func (s *Store) IdentityServingTargets(ctx context.Context, tenantID, identityID string, limit int) ([]string, error) {
	var targets []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT target FROM (
			  SELECT DISTINCT ON (connector, target) target, status
			    FROM connector_delivery_receipts
			   WHERE tenant_id = $1 AND identity_id = $2::uuid
			   ORDER BY connector, target, updated_at DESC, id DESC) latest
			 WHERE status IN ('delivered', 'verified', 'rolled_back')
			 ORDER BY target LIMIT $3`, tenantID, identityID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var target string
			if err := rows.Scan(&target); err != nil {
				return err
			}
			targets = append(targets, target)
		}
		return rows.Err()
	})
	return targets, err
}
