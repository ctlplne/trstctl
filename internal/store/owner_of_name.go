// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// OwnerOfName returns the owner recorded for the first of names that one of the
// tenant's identities or certificates carries, or nil when nobody owns any of
// them. Names are tried in order, so a certificate's own names come before the
// domain that was watched.
func (s *Store) OwnerOfName(ctx context.Context, tenantID string, names []string) (*Owner, error) {
	var ownerID string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		for _, name := range names {
			err := tx.QueryRow(ctx,
				`SELECT owner_id::text FROM (
				   SELECT owner_id, 0 AS rank, created_at FROM identities
				    WHERE tenant_id = $1 AND lower(name) = lower($2) AND owner_id IS NOT NULL
				   UNION ALL
				   SELECT owner_id, CASE WHEN status = 'active' THEN 1 ELSE 2 END, created_at FROM certificates
				    WHERE tenant_id = $1 AND $2 = ANY(sans) AND owner_id IS NOT NULL
				 ) named ORDER BY rank, created_at DESC LIMIT 1`, tenantID, name).Scan(&ownerID)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			return err
		}
		return nil
	})
	if err != nil || ownerID == "" {
		return nil, err
	}
	owner, err := s.GetOwner(ctx, tenantID, ownerID)
	if IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &owner, nil
}
