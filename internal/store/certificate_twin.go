// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// NewerTwin finds an active certificate that the same issuer signed for exactly
// the names of certificate id, later, and not as its renewal. ok is false when
// there is none.
func (s *Store) NewerTwin(ctx context.Context, tenantID, id string) (twinID, serial string, ok bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT n.id::text, n.serial FROM certificates c
			JOIN certificates n ON n.tenant_id = c.tenant_id AND n.id <> c.id AND n.issuer = c.issuer
			 AND n.subject = c.subject AND n.sans @> c.sans AND c.sans @> n.sans
			WHERE c.tenant_id = $1 AND c.id = $2 AND c.status = 'active' AND n.status = 'active'
			  AND n.not_before > c.not_before AND n.replaces_id IS DISTINCT FROM c.id
			ORDER BY n.not_before DESC, n.id LIMIT 1`, tenantID, id).Scan(&twinID, &serial)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	return twinID, serial, err == nil, err
}
