// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// HandOverReasonPrefix starts the reason recorded with a hand-over; the rest is
// to whom the site went.
const HandOverReasonPrefix = "Handed over to: "

// HandedOverIdentity is a site that somebody else looks after now, with when and
// to whom it went.
type HandedOverIdentity struct {
	IdentityID string
	At         time.Time
	To         string
}

// HandedOverIdentities lists the tenant's handed-over sites, the newest first.
func (s *Store) HandedOverIdentities(ctx context.Context, tenantID string, limit int) ([]HandedOverIdentity, error) {
	var out []HandedOverIdentity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT identity_id::text, occurred_at, reason FROM identity_transitions
			 WHERE tenant_id = $1 AND to_state = 'handed_over' ORDER BY seq DESC LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item HandedOverIdentity
			var reason string
			if err := rows.Scan(&item.IdentityID, &item.At, &reason); err != nil {
				return err
			}
			item.To = strings.TrimPrefix(reason, HandOverReasonPrefix)
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}
