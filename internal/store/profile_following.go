// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// IdentitiesFollowingProfiles counts the identities in service that name each certificate rule,
// by the rule's name. An identity that names none is not counted.
func (s *Store) IdentitiesFollowingProfiles(ctx context.Context, tenantID string) (map[string]int, error) {
	out := map[string]int{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT coalesce(nullif(attributes->>'profile_name', ''), attributes->>'profile', '') AS rule, count(*)
			   FROM identities
			  WHERE tenant_id = $1 AND status NOT IN ('revoked', 'retired', 'handed_over')
			  GROUP BY 1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var n int
			if err := rows.Scan(&name, &n); err != nil {
				return err
			}
			if name != "" {
				out[name] = n
			}
		}
		return rows.Err()
	})
	return out, err
}
