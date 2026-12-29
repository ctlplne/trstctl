// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// IdentityInstallPlace says where an identity's certificate is installed: the
// host's agent, the destination and the address trstctl checks.
type IdentityInstallPlace struct {
	Server      string
	Destination string
	Address     string
}

// IdentityInstallPlaces reads the install place of each listed identity in one
// query. An identity without a destination has no entry.
func (s *Store) IdentityInstallPlaces(ctx context.Context, tenantID string, ids []string) (map[string]IdentityInstallPlace, error) {
	out := map[string]IdentityInstallPlace{}
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT i.id::text, COALESCE(a.name, ''), t.name, COALESCE(t.config->>'verify_address', '')
			  FROM identities i
			  JOIN deployment_targets t ON t.tenant_id = i.tenant_id AND t.id::text = i.attributes->>'deployment_target_id'
			  LEFT JOIN agents a ON a.tenant_id = t.tenant_id AND a.id::text = t.config->>'required_agent_id'
			 WHERE i.tenant_id = $1 AND i.id::text = ANY($2)`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var p IdentityInstallPlace
			if err := rows.Scan(&id, &p.Server, &p.Destination, &p.Address); err != nil {
				return err
			}
			out[id] = p
		}
		return rows.Err()
	})
	return out, err
}
