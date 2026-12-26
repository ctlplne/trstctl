// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// ProfileIdentity is one identity issued and renewed under a certificate rule.
type ProfileIdentity struct{ ID, Name string }

// ProfileIdentities is how many identities name one rule, and the first of them by name.
type ProfileIdentities struct {
	Total int
	First []ProfileIdentity
}

// IdentitiesByProfile groups a tenant's identities that are neither revoked nor retired by
// the certificate rule they name. It lists at most limit identities for each rule and counts
// them all, so a large tenant costs one bounded answer.
func (s *Store) IdentitiesByProfile(ctx context.Context, tenantID string, limit int) (map[string]ProfileIdentities, error) {
	out := map[string]ProfileIdentities{}
	err := s.tenantQuery(ctx, tenantID, `
		SELECT rule, id::text, name, total FROM (
		  SELECT rule, id, name,
		         row_number() OVER (PARTITION BY rule ORDER BY name, id) AS n,
		         count(*) OVER (PARTITION BY rule) AS total
		    FROM (SELECT id, name, COALESCE(NULLIF(attributes->>'profile_name', ''), attributes->>'profile') AS rule
		            FROM identities
		           WHERE tenant_id = $1 AND status NOT IN ('revoked','retired','handed_over')) named
		   WHERE rule <> ''
		) ranked
		WHERE n <= $2
		ORDER BY rule, n`, []any{tenantID, limit}, func(rows pgx.Rows) error {
		for rows.Next() {
			var rule string
			var identity ProfileIdentity
			var total int
			if err := rows.Scan(&rule, &identity.ID, &identity.Name, &total); err != nil {
				return err
			}
			group := out[rule]
			group.Total = total
			group.First = append(group.First, identity)
			out[rule] = group
		}
		return nil
	})
	return out, err
}
