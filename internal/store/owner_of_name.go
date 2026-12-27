// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// maxNamesAskedForOwners bounds the names of one certificate that are looked up.
// Whoever orders a certificate chooses its names, and a log may hold thousands.
const maxNamesAskedForOwners = 100

// OwnersOfNames returns the owners recorded for names that the tenant's
// identities or certificates carry, one for each owner, in the order of the
// first name that leads to each. Only the first hundred different names are
// looked up, all in one question.
func (s *Store) OwnersOfNames(ctx context.Context, tenantID string, names []string) ([]Owner, error) {
	asked := make([]string, 0, min(len(names), maxNamesAskedForOwners))
	lowered := make([]string, 0, cap(asked))
	for _, name := range names {
		if len(asked) == maxNamesAskedForOwners {
			break
		}
		if name != "" && !slices.Contains(lowered, strings.ToLower(name)) {
			asked, lowered = append(asked, name), append(lowered, strings.ToLower(name))
		}
	}
	var owners []Owner
	if len(asked) == 0 {
		return owners, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// An identity of the name speaks for it before a certificate does, and an
		// active certificate before any other.
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (name) name, owner_id::text FROM (
			  SELECT lower(name) AS name, owner_id, 0 AS rank, created_at FROM identities
			   WHERE tenant_id = $1 AND lower(name) = ANY($3::text[]) AND owner_id IS NOT NULL
			  UNION ALL
			  SELECT lower(san), c.owner_id, CASE WHEN c.status = 'active' THEN 1 ELSE 2 END, c.created_at
			    FROM certificates c CROSS JOIN LATERAL unnest(c.sans) AS san
			   WHERE c.tenant_id = $1 AND c.sans && $2::text[] AND san = ANY($2::text[]) AND c.owner_id IS NOT NULL
			) named ORDER BY name, rank, created_at DESC`, tenantID, asked, lowered)
		if err != nil {
			return err
		}
		byName := map[string]string{}
		var name, ownerID string
		if _, err := pgx.ForEachRow(rows, []any{&name, &ownerID}, func() error {
			byName[name] = ownerID
			return nil
		}); err != nil {
			return err
		}
		var ids []string
		for _, name := range lowered {
			if id, ok := byName[name]; ok && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		for _, id := range ids {
			owner, err := s.GetOwnerTx(ctx, tx, tenantID, id)
			if IsNotFound(err) {
				continue
			}
			if err != nil {
				return err
			}
			owners = append(owners, owner)
		}
		return nil
	})
	return owners, err
}
