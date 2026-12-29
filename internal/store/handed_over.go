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
// to whom it went and the state that it left from.
type HandedOverIdentity struct {
	IdentityID string
	At         time.Time
	To         string
	From       string
	Sequence   uint64
}

// HandedOverIdentities lists the tenant's handed-over sites, the newest first.
// A site that was taken back is not among them.
func (s *Store) HandedOverIdentities(ctx context.Context, tenantID string, limit int) ([]HandedOverIdentity, error) {
	return s.handOvers(ctx, tenantID, nil, limit)
}

// HandOversOf is the hand-over of each named identity that is handed over.
func (s *Store) HandOversOf(ctx context.Context, tenantID string, ids []string) (map[string]HandedOverIdentity, error) {
	out := map[string]HandedOverIdentity{}
	if len(ids) == 0 {
		return out, nil
	}
	found, err := s.handOvers(ctx, tenantID, ids, len(ids))
	for _, item := range found {
		out[item.IdentityID] = item
	}
	return out, err
}

func (s *Store) handOvers(ctx context.Context, tenantID string, ids []string, limit int) ([]HandedOverIdentity, error) {
	var out []HandedOverIdentity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT identity_id::text, occurred_at, reason, from_state, seq FROM (
			  SELECT DISTINCT ON (t.identity_id) t.identity_id, t.occurred_at, t.reason, t.from_state, t.seq
			    FROM identity_transitions t
			    JOIN identities i ON i.tenant_id = t.tenant_id AND i.id = t.identity_id AND i.status = 'handed_over'
			   WHERE t.tenant_id = $1 AND t.to_state = 'handed_over' AND ($3::text[] IS NULL OR t.identity_id::text = ANY($3::text[]))
			   ORDER BY t.identity_id, t.seq DESC) latest
			 ORDER BY seq DESC LIMIT $2`, tenantID, limit, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item HandedOverIdentity
			var reason string
			var seq int64
			if err := rows.Scan(&item.IdentityID, &item.At, &reason, &item.From, &seq); err != nil {
				return err
			}
			item.To, item.Sequence = strings.TrimPrefix(reason, HandOverReasonPrefix), uint64(seq) // #nosec G115 -- a stored event sequence is not negative
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}
