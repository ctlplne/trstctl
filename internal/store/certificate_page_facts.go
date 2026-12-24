// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// CertificatesNeedingAction says, for the active certificates among ids, which ones a person has to
// look at at time now. It is the one rule of the list filter, the health tiles and the alerts
// (certificateNeedsActionSQL), so a page shows no other answer than they do.
func (s *Store) CertificatesNeedingAction(ctx context.Context, tenantID string, ids []string, now time.Time) (map[string]bool, error) {
	out := make(map[string]bool, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH `+needsActionWithSQL(3)+`
			SELECT c.id::text, `+certificateNeedsActionSQL(3)+`
			  FROM certificates c `+certificateRenewalJoinSQL+`
			 WHERE c.tenant_id = $1 AND c.status = 'active' AND c.id = ANY($2::uuid[]) AND `+lastingSQL("c"),
			tenantID, ids, now.UTC())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var needs bool
			if err := rows.Scan(&id, &needs); err != nil {
				return err
			}
			out[id] = needs
		}
		return rows.Err()
	})
	return out, err
}

// CertificateSuccessors maps each of ids to the id of the certificate that replaced it, for
// those that one replaced.
func (s *Store) CertificateSuccessors(ctx context.Context, tenantID string, ids []string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT ON (replaces_id) replaces_id::text, id::text FROM certificates
			 WHERE tenant_id = $1 AND replaces_id = ANY($2::uuid[])
			 ORDER BY replaces_id, created_at DESC`, tenantID, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var predecessor, successor string
			if err := rows.Scan(&predecessor, &successor); err != nil {
				return err
			}
			out[predecessor] = successor
		}
		return rows.Err()
	})
	return out, err
}
