// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RecordedCertificate names one certificate and when it was first recorded.
type RecordedCertificate struct {
	ID string
	At time.Time
}

// ListCertificatesRecordedBetween returns the certificates that trstctl issued for a tenant and
// first recorded in the period, newest first.
func (s *Store) ListCertificatesRecordedBetween(ctx context.Context, tenantID string, from, before time.Time, limit int) ([]RecordedCertificate, error) {
	var out []RecordedCertificate
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, created_at FROM certificates
			 WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3 AND issuance_idempotency_key <> ''
			 ORDER BY created_at DESC, id LIMIT $4`, tenantID, from, before, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RecordedCertificate, error) {
			var r RecordedCertificate
			return r, row.Scan(&r.ID, &r.At)
		})
		return err
	})
	return out, err
}
