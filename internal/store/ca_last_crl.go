// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// CACertificatesEnd says when the last certificate of a CA ends, and whether any is still
// valid at the time given. A certificate whose end is not on record may last as long as the
// CA itself, so caEnd stands for it.
func (s *Store) CACertificatesEnd(ctx context.Context, tenantID, caID string, caEnd, at time.Time) (end time.Time, live bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var last *time.Time
		var unknown bool
		if err := tx.QueryRow(ctx, `SELECT max(c.not_after), coalesce(bool_or(c.not_after IS NULL), false)
			  FROM ca_issued_certs i
			  LEFT JOIN certificates c ON c.tenant_id = $1 AND ltrim(lower(c.serial), '0') = ltrim(lower(i.serial), '0')
			 WHERE i.tenant_id = $1 AND i.ca_id::text = $2`, tenantID, caID).Scan(&last, &unknown); err != nil {
			return err
		}
		if last != nil {
			end = *last
		}
		if unknown && caEnd.After(end) {
			end = caEnd
		}
		live = end.After(at)
		return nil
	})
	return end.UTC(), live, err
}
