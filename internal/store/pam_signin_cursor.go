// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PAMSignInCursor returns when the previous sign-in collection of a PAM
// sign-in discovery source ended, or false when none was saved (N0064).
func (s *Store) PAMSignInCursor(ctx context.Context, tenantID, sourceID string) (time.Time, bool, error) {
	if tenantID == "" || sourceID == "" {
		return time.Time{}, false, fmt.Errorf("store: PAMSignInCursor requires a tenant and source (AN-1)")
	}
	var at time.Time
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT last_read_at FROM pam_signin_cursors
			WHERE tenant_id = $1 AND source_id = $2`, tenantID, sourceID).Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return at.UTC(), found, err
}

// SavePAMSignInCursor records when a collection ended. It never moves the
// cursor backward.
func (s *Store) SavePAMSignInCursor(ctx context.Context, tenantID, sourceID string, at time.Time) error {
	if tenantID == "" || sourceID == "" || at.IsZero() {
		return fmt.Errorf("store: SavePAMSignInCursor requires a tenant, source and time (AN-1)")
	}
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO pam_signin_cursors (tenant_id, source_id, last_read_at, updated_at)
			VALUES ($1, $2, $3, now())
			ON CONFLICT (tenant_id, source_id)
			DO UPDATE SET last_read_at = GREATEST(pam_signin_cursors.last_read_at, EXCLUDED.last_read_at), updated_at = now()`,
			tenantID, sourceID, at.UTC())
		return err
	})
}
