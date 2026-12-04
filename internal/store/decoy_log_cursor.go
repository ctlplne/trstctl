// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// DecoyLogCursor is where the decoy sign-in watcher stopped in one provider's
// server log (C0489).
type DecoyLogCursor struct {
	File   string
	Offset int64
}

// DecoyLogCursor returns the saved cursor of a tenant's provider, or false when
// none was saved.
func (s *Store) DecoyLogCursor(ctx context.Context, tenantID, providerID string) (DecoyLogCursor, bool, error) {
	if tenantID == "" || providerID == "" {
		return DecoyLogCursor{}, false, fmt.Errorf("store: DecoyLogCursor requires a tenant and provider (AN-1)")
	}
	var c DecoyLogCursor
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT log_file, log_offset FROM decoy_log_cursors
			WHERE tenant_id = $1 AND provider_id = $2`, tenantID, providerID).Scan(&c.File, &c.Offset)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return c, found, err
}

// SaveDecoyLogCursor records where the watcher stopped.
func (s *Store) SaveDecoyLogCursor(ctx context.Context, tenantID, providerID string, c DecoyLogCursor) error {
	if tenantID == "" || providerID == "" || c.Offset < 0 {
		return fmt.Errorf("store: SaveDecoyLogCursor requires a tenant, provider and non-negative offset (AN-1)")
	}
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO decoy_log_cursors (tenant_id, provider_id, log_file, log_offset, updated_at)
			VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (tenant_id, provider_id)
			DO UPDATE SET log_file = EXCLUDED.log_file, log_offset = EXCLUDED.log_offset, updated_at = now()`,
			tenantID, providerID, c.File, c.Offset)
		return err
	})
}
