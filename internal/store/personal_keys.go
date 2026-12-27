// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// DefaultPersonalKeyLifetime is how long a personal access key may last in an
// organization that has not said otherwise.
const DefaultPersonalKeyLifetime = 30 * 24 * time.Hour

// PersonalKeySetting is an organization's rule for the access keys its people
// make for themselves.
type PersonalKeySetting struct {
	TenantID    string
	Enabled     bool
	MaxLifetime time.Duration
	SetBy       string
	SetAt       time.Time
}

// PersonalKeySettingFor reads the rule; an organization without one allows
// personal keys for DefaultPersonalKeyLifetime.
func (s *Store) PersonalKeySettingFor(ctx context.Context, tenantID string) (PersonalKeySetting, error) {
	out := PersonalKeySetting{TenantID: tenantID, Enabled: true, MaxLifetime: DefaultPersonalKeyLifetime}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var seconds int64
		err := tx.QueryRow(ctx, `SELECT enabled, max_lifetime_seconds, set_by, set_at
			FROM tenant_personal_keys WHERE tenant_id = $1`, tenantID).Scan(&out.Enabled, &seconds, &out.SetBy, &out.SetAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out.MaxLifetime = time.Duration(seconds) * time.Second
		}
		return err
	})
	return out, err
}

// ApplyPersonalKeySettingTx projects tenant.personal_keys.set; the latest stands.
func (s *Store) ApplyPersonalKeySettingTx(ctx context.Context, tx pgx.Tx, p PersonalKeySetting) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_personal_keys (tenant_id, enabled, max_lifetime_seconds, set_by, set_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled,
		  max_lifetime_seconds = EXCLUDED.max_lifetime_seconds, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`,
		p.TenantID, p.Enabled, int64(p.MaxLifetime/time.Second), p.SetBy, p.SetAt.UTC())
	return err
}
