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

// DefaultPersonalKeySignInAge is how old the last sign-in of a person may be
// before their keys rest, in an organization that has not said otherwise.
const DefaultPersonalKeySignInAge = 30 * 24 * time.Hour

// What people may make for their own assistants.
const (
	AssistantKeysOff     = "off"
	AssistantKeysRead    = "read"
	AssistantKeysPropose = "propose"
)

// PersonalKeySetting is an organization's rule for the access keys its people
// make for themselves.
type PersonalKeySetting struct {
	TenantID    string
	Enabled     bool
	MaxLifetime time.Duration
	// SignInMaxAge is how long after a sign-in a key of somebody without a
	// member record works.
	SignInMaxAge time.Duration
	// AssistantKeys says which keys for their own assistants people make:
	// AssistantKeysOff, AssistantKeysRead or AssistantKeysPropose.
	AssistantKeys string
	SetBy         string
	SetAt         time.Time
}

// PersonalKeySettingFor reads the rule; an organization without one allows
// personal keys for DefaultPersonalKeyLifetime.
func (s *Store) PersonalKeySettingFor(ctx context.Context, tenantID string) (PersonalKeySetting, error) {
	out := PersonalKeySetting{TenantID: tenantID, Enabled: true, MaxLifetime: DefaultPersonalKeyLifetime, SignInMaxAge: DefaultPersonalKeySignInAge, AssistantKeys: AssistantKeysRead}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var seconds, signIn int64
		err := tx.QueryRow(ctx, `SELECT enabled, max_lifetime_seconds, sign_in_max_age_seconds, set_by, set_at, assistant_keys
			FROM tenant_personal_keys WHERE tenant_id = $1`, tenantID).Scan(&out.Enabled, &seconds, &signIn, &out.SetBy, &out.SetAt, &out.AssistantKeys)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out.MaxLifetime = time.Duration(seconds) * time.Second
			out.SignInMaxAge = time.Duration(signIn) * time.Second
		}
		return err
	})
	return out, err
}

// ApplyPersonalKeySettingTx projects tenant.personal_keys.set; the latest stands.
func (s *Store) ApplyPersonalKeySettingTx(ctx context.Context, tx pgx.Tx, p PersonalKeySetting) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_personal_keys (tenant_id, enabled, max_lifetime_seconds, set_by, set_at, sign_in_max_age_seconds, assistant_keys)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id) DO UPDATE SET enabled = EXCLUDED.enabled,
		  max_lifetime_seconds = EXCLUDED.max_lifetime_seconds, sign_in_max_age_seconds = EXCLUDED.sign_in_max_age_seconds, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at,
		  assistant_keys = EXCLUDED.assistant_keys`,
		p.TenantID, p.Enabled, int64(p.MaxLifetime/time.Second), p.SetBy, p.SetAt.UTC(), int64(p.SignInMaxAge/time.Second), p.AssistantKeys)
	return err
}
