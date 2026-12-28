// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// LastSignIn is what the last sign-in of a person without a member record gave,
// and how long their own keys may rest on it.
type LastSignIn struct {
	Roles  []string
	At     time.Time
	MaxAge time.Duration
	// RefusedAt is when their source last refused them, or nil.
	RefusedAt *time.Time
}

// LastSignInOf returns the last recorded sign-in of subject, or nil for a
// subject that never signed in through an identity provider or a directory.
func (s *Store) LastSignInOf(ctx context.Context, tenantID, subject string) (*LastSignIn, error) {
	var out *LastSignIn
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var last LastSignIn
		var seconds int64
		err := tx.QueryRow(ctx, `SELECT p.roles, p.last_signed_in_at, COALESCE(k.sign_in_max_age_seconds, $3), p.provider_refused_at
			FROM sso_people p LEFT JOIN tenant_personal_keys k ON k.tenant_id = p.tenant_id
			WHERE p.tenant_id = $1 AND p.subject = $2`, tenantID, subject, int64(DefaultPersonalKeySignInAge/time.Second)).
			Scan(&last.Roles, &last.At, &seconds, &last.RefusedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			last.MaxAge = time.Duration(seconds) * time.Second
			out = &last
		}
		return err
	})
	return out, err
}

// PersonKeyRef names one access key of one tenant.
type PersonKeyRef struct{ TenantID, ID string }

// KeysMadeByProviderPerson returns the live keys that the person with this
// identity-provider subject made for themselves, in every tenant they signed in
// to, made no later than before.
func (s *Store) KeysMadeByProviderPerson(ctx context.Context, subject, method, assistantPrefix string, before time.Time) ([]PersonKeyRef, error) {
	rows, err := s.pool.Query(ctx,
		//trstctl:system-query — cross-tenant by design: an identity provider ends a person, who is not of one tenant; only that person's own keys are named.
		`SELECT t.tenant_id::text, t.id::text FROM api_tokens t
		   JOIN sso_people p ON p.tenant_id = t.tenant_id AND p.subject = t.minted_by AND p.method = $2
		  WHERE t.minted_by = $1 AND (t.subject = $1 OR starts_with(t.subject, $3))
		    AND t.revoked_at IS NULL AND t.created_at <= $4`, subject, method, assistantPrefix, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[PersonKeyRef])
}

// refusedSinceSignIn returns the refusal that no later sign-in has answered.
func refusedSinceSignIn(signedIn, refused *time.Time) *time.Time {
	if signedIn == nil || refused == nil || refused.Before(*signedIn) {
		return nil
	}
	return refused
}
