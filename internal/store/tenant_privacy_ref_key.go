// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// N0220: the per-tenant part of the subject-reference key.

// Tenant privacy reference schemes.
const (
	// PrivacyRefSchemeLegacy marks a tenant registered before keyed references
	// existed. Its references stay the unkeyed digest.
	PrivacyRefSchemeLegacy = 1
	// PrivacyRefSchemeKeyed marks a tenant whose references are an HMAC under a
	// key derived from Salt and the deployment key file.
	PrivacyRefSchemeKeyed = 2
)

// PrivacyRefSaltSize is the length of a keyed tenant's salt.
const PrivacyRefSaltSize = 32

// TenantPrivacyRefKey is one tenant's reference-key row.
type TenantPrivacyRefKey struct {
	Scheme int
	Salt   []byte
}

// EnsureTenantPrivacyRefKey returns the tenant's reference-key row, recording
// candidateSalt as a keyed tenant's salt when the tenant has no row yet.
// Replicas racing for a new tenant agree: the first insert wins and the others
// read it back. It runs in its own transaction, never the caller's, so a
// reference computed inside a long transaction does not depend on that
// transaction's outcome.
func (s *Store) EnsureTenantPrivacyRefKey(ctx context.Context, tenantID string, candidateSalt []byte) (TenantPrivacyRefKey, error) {
	if tenantID == "" {
		return TenantPrivacyRefKey{}, errors.New("store: a privacy reference key needs a tenant")
	}
	if len(candidateSalt) != PrivacyRefSaltSize {
		return TenantPrivacyRefKey{}, errors.New("store: a privacy reference salt candidate must be 32 bytes")
	}
	var out TenantPrivacyRefKey
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		read := func() error {
			return tx.QueryRow(ctx, `SELECT scheme, salt FROM tenant_privacy_ref_keys WHERE tenant_id = $1`, tenantID).
				Scan(&out.Scheme, &out.Salt)
		}
		err := read()
		if err == nil || !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_privacy_ref_keys (tenant_id, scheme, salt)
			VALUES ($1, $2, $3) ON CONFLICT (tenant_id) DO NOTHING`,
			tenantID, PrivacyRefSchemeKeyed, candidateSalt); err != nil {
			return err
		}
		return read()
	})
	if err != nil {
		return TenantPrivacyRefKey{}, fmt.Errorf("store: tenant privacy reference key: %w", err)
	}
	switch {
	case out.Scheme == PrivacyRefSchemeLegacy && len(out.Salt) == 0:
	case out.Scheme == PrivacyRefSchemeKeyed && len(out.Salt) == PrivacyRefSaltSize:
	default:
		return TenantPrivacyRefKey{}, errors.New("store: the tenant privacy reference key row is malformed")
	}
	return out, nil
}
