// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ProviderWorkBound ties what a request makes to the work session of a provider's operator.
type ProviderWorkBound struct {
	ID    string
	Until time.Time
}

type providerWorkBoundKey struct{}

// WithProviderWorkBound marks a request made in a provider's work session.
func WithProviderWorkBound(ctx context.Context, bound ProviderWorkBound) context.Context {
	return context.WithValue(ctx, providerWorkBoundKey{}, bound)
}

func providerWorkBoundFrom(ctx context.Context) ProviderWorkBound {
	bound, _ := ctx.Value(providerWorkBoundKey{}).(ProviderWorkBound)
	return bound
}

// ExpireProviderWorkBootstrapTokens ends the unused enrollment tokens made in one work session.
func (s *Store) ExpireProviderWorkBootstrapTokens(ctx context.Context, tenantID, workID string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE agent_bootstrap_tokens SET expires_at = now()
			WHERE tenant_id = $1 AND provider_work_id = $2 AND used_at IS NULL AND expires_at > now()`, tenantID, workID)
		return err
	})
}
