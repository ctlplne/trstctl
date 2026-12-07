package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type Store struct{}

func (s *Store) WithTenant(ctx context.Context, tenantID string, fn func(pgx.Tx) error) error {
	return fn(nil)
}

func (s *Store) WithTenantEvent(ctx context.Context, tenantID string, fn func(context.Context, pgx.Tx) error) error {
	return fn(ctx, nil)
}

func (s *Store) BindTenantEventTx(ctx context.Context, tenantID string, tx pgx.Tx) (context.Context, func()) {
	return ctx, func() {}
}
