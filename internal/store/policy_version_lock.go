// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// WithPolicyVersionLock serializes policy version commands for exactly one
// tenant across replicas. The lock session uses the dedicated lock pool so
// waiters do not occupy request connections needed by the callback.
func (s *Store) WithPolicyVersionLock(ctx context.Context, tenantID string, fn func(context.Context) error) error {
	tenant, err := uuid.Parse(tenantID)
	if s == nil || err != nil || tenant == uuid.Nil || fn == nil {
		return errors.New("store: policy version tenant and callback are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The operational row is committed before waiting. A burst of commands for
	// one tenant must not park every lock-pool session on an uncommitted insert.
	if err := s.WithTenant(ctx, tenant.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO public.policy_version_tenant_locks (tenant_id)
			VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING`, tenant)
		return err
	}); err != nil {
		return fmt.Errorf("store: establish policy version lock: %w", err)
	}
	for {
		retry, err := s.tryPolicyVersionLock(ctx, tenant, fn)
		if !retry {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (s *Store) tryPolicyVersionLock(ctx context.Context, tenant uuid.UUID, fn func(context.Context) error) (bool, error) {
	conn, err := s.lockSessionPool(ctx).Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("store: acquire policy version lock session: %w", err)
	}
	defer conn.Release()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, fmt.Errorf("store: begin policy version lock: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if err := prepareTenantRoleTx(ctx, tx); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, tenant.String()); err != nil {
		return false, fmt.Errorf("store: select policy version tenant: %w", err)
	}
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT tenant_id FROM public.policy_version_tenant_locks
		WHERE tenant_id=$1 FOR UPDATE NOWAIT`, tenant).Scan(&locked); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
			return true, nil
		}
		return false, fmt.Errorf("store: acquire policy version tenant lock: %w", err)
	}
	commandErr := fn(ctx)
	if err := tx.Commit(ctx); err != nil {
		return false, errors.Join(commandErr, fmt.Errorf("store: release policy version tenant lock: %w", err))
	}
	return false, commandErr
}
