// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ReplaceProjectionViews runs fn in one system transaction, so that a projection
// that clears its views and folds them again is seen either as before or as
// after. Readers keep the old rows until the commit.
func (s *Store) ReplaceProjectionViews(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.poolFor(ctx).Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin projection replacement: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit projection replacement: %w", err)
	}
	return nil
}
