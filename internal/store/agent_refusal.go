// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// NoteAgentJobRefusal keeps why the control plane refused to sign for a host's job.
func (s *Store) NoteAgentJobRefusal(ctx context.Context, tenantID string, jobID int64, reason string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET agent_refusal = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, jobID, reason)
		return err
	})
}

// AgentJobRefusal reads the reason kept for a job, or "".
func (s *Store) AgentJobRefusal(ctx context.Context, tenantID string, jobID int64) (string, error) {
	var reason string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT agent_refusal FROM outbox WHERE tenant_id = $1 AND id = $2`, tenantID, jobID).Scan(&reason)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return reason, err
}
