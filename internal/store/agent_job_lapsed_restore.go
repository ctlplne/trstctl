// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RenewLapsedRestoreClaim gives a restore's lapsed claim a new lease when the agent that
// held it reports and no later attempt has taken the job. Other kinds of work keep the
// rule that a late report changes nothing.
func (s *Store) RenewLapsedRestoreClaim(ctx context.Context, tenantID, agentID string, jobID int64, attempt int, now, until time.Time) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET claim_expires_at = $6
			 WHERE tenant_id = $1 AND id = $3 AND claimed_by_agent_id = $2::uuid AND claim_attempts = $4
			   AND destination = 'connector.rollback' AND status = 'pending' AND claim_completed_at IS NULL
			   AND agent_recalled_at IS NULL AND claim_expires_at < $5`,
			tenantID, agentID, jobID, attempt, now.UTC(), until.UTC())
		return err
	})
}
