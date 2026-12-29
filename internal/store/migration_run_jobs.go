// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// MigrationJob is the queued command behind one step of a migration run.
type MigrationJob struct {
	Destination      string
	Status           string
	QueuedAt         time.Time
	ClaimedByAgentID string
	LeaseEnds        *time.Time
}

// MigrationJobs reads the queued commands with the given keys, keyed by key.
func (s *Store) MigrationJobs(ctx context.Context, tenantID string, keys []string) (map[string]MigrationJob, error) {
	out := map[string]MigrationJob{}
	if len(keys) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT idempotency_key, destination, status, created_at,
			   COALESCE(claimed_by_agent_id::text, ''), claim_expires_at
			  FROM outbox WHERE tenant_id = $1 AND idempotency_key = ANY($2)`, tenantID, keys)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			var job MigrationJob
			if err := rows.Scan(&key, &job.Destination, &job.Status, &job.QueuedAt, &job.ClaimedByAgentID, &job.LeaseEnds); err != nil {
				return err
			}
			out[key] = job
		}
		return rows.Err()
	})
	return out, err
}
