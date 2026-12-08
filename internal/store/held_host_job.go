// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// OutboxLastErrorHeldForAcknowledgment is the closed last_error class of a
// host job recalled because the cutover it carries has no recorded release
// (A217, N0045).
const OutboxLastErrorHeldForAcknowledgment = "held_for_acknowledgment"

// RecallHeldHostJob withdraws the endpoint.renew job keyed idempotencyKey when
// its release was never recorded: an older binary could queue a held cutover
// from the migration start event. The job is cancelled and recalled, so an
// unclaimed job is never handed out and a claimed one has its claim, signing
// and lease extension refused; a certificate authority request it left waiting
// is withdrawn. The recalled row keeps its history under a key suffixed with
// its ID, so the recorded release can still queue the job under its own key.
// A delivered or completed job is left alone. It reports whether a job was
// recalled.
func (s *Store) RecallHeldHostJob(ctx context.Context, tenantID, idempotencyKey string, at time.Time) (bool, error) {
	if tenantID == "" || idempotencyKey == "" {
		return false, errors.New("store: held host job recall requires tenant and key")
	}
	at = at.UTC()
	recalled := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx,
			`UPDATE outbox
			    SET status = $3,
			        agent_recalled_at = COALESCE(agent_recalled_at, $4),
			        last_error = $5,
			        worker_id = NULL,
			        lease_until = NULL,
			        idempotency_key = idempotency_key || ':recalled:' || id::text
			  WHERE tenant_id = $1 AND destination = 'endpoint.renew' AND idempotency_key = $2
			    AND status IN ('pending', 'processing') AND delivered_at IS NULL AND claim_completed_at IS NULL
			RETURNING id`,
			tenantID, idempotencyKey, OutboxStatusCancelled, at, OutboxLastErrorHeldForAcknowledgment).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		recalled = true
		_, err = tx.Exec(ctx,
			`UPDATE outbox
			    SET status = $3, last_error = $4, worker_id = NULL, lease_until = NULL
			  WHERE tenant_id = $1 AND destination = 'external-ca.issue'
			    AND status = 'pending' AND delivered_at IS NULL
			    AND split_part(idempotency_key, ':', 1) = 'agentcsr'
			    AND (split_part(idempotency_key, ':', 2) = $2
			      OR (split_part(idempotency_key, ':', 2) = 'v2'
			          AND split_part(idempotency_key, ':', 3) = $5::text))`,
			tenantID, strconv.FormatInt(id, 10), OutboxStatusCancelled, OutboxLastErrorHeldForAcknowledgment, agentCSRRefArg(tenantID, id))
		return err
	})
	return recalled, err
}
