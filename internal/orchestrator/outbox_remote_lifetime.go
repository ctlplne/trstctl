// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The row already has a terminal outcome. Never report a delivery, retry
// the request or charge the destination's circuit for cancelled work.
var errPublicationCancelled = errors.New("orchestrator: publication issuer was revoked")

// Claiming precedes service admission. A different replica may finish erasure
// while this worker waits for a service session. Recheck the exact durable
// attempt under the shared service fence before any receiver call. Absence is
// not permission to deliver an in-memory message left over from an old tenant.
func (o *Outbox) beginRemoteDelivery(ctx context.Context, claim claimedOutboxEntry, attemptID string) error {
	var current, cancelled bool
	start := func(batch *pgx.Batch) {
		// Admission can block. Use the clock immediately before the fenced
		// update so a stalled service session cannot resurrect a timed-out claim.
		now := o.clockNow()
		limit := claim.claimedAt.Add(o.deliveryTimeoutFor(claim.msg.Destination) + o.leaseTTL)
		if !now.Before(limit) {
			return
		}
		until := now.Add(o.leaseTTL)
		if until.After(limit) {
			until = limit
		}
		// An expired lease grants another worker permission to recover; it does
		// not by itself transfer this attempt. The row lock and exact attempt
		// predicates let its owner renew only if recovery has not happened.
		batch.Queue(`UPDATE outbox SET receiver_pending_ids=array_append(receiver_pending_ids,$12::uuid),
			receiver_marker_at=$13,
			lease_until=GREATEST(lease_until,$5)
			WHERE tenant_id=$1 AND id=$2 AND status='processing' AND worker_id=$3
			AND attempts=$4 AND destination=$6 AND idempotency_key=$7
			AND payload=$8 AND COALESCE(NULLIF(effect_lane,''),destination)=$9
			AND COALESCE(required_agent_role,'')=$10 AND retry_attempt_limit=$11`,
			claim.msg.TenantID, claim.id, o.workerID, claim.attempts, until,
			claim.msg.Destination, claim.msg.IdempotencyKey, claim.msg.Payload,
			claim.msg.EffectLane, claim.msg.RequiredAgentRole, claim.retryAttemptLimit, attemptID, now)
	}
	started := func(results pgx.BatchResults) error {
		tag, err := results.Exec()
		current = tag.RowsAffected() == 1
		return err
	}
	admit, admitted, err := o.store.TenantEffectAdmission(claim.msg.TenantID)
	if err != nil {
		return DeferDelivery(fmt.Errorf("orchestrator: verify delivery claim: %w", err))
	}
	if claim.msg.Destination != store.CertificateCRLPublicationDestination {
		err = o.store.WithTenantBatches(ctx, claim.msg.TenantID, admit, admitted, start, started)
	} else {
		err = o.store.WithTenant(ctx, claim.msg.TenantID, func(tx pgx.Tx) error {
			admission, update := &pgx.Batch{}, &pgx.Batch{}
			admit(admission)
			if err := store.RunTxBatch(ctx, tx, admission, admitted); err != nil {
				return err
			}
			if start(update); update.Len() == 0 {
				return nil
			}
			if err := store.RunTxBatch(ctx, tx, update, started); err != nil || !current {
				return err
			}
			var err error
			cancelled, err = o.store.CancelRevokedCRLAttemptTx(ctx, tx, claim.msg.TenantID, claim.id, attemptID, claim.msg.Payload)
			return err
		})
	}
	if err != nil {
		return DeferDelivery(fmt.Errorf("orchestrator: verify delivery claim: %w", err))
	}
	if cancelled {
		return errPublicationCancelled
	}
	if !current {
		return errOutboxClaimLost
	}
	return nil
}

func (o *Outbox) completeRemoteDelivery(ctx context.Context, claim claimedOutboxEntry, attemptID string) error {
	// A completed receiver result remains useful after request cancellation or
	// lease loss. This does not finalize a newer claim or clear any other token.
	// A durable terminal event may already have removed this same token.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	tag, err := o.store.ExecTenant(cleanup, claim.msg.TenantID, `UPDATE outbox
			SET receiver_pending_ids=array_remove(receiver_pending_ids,$3::uuid)
			WHERE tenant_id=$1 AND id=$2 AND destination=$4 AND idempotency_key=$5`,
		claim.msg.TenantID, claim.id, attemptID, claim.msg.Destination, claim.msg.IdempotencyKey)
	if err != nil {
		return fmt.Errorf("orchestrator: retain terminal receiver result: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return errors.New("orchestrator: terminal receiver attempt is missing")
	}
	return nil
}
