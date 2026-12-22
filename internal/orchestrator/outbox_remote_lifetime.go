// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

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
	err := o.store.WithTenant(ctx, claim.msg.TenantID, func(tx pgx.Tx) error {
		if err := o.store.RequireRestoreEffectStartTx(ctx, tx, claim.msg.TenantID); err != nil {
			return err
		}
		if err := o.store.TryTenantServiceAdmissionTx(ctx, tx, claim.msg.TenantID); err != nil {
			return err
		}
		// Admission can block. Use the clock immediately before the fenced
		// update so a stalled service session cannot resurrect a timed-out claim.
		now := o.clockNow()
		limit := claim.claimedAt.Add(o.deliveryTimeoutFor(claim.msg.Destination) + o.leaseTTL)
		if !now.Before(limit) {
			return nil
		}
		until := now.Add(o.leaseTTL)
		if until.After(limit) {
			until = limit
		}
		// An expired lease grants another worker permission to recover; it does
		// not by itself transfer this attempt. The row lock and exact attempt
		// predicates let its owner renew only if recovery has not happened.
		tag, err := tx.Exec(ctx, `UPDATE outbox SET receiver_pending_ids=array_append(receiver_pending_ids,$12::uuid),
			receiver_marker_at=$13,
			lease_until=GREATEST(lease_until,$5)
			WHERE tenant_id=$1 AND id=$2 AND status='processing' AND worker_id=$3
			AND attempts=$4 AND destination=$6 AND idempotency_key=$7
			AND payload=$8 AND COALESCE(NULLIF(effect_lane,''),destination)=$9
			AND COALESCE(required_agent_role,'')=$10 AND retry_attempt_limit=$11`,
			claim.msg.TenantID, claim.id, o.workerID, claim.attempts, until,
			claim.msg.Destination, claim.msg.IdempotencyKey, claim.msg.Payload,
			claim.msg.EffectLane, claim.msg.RequiredAgentRole, claim.retryAttemptLimit, attemptID, now)
		current = tag.RowsAffected() == 1
		if err == nil && current && claim.msg.Destination == store.CertificateCRLPublicationDestination {
			cancelled, err = o.store.CancelRevokedCRLAttemptTx(ctx, tx, claim.msg.TenantID, claim.id, attemptID, claim.msg.Payload)
		}
		return err
	})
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
	return o.store.WithTenantFirst(cleanup, claim.msg.TenantID, `UPDATE outbox
			SET receiver_pending_ids=array_remove(receiver_pending_ids,$3::uuid)
			WHERE tenant_id=$1 AND id=$2 AND destination=$4 AND idempotency_key=$5`,
		[]any{claim.msg.TenantID, claim.id, attemptID, claim.msg.Destination, claim.msg.IdempotencyKey},
		func(tag pgconn.CommandTag, err error, _ store.TxStatements) error {
			if err != nil {
				return fmt.Errorf("orchestrator: retain terminal receiver result: %w", err)
			}
			if tag.RowsAffected() != 1 {
				return errors.New("orchestrator: terminal receiver attempt is missing")
			}
			return nil
		})
}
