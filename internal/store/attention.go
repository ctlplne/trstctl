// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// The statuses that make a job or delivery need somebody, or that mean it is
// still under way. The console's Operations board uses the same two sets
// (web/src/lib/operationStatus.ts); a test keeps them equal.
var (
	AttentionFailureStatuses = []string{"failed", "verify_failed", "rollback_refused", "rollback_failed", "dry_run_blocked"}
	AttentionActiveStatuses  = []string{"queued", "running", "rollback_queued", "dry_run_queued"}
)

func attentionStatuses() []string {
	return append(append([]string{}, AttentionFailureStatuses...), AttentionActiveStatuses...)
}

// AttentionCounts counts what needs attention: every current failure or job
// under way (Total), and how many of them failed.
type AttentionCounts struct {
	Total  int
	Failed int
}

// A receipt that the agent delivered but could not verify reads as
// verify_failed, as the console reads it. A receipt is current when no later
// receipt exists for the same identity, connector, target and destination: a
// failure that a later receipt repaired is history. So is one of an identity that
// has been revoked or retired since.
const (
	deliveryEffectiveStatus = `(SELECT r.*, CASE WHEN r.destination = 'connector.deploy' AND r.reason = 'agent_delivered_verification_failed'
                          THEN 'verify_failed' ELSE r.status END AS effective_status
           FROM connector_delivery_receipts r
          WHERE r.tenant_id = $1)`
	currentDeliveryAttention = `d.effective_status = ANY($2::text[])
    AND CASE WHEN d.identity_id IS NOT NULL THEN NOT EXISTS (
          SELECT 1 FROM connector_delivery_receipts n
           WHERE n.tenant_id = $1 AND n.identity_id = d.identity_id
             AND n.connector = d.connector AND n.target = d.target AND n.destination = d.destination
             AND (n.updated_at, n.id) > (d.updated_at, d.id))
        ELSE NOT EXISTS (
          SELECT 1 FROM connector_delivery_receipts n
           WHERE n.tenant_id = $1 AND n.identity_id IS NULL
             AND n.connector = d.connector AND n.target = d.target AND n.destination = d.destination
             AND (n.updated_at, n.id) > (d.updated_at, d.id)) END
    AND NOT EXISTS (SELECT 1 FROM identities i
         WHERE i.tenant_id = $1 AND i.id = d.identity_id AND i.status IN ('revoked', 'retired', 'handed_over'))`
)

// CountConnectorDeliveryAttention counts the current deliveries that failed or are queued.
func (s *Store) CountConnectorDeliveryAttention(ctx context.Context, tenantID string) (AttentionCounts, error) {
	var out AttentionCounts
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*), count(*) FILTER (WHERE d.effective_status = ANY($3::text[]))
			   FROM `+deliveryEffectiveStatus+` d WHERE d.tenant_id = $1 AND `+currentDeliveryAttention,
			tenantID, attentionStatuses(), AttentionFailureStatuses).Scan(&out.Total, &out.Failed)
	})
	return out, err
}

// ListConnectorDeliveryAttentionPage pages the same rows, newest first, with
// the cursor of the newest-first delivery list.
func (s *Store) ListConnectorDeliveryAttentionPage(ctx context.Context, tenantID, afterID string, afterUpdatedAt *time.Time, limit int) ([]ConnectorDeliveryReceipt, error) {
	afterID = fromBeginning(afterID)
	var out []ConnectorDeliveryReceipt
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT d.id::text, d.tenant_id::text, d.outbox_id, d.identity_id::text, d.destination,
			        d.connector, d.target, d.fingerprint, d.status, d.attempts, d.reason, d.detail,
			        d.rollback_ref, d.idempotency_key, d.created_at, d.updated_at, d.adopted_predecessor_fingerprint, coalesce(d.bound_target_id::text, ''), d.command_queued_at
			   FROM `+deliveryEffectiveStatus+` d WHERE d.tenant_id = $1 AND `+currentDeliveryAttention+`
		    AND ($3::timestamptz IS NULL OR (d.updated_at, d.id) < ($3, $4::uuid))
		  ORDER BY d.updated_at DESC, d.id DESC
		  LIMIT $5`, tenantID, attentionStatuses(), afterUpdatedAt, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ConnectorDeliveryReceipt
			if err := scanConnectorDeliveryReceipt(rows, &r); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// A rotation run is current when it is the newest run of an identity that is still there.
const currentRotationAttention = `r.status = ANY($2::text[])
    AND NOT EXISTS (
          SELECT 1 FROM lifecycle_rotation_runs n
           WHERE n.tenant_id = $1 AND n.identity_id = r.identity_id
             AND (n.updated_at, n.id) > (r.updated_at, r.id))
    AND NOT EXISTS (SELECT 1 FROM identities i
         WHERE i.tenant_id = $1 AND i.id = r.identity_id AND i.status IN ('revoked', 'retired', 'handed_over'))`

// CountRotationRunAttention counts the identities whose newest rotation run failed or is under way.
func (s *Store) CountRotationRunAttention(ctx context.Context, tenantID string) (AttentionCounts, error) {
	var out AttentionCounts
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT count(*), count(*) FILTER (WHERE r.status = ANY($3::text[]))
			   FROM lifecycle_rotation_runs r WHERE r.tenant_id = $1 AND `+currentRotationAttention,
			tenantID, attentionStatuses(), AttentionFailureStatuses).Scan(&out.Total, &out.Failed)
	})
	return out, err
}

// ListRotationRunAttentionPage pages those runs by id, as the rotation run list does.
func (s *Store) ListRotationRunAttentionPage(ctx context.Context, tenantID, afterID string, limit int) ([]RotationRun, error) {
	afterID = fromBeginning(afterID)
	var out []RotationRun
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT r.id::text, r.tenant_id::text, r.identity_id::text, r.outbox_id, r.status, r.trigger, r.reason,
			        r.predecessor_fingerprint, r.successor_fingerprint, r.rollback_ref, r.error,
			        r.idempotency_key, r.created_at, r.updated_at, r.completed_at,
			        r.first_event_sequence, r.latest_event_sequence, r.legacy_predecessor_binding
			   FROM lifecycle_rotation_runs r WHERE r.tenant_id = $1 AND `+currentRotationAttention+`
		    AND r.id > $3
		  ORDER BY r.id
		  LIMIT $4`, tenantID, attentionStatuses(), afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r RotationRun
			if err := scanRotationRun(rows, &r); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
