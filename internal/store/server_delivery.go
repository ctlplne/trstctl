// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// The reasons of a failed delivery that the control plane makes itself and keeps trying. A
// receipt with one of them is a delivery that is still owed, not one that waits for a person.
const (
	DeliveryReasonNotContacted  = "target_not_contacted"
	DeliveryReasonConfigRefused = "target_config_refused"
	DeliveryReasonRefused       = "target_refused"
	DeliveryReasonUncertain     = "target_uncertain"
)

var waitingDeliveryReasons = []string{DeliveryReasonNotContacted, DeliveryReasonConfigRefused, DeliveryReasonRefused, DeliveryReasonUncertain}

// WaitingDelivery reports a receipt of a delivery that is tried again by itself.
func WaitingDelivery(r ConnectorDeliveryReceipt) bool {
	return r.Destination == "connector.deploy" && r.Status == "failed" && WaitingDeliveryReason(r.Reason)
}

// WaitingDeliveryReason reports the reason of a failed delivery that is tried again by itself.
func WaitingDeliveryReason(reason string) bool {
	return slices.Contains(waitingDeliveryReasons, reason)
}

// waitingDeliverySQL holds for a receipt alias of a delivery that is tried again by itself.
func waitingDeliverySQL(alias string) string {
	return alias + `.destination = 'connector.deploy' AND ` + alias + `.status = 'failed' AND ` + alias + `.reason IN ('` +
		DeliveryReasonNotContacted + `','` + DeliveryReasonConfigRefused + `','` + DeliveryReasonRefused + `','` + DeliveryReasonUncertain + `')`
}

// IdentityWaitingDelivery returns the newest delivery of an identity when it is one that
// waits for its target, with a certificate that is still the one wanted there.
func (s *Store) IdentityWaitingDelivery(ctx context.Context, tenantID, identityID string) (ConnectorDeliveryReceipt, bool, error) {
	var receipt ConnectorDeliveryReceipt
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanConnectorDeliveryReceipt(tx.QueryRow(ctx, `
			SELECT r.id::text, r.tenant_id::text, r.outbox_id, r.identity_id::text, r.destination,
			       r.connector, r.target, r.fingerprint, r.status, r.attempts, r.reason, r.detail,
			       r.rollback_ref, r.idempotency_key, r.created_at, r.updated_at, r.adopted_predecessor_fingerprint,
			       coalesce(r.bound_target_id::text, ''), r.command_queued_at
			  FROM (SELECT * FROM connector_delivery_receipts
			         WHERE tenant_id = $1 AND identity_id = $2 AND destination IN ('connector.deploy', 'connector.rollback')
			         ORDER BY coalesce(latest_event_sequence, 0) DESC, updated_at DESC, id DESC LIMIT 1) r
			  JOIN certificates c ON c.tenant_id = $1 AND c.fingerprint = r.fingerprint AND c.status = 'active'
			 WHERE r.tenant_id = $1 AND `+waitingDeliverySQL("r"), tenantID, identityID), &receipt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ConnectorDeliveryReceipt{}, false, nil
	}
	return receipt, err == nil, err
}

// WakeTargetDeliveries makes the queued deliveries of one target due now: the target was
// saved or has just answered, so there is no reason to wait for the next try.
func (s *Store) WakeTargetDeliveries(ctx context.Context, tenantID, targetID string) error {
	return s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET next_attempt_at = now()
			 WHERE tenant_id = $1 AND destination = 'connector.deploy' AND effect_lane = $2
			   AND status = 'pending' AND COALESCE(required_agent_role, '') NOT IN ('host', 'host_led') AND next_attempt_at > now()`,
			tenantID, ConnectorTargetLanePrefix+targetID)
		return err
	})
}

// serverRetrySQL selects the failed delivery that a person may have tried at once: the control
// plane's own, still the newest for its destination and with its certificate still wanted.
const serverRetrySQL = `
 SELECT r.identity_id::text, t.id::text, t.revision_id, r.fingerprint, r.attempts, o.id
   FROM connector_delivery_receipts r
   JOIN outbox o ON o.tenant_id = r.tenant_id AND o.id = r.outbox_id AND o.destination = 'connector.deploy'
        AND o.status IN ('pending', 'failed') AND COALESCE(o.required_agent_role, '') NOT IN ('host', 'host_led')
   JOIN identities i ON i.tenant_id = r.tenant_id AND i.id = r.identity_id
   JOIN deployment_targets t ON t.tenant_id = r.tenant_id AND t.id = r.bound_target_id AND t.enabled
   JOIN certificates c ON c.tenant_id = r.tenant_id AND c.fingerprint = r.fingerprint
        AND c.status = 'active' AND c.not_after > now()
  WHERE r.tenant_id = $1 AND r.id = $2 AND r.destination = 'connector.deploy' AND r.status = 'failed'
    AND i.attributes->>'deployment_target_id' = t.id::text
    AND NOT EXISTS (SELECT 1 FROM identity_terminal_commands stop
                    WHERE stop.tenant_id = r.tenant_id AND stop.identity_id = i.id)`

// ServerDeliveryRetryReview returns what a person confirms to have a failed delivery of the
// control plane tried now, or nil when it cannot be tried.
func (s *Store) ServerDeliveryRetryReview(ctx context.Context, tenantID, receiptID string) (*HostDeliveryRetry, error) {
	var review HostDeliveryRetry
	var jobID int64
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, serverRetrySQL, tenantID, receiptID).Scan(&review.IdentityID, &review.TargetID,
			&review.TargetRevision, &review.Fingerprint, &review.Attempt, &jobID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &review, nil
}

// RequeueServerDeliveryTx makes the reviewed delivery due now. found is false for a receipt
// that is not a failed delivery of the control plane.
func (s *Store) RequeueServerDeliveryTx(ctx context.Context, tx pgx.Tx, tenantID, receiptID string, expected HostDeliveryRetry) (found bool, err error) {
	var review HostDeliveryRetry
	var jobID int64
	err = tx.QueryRow(ctx, serverRetrySQL+" FOR UPDATE OF o", tenantID, receiptID).Scan(&review.IdentityID, &review.TargetID,
		&review.TargetRevision, &review.Fingerprint, &review.Attempt, &jobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// The target may have been saved since the delivery was queued; the attempt then takes
	// the saved settings.
	if review != expected {
		return true, ErrHostRetryChanged
	}
	_, err = tx.Exec(ctx, `UPDATE outbox SET status = 'pending', next_attempt_at = now(), worker_id = NULL,
	       lease_until = NULL, delivered_at = NULL, outage_attempts = attempts
	 WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'failed')`, tenantID, jobID)
	return true, err
}

// IdentityNewestDelivery returns the newest delivery of one certificate of an identity.
func (s *Store) IdentityNewestDelivery(ctx context.Context, tenantID, identityID, fingerprint string) (ConnectorDeliveryReceipt, bool, error) {
	var receipt ConnectorDeliveryReceipt
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return scanConnectorDeliveryReceipt(tx.QueryRow(ctx, `
			SELECT id::text, tenant_id::text, outbox_id, identity_id::text, destination,
			       connector, target, fingerprint, status, attempts, reason, detail,
			       rollback_ref, idempotency_key, created_at, updated_at, adopted_predecessor_fingerprint,
			       coalesce(bound_target_id::text, ''), command_queued_at
			  FROM connector_delivery_receipts
			 WHERE tenant_id = $1 AND identity_id = $2 AND fingerprint = $3 AND destination = 'connector.deploy'
			 ORDER BY coalesce(latest_event_sequence, 0) DESC, updated_at DESC, id DESC LIMIT 1`,
			tenantID, identityID, fingerprint), &receipt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ConnectorDeliveryReceipt{}, false, nil
	}
	return receipt, err == nil, err
}
