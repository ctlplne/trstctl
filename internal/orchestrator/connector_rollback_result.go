// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// RecordConnectorRollbackResult records only the result of the current signed
// claim. Retirement and its later callback can straddle an operator re-arm; the
// old callback must not publish success for the new pending command. Request and
// result writers lock the same tenant/job row through event append and projection.
func (o *Orchestrator) RecordConnectorRollbackResult(ctx context.Context, tenantID, jobKey string, attempt int, r store.ConnectorDeliveryReceipt) error {
	if r.OutboxID == nil || *r.OutboxID <= 0 || attempt <= 0 || jobKey == "" || r.Destination != DestinationConnectorRollback {
		return errors.New("orchestrator: rollback result requires its exact job and signed attempt")
	}
	if r.Status != "rolled_back" && r.Status != "rollback_failed" && r.Status != "rollback_refused" {
		return errors.New("orchestrator: rollback result has an invalid status")
	}
	if err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var status, lane string
		var currentAttempt int
		var completed, released, claimed bool
		err := tx.QueryRow(ctx, `SELECT status, claim_attempts,
    claim_completed_at IS NOT NULL,
    claimed_by_agent_id IS NULL AND last_error IS NOT NULL, claimed_by_agent_id IS NOT NULL, created_at, effect_lane
   FROM outbox WHERE tenant_id=$1 AND id=$2 AND destination=$3 AND idempotency_key=$4
   FOR UPDATE`, tenantID, *r.OutboxID, DestinationConnectorRollback, jobKey).
			Scan(&status, &currentAttempt, &completed, &released, &claimed, &r.CommandQueuedAt, &lane)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// Rearm clears completion/error without resetting claim_attempts. A later
		// claim increments that counter. Both boundaries invalidate the old result.
		terminal := completed && (status == "delivered" || status == "failed")
		retryFailure := status == "pending" && released && r.Status != "rolled_back"
		// A signed result is recorded while its attempt still holds the job, before the
		// claim is retired: a result that could not be stored leaves the job open.
		held := status == "pending" && claimed && !completed
		if currentAttempt != attempt || (!terminal && !retryFailure && !held) || (r.Status == "rolled_back" && status != "delivered" && !held) {
			return nil
		}
		if r.ID == "" {
			r.ID = uuid.NewString()
		}
		receipt := projections.ConnectorDeliveryRecorded{
			ID: r.ID, OutboxRef: projections.EventOutboxRefOf(tenantID, r.OutboxID), IdentityID: r.IdentityID,
			Destination: DestinationConnectorRollback, Connector: r.Connector, Target: r.Target,
			Fingerprint: r.Fingerprint, Status: r.Status, Attempts: attempt,
			Reason: r.Reason, Detail: r.Detail, RollbackRef: r.RollbackRef,
			IdempotencyKey: jobKey + ":rollback-result",
		}
		var targetID string
		if id, ok := strings.CutPrefix(lane, store.ConnectorTargetLanePrefix); ok {
			targetID = id
		}
		version, record := receipt.AtTarget(targetID, r.CommandQueuedAt)
		payload, err := json.Marshal(record)
		if err != nil {
			return err
		}
		ev, err := o.log.Append(ctx, events.Event{Type: projections.EventConnectorDeliveryRecorded, TenantID: tenantID, SchemaVersion: version, Data: payload})
		if err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, ev)
	}); err != nil {
		return err
	}
	// The report is repeated until it is accepted, so a stop between the receipt and this
	// record is made good by the next one.
	if r.Status == "rolled_back" && r.IdentityID != nil && r.Fingerprint != "" {
		if err := o.RecordRestoredByRollback(ctx, tenantID, *r.IdentityID, r.Target, r.Fingerprint); err != nil {
			return err
		}
	}
	// A restored original takes its site back at once. The sweep does the same, so a
	// failure here only delays it.
	return o.EndRestoredReplacements(ctx, tenantID)
}
