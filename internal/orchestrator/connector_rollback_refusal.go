// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// RefuseUnsafeConnectorRollbackClaim records a control-plane refusal and retires
// its exact claim in one transaction. It never invents an agent execution or a
// signed agent receipt. If evidence cannot be persisted, the job stays leased
// and is reconsidered after expiry rather than disappearing without a result.
func (o *Orchestrator) RefuseUnsafeConnectorRollbackClaim(ctx context.Context, tenantID, agentID string, job store.AgentJob, at time.Time) error {
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var payload []byte
		var jobKey string
		err := tx.QueryRow(ctx, `SELECT payload, idempotency_key FROM outbox
		 WHERE tenant_id=$1 AND id=$2 AND destination=$3 AND claimed_by_agent_id=$4::uuid
		 AND claim_attempts=$5 AND claim_completed_at IS NULL AND status='pending'
		 AND claim_expires_at>$6 FOR UPDATE`, tenantID, job.ID, DestinationConnectorRollback, agentID, job.ClaimAttempts, at.UTC()).Scan(&payload, &jobKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var req ConnectorRollbackRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			return err
		}
		var identityID *string
		if req.IdentityID != "" {
			identityID = &req.IdentityID
		}
		// The ID derives from the tenant's keyed reference for the row, not the
		// raw row ID: the row ID counts every tenant's work and a tenant can
		// search a hash of it (C0543). An older replica's event under the row-ID derivation is the
		// same refusal.
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("rollback-policy-refusal/v2:%s:%d:%d", tenantID, projections.EventOutboxRef(tenantID, job.ID), job.ClaimAttempts))).String()
		legacyID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("rollback-policy-refusal:%s:%d:%d", tenantID, job.ID, job.ClaimAttempts))).String()
		if _, found, err := o.log.EventByID(ctx, legacyID); err != nil {
			return err
		} else if found {
			id = legacyID
		}
		data, err := json.Marshal(projections.ConnectorDeliveryRecorded{
			ID: id, OutboxRef: projections.EventOutboxRefPtr(tenantID, job.ID), IdentityID: identityID,
			Destination: DestinationConnectorRollback, Connector: req.Connector, Target: req.Target,
			Fingerprint: req.PredecessorFingerprint, Status: "rollback_refused", Attempts: job.ClaimAttempts,
			Reason: "rollback_refused_by_control_plane", Detail: store.ErrUnsafeRollback.Error() + ". The control plane withheld the job before agent execution.",
			IdempotencyKey: jobKey + ":rollback-result",
		})
		if err != nil {
			return err
		}
		ev, err := o.log.Append(ctx, events.Event{ID: id, TenantID: tenantID, Type: projections.EventConnectorDeliveryRecorded, SchemaVersion: projections.ConnectorDeliveryRefSchemaVersion, Data: data})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE outbox SET status='failed', claimed_by_agent_id=NULL,
		 claim_expires_at=NULL, claim_completed_at=$3, attempts=attempts+1, last_error=$4
		 WHERE tenant_id=$1 AND id=$2`, tenantID, job.ID, at.UTC(), store.ErrUnsafeRollback.Error()); err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, ev)
	})
}
