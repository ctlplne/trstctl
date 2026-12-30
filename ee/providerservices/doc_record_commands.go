// SPDX-License-Identifier: LicenseRef-trstctl-EE

package providerservices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

type queuedDocRecord struct {
	orchestrator.DocRecordRequest
	AfterSequence uint64 `json:"after_sequence,omitempty"`
}

// QueueDocRecord queues one sync of the customer's record in the target for
// the interval; the same interval twice queues it once.
func (c Commands) QueueDocRecord(ctx context.Context, tenantID, targetID string, bucket time.Time) (bool, error) {
	if !c.HasOutbox() {
		return false, errors.New("orchestrator: documentation record outbox is unavailable")
	}
	if c.LastSequence == nil {
		return false, errProviderAuthority
	}
	head, err := c.LastSequence(ctx)
	if err != nil {
		return false, errProviderAuthority
	}
	request := queuedDocRecord{DocRecordRequest: orchestrator.DocRecordRequest{TargetID: targetID, Bucket: bucket.UTC()}, AfterSequence: head}
	payload, err := json.Marshal(request)
	if err != nil {
		return false, err
	}
	queued := false
	err = c.Store().WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		entry := orchestrator.Entry{TenantID: tenantID, Destination: orchestrator.DestinationDocRecord,
			IdempotencyKey: orchestrator.DocRecordKey(targetID, bucket), Payload: payload}
		var err error
		queued, err = c.EnqueueTx(ctx, tx, entry)
		var conflict *orchestrator.OutboxCommandConflictError
		if !errors.As(err, &conflict) || conflict.ExistingDestination != entry.Destination {
			return err
		}
		// EnqueueTx holds the tenant/key lock through commit. Two sweepers can
		// observe different event heads. Reuse only the winner's position,
		// then let the outbox compare every byte and routing field again.
		var prior []byte
		if readErr := tx.QueryRow(ctx, `SELECT payload FROM outbox WHERE tenant_id=$1 AND id=$2
            AND destination=$3 AND idempotency_key=$4`, tenantID, conflict.ExistingOutboxID, entry.Destination, entry.IdempotencyKey).Scan(&prior); readErr != nil {
			return readErr
		}
		var accepted queuedDocRecord
		if json.Unmarshal(prior, &accepted) != nil || accepted.AfterSequence == request.AfterSequence {
			return err
		}
		request.AfterSequence = accepted.AfterSequence
		entry.Payload, err = json.Marshal(request)
		if err != nil {
			return err
		}
		queued, err = c.EnqueueTx(ctx, tx, entry)
		return err
	})
	return queued, err
}

// RecordDocRecord records one sync's outcome, serialized per customer and
// target.
func (c Commands) RecordDocRecord(ctx context.Context, tenantID string, outcome projections.DocRecordEvent) error {
	outcome.Reason = truncateBytes(strings.TrimSpace(outcome.Reason), 2000)
	if err := projections.ValidateDocRecordEvent(outcome); err != nil {
		return fmt.Errorf("orchestrator: %w", err)
	}
	payload, err := json.Marshal(outcome)
	if err != nil {
		return err
	}
	return c.TenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "doc-record|"+tenantID+"|"+outcome.TargetID); err != nil {
			return err
		}
		_, err := c.AppendTx(ctx, tx, events.Event{Type: projections.EventDocRecordRecorded, TenantID: tenantID, Data: payload})
		return err
	})
}
