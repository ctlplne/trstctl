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

// QueueDocRecord queues one sync of the customer's record in the target for
// the interval; the same interval twice queues it once.
func (c Commands) QueueDocRecord(ctx context.Context, tenantID, targetID string, bucket time.Time) (bool, error) {
	if !c.HasOutbox() {
		return false, errors.New("orchestrator: documentation record outbox is unavailable")
	}
	payload, err := json.Marshal(orchestrator.DocRecordRequest{TargetID: targetID, Bucket: bucket.UTC()})
	if err != nil {
		return false, err
	}
	queued := false
	err = c.Store().WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		queued, err = c.EnqueueTx(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: orchestrator.DestinationDocRecord,
			IdempotencyKey: orchestrator.DocRecordKey(targetID, bucket), Payload: payload})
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
