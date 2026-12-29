// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const settleBatch = 64

var uncertainDeliverySettledNamespace = uuid.MustParse("0d0f6b52-0c2a-4a54-9d0a-6c6d6c1a8f31")

// SettleRecordedIssuances clears the unanswered attempts of certificate requests
// whose outcome is on record. A replica that stopped during an attempt leaves its
// mark; the work ends inside this installation, so once the certificate is
// recorded nothing remote can still be acting on it, and nobody has to release
// it. It returns how many rows it settled.
func (o *Orchestrator) SettleRecordedIssuances(ctx context.Context) (int, error) {
	if o == nil || o.store == nil || o.log == nil || o.proj == nil {
		return 0, nil
	}
	rows, err := o.store.UncertainRecordedIssuances(ctx, settleBatch)
	if err != nil {
		return 0, err
	}
	settled := 0
	var failures []error
	for _, row := range rows {
		if err := o.settleIssuance(ctx, row.TenantID, row.RowID); err != nil {
			failures = append(failures, fmt.Errorf("settle a recorded issuance: %w", err))
			continue
		}
		settled++
	}
	return settled, errors.Join(failures...)
}

func (o *Orchestrator) settleIssuance(ctx context.Context, tenantID string, rowID int64) error {
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		row, err := o.store.GetUncertainDeliveryTx(ctx, tx, tenantID, rowID, 0, true)
		if errors.Is(err, store.ErrUncertainDeliveryNotFound) {
			return nil // another replica or a release was first
		}
		if err != nil {
			return err
		}
		if row.Status != "delivered" || len(row.Markers) == 0 {
			return nil
		}
		settled := projections.OutboxUncertainDeliverySettled{
			OutboxRef: projections.EventOutboxRef(tenantID, row.RowID), Destination: row.Destination,
			Markers: row.Markers, Because: projections.SettledBecauseRecorded,
		}
		raw, err := json.Marshal(settled)
		if err != nil {
			return err
		}
		eventID := uuid.NewSHA1(uncertainDeliverySettledNamespace,
			fmt.Appendf(nil, "%s\x00%d\x00%s", tenantID, row.RowID, row.SetDigest(tenantID))).String()
		event, err := o.log.Append(ctx, events.Event{ID: eventID, TenantID: tenantID,
			Type: projections.EventOutboxUncertainDeliverySettled, Data: raw})
		if err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, event)
	})
}
