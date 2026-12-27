// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// RecordGovernanceChange appends and projects the record of one governance change. A second
// call for the same command or approval records nothing more.
func (o *Orchestrator) RecordGovernanceChange(ctx context.Context, tenantID string, change projections.GovernanceChangeAuthorized) error {
	eventID := change.EventID(tenantID)
	raw, err := json.Marshal(change)
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, found, err := o.log.EventByID(ctx, eventID); err != nil || found {
			return err
		}
		canonical, err := o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventGovernanceChangeAuthorized, TenantID: tenantID, Data: raw})
		if err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, canonical)
	})
}
