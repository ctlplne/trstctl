// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// AuthorizePKIEngineRequest spends the approval of one request to the secret
// store's PKI engine, before anything is signed. A retry of the same request
// finds it spent by the same event and changes nothing.
func (o *Orchestrator) AuthorizePKIEngineRequest(ctx context.Context, tenantID, requestID, intentDigest string) error {
	fact := projections.PKIEngineRequestAuthorized{RequestID: requestID, IntentDigest: intentDigest}
	eventID := fact.EventID(tenantID)
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		request, err := o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, requestID)
		if err != nil {
			return err
		}
		if request.ResourceKind != store.PKIEngineApprovalKind || request.IntentDigest != intentDigest {
			return store.ErrApprovalDigestMismatch
		}
		if request.Status == store.ApprovalStatusConsumed && request.ConsumedEventID == eventID {
			return nil
		}
		raw, err := json.Marshal(fact)
		if err != nil {
			return err
		}
		event, err := o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventPKIEngineRequestAuthorized, TenantID: tenantID, Data: raw})
		if err != nil {
			return err
		}
		return o.proj.ApplyTx(ctx, tx, event)
	})
}
