// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// AuthorizeMCPTool spends approval once, before dispatch. A completed retry
// replays its receipt through the caller's idempotency recorder. A crash
// between authorization and execution never grants another dispatch.
func (o *Orchestrator) AuthorizeMCPTool(ctx context.Context, tenantID string, intent OperationApprovalIntent, approval store.OperationApprovalRequest) error {
	actor, ok := events.ActorFromContext(ctx)
	if !ok || actor.Subject == "" || actor.Subject != intent.Requester || approval.TenantID != tenantID || intent.ResourceKind != store.MCPApprovalKind || intent.Action != store.MCPApprovalAction || intent.RequiredApprovals < 1 {
		return store.ErrApprovalDigestMismatch
	}
	id, err := operationApprovalRequestID(tenantID, canonicalApprovalIntent(intent))
	if err != nil {
		return err
	}
	if id != approval.ID {
		return store.ErrApprovalDigestMismatch
	}
	fact := projections.MCPToolAuthorized{RequestID: id, IntentDigest: approval.IntentDigest}
	eventID := fact.EventID(tenantID)
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.store.LockOperationApprovalScopeTx(ctx, tx, tenantID, intent.ResourceKind, intent.ResourceID, intent.Action, intent.Requester); err != nil {
			return err
		}
		request, err := o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, id)
		if err != nil {
			return err
		}
		if request.Requester != actor.Subject || request.ResourceKind != intent.ResourceKind || request.ResourceID != intent.ResourceID || request.Action != intent.Action || request.IntentDigest != approval.IntentDigest || request.FromState != intent.FromState || request.ToState != intent.ToState || request.RequiredApprovals != intent.RequiredApprovals {
			return store.ErrApprovalDigestMismatch
		}
		use, err := store.OperationApprovalUseFromRequest(request)
		if err != nil {
			return err
		}
		if _, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, use, time.Now().UTC()); err != nil {
			return err
		}
		if _, found, err := o.log.EventByID(ctx, eventID); err != nil {
			return err
		} else if found {
			return store.ErrApprovalConsumed
		}
		raw, err := json.Marshal(fact)
		if err != nil {
			return err
		}
		canonical, err := o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventMCPToolAuthorized, TenantID: tenantID, Data: raw})
		if err != nil {
			return err
		}
		if canonical.TenantID != tenantID || canonical.Type != projections.EventMCPToolAuthorized || canonical.ID != eventID || canonical.Actor == nil || canonical.Actor.Subject != actor.Subject {
			return store.ErrApprovalDigestMismatch
		}
		return o.proj.ApplyTx(ctx, tx, canonical)
	})
}
