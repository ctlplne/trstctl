// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// WithdrawOperationApproval lets the requester take back a request nobody has
// used yet. It records the same terminal status event a replacement request
// records, so the request can no longer be approved or consumed, and a replay
// of the event log reaches the same state. A request that is already decided
// against, expired, replaced or used is left as it is.
func (o *Orchestrator) WithdrawOperationApproval(ctx context.Context, tenantID, requestID, requester string) (store.OperationApprovalRequest, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(requestID) == "" || strings.TrimSpace(requester) == "" {
		return store.OperationApprovalRequest{}, store.ErrApprovalRequestNotFound
	}
	var result store.OperationApprovalRequest
	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		request, err := o.store.GetOperationApprovalForUpdateTx(ctx, tx, tenantID, requestID)
		if err != nil {
			return err
		}
		if request.Requester != requester {
			return store.ErrApprovalRequestNotFound
		}
		now := canonicalOperationApprovalTime(time.Now())
		switch request.Status {
		case store.ApprovalStatusPending, store.ApprovalStatusApproved:
			if !now.Before(request.ExpiresAt) {
				return store.ErrApprovalExpired
			}
		case store.ApprovalStatusSuperseded:
			result = request
			return nil
		case store.ApprovalStatusConsumed:
			return store.ErrApprovalConsumed
		case store.ApprovalStatusExpired:
			return store.ErrApprovalExpired
		default:
			return fmt.Errorf("%w: a request that was decided against cannot be withdrawn", store.ErrApprovalNotReady)
		}
		if err := o.changeOperationApprovalStatusTx(ctx, tx, tenantID, request, store.ApprovalStatusSuperseded, "", now); err != nil {
			return err
		}
		result, err = o.store.GetOperationApprovalTx(ctx, tx, tenantID, requestID)
		return err
	})
	return result, err
}
