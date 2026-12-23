// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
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

// withdrawApprovalPasses bounds one call's passes over a requester's open
// requests; each pass withdraws up to 500.
const withdrawApprovalPasses = 10

// WithdrawOperationApprovalsRequestedBy withdraws every request a person opened
// that still waits or still carries an unused approval, and returns how many. A
// repeated call withdraws only what is still open.
func (o *Orchestrator) WithdrawOperationApprovalsRequestedBy(ctx context.Context, tenantID, requester string) (int, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(requester) == "" {
		return 0, errors.New("orchestrator: tenant and requester are required to withdraw approvals")
	}
	withdrawn := 0
	for range withdrawApprovalPasses {
		open, err := o.store.ListOpenOperationApprovalsRequestedBy(ctx, tenantID, requester, 500)
		if err != nil || len(open) == 0 {
			return withdrawn, err
		}
		for _, request := range open {
			_, err := o.WithdrawOperationApproval(ctx, tenantID, request.ID, requester)
			switch {
			case err == nil:
				withdrawn++
			case errors.Is(err, store.ErrApprovalConsumed), errors.Is(err, store.ErrApprovalExpired), errors.Is(err, store.ErrApprovalNotReady):
				// It ended in another way since it was listed.
			default:
				return withdrawn, err
			}
		}
	}
	return withdrawn, errors.New("orchestrator: the requester has more open approval requests than one call withdraws; repeat the call")
}
