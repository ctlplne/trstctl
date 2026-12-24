// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// ApprovalWithdrawer lets the requester take back a request that nobody has used.
// isOwn says whether the request's requester counts as the caller.
type ApprovalWithdrawer interface {
	WithdrawApprovalRequest(ctx context.Context, tenantID, requestID string, isOwn func(requester string) (bool, error)) (ApprovalRequestRecord, error)
}

// withdrawApprovalRequest ends the caller's own request that is pending or approved
// and not used. Anyone else's request answers as not found, so a caller learns
// nothing about requests of other people.
//
//trstctl:mutation
func (a *API) withdrawApprovalRequest(w http.ResponseWriter, r *http.Request) {
	withdrawer, ok := a.approvals.(ApprovalWithdrawer)
	if !ok {
		a.writeError(w, errStatus(http.StatusNotImplemented, "dual-control approval is not enabled on this deployment"))
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := googleuuid.Parse(id); err != nil {
		a.writeError(w, approvalAPIError(store.ErrApprovalRequestNotFound))
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		a.writeError(w, errStatus(http.StatusUnauthorized, "an authenticated requester is required"))
		return
	}
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		record, err := withdrawer.WithdrawApprovalRequest(ctx, tenantID, id, func(requester string) (bool, error) {
			return a.ownRequest(ctx, tenantID, requester, principal.Subject)
		})
		if err != nil {
			return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, "", err)
		}
		return http.StatusOK, record, nil
	})
}
