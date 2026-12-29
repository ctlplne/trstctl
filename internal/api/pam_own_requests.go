// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

// PAMOwnRequest is one privileged-access request its requester made, with the
// facts a person needs to decide whether to activate or withdraw it. It holds
// no credential and no key.
type PAMOwnRequest struct {
	RequestID         string    `json:"request_id"`
	ApprovalRequestID string    `json:"approval_request_id"`
	IntentDigest      string    `json:"intent_digest"`
	Status            string    `json:"status"`
	TargetType        string    `json:"target_type"`
	TargetID          string    `json:"target_id"`
	Role              string    `json:"role"`
	Reason            string    `json:"reason,omitempty"`
	TTLSeconds        int       `json:"ttl_seconds,omitempty"`
	SSHPrincipal      string    `json:"ssh_principal,omitempty"`
	Personal          bool      `json:"personal"`
	ApprovalCount     int       `json:"approval_count"`
	RequiredApprovals int       `json:"required_approvals"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// PAMOwnRequestService lists and withdraws the calling person's own requests.
// The served broker implements it beside PAMService.
type PAMOwnRequestService interface {
	ListPAMOwnRequests(ctx context.Context, tenantID, requester string, limit int, cursor string) ([]PAMOwnRequest, string, error)
	WithdrawPAMRequest(ctx context.Context, tenantID, requester, approvalID string) (PAMRequestProgress, error)
}

func (a *API) pamOwnRequests() (PAMOwnRequestService, bool) {
	if a.pam == nil {
		return nil, false
	}
	service, ok := a.pam.(PAMOwnRequestService)
	return service, ok
}

func (a *API) listPAMOwnRequests(w http.ResponseWriter, r *http.Request) {
	service, ok := a.pamOwnRequests()
	if !ok {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "PAM broker is not enabled").WithExtension("code", "pam_broker_disabled"))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if principal.Subject == "" {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	items, next, err := service.ListPAMOwnRequests(r.Context(), tenantID, principal.Subject, limit, strings.TrimSpace(r.URL.Query().Get("cursor")))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, struct {
		Items      []PAMOwnRequest `json:"items"`
		NextCursor string          `json:"next_cursor,omitempty"`
	}{Items: items, NextCursor: next})
}

func (a *API) withdrawPAMRequest(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		service, ok := a.pamOwnRequests()
		if !ok {
			return 0, nil, ErrPAMUnavailable
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if principal.Subject == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "an authenticated requester is required")
		}
		progress, err := service.WithdrawPAMRequest(ctx, tenantID, principal.Subject, strings.TrimSpace(r.PathValue("id")))
		if err != nil {
			return 0, nil, approvalAPIError(err)
		}
		return http.StatusOK, progress, nil
	})
}
