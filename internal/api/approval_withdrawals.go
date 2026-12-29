// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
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
		// A change of a certificate rule waits in a list of its own, under an ID
		// that its author reads the same way.
		if errors.Is(err, store.ErrApprovalRequestNotFound) && a.orch != nil {
			record, err = a.withdrawProfileEdit(ctx, tenantID, id, principal.Subject)
		}
		if err != nil {
			return 0, nil, a.approvalAPIErrorFor(ctx, tenantID, "", err)
		}
		return http.StatusOK, record, nil
	})
}

// The kind a withdrawn change of a certificate rule is reported as.
const profileEditResourceKind = "profile_edit"

// withdrawProfileEdit ends the caller's own waiting change of a certificate rule.
// Anyone else's answers as not found, as for every other request.
func (a *API) withdrawProfileEdit(ctx context.Context, tenantID, id, subject string) (ApprovalRequestRecord, error) {
	parked, err := a.orch.GetProfileEditApproval(ctx, tenantID, id)
	if errors.Is(err, orchestrator.ErrProfileEditApprovalUnknown) {
		return ApprovalRequestRecord{}, store.ErrApprovalRequestNotFound
	}
	if err != nil {
		return ApprovalRequestRecord{}, err
	}
	own, err := a.ownRequest(ctx, tenantID, parked.Requester, subject)
	if err != nil {
		return ApprovalRequestRecord{}, err
	}
	if !own {
		return ApprovalRequestRecord{}, store.ErrApprovalRequestNotFound
	}
	parked, err = a.orch.DenyProfileEdit(ctx, tenantID, id, subject, "taken back by its author")
	if err != nil {
		return ApprovalRequestRecord{}, profileEditApprovalError(err)
	}
	return ApprovalRequestRecord{
		ID: parked.ID, ResourceID: "profile:" + parked.Name, ResourceName: parked.Name,
		ResourceKind: profileEditResourceKind, Action: "change", Requester: parked.Requester,
		IntentDigest:  "sha256:" + hex.EncodeToString(crypto.SHA256Sum(parked.Spec)),
		TargetVersion: strconv.Itoa(parked.ExpectedActiveVersion + 1), EvidenceRefs: []string{},
		OwnRequest: true, RequiredApprovals: parked.RequiredApprovals,
		Status: "superseded", EndedReason: "withdrawn_by_requester",
		CreatedAt: parked.CreatedAt.UTC().Format(time.RFC3339Nano), ExpiresAt: parked.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}, nil
}
