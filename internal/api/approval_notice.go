// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// This live view is never persisted in an idempotent mutation response.
type approvalNoticeView struct {
	RequestID    string    `json:"request_id"`
	Status       string    `json:"status"`
	ExpiresAt    time.Time `json:"expires_at"`
	ResourceID   string    `json:"resource_id"`
	ResourceKind string    `json:"resource_kind"`
	ResourceName string    `json:"resource_name,omitempty"`
	Action       string    `json:"action"`
	Operation    string    `json:"operation,omitempty"`
}

// Resolve at most one inbox page through the review queue. Its tenant,
// elapsed deadlines, independent votes and domain filters are authoritative.
// Delivery history stays readable without access to the underlying request.
func (a *API) approvalNoticeViews(r *http.Request, tenant string, rows []store.NotificationOutboxRecord) (map[int64]*approvalNoticeView, error) {
	links := map[int64]notify.ApprovalLink{}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.Destination != notify.DestinationApproval || row.TenantID != tenant {
			continue
		}
		link, err := notify.ParseApprovalLink(tenant, row.IdempotencyKey, row.Payload)
		if err != nil || link.ID == "" {
			continue
		}
		links[row.ID] = link
		ids = append(ids, link.ID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	p, ok := r.Context().Value(principalCtxKey).(authz.Principal)
	if !ok || p.Subject == "" || !a.approvalPermissionAuthorized(r, p, tenant, authz.ApprovalsReview) {
		return nil, nil
	}
	// A policy can confine review to a particular HTTP route. The inbox
	// must not open an alternate path around a denied Approvals page.
	review := r.Clone(r.Context())
	review.Method = http.MethodGet
	review.URL.Path = "/api/v1/approval-requests"
	review.URL.RawPath = ""
	review.URL.RawQuery = ""
	review.RequestURI = review.URL.Path
	if !a.approvalPermissionAuthorized(review, p, tenant, authz.ApprovalsReview) {
		return nil, nil
	}
	visibility := a.approvalListVisibility(review, p, tenant)
	decisions, err := a.store.ListOperationApprovalsPage(r.Context(), tenant, store.OperationApprovalListOptions{
		Limit: len(ids), RequestIDs: ids, Visibility: store.OperationApprovalDomainVisibility(visibility),
	})
	if err != nil {
		return nil, err
	}
	byID := make(map[string]store.OperationApprovalRequest, len(decisions))
	for _, req := range decisions {
		byID[req.ID] = req
	}
	views := make(map[int64]*approvalNoticeView, len(decisions))
	for index, link := range links {
		req, ok := byID[link.ID]
		if !ok || !link.Matches(req) {
			continue
		}
		record := ApprovalRequestRecord{ResourceKind: req.ResourceKind, ResourceID: req.ResourceID, Action: req.Action, EvidenceRefs: req.EvidenceRefs}
		if !a.approvalRecordAuthorized(review, p, tenant, record) || !a.approvalRecordAuthorized(r, p, tenant, record) {
			continue
		}
		view := &approvalNoticeView{RequestID: req.ID, ResourceID: req.ResourceID, ResourceKind: req.ResourceKind, ResourceName: req.ResourceName, Status: req.Status, ExpiresAt: req.ExpiresAt, Action: req.Action}
		if req.ResourceKind == store.MCPApprovalKind && req.Action == store.MCPApprovalAction {
			for _, ref := range req.EvidenceRefs {
				if operation, ok := strings.CutPrefix(ref, "operation:"); ok {
					view.Operation = operation
					break
				}
			}
		}
		views[index] = view
	}
	return views, nil
}

// Enrich reads only. A durable write response can outlive the reviewer's
// permissions. Its delivery receipt must not carry request details.
func noticeResponse(ctx context.Context, row store.NotificationOutboxRecord, view *approvalNoticeView) notificationResponse {
	result := responseForCaller(ctx, row)
	if view != nil {
		result.Approval = view
		result.Subject = view.ResourceID
	}
	return result
}
