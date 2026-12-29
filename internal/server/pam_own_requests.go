// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/store"
)

func (s *Server) ListPAMOwnRequests(ctx context.Context, tenantID, requester string, limit int, cursor string) ([]api.PAMOwnRequest, string, error) {
	if s.pam == nil {
		return nil, "", api.ErrPAMUnavailable
	}
	return s.pam.ListPAMOwnRequests(ctx, tenantID, requester, limit, cursor)
}

func (s *Server) WithdrawPAMRequest(ctx context.Context, tenantID, requester, approvalID string) (api.PAMRequestProgress, error) {
	if s.pam == nil {
		return api.PAMRequestProgress{}, api.ErrPAMUnavailable
	}
	return s.pam.WithdrawPAMRequest(ctx, tenantID, requester, approvalID)
}

// ListPAMOwnRequests pages the requests one person made, newest first.
func (s *pamService) ListPAMOwnRequests(ctx context.Context, tenantID, requester string, limit int, cursor string) ([]api.PAMOwnRequest, string, error) {
	before, beforeID, err := pamHistoryPosition(limit, cursor)
	if err != nil {
		return nil, "", err
	}
	rows, err := s.store.ListPAMRequestsByRequester(ctx, tenantID, requester, limit+1, before, beforeID)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		next = pamHistoryCursor(last.CreatedAt, last.ID)
	}
	out := make([]api.PAMOwnRequest, 0, len(rows))
	for _, row := range rows {
		out = append(out, pamOwnRequestFromApproval(row))
	}
	return out, next, nil
}

// WithdrawPAMRequest ends a request its requester no longer needs.
func (s *pamService) WithdrawPAMRequest(ctx context.Context, tenantID, requester, approvalID string) (api.PAMRequestProgress, error) {
	if _, err := s.GetPAMRequestProgress(ctx, tenantID, requester, approvalID); err != nil {
		return api.PAMRequestProgress{}, err
	}
	if _, err := s.orch.WithdrawOperationApproval(ctx, tenantID, approvalID, requester); err != nil {
		return api.PAMRequestProgress{}, err
	}
	return s.GetPAMRequestProgress(ctx, tenantID, requester, approvalID)
}

// pamRequestStatus is the status of a request as its requester reads it. A
// request that the requester took back reads withdrawn; the review record
// keeps it as superseded, which says nothing of who ended it.
func pamRequestStatus(row store.OperationApprovalRequest) string {
	if row.Status == store.ApprovalStatusSuperseded && row.EndedReason == store.EndedReasonWithdrawn {
		return "withdrawn"
	}
	return row.Status
}

// pamOwnRequestFromApproval reads the readable facts back from the review
// record. The resource name is "<type>/<target>:<role>"; the role is whatever
// follows the last colon.
func pamOwnRequestFromApproval(row store.OperationApprovalRequest) api.PAMOwnRequest {
	out := api.PAMOwnRequest{
		RequestID: strings.TrimPrefix(row.ResourceID, "pam:"), ApprovalRequestID: row.ID,
		IntentDigest: row.IntentDigest, Status: pamRequestStatus(row), Reason: row.Reason,
		ApprovalCount: row.ApprovalCount, RequiredApprovals: row.RequiredApprovals,
		CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
		Personal: store.PersonalPAMApproval(row.ResourceKind, row.Action, row.EvidenceRefs),
	}
	if kind, rest, ok := strings.Cut(row.ResourceName, "/"); ok {
		out.TargetType = kind
		if i := strings.LastIndex(rest, ":"); i >= 0 {
			out.TargetID, out.Role = rest[:i], rest[i+1:]
		} else {
			out.TargetID = rest
		}
	}
	for _, ref := range row.EvidenceRefs {
		if v, ok := strings.CutPrefix(ref, "pam-ttl-seconds:"); ok {
			out.TTLSeconds, _ = strconv.Atoi(v)
		} else if v, ok := strings.CutPrefix(ref, "pam-ssh-principal:"); ok {
			out.SSHPrincipal = v
		}
	}
	return out
}
