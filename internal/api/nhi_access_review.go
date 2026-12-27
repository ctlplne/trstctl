// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type nhiReviewCampaignResponse struct {
	ID              string                  `json:"id"`
	TenantID        string                  `json:"tenant_id"`
	Name            string                  `json:"name"`
	Scope           string                  `json:"scope"`
	ReviewerSubject string                  `json:"reviewer_subject"`
	RequestedBy     string                  `json:"requested_by"`
	SoleOperator    bool                    `json:"sole_operator,omitempty"`
	Status          string                  `json:"status"`
	DueAt           *time.Time              `json:"due_at,omitempty"`
	ItemCount       int                     `json:"item_count"`
	PendingCount    int                     `json:"pending_count"`
	CertifiedCount  int                     `json:"certified_count"`
	RevokedCount    int                     `json:"revoked_count"`
	ExceptionCount  int                     `json:"exception_count"`
	CreatedAt       time.Time               `json:"created_at"`
	UpdatedAt       time.Time               `json:"updated_at"`
	CompletedAt     *time.Time              `json:"completed_at,omitempty"`
	Items           []nhiReviewItemResponse `json:"items,omitempty"`
}

type nhiReviewItemResponse struct {
	ItemID               string     `json:"item_id"`
	NHIID                string     `json:"nhi_id"`
	NHIKind              string     `json:"nhi_kind"`
	DisplayName          string     `json:"display_name"`
	OwnerRef             string     `json:"owner_ref,omitempty"`
	Resource             string     `json:"resource"`
	Entitlement          string     `json:"entitlement"`
	Risk                 string     `json:"risk"`
	EvidenceRefs         []string   `json:"evidence_refs"`
	Status               string     `json:"status"`
	DecisionBy           string     `json:"decision_by,omitempty"`
	DecisionReason       string     `json:"decision_reason,omitempty"`
	DecisionEvidenceRefs []string   `json:"decision_evidence_refs,omitempty"`
	DecidedAt            *time.Time `json:"decided_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	// Q1: what trstctl did about a revoke decision, the evidence that closed
	// it, and a keep decision's next review date.
	RevocationStatus      string     `json:"revocation_status,omitempty"`
	RevocationDetail      string     `json:"revocation_detail,omitempty"`
	RevocationRequestedAt *time.Time `json:"revocation_requested_at,omitempty"`
	ClosedAt              *time.Time `json:"closed_at,omitempty"`
	ClosingEvidence       string     `json:"closing_evidence,omitempty"`
	// ClosedAs says why a closed revoke item closed: its credential read
	// revoked, or trstctl no longer holds it (gone, Q1-L3).
	ClosedAs     string     `json:"closed_as,omitempty"`
	NextReviewAt *time.Time `json:"next_review_at,omitempty"`
}

//trstctl:mutation
func (a *API) startNHIReviewCampaign(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var raw json.RawMessage
		if err := decodeJSON(r, &raw); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "request body must be a JSON object")
		}
		if containsInlineSecret(obj) {
			return 0, nil, errStatus(http.StatusBadRequest, "NHI access reviews accept evidence references, not inline credential or token values")
		}
		if _, supplied := obj["id"]; supplied {
			return 0, nil, errStatus(http.StatusBadRequest, "the server assigns the NHI access review campaign id")
		}
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "NHI access reviews are not configured")
		}
		var req orchestrator.NHIReviewCampaignStartRequest
		if err := decodeStrictRaw(r.Context(), raw, &req); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "invalid NHI access review campaign request: "+err.Error())
		}
		campaign, err := a.beginNHIReviewCampaign(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toNHIReviewCampaignResponse(campaign, true), nil
	})
}

// beginNHIReviewCampaign refuses a reviewer who could not decide the review
// (a member whose roles lack access:write) and a single-operator mark that
// regulated governance forbids, then starts the campaign.
func (a *API) beginNHIReviewCampaign(ctx context.Context, tenantID string, req orchestrator.NHIReviewCampaignStartRequest) (store.NHIReviewCampaign, error) {
	if req.SingleOperator && a.regulatedGovernance {
		return store.NHIReviewCampaign{}, errStatus(http.StatusForbidden, "single-operator review is not available under regulated governance")
	}
	if err := a.requireReviewerCanDecide(ctx, tenantID, strings.TrimSpace(req.ReviewerSubject)); err != nil {
		return store.NHIReviewCampaign{}, err
	}
	campaign, err := a.orch.StartNHIReviewCampaign(ctx, tenantID, req)
	switch {
	case errors.Is(err, store.ErrApprovalSoleOperatorUnavailable):
		return store.NHIReviewCampaign{}, a.soleOperatorRefusal(ctx, tenantID, authz.ApprovalAccessReviews, "review", "review")
	case err != nil:
		return store.NHIReviewCampaign{}, errStatusFrom(http.StatusBadRequest, err)
	}
	return campaign, nil
}

// requireReviewerCanDecide refuses an assigned reviewer who is a tenant member
// whose roles do not hold access:write, the permission a decision needs. A
// subject with no member record signs in with authority this check cannot
// see, so it is left to the decision.
func (a *API) requireReviewerCanDecide(ctx context.Context, tenantID, reviewer string) error {
	if reviewer == "" || reviewer == store.NHIReviewAnyDistinctReviewer || a.store == nil {
		return nil
	}
	member, err := a.store.GetTenantMember(ctx, tenantID, reviewer)
	if store.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if member.Status != "active" {
		return errStatus(http.StatusUnprocessableEntity, "reviewer "+reviewer+" has left this tenant; assign an active member who holds access:write")
	}
	roles, err := a.resolveRoles(ctx, tenantID, member.Roles)
	if err != nil {
		return err
	}
	for _, role := range roles {
		if role.Allows(authz.AccessWrite) {
			return nil
		}
	}
	return errStatus(http.StatusUnprocessableEntity, "reviewer "+reviewer+" cannot decide a review: their roles lack access:write. Assign a member who holds it, or grant it to this reviewer")
}

func (a *API) listNHIReviewCampaigns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	rows, err := a.store.ListNHIReviewCampaignsPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]nhiReviewCampaignResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toNHIReviewCampaignResponse(row, false))
	}
	next := ""
	if len(rows) == limit {
		next = encodeCursor(rows[len(rows)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getNHIReviewCampaign(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	campaign, err := a.store.GetNHIReviewCampaign(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, toNHIReviewCampaignResponse(campaign, true))
}

//trstctl:mutation
func (a *API) decideNHIReviewItem(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	campaignID := r.PathValue("id")
	itemID := r.PathValue("item_id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "NHI access reviews are not configured")
		}
		var raw json.RawMessage
		if err := decodeJSON(r, &raw); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "request body must be a JSON object")
		}
		if containsInlineSecret(obj) {
			return 0, nil, errStatus(http.StatusBadRequest, "NHI access reviews accept evidence references, not inline credential or token values")
		}
		var req orchestrator.NHIReviewDecisionRequest
		if err := decodeStrictRaw(r.Context(), raw, &req); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "invalid NHI access review decision request: "+err.Error())
		}
		if strings.EqualFold(strings.TrimSpace(req.Decision), "certified") {
			if err := a.checkNHIReviewKeep(ctx, tenantID, campaignID, itemID); err != nil {
				return 0, nil, err
			}
		}
		// Q1-L10: the request holds the item's act claim from before its
		// decision is recorded until what it did is recorded, so the reconcile
		// never acts on the decision while this request does, and acts on the
		// next pass if this request dies.
		if err := a.refuseReviewOfOneself(ctx, tenantID, campaignID, itemID); err != nil {
			return 0, nil, err
		}
		if err := a.refuseRegulatedSoleReview(ctx, tenantID, campaignID); err != nil {
			return 0, nil, err
		}
		var campaign store.NHIReviewCampaign
		var decideErr error
		acquired, err := a.store.WithNHIReviewActClaim(ctx, tenantID, campaignID, itemID, func(ctx context.Context) error {
			if campaign, decideErr = a.orch.DecideNHIReviewItem(ctx, tenantID, campaignID, itemID, req); decideErr != nil {
				return nil
			}
			// Q1: the decision acts. A revoke runs the credential's own revoke
			// once; a keep renews the named owner's attestation.
			var err error
			campaign, err = a.actOnNHIReviewDecision(ctx, tenantID, campaign, itemID)
			return err
		})
		if err != nil {
			return 0, nil, err
		}
		if !acquired {
			return 0, nil, errStatus(http.StatusConflict, "this review item is being acted on now; read it again")
		}
		if err := decideErr; err != nil {
			if errors.Is(err, store.ErrNHIReviewReviewerUnauthorized) {
				return 0, nil, errStatusFrom(http.StatusForbidden, err)
			}
			if errors.Is(err, store.ErrApprovalSoleOperatorUnavailable) {
				return 0, nil, a.soleOperatorRefusal(ctx, tenantID, authz.ApprovalAccessReviews, "review", "review")
			}
			if errors.Is(err, store.ErrNHIReviewItemAlreadyDecided) {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			if store.IsNotFound(err) {
				return 0, nil, errStatus(http.StatusNotFound, "NHI access review item not found")
			}
			var refused *apiError
			if errors.As(err, &refused) {
				return 0, nil, refused
			}
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}
		return http.StatusOK, toNHIReviewCampaignResponse(campaign, true), nil
	})
}

func toNHIReviewCampaignResponse(c store.NHIReviewCampaign, includeItems bool) nhiReviewCampaignResponse {
	resp := nhiReviewCampaignResponse{
		ID: c.ID, TenantID: c.TenantID, Name: c.Name, Scope: c.Scope,
		ReviewerSubject: c.ReviewerSubject, RequestedBy: c.RequestedBy, SoleOperator: c.ReviewerSubject == c.RequestedBy, Status: c.Status,
		DueAt: c.DueAt, ItemCount: c.ItemCount, PendingCount: c.PendingCount,
		CertifiedCount: c.CertifiedCount, RevokedCount: c.RevokedCount,
		ExceptionCount: c.ExceptionCount, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
		CompletedAt: c.CompletedAt,
	}
	if includeItems {
		resp.Items = make([]nhiReviewItemResponse, 0, len(c.Items))
		for _, item := range c.Items {
			resp.Items = append(resp.Items, toNHIReviewItemResponse(item))
		}
	}
	return resp
}

func toNHIReviewItemResponse(item store.NHIReviewItem) nhiReviewItemResponse {
	refs := item.EvidenceRefs
	if refs == nil {
		refs = []string{}
	}
	decisionRefs := item.DecisionEvidenceRefs
	if decisionRefs == nil {
		decisionRefs = []string{}
	}
	return nhiReviewItemResponse{
		ItemID: item.ItemID, NHIID: item.NHIID, NHIKind: item.NHIKind, DisplayName: item.DisplayName,
		OwnerRef: item.OwnerRef, Resource: item.Resource, Entitlement: item.Entitlement,
		Risk: item.Risk, EvidenceRefs: refs, Status: item.Status, DecisionBy: item.DecisionBy,
		DecisionReason: item.DecisionReason, DecisionEvidenceRefs: decisionRefs,
		DecidedAt: item.DecidedAt, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
		RevocationStatus: item.RevocationStatus, RevocationDetail: item.RevocationDetail,
		RevocationRequestedAt: item.RevocationRequestedAt, ClosedAt: item.ClosedAt,
		ClosingEvidence: item.ClosingEvidence, ClosedAs: nhiReviewClosedAs(item), NextReviewAt: item.NextReviewAt,
	}
}

// refuseRegulatedSoleReview refuses a requester's decision on their own
// campaign when regulated governance forbids single-operator marks.
func (a *API) refuseRegulatedSoleReview(ctx context.Context, tenantID, campaignID string) error {
	if !a.regulatedGovernance {
		return nil
	}
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	if !ok {
		return nil
	}
	campaign, err := a.store.GetNHIReviewCampaign(ctx, tenantID, campaignID)
	if err != nil || campaign.RequestedBy != principal.Subject {
		return nil
	}
	return errStatus(http.StatusForbidden, "single-operator review is not available under regulated governance")
}
