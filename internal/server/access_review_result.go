// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
)

type certificationResultItem struct {
	ItemID         string     `json:"item_id"`
	NHIID          string     `json:"nhi_id"`
	NHIKind        string     `json:"nhi_kind"`
	Resource       string     `json:"resource"`
	Entitlement    string     `json:"entitlement"`
	OwnerRef       string     `json:"owner_ref,omitempty"`
	EvidenceRefs   []string   `json:"evidence_refs,omitempty"`
	Status         string     `json:"status"`
	DecisionBy     string     `json:"decision_by,omitempty"`
	DecisionReason string     `json:"decision_reason,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
}

type certificationResult struct {
	CampaignID      string                    `json:"campaign_id"`
	TenantID        string                    `json:"tenant_id"`
	Name            string                    `json:"name"`
	Scope           string                    `json:"scope"`
	RequestedBy     string                    `json:"requested_by"`
	ReviewerSubject string                    `json:"reviewer_subject"`
	CreatedAt       time.Time                 `json:"created_at"`
	CompletedAt     time.Time                 `json:"completed_at"`
	Certified       int                       `json:"certified"`
	Revoked         int                       `json:"revoked"`
	Exceptions      int                       `json:"exceptions"`
	Items           []certificationResultItem `json:"items"`
}

// CertificationResult signs a completed access review's result with the audit key.
func (s *Server) CertificationResult(ctx context.Context, tenantID, campaignID string) (api.CertificationResult, error) {
	if s.auditResultSigner == nil {
		return api.CertificationResult{}, api.ErrReviewResultUnsigned
	}
	campaign, err := s.store.GetNHIReviewCampaign(ctx, tenantID, campaignID)
	if err != nil {
		return api.CertificationResult{}, err
	}
	if campaign.Status != "completed" || campaign.CompletedAt == nil {
		return api.CertificationResult{}, fmt.Errorf("%w: the campaign is %s; its result is signed once every item is decided", api.ErrReviewNotCompleted, campaign.Status)
	}
	result := certificationResult{CampaignID: campaign.ID, TenantID: tenantID, Name: campaign.Name, Scope: campaign.Scope,
		RequestedBy: campaign.RequestedBy, ReviewerSubject: campaign.ReviewerSubject, CreatedAt: campaign.CreatedAt.UTC(),
		CompletedAt: campaign.CompletedAt.UTC(), Certified: campaign.CertifiedCount, Revoked: campaign.RevokedCount, Exceptions: campaign.ExceptionCount}
	for _, it := range campaign.Items {
		var decided *time.Time
		if it.DecidedAt != nil {
			at := it.DecidedAt.UTC()
			decided = &at
		}
		result.Items = append(result.Items, certificationResultItem{ItemID: it.ItemID, NHIID: it.NHIID, NHIKind: it.NHIKind, Resource: it.Resource,
			Entitlement: it.Entitlement, OwnerRef: it.OwnerRef, EvidenceRefs: it.EvidenceRefs, Status: it.Status, DecisionBy: it.DecisionBy, DecisionReason: it.DecisionReason, DecidedAt: decided})
	}
	slices.SortFunc(result.Items, func(a, b certificationResultItem) int { return strings.Compare(a.ItemID, b.ItemID) })
	body, err := json.Marshal(result)
	if err != nil {
		return api.CertificationResult{}, err
	}
	signature, err := s.auditResultSigner.SignArtifact(CertificationResultArtifact, body)
	if err != nil {
		return api.CertificationResult{}, err
	}
	return api.CertificationResult{Artifact: CertificationResultArtifact, Result: body, Signature: signature}, nil
}
