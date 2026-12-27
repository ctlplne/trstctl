// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/approval"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Profile creation with per-issuance approval and every active profile edit
// answer 202 with an approval id and park the spec until a distinct reviewer
// approves it. These routes are the served review surface for
// those parked requests (DP2-057): before them the orchestrator could record
// the approval but no route reached it, so a governed profile could never be
// created or edited through the API.

type profileEditApprovalDecision struct {
	Approver     string `json:"approver"`
	Decision     string `json:"decision"`
	At           string `json:"at"`
	SoleOperator bool   `json:"sole_operator,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

type profileEditApprovalRecord struct {
	ID                    string                        `json:"id"`
	Kind                  string                        `json:"kind"`
	Resource              string                        `json:"resource"`
	ProfileName           string                        `json:"profile_name"`
	Spec                  json.RawMessage               `json:"spec"`
	SpecSHA256            string                        `json:"spec_sha256"`
	Requester             string                        `json:"requester"`
	RequiredApprovals     int                           `json:"required_approvals"`
	Approvals             []profileEditApprovalDecision `json:"approvals"`
	State                 string                        `json:"state"`
	ProfileID             string                        `json:"profile_id,omitempty"`
	RestoredFromVersion   int                           `json:"restored_from_version,omitempty"`
	RestoreReason         string                        `json:"restore_reason,omitempty"`
	ExpectedActiveVersion int                           `json:"expected_active_version,omitempty"`
	CreatedAt             string                        `json:"created_at"`
	ExpiresAt             string                        `json:"expires_at"`
}

type profileEditApprovalDenialRequest struct {
	Reason string `json:"reason"`
}

type profileEditApprovalList struct {
	Items []profileEditApprovalRecord `json:"items"`
}

type profileEditApprovalDecisionRequest struct {
	Reason string `json:"reason"`
	// SingleOperator is the requester approving their own profile change. It is
	// accepted only under the tenant's single-operator mode.
	SingleOperator bool `json:"single_operator,omitempty"`
}

func toProfileEditApprovalRecord(r store.ProfileEditApproval, now time.Time) (profileEditApprovalRecord, error) {
	// RawMessage is compacted by the HTTP JSON encoder. Hash those same bytes so
	// a reviewer can independently verify the exact spec returned on the wire.
	spec, err := json.Marshal(json.RawMessage(r.Spec))
	if err != nil {
		return profileEditApprovalRecord{}, fmt.Errorf("encode profile approval spec: %w", err)
	}
	rec := profileEditApprovalRecord{
		ID: r.ID, Kind: string(approval.KindProfileEdit), Resource: "profile:" + r.Name,
		ProfileName:           r.Name,
		Spec:                  spec,
		SpecSHA256:            "sha256:" + hex.EncodeToString(crypto.SHA256Sum(spec)),
		Requester:             r.Requester,
		RequiredApprovals:     r.RequiredApprovals,
		Approvals:             make([]profileEditApprovalDecision, 0, len(r.Approvals)),
		State:                 orchestrator.ProfileEditApprovalState(r, now),
		ProfileID:             r.ProfileID,
		RestoredFromVersion:   r.RestoredFromVersion,
		RestoreReason:         r.RestoreReason,
		ExpectedActiveVersion: r.ExpectedActiveVersion,
		CreatedAt:             r.CreatedAt.UTC().Format(time.RFC3339),
		ExpiresAt:             r.ExpiresAt.UTC().Format(time.RFC3339),
	}
	for _, a := range r.Approvals {
		rec.Approvals = append(rec.Approvals, profileEditApprovalDecision{Approver: a.Approver, Decision: a.Decision, At: a.At.UTC().Format(time.RFC3339), SoleOperator: a.SoleOperator, Reason: a.Reason})
	}
	return rec, nil
}

// profileEditApprovalError maps the orchestrator's typed refusals to problems:
// unknown ids are tenant-safe 404s, an expired window is a 409 the requester
// resolves by resubmitting, and a self-approval is the documented 403.
func profileEditApprovalError(err error) error {
	switch {
	case errors.Is(err, orchestrator.ErrProfileEditApprovalUnknown):
		return errStatus(http.StatusNotFound, "no such profile approval request")
	case errors.Is(err, orchestrator.ErrProfileEditApprovalExpired):
		return errStatus(http.StatusConflict, "the profile approval request expired; resubmit the profile change to open a new request")
	case errors.Is(err, orchestrator.ErrProfileRestoreStale):
		return errStatus(http.StatusConflict, "the active profile changed after this request; review the current version and resubmit the edit")
	case errors.Is(err, orchestrator.ErrProfileEditApprovalDecided):
		return errStatus(http.StatusConflict, "this change was already approved and applied; restore the earlier rule version to undo it")
	case errors.Is(err, orchestrator.ErrProfileEditSelfApproval):
		return errStatus(http.StatusForbidden, "dual control: the requester cannot approve their own profile edit")
	case errors.Is(err, store.ErrApprovalSoleOperatorUnavailable):
		return errStatus(http.StatusForbidden, "single-operator approval is not available: the tenant has not turned single-operator mode on, or someone else can decide certificate profile changes and must approve")
	case errors.Is(err, store.ErrApprovalSoleOperatorNotRequester):
		return errStatus(http.StatusForbidden, "single_operator is for the requester approving their own request; approve without it")
	default:
		return err
	}
}

func (a *API) profileEditApprovalRoutes() []route {
	approvalIDPath := []param{pathUUID("id")}
	return []route{
		{method: "GET", path: "/api/v1/profiles/approvals", opID: "listProfileEditApprovals", summary: "List parked profile create/edit approval requests (dual control)", handler: a.listProfileEditApprovals, resSchema: "ProfileEditApprovalList", successCode: "200", perm: authz.ProfilesRead},
		{method: "GET", path: "/api/v1/profiles/approvals/{id}", opID: "getProfileEditApproval", summary: "Get one parked profile create/edit approval request", handler: a.getProfileEditApproval, pathParams: approvalIDPath, resSchema: "ProfileEditApprovalRecord", successCode: "200", perm: authz.ProfilesRead},
		{method: "POST", path: "/api/v1/profiles/approvals/{id}/approvals", opID: "approveProfileEdit", summary: "Approve a parked profile create/edit as a distinct reviewer; quorum applies the queued spec", handler: a.approveProfileEdit, pathParams: approvalIDPath, reqSchema: "ProfileEditApprovalDecisionRequest", reqOptional: true, resSchema: "ProfileEditApprovalRecord", successCode: "200", mutation: true, approval: true, perm: authz.ProfilesWrite},
		{method: "POST", path: "/api/v1/profiles/approvals/{id}/denials", opID: "denyProfileEdit", summary: "Refuse a parked profile create/edit with a reason, or take back your own request; nothing changes", handler: a.denyProfileEdit, pathParams: approvalIDPath, reqSchema: "ProfileEditApprovalDenialRequest", resSchema: "ProfileEditApprovalRecord", successCode: "200", mutation: true, approval: true, perm: authz.ProfilesWrite},
	}
}

func (a *API) listProfileEditApprovals(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeError(w, errStatus(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	items, err := a.orch.ListProfileEditApprovals(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	now := time.Now().UTC()
	out := profileEditApprovalList{Items: make([]profileEditApprovalRecord, 0, len(items))}
	for _, it := range items {
		record, err := toProfileEditApprovalRecord(it, now)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.Items = append(out.Items, record)
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) getProfileEditApproval(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeError(w, errStatus(http.StatusUnauthorized, "missing or invalid tenant"))
		return
	}
	parked, err := a.orch.GetProfileEditApproval(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, profileEditApprovalError(err))
		return
	}
	record, err := toProfileEditApprovalRecord(parked, time.Now().UTC())
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, record)
}

//trstctl:mutation
func (a *API) approveProfileEdit(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	requestID := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var body profileEditApprovalDecisionRequest
		if r.ContentLength != 0 {
			if err := decodeJSON(r, &body); err != nil {
				return 0, nil, errWithStatus(http.StatusBadRequest, err)
			}
		}
		if body.SingleOperator && a.regulatedGovernance {
			return 0, nil, errStatus(http.StatusForbidden, "single-operator approval is not available under regulated governance")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if strings.TrimSpace(principal.Subject) == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "missing authenticated principal")
		}
		parked, err := a.orch.ApproveProfileEditAs(ctx, tenantID, requestID, principal.Subject, body.SingleOperator)
		if err != nil {
			if errors.Is(err, orchestrator.ErrProfileEditSelfApproval) {
				return 0, nil, a.selfApprovalRefusal(ctx, tenantID, authz.ApprovalProfiles, "dual control: the requester cannot approve their own profile edit")
			}
			if errors.Is(err, store.ErrApprovalSoleOperatorUnavailable) {
				return 0, nil, a.soleOperatorUnavailable(ctx, tenantID, authz.ApprovalProfiles)
			}
			return 0, nil, profileEditApprovalError(err)
		}
		record, err := toProfileEditApprovalRecord(parked, time.Now().UTC())
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, record, nil
	})
}

//trstctl:mutation
func (a *API) denyProfileEdit(w http.ResponseWriter, r *http.Request) {
	requestID := r.PathValue("id")
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		var body profileEditApprovalDenialRequest
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(body.Reason)
		if reason == "" || len(reason) > 1024 {
			return 0, nil, errStatus(http.StatusBadRequest, "give a reason of 1 to 1024 bytes; the person who asked reads it")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if strings.TrimSpace(principal.Subject) == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "missing authenticated principal")
		}
		parked, err := a.orch.DenyProfileEdit(ctx, tenantID, requestID, principal.Subject, reason)
		if err != nil {
			return 0, nil, profileEditApprovalError(err)
		}
		record, err := toProfileEditApprovalRecord(parked, time.Now().UTC())
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, record, nil
	})
}
