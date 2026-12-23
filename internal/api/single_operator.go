// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// singleOperatorGuidance is the operator-facing description of the switch.
const singleOperatorGuidance = "Single-operator mode lets the only operator of this tenant approve their own " +
	"requests. It applies only while no other member of this tenant can operate it (members with only the viewer " +
	"or auditor role do not count). Each such approval is recorded as a single-operator approval in this tenant's " +
	"history. It is not available under regulated governance. This setting governs who may review a request. Each operation has its own approval policy."

// singleOperatorRoutes serves the tenant's single-operator setting. Reading
// needs access:read, like the other tenant settings; changing it needs the
// administrator's wildcard permission, because it lowers an approval control.
func (a *API) singleOperatorRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/tenant/single-operator", opID: "getSingleOperator", summary: "Read whether the only operator of this tenant may approve their own requests", handler: a.getSingleOperator, resSchema: "SingleOperator", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/tenant/single-operator", opID: "putSingleOperator", summary: "Allow or stop allowing the only operator of this tenant to approve their own requests (administrator only)", handler: a.putSingleOperator, reqSchema: "SingleOperatorInput", resSchema: "SingleOperator", successCode: "200", mutation: true, perm: authz.Wildcard},
	}
}

type singleOperatorBody struct {
	Enabled *bool `json:"enabled"`
}

type singleOperatorResponse struct {
	Configured           bool   `json:"configured"`
	Enabled              bool   `json:"enabled"`
	SetBy                string `json:"set_by"`
	SetAt                string `json:"set_at"`
	Available            bool   `json:"available"`
	SoleOperatorStanding bool   `json:"sole_operator_standing"`
	// OnlyOperator says that nobody else can operate the tenant, whether or not the mode is
	// on. With the mode off, such a caller's own requests wait for an approver who does not
	// exist, so a client offers to turn it on.
	OnlyOperator bool `json:"only_operator"`
	// ZeroTrustApproval is true while this tenant runs zero-trust approval
	// mode (its own approver key is pinned in the signer). The setting then
	// cannot be turned on and gives no standing.
	ZeroTrustApproval            bool   `json:"zero_trust_approval"`
	Guidance                     string `json:"guidance"`
	SecretChangeApprovalRequired *bool  `json:"secret_change_approval_required,omitempty"`
}

func (a *API) singleOperatorFrom(ctx context.Context, p store.SingleOperatorPolicy, found bool) singleOperatorResponse {
	zeroTrust := a.store != nil && a.store.TenantApprovalPinned(p.TenantID)
	out := singleOperatorResponse{Configured: found, Enabled: p.Enabled, SetBy: p.SetBy,
		Available: !a.regulatedGovernance && !zeroTrust, ZeroTrustApproval: zeroTrust, Guidance: singleOperatorGuidance}
	out.SoleOperatorStanding = out.Enabled && out.Available && a.hasSingleOperatorStanding(ctx, p.TenantID)
	out.OnlyOperator = a.isOnlyOperator(ctx, p.TenantID)
	if a.secrets != nil {
		required := a.gate.RequireApproval
		out.SecretChangeApprovalRequired = &required
	}
	if !p.SetAt.IsZero() {
		out.SetAt = p.SetAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (a *API) getSingleOperator(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	policy, found, err := a.store.SingleOperatorPolicyFor(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	policy.TenantID = tenantID
	a.writeJSON(w, http.StatusOK, a.singleOperatorFrom(r.Context(), policy, found))
}

//trstctl:mutation
func (a *API) putSingleOperator(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "whether the only operator may approve their own requests"); err != nil {
			return 0, nil, err
		}
		var body singleOperatorBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if body.Enabled == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "enabled is required")
		}
		if *body.Enabled && a.regulatedGovernance {
			return 0, nil, errStatus(http.StatusConflict, "single-operator mode is not available: this deployment runs ca.governance_mode regulated, which requires distinct approvers")
		}
		if *body.Enabled && a.store.TenantApprovalPinned(tenantID) {
			return 0, nil, errStatus(http.StatusConflict, "single-operator mode is not available: this tenant runs zero-trust approval mode (its own approver key is pinned in the signer), which requires its own approver's approval and cannot be combined with one operator approving their own requests")
		}
		set, err := a.orch.SetSingleOperator(ctx, tenantID, *body.Enabled, principalSubject(ctx))
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, a.singleOperatorFrom(ctx, store.SingleOperatorPolicy{TenantID: tenantID, Enabled: set.Enabled,
			SetBy: set.SetBy, SetAt: set.SetAt}, true), nil
	})
}

// Use the same membership and tenant checks as the approval transaction.
// A read failure must never suggest that the exception is available.
func (a *API) hasSingleOperatorStanding(ctx context.Context, tenantID string) bool {
	if a.store == nil || a.regulatedGovernance {
		return false
	}
	ok, err := a.store.SingleOperatorStanding(ctx, tenantID, principalSubject(ctx))
	return err == nil && ok
}

func (a *API) isOnlyOperator(ctx context.Context, tenantID string) bool {
	if a.store == nil {
		return false
	}
	only, err := a.store.OnlyOperator(ctx, tenantID, principalSubject(ctx))
	return err == nil && only
}

// singleOperatorHint is the sentence a refusal appends when the caller tried to
// approve their own request and nobody else can: with the mode on, that they may
// mark the approval; with it off, how to turn it on. It is empty otherwise, so a
// two-person tenant never hears about an option it does not have.
func (a *API) singleOperatorHint(ctx context.Context, tenantID string) string {
	if a.hasSingleOperatorStanding(ctx, tenantID) {
		return `; single-operator mode is on for this tenant, so if you are its only operator, send "single_operator": true with this approval`
	}
	if a.store == nil || a.regulatedGovernance || a.store.TenantApprovalPinned(tenantID) || !a.isOnlyOperator(ctx, tenantID) {
		return ""
	}
	return `; nobody else can operate this tenant, so an administrator may turn on single-operator mode (PUT /api/v1/tenant/single-operator with "enabled": true) and approve it alone`
}

// selfApprovalRefusal is the 403 for a requester deciding their own request,
// with the single-operator hint when it applies.
func (a *API) selfApprovalRefusal(ctx context.Context, tenantID, base string) *apiError {
	return errStatus(http.StatusForbidden, base+a.singleOperatorHint(ctx, tenantID))
}

// approvalAPIErrorFor is approvalAPIError for a caller whose tenant is known:
// a self-decision refusal carries the single-operator hint when it applies.
func (a *API) approvalAPIErrorFor(ctx context.Context, tenantID string, err error) error {
	if errors.Is(err, store.ErrApprovalSelfDecision) || errors.Is(err, store.ErrSelfIssuanceApproval) {
		return a.selfApprovalRefusal(ctx, tenantID, "approval requester cannot approve their own request")
	}
	return approvalAPIError(err)
}
