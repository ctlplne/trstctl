// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type bulkRevokeRequest struct {
	IDs            []string `json:"ids,omitempty"`
	IdentityIDs    []string `json:"identity_ids,omitempty"`
	CertificateIDs []string `json:"certificate_ids,omitempty"`
	OwnerID        string   `json:"owner_id,omitempty"`
	IssuerID       string   `json:"issuer_id,omitempty"`
	Kind           string   `json:"kind,omitempty"`
	Status         string   `json:"status,omitempty"`
	Reason         string   `json:"reason"`
}

func (a *API) bulkRevoke(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "bulk revoke is not configured")
		}
		var req bulkRevokeRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "revocation reason is required")
		}
		if !crypto.IsRevocationActionReason(reason) {
			return 0, nil, errStatus(http.StatusBadRequest, "invalid revocation reason: use an RFC 5280 reason such as keyCompromise or unspecified")
		}
		principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
		if req.CertificateIDs != nil {
			req.Reason = reason
			return a.revokeSelectedCertificates(w, ctx, tenantID, idempotencyKey, r.URL.EscapedPath(), principal, req)
		}
		revoke := orchestrator.BulkRevokeRequest{
			IDs:      bulkRevokeIDs(req),
			OwnerID:  strings.TrimSpace(req.OwnerID),
			IssuerID: strings.TrimSpace(req.IssuerID),
			Kind:     strings.TrimSpace(req.Kind),
			Status:   strings.TrimSpace(req.Status),
			Reason:   reason,
		}
		result, err := a.revokeNamedIdentities(ctx, tenantID, idempotencyKey, principal, revoke)
		if err != nil {
			return 0, nil, err
		}
		if result.TotalFailed > 0 {
			// A repeat under the same key tries the failed identities again and skips the revoked.
			return 0, nil, &waitingAnswer{status: http.StatusOK, body: result}
		}
		return http.StatusOK, result, nil
	})
}

// revokeNamedIdentities revokes the identities that revoke selects, with the checks of each
// identity's own revocation. Where two-person control covers identities that are named one by one, the
// approval of the set is asked for, or spent, under commandKey before anything changes.
func (a *API) revokeNamedIdentities(ctx context.Context, tenantID, commandKey string, principal authz.Principal, revoke orchestrator.BulkRevokeRequest) (orchestrator.BulkRevokeResult, error) {
	var result orchestrator.BulkRevokeResult
	approval, err := a.recordedOrNamedIdentitiesApproval(ctx, tenantID, commandKey, principal, revoke)
	var waiting *gateError
	switch {
	case errors.As(err, &waiting) && waiting.approval != nil && waiting.approval.Disposition == ApprovalDispositionConsumed:
		// A repeat after the command ran: its recorded start answers it.
		use := approvalUse(*waiting.approval)
		result, err = a.orch.BulkRevokeApproved(ctx, tenantID, commandKey, revoke, a.identityRevocationAuthorize(tenantID, principal, true), &use)
		if errors.Is(err, store.ErrApprovalConsumed) {
			err = waiting
		}
	case err != nil:
	case approval != nil:
		result, err = a.orch.BulkRevokeApproved(ctx, tenantID, commandKey, revoke, a.identityRevocationAuthorize(tenantID, principal, true), approval)
	default:
		result, err = a.orch.BulkRevokeAuthorized(ctx, tenantID, revoke, a.identityRevocationAuthorize(tenantID, principal, false))
	}
	var gateErr *gateError
	if errors.As(err, &gateErr) {
		count := len(revoke.IDs)
		return result, setApprovalRefusal(gateErr, "certificate_approval_required",
			fmt.Sprintf("Revoking %d %s", count, plural(count, "identity", "identities")), map[string]any{"identity_count": count})
	}
	if errors.Is(err, orchestrator.ErrBulkRevokeEmptyCriteria) {
		return result, errStatus(http.StatusBadRequest, "at least one identity id or criterion is required")
	}
	if err != nil {
		return result, approvalAPIError(err)
	}
	return result, nil
}

// recordedOrNamedIdentitiesApproval continues a command that already started under its
// recorded approval, and otherwise asks for the approval of the named set.
func (a *API) recordedOrNamedIdentitiesApproval(ctx context.Context, tenantID, commandKey string, principal authz.Principal, req orchestrator.BulkRevokeRequest) (*store.OperationApprovalUse, error) {
	if a.orch != nil && len(req.IDs) > 0 && req.OwnerID == "" && req.IssuerID == "" && req.Kind == "" && req.Status == "" {
		recorded, err := a.orch.RecordedIdentityRevocationApproval(ctx, tenantID, commandKey)
		if err != nil || recorded != nil {
			return recorded, err
		}
	}
	return a.namedIdentitiesApproval(ctx, tenantID, commandKey, principal, req)
}

// namedIdentitiesApproval asks for the approval of a set of identities that the
// request names one by one, where two-person control applies. A selection by
// criteria carries no approval: it cannot say what the approval covers.
func (a *API) namedIdentitiesApproval(ctx context.Context, tenantID, commandKey string, principal authz.Principal, req orchestrator.BulkRevokeRequest) (*store.OperationApprovalUse, error) {
	if len(req.IDs) == 0 || req.OwnerID != "" || req.IssuerID != "" || req.Kind != "" || req.Status != "" {
		return nil, nil
	}
	return a.identitySetApproval(ctx, tenantID, commandKey, principal, req.IDs, req.Reason,
		a.identityRevocationAuthorize(tenantID, principal, true),
		func(ctx context.Context, identity store.Identity) (bool, error) {
			gate, err := a.revocationGate(ctx, tenantID, identity)
			return gate.RequireApproval, err
		})
}

// identityRevocationAuthorize is the per-identity gate of a bulk revocation. When
// the approval of the whole set is in hand, it runs every check but the approval.
func (a *API) identityRevocationAuthorize(tenantID string, principal authz.Principal, approved bool) func(context.Context, store.Identity) error {
	return a.endOfCareAuthorize(tenantID, principal, orchestrator.StateRevoked, approved)
}

// endOfCareAuthorize is the per-identity gate of a command that ends the care for a site:
// revoking it, or handing it over. The permission, the organization's deny rules on the
// identity, the lifecycle policy and two-person control are those of a revocation. to is
// the state that the deny rules see in transition.to.
func (a *API) endOfCareAuthorize(tenantID string, principal authz.Principal, to orchestrator.State, approved bool) func(context.Context, store.Identity) error {
	return func(ctx context.Context, identity store.Identity) error {
		var resourceAttrs map[string]string
		if a.gate.ABAC != nil {
			var err error
			resourceAttrs, err = a.identityABACResourceAttrs(ctx, tenantID, identity.ID)
			if err != nil {
				return err
			}
			resourceAttrs["transition.to"] = string(to)
		}
		gate, err := a.revocationGate(ctx, tenantID, identity)
		if err != nil {
			return err
		}
		if approved {
			gate.RequireApproval = false
		}
		return gate.checkBulkRevocation(ctx, principal, tenantID, identity.ID, resourceAttrs)
	}
}

func bulkRevokeIDs(req bulkRevokeRequest) []string {
	ids := make([]string, 0, len(req.IDs)+len(req.IdentityIDs)+len(req.CertificateIDs))
	ids = append(ids, req.IDs...)
	ids = append(ids, req.IdentityIDs...)
	ids = append(ids, req.CertificateIDs...)
	return ids
}
