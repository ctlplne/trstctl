// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type ownershipAssignmentRequest struct {
	OwnerID      string   `json:"owner_id"`
	InventoryIDs []string `json:"inventory_ids"`
	Reason       string   `json:"reason"`
}

type ownershipAssignmentResponse struct {
	OwnerID    string    `json:"owner_id"`
	Assigned   []string  `json:"assigned"`
	AssignedBy string    `json:"assigned_by"`
	AssignedAt time.Time `json:"assigned_at"`
}

//trstctl:mutation
func (a *API) assignOwnership(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req ownershipAssignmentRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.OwnerID, req.Reason = strings.TrimSpace(req.OwnerID), strings.TrimSpace(req.Reason)
		if req.OwnerID == "" || req.Reason == "" || len(req.InventoryIDs) == 0 || len(req.InventoryIDs) > projections.MaxOwnershipAssignmentAssets {
			return 0, nil, errStatus(http.StatusBadRequest, "owner_id, reason, and 1-100 inventory_ids are required")
		}
		if _, err := a.store.GetOwner(ctx, tenantID, req.OwnerID); err != nil {
			if store.IsNotFound(err) {
				return 0, nil, errStatus(http.StatusUnprocessableEntity, "owner_id does not reference an owner in this tenant")
			}
			return 0, nil, err
		}
		for i := range req.InventoryIDs {
			req.InventoryIDs[i] = strings.TrimSpace(req.InventoryIDs[i])
		}
		if err := a.nameBareCertificateIDs(ctx, tenantID, req.InventoryIDs); err != nil {
			return 0, nil, err
		}
		known, err := a.ownershipRecordsExist(ctx, tenantID, req.InventoryIDs)
		if err != nil {
			return 0, nil, err
		}
		if !known {
			return 0, nil, errStatus(http.StatusUnprocessableEntity, "inventory_ids contains a record that this tenant does not have. A certificate is named certificate/<id>, or by its bare ID as the certificate list shows it")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		assignment, err := a.orch.AssignOwnership(ctx, tenantID, req.OwnerID, req.InventoryIDs, req.Reason, principal.Subject)
		if err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		a.askNamedPeople(ctx, tenantID, req.OwnerID)
		return http.StatusOK, ownershipAssignmentResponse{
			OwnerID: assignment.OwnerID, Assigned: assignment.InventoryIDs,
			AssignedBy: assignment.AssignedBy, AssignedAt: assignment.AssignedAt,
		}, nil
	})
}

// nameBareCertificateIDs rewrites an ID that is the bare ID of one of the tenant's
// certificates to the name the assignment records, certificate/<id>, and the discovery:<id>
// the risk lists show for a finding to finding/<id>. Every other ID is left as it is.
func (a *API) nameBareCertificateIDs(ctx context.Context, tenantID string, ids []string) error {
	for i, id := range ids {
		if finding, ok := strings.CutPrefix(id, "discovery:"); ok {
			ids[i] = "finding/" + finding
			continue
		}
		if strings.Contains(id, "/") || !validUUIDText(id) || strings.ToLower(id) != id {
			continue
		}
		found, err := a.store.AllCertificatesPresent(ctx, tenantID, []string{id})
		if err != nil {
			return err
		}
		if found {
			ids[i] = "certificate/" + id
		}
	}
	return nil
}

// The operator can select a certificate on any inventory page. Validate the
// exact IDs in this request independently of the NHI overview's display limit.
func (a *API) ownershipRecordsExist(ctx context.Context, tenantID string, ids []string) (bool, error) {
	var certificates, others []string
	for _, id := range ids {
		ref, isCertificate := strings.CutPrefix(id, "certificate/")
		if !isCertificate {
			others = append(others, id)
			continue
		}
		if !validUUIDText(ref) || strings.ToLower(ref) != ref {
			return false, nil
		}
		certificates = append(certificates, ref)
	}
	if len(certificates) > 0 {
		ok, err := a.store.AllCertificatesPresent(ctx, tenantID, certificates)
		if err != nil || !ok {
			return false, err
		}
	}
	if len(others) == 0 {
		return true, nil
	}
	inventory, err := a.nhiInventory(ctx, tenantID)
	if err != nil {
		return false, err
	}
	known := make(map[string]bool, len(inventory.Items))
	for _, item := range inventory.Items {
		known[item.ID] = true
	}
	for _, id := range others {
		if !known[id] {
			return false, nil
		}
	}
	return true, nil
}
