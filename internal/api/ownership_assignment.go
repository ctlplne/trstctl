// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"slices"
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
	// CertificateOnly keeps the identity that manages a claimed certificate with its own
	// owner, so that the two have different owners on purpose.
	CertificateOnly bool `json:"certificate_only,omitempty"`
	Preview         bool `json:"preview,omitempty"`
}

type ownershipAssignmentResponse struct {
	OwnerID    string    `json:"owner_id"`
	Assigned   []string  `json:"assigned"`
	AssignedBy string    `json:"assigned_by"`
	AssignedAt time.Time `json:"assigned_at"`
	// AlsoAssigned names the identities that move along with their claimed
	// certificates. With a preview, Assigned and AlsoAssigned say what would happen.
	AlsoAssigned []string `json:"also_assigned"`
	Preview      bool     `json:"preview,omitempty"`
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
		alongside, err := a.identitiesMovingAlong(ctx, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		if len(req.InventoryIDs)+len(alongside) > projections.MaxOwnershipAssignmentAssets {
			return 0, nil, errStatus(http.StatusBadRequest, "the identities that manage the selected certificates move along with them and the selection would pass 100 records; select fewer certificates")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if req.Preview {
			return http.StatusOK, ownershipAssignmentResponse{OwnerID: req.OwnerID, Assigned: append(slices.Clone(req.InventoryIDs), alongside...),
				AlsoAssigned: alongside, Preview: true, AssignedBy: principal.Subject, AssignedAt: time.Now().UTC()}, nil
		}
		assignment, err := a.orch.AssignOwnership(ctx, tenantID, req.OwnerID, append(slices.Clone(req.InventoryIDs), alongside...), req.Reason, principal.Subject)
		if err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		a.askNamedPeople(ctx, tenantID, req.OwnerID)
		return http.StatusOK, ownershipAssignmentResponse{
			OwnerID: assignment.OwnerID, Assigned: assignment.InventoryIDs, AlsoAssigned: alongside,
			AssignedBy: assignment.AssignedBy, AssignedAt: assignment.AssignedAt,
		}, nil
	})
}

// identitiesMovingAlong names the identities that manage the selected certificates and
// do not have the new owner yet, as identity/<id>. One certificate has one responsible
// person, so the identity that renews it follows the certificate.
func (a *API) identitiesMovingAlong(ctx context.Context, tenantID string, req ownershipAssignmentRequest) ([]string, error) {
	alongside := []string{}
	if req.CertificateOnly {
		return alongside, nil
	}
	var certificates []string
	selected := make(map[string]bool, len(req.InventoryIDs))
	for _, id := range req.InventoryIDs {
		selected[id] = true
		if ref, ok := strings.CutPrefix(id, "certificate/"); ok {
			certificates = append(certificates, ref)
		}
	}
	if len(certificates) == 0 {
		return alongside, nil
	}
	claimed, err := a.store.ClaimedIdentitiesOfCertificates(ctx, tenantID, certificates)
	if err != nil {
		return nil, err
	}
	for _, item := range claimed {
		name := "identity/" + item.IdentityID
		if item.OwnerID != req.OwnerID && !selected[name] && !slices.Contains(alongside, name) {
			alongside = append(alongside, name)
		}
	}
	slices.Sort(alongside)
	return alongside, nil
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
