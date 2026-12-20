// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

type expiryCoverageRequest struct {
	Action           string `json:"action"`
	ResponderID      string `json:"responder_id"`
	PreviousRevision string `json:"previous_revision"`
}

func expiryCoveragePermissions(edit bool) []authz.Permission {
	perms := []authz.Permission{authz.OwnersRead, authz.NotificationsRead}
	if edit {
		perms = append(perms, authz.OwnersWrite, authz.NotificationsWrite)
	}
	return perms
}

func (a *API) expiryCoverageAccess(r *http.Request, edit bool) (string, error) {
	p, err := a.principal(r)
	if err != nil {
		return "", err
	}
	tenant, ok := a.tenant(r)
	if !ok || p.Subject == "" {
		return "", errStatus(403, "Sign in to review expiry coverage.")
	}
	scope := authz.Scope{TenantID: tenant}
	for _, perm := range expiryCoveragePermissions(edit) {
		if !p.Can(perm, scope) || a.checkABAC(r.Context(), r, p, perm, scope) != nil {
			return "", errStatus(403, "Expiry coverage requires access to both ownership and notification settings.")
		}
	}
	return tenant, nil
}

func (a *API) getExpiryCoverage(w http.ResponseWriter, r *http.Request) {
	tenant, err := a.expiryCoverageAccess(r, false)
	if err != nil {
		a.writeError(w, err)
		return
	}
	saved, err := a.store.ExpiryCoverage(r.Context(), tenant)
	if err != nil {
		a.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, saved)
}

//trstctl:mutation
func (a *API) changeExpiryCoverage(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	if _, err := a.expiryCoverageAccess(r, true); err != nil {
		a.writeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenant string) (int, any, error) {
		var req expiryCoverageRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(400, err)
		}
		assign := req.Action == "assign" && validUUIDText(req.ResponderID)
		remove := req.Action == "clear" && req.ResponderID == ""
		if (!assign && !remove) || (req.PreviousRevision != "" && !validUUIDText(req.PreviousRevision)) {
			return 0, nil, errStatus(400, "Choose assign with a responder ID or clear with no responder. Provide the reviewed revision.")
		}
		actor, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		var owners *notify.ExpiryOwners
		if a.expiryOwners != nil {
			owners = a.expiryOwners()
		}
		saved, err := a.orch.ChangeExpiryCoverage(ctx, tenant, actor, req.ResponderID, req.PreviousRevision, owners)
		switch {
		case errors.Is(err, orchestrator.ErrExpiryCoverageChanged):
			return 0, nil, errStatus(409, "Another operator changed coverage. Refresh and review the current responder before saving.")
		case errors.Is(err, orchestrator.ErrExpiryCoverageContacts):
			return 0, nil, errStatus(422, "Enable personal expiry notices. Choose a currently attested person with a distinct backup. Both need verified, permitted email and access to read and answer notifications.")
		case err != nil:
			return 0, nil, err
		}
		return http.StatusOK, saved, nil
	})
}
