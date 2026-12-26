// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// providerPermissionsGuidance is the operator-facing description of the setting.
const providerPermissionsGuidance = "These settings are held by this tenant and decide what a managed-service provider may do to it. " +
	"A class set to refuse stops the provider's action before it runs; the refusal and every allowed provider action are recorded in this tenant's history. " +
	"The provider may act while it is still setting this tenant up. That ends when one of the tenant's own people has signed in with an administrator's right, has set these permissions, or has been added as a member."

// providerPermissionsRoutes serves the tenant's provider permissions. Reading
// needs the permission the Provider-access policy read uses; changing them
// needs the administrator's wildcard permission, because they decide what
// someone else may do to the tenant.
func (a *API) providerPermissionsRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/tenant/provider-permissions", opID: "getProviderPermissions", summary: "Read what a managed-service provider may do to this tenant", handler: a.getProviderPermissions, resSchema: "ProviderPermissions", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/tenant/provider-permissions", opID: "putProviderPermissions", summary: "Allow or refuse classes of managed-service provider action on this tenant (administrator only)", handler: a.putProviderPermissions, reqSchema: "ProviderPermissionsInput", resSchema: "ProviderPermissions", successCode: "200", mutation: true, perm: authz.Wildcard},
	}
}

type providerPermissionsBody struct {
	Operations map[string]string `json:"operations"`
}

type providerPermissionsResponse struct {
	Configured bool              `json:"configured"`
	Claimed    bool              `json:"claimed"`
	Operations map[string]string `json:"operations"`
	SetBy      string            `json:"set_by"`
	SetAt      string            `json:"set_at"`
	Guidance   string            `json:"guidance"`
}

func (a *API) providerPermissionsView(ctx context.Context, tenantID string) (providerPermissionsResponse, error) {
	own, found, err := a.store.ProviderPermissionsFor(ctx, tenantID)
	if err != nil {
		return providerPermissionsResponse{}, err
	}
	effective, claimed, err := a.store.EffectiveProviderPermissions(ctx, tenantID)
	if err != nil {
		return providerPermissionsResponse{}, err
	}
	out := providerPermissionsResponse{Configured: found, Claimed: claimed, Operations: effective,
		SetBy: own.SetBy, Guidance: providerPermissionsGuidance}
	if !own.SetAt.IsZero() {
		out.SetAt = own.SetAt.UTC().Format(time.RFC3339)
	}
	return out, nil
}

func (a *API) getProviderPermissions(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	view, err := a.providerPermissionsView(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, view)
}

//trstctl:mutation
func (a *API) putProviderPermissions(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "what a provider may do to this tenant"); err != nil {
			return 0, nil, err
		}
		var body providerPermissionsBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if len(body.Operations) == 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "operations is required")
		}
		for class, mode := range body.Operations {
			if !store.ValidProviderPermissionClass(class) {
				return 0, nil, errStatus(http.StatusBadRequest, fmt.Sprintf("%q is not a provider-permission class (read, configure, brand, export, enroll, suspend, offboard, release)", class))
			}
			if !store.ValidProviderPermissionMode(mode) {
				return 0, nil, errStatus(http.StatusBadRequest, fmt.Sprintf("%q is not a mode for class %q (allow or refuse)", mode, class))
			}
		}
		principal, _ := requestAuthzPrincipal(ctx)
		set, err := a.orch.SetProviderPermissions(ctx, tenantID, body.Operations, principalSubject(ctx), principal.HostOrigin)
		if err != nil {
			return 0, nil, err
		}
		view, err := a.providerPermissionsView(ctx, tenantID)
		if err != nil {
			// The change is recorded; the effective view reads a projection
			// that may lag, so answer from the event.
			return http.StatusOK, providerPermissionsResponse{Configured: true, Operations: set.Operations,
				SetBy: set.SetBy, SetAt: set.SetAt.UTC().Format(time.RFC3339), Guidance: providerPermissionsGuidance}, nil
		}
		return http.StatusOK, view, nil
	})
}
