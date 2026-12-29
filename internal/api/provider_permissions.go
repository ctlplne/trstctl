// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// providerPermissionsGuidance is the operator-facing description of the setting.
const providerPermissionsGuidance = "These settings are held by this tenant and decide what a managed-service provider may do to it. " +
	"A class set to refuse stops the provider's action before it runs; the refusal and every allowed provider action are recorded in this tenant's history. " +
	"The provider may act while it is still setting this tenant up. That ends when one of the tenant's own people has signed in with an administrator's right, has set these permissions, or has been added as a member."

// providerPermissionsRoutes serves the tenant's provider permissions. Reading
// needs the permission the Provider-access policy read uses; changing them, and
// ending a work session, needs a right of their own that the administrator role
// has, because they decide what someone else may do to the tenant.
func (a *API) providerPermissionsRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/tenant/provider-permissions", opID: "getProviderPermissions", summary: "Read what a managed-service provider may do to this tenant", handler: a.getProviderPermissions, resSchema: "ProviderPermissions", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/tenant/provider-permissions", opID: "putProviderPermissions", summary: "Allow or refuse classes of managed-service provider action on this tenant (administrator only)", handler: a.putProviderPermissions, reqSchema: "ProviderPermissionsInput", resSchema: "ProviderPermissions", successCode: "200", mutation: true, perm: authz.ProviderPermissionsWrite},
		{method: "POST", path: "/api/v1/tenant/provider-work/{id}/end", opID: "endProviderWork", summary: "End a provider's work session in this tenant at once", handler: a.endProviderWork, pathParams: []param{pathUUID("id")}, resSchema: "ProviderWorkSession", successCode: "200", mutation: true, perm: authz.ProviderPermissionsWrite},
		{method: "GET", path: "/api/v1/tenant/provider-work/{id}/changes", opID: "listProviderWorkChanges", summary: "List everything that was changed in one work session of the provider, also after it ended", handler: a.listProviderWorkChanges, pathParams: []param{pathUUID("id")}, query: []param{
			{name: "limit", typ: "integer", desc: "maximum items per page (1-100, default 20)"},
			{name: "cursor", typ: "string", desc: "opaque cursor from a prior page"},
		}, resSchema: "ProviderWorkChangeList", successCode: "200", perm: authz.AccessRead},
	}
}

type providerPermissionsBody struct {
	Operations        map[string]string `json:"operations,omitempty"`
	WorkRoles         []string          `json:"work_roles"`
	MaxHostTokenHours *int              `json:"max_host_token_hours,omitempty"`
}

type providerPermissionsResponse struct {
	WorkRoles         []string             `json:"work_roles"`
	MaxHostTokenHours int                  `json:"max_host_token_hours"`
	Work              []store.ProviderWork `json:"work"`
	RoleChoices       []providerWorkRole   `json:"role_choices"`
	HostActions       []providerHostAction `json:"host_actions"`
	Configured        bool                 `json:"configured"`
	Claimed           bool                 `json:"claimed"`
	Operations        map[string]string    `json:"operations"`
	SetBy             string               `json:"set_by"`
	SetAt             string               `json:"set_at"`
	Guidance          string               `json:"guidance"`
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
		SetBy: own.SetBy, Guidance: providerPermissionsGuidance,
		WorkRoles: nonNilAPIStrings(own.WorkRoles), Work: append([]store.ProviderWork{}, own.Work...),
		MaxHostTokenHours: store.DefaultHostTokenHours}
	if own.MaxHostTokenHours != nil && *own.MaxHostTokenHours > 0 {
		out.MaxHostTokenHours = *own.MaxHostTokenHours
	}
	if out.HostActions, err = a.recentProviderActions(ctx, tenantID); err != nil {
		return providerPermissionsResponse{}, err
	}
	if out.RoleChoices, err = a.providerWorkRoleChoices(ctx, tenantID); err != nil {
		return providerPermissionsResponse{}, err
	}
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
		if len(body.Operations) == 0 && body.WorkRoles == nil && body.MaxHostTokenHours == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "name at least one of operations, work_roles or max_host_token_hours")
		}
		if err := a.checkProviderWorkSettings(ctx, tenantID, body); err != nil {
			return 0, nil, err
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
		set, err := a.orch.SetProviderPermissions(ctx, tenantID, orchestrator.ProviderPermissionsChange{Operations: body.Operations,
			WorkRoles: body.WorkRoles, MaxHostTokenHours: body.MaxHostTokenHours}, principalSubject(ctx), principal.HostOrigin)
		if err != nil {
			return 0, nil, err
		}
		view, err := a.providerPermissionsView(ctx, tenantID)
		if err != nil {
			// The change is recorded; the effective view reads a projection
			// that may lag, so answer from the event.
			return http.StatusOK, providerPermissionsResponse{Configured: true, Operations: set.Operations,
				WorkRoles: nonNilAPIStrings(set.WorkRoles), Work: []store.ProviderWork{}, RoleChoices: []providerWorkRole{}, HostActions: []providerHostAction{},
				SetBy: set.SetBy, SetAt: set.SetAt.UTC().Format(time.RFC3339), Guidance: providerPermissionsGuidance}, nil
		}
		return http.StatusOK, view, nil
	})
}

// maxHostTokenHoursAllowed is one year.
const maxHostTokenHoursAllowed = 8760

func (a *API) checkProviderWorkSettings(ctx context.Context, tenantID string, body providerPermissionsBody) error {
	if body.MaxHostTokenHours != nil && (*body.MaxHostTokenHours < 0 || *body.MaxHostTokenHours > maxHostTokenHoursAllowed) {
		return errStatus(http.StatusBadRequest, fmt.Sprintf("max_host_token_hours is between 0 (the default) and %d", maxHostTokenHoursAllowed))
	}
	if len(body.WorkRoles) > maxProviderWorkRoles {
		return errStatus(http.StatusBadRequest, fmt.Sprintf("allow at most %d roles", maxProviderWorkRoles))
	}
	resolved, err := a.resolveRoles(ctx, tenantID, body.WorkRoles)
	if err != nil {
		return err
	}
	for _, name := range body.WorkRoles {
		if _, ok := resolved[name]; !ok {
			return errStatus(http.StatusBadRequest, fmt.Sprintf("%q is not a role of this workspace", name))
		}
	}
	return nil
}
