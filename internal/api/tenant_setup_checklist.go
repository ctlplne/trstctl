// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func (a *API) tenantSetupRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/tenant/local-signin", opID: "getTenantLocalSignin", summary: "Read the tenant policy for local administrator sign-in", handler: a.getLocalSigninPolicy, resSchema: "TenantLocalSigninPolicy", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/tenant/local-signin", opID: "setTenantLocalSignin", consoleOnly: "a verified tenant administrator browser session is required; disabling also requires a configured identity-provider session", summary: "Enable or disable local sign-in for the tenant", handler: a.putLocalSigninPolicy, reqSchema: "TenantLocalSigninPolicyInput", resSchema: "TenantLocalSigninPolicy", successCode: "200", mutation: true, perm: authz.Wildcard},
		{method: "GET", path: "/api/v1/setup/checklist", opID: "getTenantSetupChecklist", summary: "Read this tenant's first-run progress", handler: a.getTenantSetupChecklist, resSchema: "TenantSetupChecklist", successCode: "200", perm: authz.AccessRead},
		{method: "PUT", path: "/api/v1/tenant/name", opID: "renameTenant", summary: "Set the organization name shown to operators", handler: a.renameTenant, reqSchema: "TenantOrganizationName", resSchema: "TenantSetupChecklist", successCode: "200", mutation: true, perm: authz.Wildcard},
		{method: "PUT", path: "/api/v1/setup/checklist/completion", opID: "setSetupGuideCompletion", summary: "Finish or reopen the first-run guide for this tenant", handler: a.setSetupGuideCompletion, reqSchema: "SetupGuideCompletion", resSchema: "TenantSetupChecklist", successCode: "200", mutation: true, perm: authz.Wildcard},
		{method: "PUT", path: "/api/v1/setup/checklist/issuer", opID: "selectSetupIssuer", summary: "Select the exact workload authority for this tenant's setup guide or defer that choice", handler: a.selectSetupIssuer, reqSchema: "SetupIssuerSelection", resSchema: "TenantSetupChecklist", successCode: "200", mutation: true, perm: authz.Wildcard},
		{method: "POST", path: "/api/v1/setup/key-backup/confirm", opID: "confirmSetupKeyBackup", summary: "Record the administrator's confirmation that the key backup is stored", handler: a.confirmSetupKeyBackup, reqSchema: "SetupBackupConfirmation", resSchema: "TenantSetupChecklist", successCode: "200", mutation: true, perm: authz.Wildcard},
	}
}

type tenantSetupChecklistResponse struct {
	store.TenantSetupChecklist
	IdentityProviderConfigured bool `json:"identity_provider_configured"`
	// RecordingNotices says which privileged sessions cannot be recorded.
	RecordingNotices []string `json:"recording_notices,omitempty"`
}

func (a *API) readTenantSetupChecklist(ctx context.Context, tenantID string) (tenantSetupChecklistResponse, error) {
	facts, err := a.store.TenantSetupChecklistFor(ctx, tenantID)
	if err == nil && !facts.CAConfigured && a.externalCAs != nil {
		// The registry filters the configured entries by tenant in memory.
		// A choice here indicates configuration, not an upstream health check.
		var entries []ExternalCA
		entries, err = a.externalCAs.ListExternalCAs(ctx, tenantID)
		facts.CAConfigured = len(entries) > 0
	}
	methods := a.externalBrowserAuthMethods()
	return tenantSetupChecklistResponse{
		TenantSetupChecklist:       facts,
		RecordingNotices:           a.recordingNotices,
		IdentityProviderConfigured: methods.OIDC || methods.SAML || methods.LDAP || methods.Kerberos || methods.NTLM,
	}, err
}

func (a *API) getTenantSetupChecklist(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	c, err := a.readTenantSetupChecklist(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, c)
}

func (a *API) setupDecisionResult(ctx context.Context, tenantID string, err error) (int, any, error) {
	if err != nil {
		return 0, nil, err
	}
	c, err := a.readTenantSetupChecklist(ctx, tenantID)
	return http.StatusOK, c, err
}

//trstctl:mutation
func (a *API) selectSetupIssuer(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "the setup certificate authority"); err != nil {
			return 0, nil, err
		}
		var body struct {
			Source string  `json:"source"`
			ID     *string `json:"id"`
		}
		if err := decodeJSONWithLimitOptions(r, &body, 4096, true); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if body.ID == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "include the issuer id, or an empty id to defer")
		}
		in := endpointIssuerRequest{Source: body.Source, ID: *body.ID}
		switch in.Source {
		case "deferred":
			if in.ID != "" {
				return 0, nil, errStatus(http.StatusBadRequest, "a deferred choice cannot name an issuer")
			}
		case endpointIssuerPrivate, endpointIssuerExternal:
			principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
			scope := authz.Scope{TenantID: tenantID, Issuer: in.ID}
			if !principal.Can(authz.CertsRequest, scope) || a.checkABAC(ctx, r, principal, authz.CertsRequest, scope) != nil {
				return 0, nil, errStatus(http.StatusForbidden, "this administrator cannot request certificates from the selected authority")
			}
			selected, err := a.resolveEndpointIssuer(ctx, tenantID, in)
			if err != nil {
				return 0, nil, err
			}
			in.Source, in.ID = selected.Source, selected.ID
		default:
			return 0, nil, errStatus(http.StatusBadRequest, "choose a private authority, an external authority or decide later")
		}
		return a.setupDecisionResult(ctx, tenantID, a.orch.SelectSetupIssuer(ctx, tenantID, in.Source, in.ID))
	})
}

//trstctl:mutation
func (a *API) renameTenant(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "the organization name"); err != nil {
			return 0, nil, err
		}
		var in struct {
			Name string `json:"name"`
		}
		if err := decodeJSON(r, &in); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		err := a.orch.RenameTenant(ctx, tenantID, in.Name)
		if errors.Is(err, orchestrator.ErrOrganizationName) {
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		return a.setupDecisionResult(ctx, tenantID, err)
	})
}

//trstctl:mutation
func (a *API) setSetupGuideCompletion(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "setup guide completion"); err != nil {
			return 0, nil, err
		}
		var in struct {
			Completed *bool `json:"completed"`
		}
		if err := decodeJSON(r, &in); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if in.Completed == nil {
			return 0, nil, errStatus(http.StatusBadRequest, "completed is required")
		}
		return a.setupDecisionResult(ctx, tenantID, a.orch.SetSetupGuideCompletion(ctx, tenantID, *in.Completed))
	})
}

//trstctl:mutation
func (a *API) confirmSetupKeyBackup(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if err := a.refuseHostTokenOnClaimedTenant(ctx, tenantID, "key backup confirmation"); err != nil {
			return 0, nil, err
		}
		var in struct {
			Confirmed bool `json:"confirmed"`
		}
		if err := decodeJSONWithLimitOptions(r, &in, 128, true); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if !in.Confirmed {
			return 0, nil, errStatus(http.StatusBadRequest, "confirm that you have stored the key backup")
		}
		return a.setupDecisionResult(ctx, tenantID, a.orch.ConfirmSetupKeyBackup(ctx, tenantID))
	})
}
