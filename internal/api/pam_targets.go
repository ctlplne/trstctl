// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/accessweb"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// pamTargetSettings is what a registration chooses and a later change may
// replace. The ID and type name the target and never change.
type pamTargetSettings struct {
	AllowPersonalSessions bool     `json:"allow_personal_sessions,omitempty"`
	ProviderID            string   `json:"provider_id,omitempty"`
	AllowedRoles          []string `json:"allowed_roles,omitempty"`
	Host                  string   `json:"host,omitempty"`
	Port                  int      `json:"port,omitempty"`
	Principals            []string `json:"principals,omitempty"`
	// GatewayAgentID and GatewayAddress bind the target to a gateway (A254).
	GatewayAgentID string `json:"gateway_agent_id,omitempty"`
	GatewayAddress string `json:"gateway_address,omitempty"`
	// HostKeyFingerprints pin a gateway-bound SSH target's host keys.
	HostKeyFingerprints []string `json:"host_key_fingerprints,omitempty"`
	// AccountSecret makes a database target vaulted (A261).
	AccountSecret string `json:"account_secret,omitempty"`
	// Folder places the target in a folder (A261 part 3).
	Folder string `json:"folder,omitempty"`
	// Web is a webconsole target's route (A273).
	Web *accessweb.Route `json:"web,omitempty"`
}

type pamTargetRequest struct {
	ID         string `json:"id"`
	TargetType string `json:"target_type"`
	pamTargetSettings
}

type pamTargetUpdateRequest struct {
	Revision int64 `json:"revision"`
	pamTargetSettings
}

func (s pamTargetSettings) target(targetType, id string) PAMTarget {
	return PAMTarget{
		AllowPersonalSessions: s.AllowPersonalSessions, ID: strings.TrimSpace(id), TargetType: strings.TrimSpace(targetType),
		ProviderID: strings.TrimSpace(s.ProviderID), AllowedRoles: s.AllowedRoles,
		Host: strings.TrimSpace(s.Host), Port: s.Port, Principals: s.Principals,
		GatewayAgentID: strings.TrimSpace(s.GatewayAgentID), GatewayAddress: strings.TrimSpace(s.GatewayAddress),
		HostKeyFingerprints: s.HostKeyFingerprints, AccountSecret: strings.TrimSpace(s.AccountSecret),
		Folder: strings.TrimSpace(s.Folder), Web: s.Web,
	}
}

//trstctl:mutation
func (a *API) registerPAMTarget(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.pam == nil {
			return 0, nil, ErrPAMUnavailable
		}
		var body pamTargetRequest
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if principal.Subject == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "authenticated registrar required")
		}
		target := body.target(body.TargetType, body.ID)
		if err := a.requirePAMTargetSecretScope(ctx, tenantID, target); err != nil {
			return 0, nil, err
		}
		created, err := a.pam.RegisterPAMTarget(ctx, tenantID, principal.Subject, target)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, created, nil
	})
}

//trstctl:mutation
func (a *API) updatePAMTarget(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		updater, ok := a.pam.(PAMTargetUpdater)
		if a.pam == nil || !ok {
			return 0, nil, ErrPAMUnavailable
		}
		var body pamTargetUpdateRequest
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if principal.Subject == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "authenticated registrar required")
		}
		target := body.target(r.PathValue("target_type"), r.PathValue("id"))
		target.Revision = body.Revision
		if err := a.requirePAMTargetSecretScope(ctx, tenantID, target); err != nil {
			return 0, nil, err
		}
		updated, err := updater.UpdatePAMTarget(ctx, tenantID, principal.Subject, r.Header.Get("Idempotency-Key"), target)
		if errors.Is(err, store.ErrPAMTargetNotFound) {
			return 0, nil, errStatus(http.StatusNotFound, "PAM target not found")
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, updated, nil
	})
}

// requirePAMTargetSecretScope (C0341): a target of any type that names an
// account secret binds that secret, and the provider that vaults it, for later
// check-outs, so the registrar must be able to read the secret and write the
// provider where either sits in a restricted environment. Selecting the account
// is a read of that secret even though this request returns no secret bytes.
func (a *API) requirePAMTargetSecretScope(ctx context.Context, tenantID string, body PAMTarget) error {
	if secret := strings.TrimSpace(body.AccountSecret); secret != "" {
		if err := a.requireSecretReferencesRead(ctx, tenantID, "account_secret", "secret://"+secret); err != nil {
			return err
		}
	}
	if provider := strings.TrimSpace(body.ProviderID); provider != "" && a.secrets != nil {
		if err := a.requireStaticRotationProviderWrite(ctx, tenantID, provider); err != nil {
			return err
		}
	}
	return nil
}

func (a *API) listPAMTargets(w http.ResponseWriter, r *http.Request) {
	if a.pam == nil {
		a.writeError(w, ErrPAMUnavailable)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	items, err := a.pam.ListPAMTargets(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, struct {
		Items []PAMTarget `json:"items"`
	}{Items: items})
}

func (a *API) getPAMTarget(w http.ResponseWriter, r *http.Request) {
	if a.pam == nil {
		a.writeError(w, ErrPAMUnavailable)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	item, err := a.pam.GetPAMTarget(r.Context(), tenantID, r.PathValue("target_type"), r.PathValue("id"))
	if errors.Is(err, store.ErrPAMTargetNotFound) {
		a.writeError(w, errStatus(http.StatusNotFound, "PAM target not found"))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, item)
}

// checkPAMTargetHealth signs in once now with the credential a target's
// provider holds (A258): after an operator repairs an account, a credential
// the server refused before is tried again.
//
//trstctl:mutation
func (a *API) checkPAMTargetHealth(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		checker, ok := a.pam.(PAMAccountHealthChecker)
		if a.pam == nil || !ok {
			return 0, nil, ErrPAMUnavailable
		}
		item, err := checker.CheckPAMAccountHealth(ctx, tenantID, r.PathValue("target_type"), r.PathValue("id"))
		if errors.Is(err, store.ErrPAMTargetNotFound) {
			return 0, nil, errStatus(http.StatusNotFound, "PAM target not found")
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, item, nil
	})
}

//trstctl:mutation
func (a *API) disablePAMTarget(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.pam == nil {
			return 0, nil, ErrPAMUnavailable
		}
		var body struct {
			Reason string `json:"reason"`
		}
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if principal.Subject == "" {
			return 0, nil, errStatus(http.StatusUnauthorized, "authenticated registrar required")
		}
		item, err := a.pam.DisablePAMTarget(ctx, tenantID, r.PathValue("target_type"), r.PathValue("id"), principal.Subject, body.Reason)
		if errors.Is(err, store.ErrPAMTargetNotFound) {
			return 0, nil, errStatus(http.StatusNotFound, "PAM target not found")
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, item, nil
	})
}
