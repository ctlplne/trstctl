// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

type localSigninPolicyView struct {
	Enabled       bool `json:"enabled"`
	Installed     bool `json:"local_account_available"`
	IDPConfigured bool `json:"identity_provider_configured"`
	IDPSession    bool `json:"identity_provider_session"`
}

func (a *API) getLocalSigninPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	p, err := a.store.LocalSigninPolicyFor(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	view, err := a.localSigninPolicyView(r, tenantID, p.Enabled)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, view)
}

func (a *API) localSigninPolicyView(r *http.Request, tenantID string, enabled bool) (localSigninPolicyView, error) {
	methods := a.enabledIDPSources()
	view := localSigninPolicyView{Enabled: enabled, IDPConfigured: len(methods) > 0}
	if a.localSignIn != nil {
		owner, found, err := a.store.LocalSignInTenant(r.Context())
		if err != nil {
			return view, err
		}
		view.Installed = found && owner == tenantID
	}
	if a.auth != nil && a.auth.Sessions != nil && !hasTokenAuthHeader(r) {
		session, ok := a.sessionFrom(r)
		view.IDPSession = ok && session.TenantID == tenantID && slices.Contains(methods, session.Source)
	}
	return view, nil
}

func (a *API) enabledIDPSources() []string {
	m := a.externalBrowserAuthMethods()
	var sources []string
	if m.OIDC {
		sources = append(sources, "oidc")
	}
	if m.SAML {
		sources = append(sources, "saml")
	}
	if m.LDAP {
		sources = append(sources, "ldap")
	}
	if m.Kerberos || m.NTLM {
		sources = append(sources, "windows")
	}
	return sources
}

//trstctl:mutation
func (a *API) putLocalSigninPolicy(w http.ResponseWriter, r *http.Request) {
	// Recheck the browser authority on both the initial command and a replay.
	// An API token may have the same subject as a browser administrator.
	if hasTokenAuthHeader(r) || a.auth == nil || a.auth.Sessions == nil {
		a.writeError(w, errStatus(http.StatusForbidden, "sign in through a tenant administrator browser session to change local sign-in"))
		return
	}
	session, ok := a.sessionFrom(r)
	principal, err := requestAuthzPrincipal(r.Context())
	if !ok || err != nil || session.TenantID != principal.TenantID || session.Subject != principal.Subject {
		a.writeError(w, errStatus(http.StatusForbidden, "a tenant administrator browser session is required"))
		return
	}
	binding, raw, err := mutationRequestBindingLimit(r, principal.Subject, 4096)
	if err != nil {
		a.writeError(w, err)
		return
	}
	defer secret.Wipe(raw)
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSONWithLimitOptions(r, &body, 4096, true); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if body.Enabled == nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "include an enabled setting"))
		return
	}
	sources := a.enabledIDPSources()
	if !*body.Enabled && len(sources) == 0 {
		a.writeError(w, errStatus(http.StatusConflict, "configure an identity provider before disabling local sign-in"))
		return
	}
	if !*body.Enabled && !slices.Contains(sources, session.Source) {
		a.writeError(w, errStatus(http.StatusForbidden, "sign in through a configured identity provider before disabling local sign-in"))
		return
	}
	a.mutateDurableBound(w, r, r.Header.Get("Idempotency-Key"), binding, func(ctx context.Context, tenantID string) (int, any, error) {
		owner, found, err := a.store.LocalSignInTenant(ctx)
		if err != nil {
			return 0, nil, err
		}
		if !found || owner != tenantID || a.localSignIn == nil {
			return 0, nil, errStatus(http.StatusConflict, "this tenant has no configured local administrator sign-in")
		}
		if err := a.orch.SetLocalSigninPolicy(ctx, tenantID, *body.Enabled, sources, a.localSigninPolicyAdmission(session)); err != nil {
			if errors.Is(err, store.ErrLocalSigninBackupAdmin) {
				return 0, nil, errWithStatus(http.StatusConflict, err)
			}
			return 0, nil, err
		}
		view, err := a.localSigninPolicyView(r, tenantID, *body.Enabled)
		return http.StatusOK, view, err
	})
}

// localSigninPolicyAdmission resolves the browser's current authority under the
// same lock that orders member changes. The route also checks it before replay.
func (a *API) localSigninPolicyAdmission(session auth.Session) store.TenantMemberAdmission {
	return func(ctx context.Context, tx pgx.Tx, tenantID, subject string) error {
		if tenantID != session.TenantID || subject != session.Subject {
			return errStatus(http.StatusForbidden, "administrator session does not match the command")
		}
		if err := a.store.RequirePasskeySessionTx(ctx, tx, tenantID, subject, crypto.SHA256Hex([]byte(session.ID)), time.Unix(session.ExpiresAt, 0)); err != nil {
			if errors.Is(err, store.ErrPasskeyChallengeUnavailable) {
				return errStatus(http.StatusForbidden, "a live administrator session is required")
			}
			return err
		}
		if session.Source == "local" {
			allowed, err := a.store.LocalBrowserAuthorityTx(ctx, tx, tenantID, subject, session.LocalPolicyID, session.LocalPasskeyID)
			if err != nil {
				return err
			}
			if !allowed {
				return errStatus(http.StatusForbidden, "current local administrator authority is required")
			}
		}
		if err := a.store.CheckTenantMemberBearerAdmissionTx(ctx, tx, tenantID, subject); err != nil {
			if errors.Is(err, store.ErrTenantMemberOffboarded) {
				return errStatus(http.StatusForbidden, "administrator membership is inactive")
			}
			return err
		}
		roles, status, bound, found, pending, err := a.store.MemberSessionAuthorityWithSourceTx(ctx, tx, tenantID, subject)
		if err != nil {
			return err
		}
		names := effectiveBrowserRoles(session, roles, status, bound, found, pending)
		allowed, err := a.memberRolesAllowWildcard(names, func(name string) ([]string, error) {
			return a.store.MemberCustomRolePermissionsTx(ctx, tx, tenantID, name)
		})
		if err != nil {
			return err
		}
		if !allowed {
			return errStatus(http.StatusForbidden, "current administrator authority is required")
		}
		return nil
	}
}
