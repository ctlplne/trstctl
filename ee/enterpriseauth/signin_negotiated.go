// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"fmt"
	"net/http"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
)

// negotiatedSignIn is a sign-in the browser negotiates on its own with the
// domain: Kerberos (A79) or NTLM (A80).
type negotiatedSignIn struct {
	method string
	base   api.AuthConfig
	// login wraps next in the negotiation: the handler challenges, proves the
	// account and calls next with the verified claims.
	login         func(next func(http.ResponseWriter, *http.Request, auth.Claims)) http.Handler
	resolveTenant func(auth.Claims) (tenantID string, roles []string, err error)
}

func (n *negotiatedSignIn) way() api.SignInWay {
	return api.SignInWay{Name: n.method, Base: n.base, Routes: n.routes}
}

func (n *negotiatedSignIn) routes(h api.SignInHost) map[string]http.HandlerFunc {
	negotiation := n.login(func(w http.ResponseWriter, r *http.Request, claims auth.Claims) { n.signIn(h, w, r, claims) })
	return map[string]http.HandlerFunc{
		"GET /auth/" + n.method + "/login": func(w http.ResponseWriter, r *http.Request) {
			if h.Allow(w, r) {
				negotiation.ServeHTTP(w, r)
			}
		},
	}
}

// signIn maps the proven account to a tenant and mints the normal browser
// session, honoring a local return_to like the other login routes.
func (n *negotiatedSignIn) signIn(h api.SignInHost, w http.ResponseWriter, r *http.Request, claims auth.Claims) {
	returnTo := api.SafeLoginReturnPath(r.URL.Query().Get("return_to"))
	tenantID, roles, err := h.ResolveTenant(claims, n.resolveTenant)
	if err != nil {
		h.RefuseBrowser(w, r, n.method, http.StatusForbidden, "no tenant for this user",
			fmt.Errorf("%w (subject %s)", err, api.LogSafeName(claims.Subject)), "tenant_access_not_configured", returnTo)
		return
	}
	if claims, err = h.RecordedSubject(r.Context(), tenantID, claims); err != nil {
		h.Error(w, err)
		return
	}
	h.IssueSession(w, r, api.BrowserSignIn{Claims: claims, TenantID: tenantID, Roles: roles, ReturnTo: returnTo})
}
