// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
)

// SignInWay is a way to sign in that an edition adds beside the ones in this
// package. The way owns its routes: how a sign-in starts and how it returns.
// It reaches the rest of sign-in only through SignInHost, so the rules for a
// session stay here, the same for every way.
type SignInWay struct {
	// Name is the sign-in method: "saml", "ldap", "kerberos" or "ntlm".
	Name string
	// Base carries the way's browser session settings and tenant rules: the
	// sessions, where a person goes after sign-in and the Secure flag. It is
	// the sign-in configuration when no earlier way brought one.
	Base AuthConfig
	// PasswordChange says the way can change the person's password.
	PasswordChange bool
	// Routes returns the way's handlers by mux pattern.
	Routes func(SignInHost) map[string]http.HandlerFunc
	// ProviderLogout, when set, ends the way's own session at its identity
	// provider after the session here was revoked. It returns where the browser
	// goes to finish, or "" when the session is not one of this way's. An error
	// built with SignInError is the answer to the caller.
	ProviderLogout func(SignInHost, http.ResponseWriter, auth.Session) (string, error)
	// Ask, when set, asks the way's source again about a session. A sign-in that
	// can be asked about carries Claims.Hold.
	Ask func(context.Context, *auth.ProviderHold) auth.ProviderAnswer
	// AsksFor are other methods whose sessions this way's source answers for,
	// such as a directory asked about a SAML or Windows sign-in.
	AsksFor []string
	// Resolve places a person by the facts Ask brought back.
	Resolve func(auth.Claims) (tenantID string, roles []string, err error)
}

// SignInError is an answer a sign-in way gives with its own HTTP status.
func SignInError(status int, detail string) error { return errStatus(status, detail) }

// SignInHost is what a sign-in way may do: answer, keep short-lived cookies,
// find the person's tenant and open the browser session.
type SignInHost struct{ a *API }

// BrowserSignIn is a person a sign-in way has verified.
type BrowserSignIn struct {
	Claims   auth.Claims
	TenantID string
	Roles    []string
	ReturnTo string
	// SAML records the identity provider's session, for single logout.
	SAML         *auth.SAMLSessionBinding
	ClearCookies []string
}

// Allow applies the limits of the public sign-in routes and answers a refusal.
func (h SignInHost) Allow(w http.ResponseWriter, r *http.Request) bool {
	return h.a.allowSpecialRouteRequest(w, r, specialRouteAbuseRequest{})
}

// Problem answers with a problem document.
func (h SignInHost) Problem(w http.ResponseWriter, p *problem.Problem) { h.a.writeProblem(w, p) }

// Error answers with an error; SignInError carries its own status.
func (h SignInHost) Error(w http.ResponseWriter, err error) { h.a.writeError(w, err) }

// Refuse answers with a status and a sentence.
func (h SignInHost) Refuse(w http.ResponseWriter, status int, detail string) {
	h.a.writeError(w, errStatus(status, detail))
}

// RateLimited answers that the caller has to wait.
func (h SignInHost) RateLimited(w http.ResponseWriter, retryAfter time.Duration) {
	h.a.writeRateLimitExceeded(w, retryAfter)
}

// Sessions is the issuer of this deployment's browser sessions.
func (h SignInHost) Sessions() *auth.SessionIssuer {
	if h.a.auth == nil {
		return nil
	}
	return h.a.auth.Sessions
}

// LoginRedirect is where a browser goes after sign-in.
func (h SignInHost) LoginRedirect() string {
	if h.a.auth.LoginRedirect == "" {
		return "/"
	}
	return h.a.auth.LoginRedirect
}

// SetTransientCookie keeps a value for the ten minutes a sign-in may take.
func (h SignInHost) SetTransientCookie(w http.ResponseWriter, name, value string) {
	h.a.setTransientCookie(w, name, value)
}

// SetProviderPostCookie is SetTransientCookie for a value an identity provider's
// cross-site form post has to bring back.
func (h SignInHost) SetProviderPostCookie(w http.ResponseWriter, name, value string) {
	h.a.setCorrelationCookie(w, name, value, h.a.auth.Secure)
}

// ClearCookie removes a cookie.
func (h SignInHost) ClearCookie(w http.ResponseWriter, name string) { h.a.clearCookie(w, name) }

// ClearSessionCookies signs this browser out.
func (h SignInHost) ClearSessionCookies(w http.ResponseWriter) {
	h.a.clearCookie(w, h.a.browserSessionCookieName())
	h.a.clearCookie(w, csrfCookieName)
}

// ResolveTenant maps a verified person to a tenant and roles, and fails closed.
func (h SignInHost) ResolveTenant(claims auth.Claims, resolve func(auth.Claims) (string, []string, error)) (string, []string, error) {
	return h.a.resolveLoginTenantWith(claims, resolve)
}

// RecordedSubject gives a directory sign-in the spelling of the account that
// the tenant already records (C0130).
func (h SignInHost) RecordedSubject(ctx context.Context, tenantID string, claims auth.Claims) (auth.Claims, error) {
	return h.a.directoryAccountClaims(ctx, tenantID, claims)
}

// FirstUse records a single-use value of a tenant, shared by every replica and
// kept across restarts. recorded is false when this API has no store, so the
// caller must remember the value itself.
func (h SignInHost) FirstUse(ctx context.Context, tenantID, kind, key string, ttl time.Duration) (first, recorded bool, err error) {
	if h.a.store == nil {
		return false, false, nil
	}
	first, err = h.a.store.FirstMachineCredentialUse(ctx, tenantID, kind, key, time.Now().Add(ttl), 0)
	return first, true, err
}

// IssueSession opens the browser session and sends the browser on. It is the one
// end of every sign-in, with the checks on the account and the records.
func (h SignInHost) IssueSession(w http.ResponseWriter, r *http.Request, in BrowserSignIn) {
	h.a.issueLoginSessionWithBindings(w, r, in.Claims, in.TenantID, in.Roles, in.ReturnTo, nil, in.SAML, in.ClearCookies...)
}

// RefuseBrowser ends a sign-in that did not succeed: a browser returns to the
// sign-in page, another caller gets the problem, and the log gets the reason.
func (h SignInHost) RefuseBrowser(w http.ResponseWriter, r *http.Request, method string, status int, detail string, cause error, code, returnTo string, clear ...string) {
	h.a.refuseBrowserSignIn(w, r, method, status, detail, cause, code, returnTo, clear...)
}

// PrefersLoginRecoveryPage says the caller is a browser that should be sent to
// the sign-in page instead of getting a problem document.
func PrefersLoginRecoveryPage(r *http.Request) bool { return prefersLoginRecoveryPage(r) }

// SafeLoginReturnPath is raw when it is a path inside this application, else "".
func SafeLoginReturnPath(raw string) string { return safeLoginReturnPath(raw) }

// LogSafeName bounds a caller-supplied account name for the operator log.
func LogSafeName(name string) string { return logSafeName(name) }

// signInWays mounts each added way's routes.
func (a *API) mountSignInWays(mux *http.ServeMux) {
	for _, way := range a.auth.Ways {
		for pattern, handler := range way.Routes(SignInHost{a: a}) {
			mux.HandleFunc(pattern, handler)
		}
	}
}
