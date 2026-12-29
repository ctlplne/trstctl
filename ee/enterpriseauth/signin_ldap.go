// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auth"
)

// ldapSignIn is tenant LDAP sign-in with the person's directory password.
type ldapSignIn struct {
	base api.AuthConfig
	// verify binds the supplied directory credentials and returns normalized
	// claims with directory groups.
	verify        func(ctx context.Context, username string, password []byte) (auth.Claims, error)
	resolveTenant func(auth.Claims) (tenantID string, roles []string, err error)
	// changePassword proves the current password and changes it in the directory
	// (A81). A refusal of the new password is an *LDAPPasswordRefusedError; a
	// wrong current password is any other error. Nil leaves the route unmounted.
	changePassword func(ctx context.Context, username string, current, next []byte) error
	accounts       *ldapAccountThrottle
	// ask reads a signed-in person's entry again; nil asks nobody.
	ask func(context.Context, *auth.ProviderHold) auth.ProviderAnswer
}

func (l *ldapSignIn) way() api.SignInWay {
	// The directory also answers for people whom SAML or Windows signed in,
	// where it finds them by their name.
	return api.SignInWay{Name: "ldap", Base: l.base, PasswordChange: l.changePassword != nil, Routes: l.routes,
		Ask: l.ask, Resolve: l.resolveTenant, AsksFor: []string{"saml", "kerberos", "ntlm"}}
}

func (l *ldapSignIn) routes(h api.SignInHost) map[string]http.HandlerFunc {
	routes := map[string]http.HandlerFunc{
		"POST /auth/ldap/login": func(w http.ResponseWriter, r *http.Request) { l.login(h, w, r) },
	}
	if l.changePassword != nil {
		routes["POST /auth/ldap/password"] = func(w http.ResponseWriter, r *http.Request) { l.password(h, w, r) }
	}
	return routes
}

type ldapLoginRequest struct {
	Username string             `json:"username"`
	Password api.SignInPassword `json:"password"`
}

type ldapPasswordChangeRequest struct {
	Username        string             `json:"username"`
	CurrentPassword api.SignInPassword `json:"current_password"`
	NewPassword     api.SignInPassword `json:"new_password"`
}

// password serves POST /auth/ldap/password (A81).
func (l *ldapSignIn) password(h api.SignInHost, w http.ResponseWriter, r *http.Request) {
	if !h.Allow(w, r) {
		return
	}
	var req ldapPasswordChangeRequest
	if err := api.DecodeSignInBody(w, r, &req); err != nil {
		h.Refuse(w, http.StatusBadRequest, "invalid LDAP password change request")
		return
	}
	defer req.CurrentPassword.Wipe()
	defer req.NewPassword.Wipe()
	if strings.TrimSpace(req.Username) == "" || len(req.CurrentPassword) == 0 || len(req.NewPassword) == 0 {
		h.Refuse(w, http.StatusBadRequest, "username, current_password and new_password are required")
		return
	}
	if !l.allowAccount(h, w, req.Username) {
		return
	}
	err := l.changePassword(r.Context(), req.Username, []byte(req.CurrentPassword), []byte(req.NewPassword))
	var refused *LDAPPasswordRefusedError
	switch {
	case err == nil:
		l.accounts.succeed(req.Username)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	case errors.As(err, &refused):
		h.Problem(w, problem.New(http.StatusUnprocessableEntity, "the directory refused the new password: "+refused.Reason))
	default:
		l.accounts.fail(req.Username)
		h.Refuse(w, http.StatusUnauthorized, "LDAP bind failed")
	}
}

// login completes a username/password directory bind, maps directory groups to
// tenant roles, then mints the normal browser session.
func (l *ldapSignIn) login(h api.SignInHost, w http.ResponseWriter, r *http.Request) {
	if l.verify == nil {
		h.Problem(w, problem.New(http.StatusServiceUnavailable, "LDAP login is not configured"))
		return
	}
	if !h.Allow(w, r) {
		return
	}
	var req ldapLoginRequest
	if err := api.DecodeSignInBody(w, r, &req); err != nil {
		h.Refuse(w, http.StatusBadRequest, "invalid LDAP login request")
		return
	}
	defer req.Password.Wipe()
	if !l.allowAccount(h, w, req.Username) {
		return
	}
	claims, err := l.verify(r.Context(), req.Username, []byte(req.Password))
	if err != nil {
		if errors.Is(err, auth.ErrPasswordChangeRequired) {
			// A81: the credential is right but the directory wants it changed;
			// the console opens the password-change form on this problem.
			h.Problem(w, problem.New(http.StatusForbidden, "password change required"))
			return
		}
		l.accounts.fail(req.Username)
		// The reason (unreachable directory, TLS trust, unknown user, the
		// directory's bind answer) goes to the operator log only; the person
		// signing in learns nothing that tells an attacker which part failed.
		slog.Warn("ldap sign-in refused", slog.String("username", api.LogSafeName(req.Username)), slog.String("reason", err.Error()))
		h.Refuse(w, http.StatusUnauthorized, "LDAP bind failed")
		return
	}
	l.accounts.succeed(req.Username)
	tenantID, roles, err := h.ResolveTenant(claims, l.resolveTenant)
	if err != nil {
		h.Problem(w, problem.New(http.StatusForbidden, "no tenant for this user"))
		return
	}
	// A277: the directory just verified the password the person typed, so
	// this sign-in is fresh as of now.
	claims.AuthTime = time.Now().Unix()
	if l.ask != nil {
		claims.Hold = &auth.ProviderHold{Way: auth.WayDirectory, Account: strings.TrimSpace(req.Username)}
	}
	h.IssueSession(w, r, api.BrowserSignIn{Claims: claims, TenantID: tenantID, Roles: roles})
}

// allowAccount applies the per-account failed-bind budget to the LDAP login and
// password-change routes (C0313).
func (l *ldapSignIn) allowAccount(h api.SignInHost, w http.ResponseWriter, username string) bool {
	ok, retryAfter := l.accounts.allow(username)
	if !ok {
		// A per-account lock after repeated wrong passwords, not a tenant rate
		// limit: it refuses the right password too until it expires.
		minutes := int(math.Ceil(retryAfter.Minutes()))
		if minutes < 1 {
			minutes = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
		slog.Warn("ldap sign-in refused", slog.String("username", api.LogSafeName(username)), slog.String("reason", "account locked after repeated failed sign-ins"))
		h.Problem(w, problem.New(http.StatusTooManyRequests,
			fmt.Sprintf("too many failed sign-ins for this account; it is locked for %d more minutes, even with the right password", minutes)))
	}
	return ok
}
