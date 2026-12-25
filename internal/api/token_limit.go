// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// A token limited to one certificate authority and one rule holds a grant that carries both, so
// every route whose target names no authority or rule refuses it. The two routes that issue
// from an authority need two more steps, because the check before the handler does not know
// the rule of the request yet: a request that names no rule is issued under the token's, and
// the authority a request names may be the old end of a rotation that the token still covers.

// limitedPrincipal returns the principal of the request when its token is limited.
func limitedPrincipal(ctx context.Context) (authz.Principal, bool) {
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	return principal, ok && principal.TokenLimit.IsSet()
}

// withoutLimitedTokens is a scope that no limited token is covered by. The route that issues from an
// outside CA takes both the authority and the rule from the request, so the names of a limited token
// would pass its check although the token is not made for it.
func withoutLimitedTokens(scope routeScope) routeScope {
	return func(r *http.Request) (authz.Scope, error) {
		if _, limited := limitedPrincipal(r.Context()); limited {
			return authz.Scope{}, nil
		}
		return scope(r)
	}
}

// scopeLeafIssuance is the target of issuing or evaluating a leaf from the authority in the
// path. For a limited token it names the token's own rule when the request names none, and the
// token's own authority when the path names the same line.
func (a *API) scopeLeafIssuance(r *http.Request) (authz.Scope, error) {
	id := strings.TrimSpace(r.PathValue("id"))
	principal, limited := limitedPrincipal(r.Context())
	if !limited {
		return authz.Scope{Issuer: id}, nil
	}
	profile, err := jsonBodyStringField(r, "profile_name")
	if err != nil {
		return authz.Scope{}, err
	}
	if profile = strings.TrimSpace(profile); profile == "" {
		profile = principal.TokenLimit.ProfileName
	}
	return authz.Scope{Issuer: a.limitedAuthorityFor(r.Context(), principal, id), Profile: profile}, nil
}

// limitedAuthorityFor returns the token's authority when the one that the request names is on
// the same line: the same authority, or the two ends of a rotation, which route to one active
// authority. Any other authority comes back as named, and the grant refuses it.
func (a *API) limitedAuthorityFor(ctx context.Context, principal authz.Principal, named string) string {
	limit := principal.TokenLimit.AuthorityID
	if named == limit || a.store == nil {
		return named
	}
	want, ok := a.activeAuthorityOf(ctx, principal.TenantID, limit)
	if !ok {
		return named
	}
	if got, ok := a.activeAuthorityOf(ctx, principal.TenantID, named); ok && got == want {
		return limit
	}
	return named
}

// activeAuthorityOf is the authority that issues for id: id itself when it is active, or the
// active successor of a superseded one.
func (a *API) activeAuthorityOf(ctx context.Context, tenantID, id string) (string, bool) {
	ca, err := a.store.GetCAAuthority(ctx, tenantID, id)
	if err != nil {
		return "", false
	}
	switch ca.Status {
	case "active":
		return ca.ID, true
	case "superseded":
		successor, err := a.store.FindActiveCAAuthoritySuccessor(ctx, tenantID, ca.ID)
		if err != nil {
			return "", false
		}
		return successor.ID, true
	}
	return "", false
}

// effectiveLeafProfile is the rule that a leaf request is issued under: the one it names, else
// the one of a limited token, else the default rule of the installation.
func (a *API) effectiveLeafProfile(ctx context.Context, requested string) string {
	if name := strings.TrimSpace(requested); name != "" {
		return name
	}
	if principal, limited := limitedPrincipal(ctx); limited {
		return principal.TokenLimit.ProfileName
	}
	return a.gate.Profile
}

// refuseOutsideTokenLimit is the handler's own check of what route admission decided, so that
// no caller of the issuing code reaches it with a rule or an authority beyond the token's.
// It also says so when the rule of the token has been retired.
func (a *API) refuseOutsideTokenLimit(ctx context.Context, tenantID, namedAuthority, requestedProfile string) error {
	principal, limited := limitedPrincipal(ctx)
	if !limited {
		return nil
	}
	limit := principal.TokenLimit
	if name := strings.TrimSpace(requestedProfile); name != "" && name != limit.ProfileName {
		return limitRefusal(limit, fmt.Sprintf("this request names the rule %q", name))
	}
	if a.limitedAuthorityFor(ctx, principal, namedAuthority) != limit.AuthorityID {
		return limitRefusal(limit, fmt.Sprintf("this request names the authority %s", namedAuthority))
	}
	if a.store == nil {
		return nil
	}
	if _, err := a.store.GetActiveProfile(ctx, tenantID, limit.ProfileName); store.IsNotFound(err) {
		return errStatus(http.StatusForbidden, fmt.Sprintf(
			"this token issues under the rule %q, which is retired: make a new token for an active rule", limit.ProfileName))
	} else if err != nil {
		return err
	}
	return nil
}

func limitRefusal(limit authz.TokenLimit, what string) error {
	return errStatus(http.StatusForbidden, fmt.Sprintf(
		"this token issues only from the authority %s under the rule %q; %s", limit.AuthorityID, limit.ProfileName, what))
}

// limitedDenial is the answer to a limited token that route admission refused: it says what the
// token is for, since the missing permission alone would send its holder looking elsewhere.
func limitedDenial(principal authz.Principal) *problem.Problem {
	limit := principal.TokenLimit
	return problem.New(http.StatusForbidden, fmt.Sprintf(
		"forbidden: this token issues only from the authority %s under the rule %q, and does nothing else",
		limit.AuthorityID, limit.ProfileName))
}

// leafGateScope is the scope that the issuance gate checks. A limited token is checked against
// its own authority when the request named a CA on the same line, so that a rotation, which
// routes the request to the successor, does not take the token's authority away.
func (a *API) leafGateScope(ctx context.Context, tenantID, named, resolved, profile string) authz.Scope {
	if principal, limited := limitedPrincipal(ctx); limited && a.limitedAuthorityFor(ctx, principal, named) == principal.TokenLimit.AuthorityID {
		return authz.Scope{TenantID: tenantID, Issuer: principal.TokenLimit.AuthorityID, Profile: profile}
	}
	return authz.Scope{TenantID: tenantID, Issuer: resolved, Profile: profile}
}
