// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// keyRests says why a key can do nothing now. It can work again.
type keyRests string

const (
	keyRestsAccessEnded   keyRests = "access_ended"
	keyRestsChangePending keyRests = "change_pending"
	keyRestsSignInTooOld  keyRests = "sign_in_too_old"
	keyRestsRefused       keyRests = "provider_refused"
)

func (k keyRests) Error() string { return "api: member authority unavailable: " + string(k) }

// personRoles are the roles that limit the keys of a person: those of their
// member record, else, for a key they made for themselves, those of their last
// sign-in while it is recent enough. limited is false for a service subject.
func personRoles(member store.TokenMember) (roles []string, limited bool, err error) {
	switch {
	case member.Pending:
		return nil, true, keyRestsChangePending
	case member.Found && member.Status != "active":
		return nil, true, keyRestsAccessEnded
	case member.RefusedAt != nil:
		return nil, true, keyRestsRefused
	case member.Found:
		return member.Roles, true, nil
	case member.SignIn == nil:
		return nil, false, nil
	case time.Since(member.SignIn.At) > member.SignIn.MaxAge:
		return nil, true, keyRestsSignInTooOld
	}
	return member.SignIn.Roles, true, nil
}

func refusedSince(last *store.LastSignIn) *time.Time {
	if last.RefusedAt == nil || last.RefusedAt.Before(last.At) {
		return nil
	}
	return last.RefusedAt
}

// personAuthority reads what is known of a person who made a key for themselves.
func (a *API) personAuthority(ctx context.Context, tenantID, subject string) (store.TokenMember, error) {
	roles, status, found, pending, err := a.store.MemberSessionAuthority(ctx, tenantID, subject)
	member := store.TokenMember{Roles: roles, Status: status, Found: found, Pending: pending}
	if err != nil {
		return member, err
	}
	last, err := a.store.LastSignInOf(ctx, tenantID, subject)
	if err != nil || last == nil {
		return member, err
	}
	member.RefusedAt = refusedSince(last)
	if !found {
		member.SignIn = last
	}
	return member, nil
}

// currentMemberTokenPrincipal applies a person's current roles to their token
// scopes. Service subjects keep their token's explicitly granted scopes.
func (a *API) currentMemberTokenPrincipal(ctx context.Context, rec store.APITokenRecord) (authz.Principal, error) {
	token := tokenPrincipal(rec, rec.Scopes)
	member := rec.Member
	if member == nil {
		current, err := a.personAuthority(ctx, rec.TenantID, rec.Subject)
		if err != nil {
			return authz.Principal{}, err
		}
		if rec.MintedBy != rec.Subject {
			current.SignIn, current.RefusedAt = nil, nil
		}
		member = &current
	}
	roles, limited, err := personRoles(*member)
	if err != nil {
		return authz.Principal{}, err
	}
	if !limited {
		return token, nil
	}
	return a.memberTokenPrincipal(ctx, rec, roles)
}

// TokenAuthority is what a live token may do now, for the listeners that sign a
// bearer in outside this API.
func (a *API) TokenAuthority(ctx context.Context, rec store.APITokenRecord) (authz.Principal, error) {
	return a.currentMemberTokenPrincipal(ctx, rec)
}

// tokenPrincipal is the principal of a token with the given scopes, limited as the token is.
func tokenPrincipal(rec store.APITokenRecord, scopes []string) authz.Principal {
	return auth.APIToken{TenantID: rec.TenantID, Subject: rec.Subject, Scopes: scopes, Delegated: rec.Delegated,
		AuthorityID: rec.LimitAuthorityID, ProfileName: rec.LimitProfileName}.Principal()
}

func (a *API) memberTokenPrincipal(ctx context.Context, rec store.APITokenRecord, roles []string) (authz.Principal, error) {
	// The scopes and the member's roles are compared tenant-wide: the limit narrows where the
	// token acts, not which scopes it holds.
	token := auth.APIToken{TenantID: rec.TenantID, Subject: rec.Subject, Scopes: rec.Scopes, Delegated: rec.Delegated}.Principal()
	resolved, err := a.resolveRoles(ctx, rec.TenantID, roles)
	if err != nil {
		return authz.Principal{}, err
	}
	member := authz.Principal{TenantID: rec.TenantID, Subject: rec.Subject}
	for _, name := range roles {
		if role, ok := resolved[name]; ok {
			member.Grants = append(member.Grants, authz.Grant{Role: role, Scope: authz.Scope{TenantID: rec.TenantID}})
		}
	}
	target := authz.Scope{TenantID: rec.TenantID}
	seen := map[authz.Permission]bool{}
	var effective []string
	add := func(permission authz.Permission) {
		if !seen[permission] && token.Can(permission, target) && member.Can(permission, target) {
			seen[permission] = true
			effective = append(effective, string(permission))
		}
	}
	for _, scope := range rec.Scopes {
		add(authz.Permission(scope))
	}
	for _, role := range resolved {
		for _, permission := range role.Permissions {
			add(permission)
		}
	}
	out := tokenPrincipal(rec, effective)
	// The member's own right to sign does not widen a token that names its keys.
	out.SigningKeys = token.SigningKeys
	return withMemberRoleNames(out, roles), nil
}

// withMemberRoleNames lists the minter's current role names on a token
// principal as permission-less grants (M0031), so overlay rules keyed on a
// member's role (ABAC actor_attrs.roles, Vault ACL policies) see the member's
// tokens too. The grants add no permission; RBAC still rests on the scopes.
func withMemberRoleNames(p authz.Principal, names []string) authz.Principal {
	for _, name := range names {
		if name == "" || name == "api-token" {
			continue
		}
		p.Grants = append(p.Grants, authz.Grant{Role: authz.Role{Name: name}, Scope: authz.Scope{TenantID: p.TenantID}})
	}
	return p
}
