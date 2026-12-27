// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// currentMemberTokenPrincipal applies a recorded member's current roles to
// its token scopes. Service subjects without a member record keep their
// token's explicitly granted scopes.
func (a *API) currentMemberTokenPrincipal(ctx context.Context, rec store.APITokenRecord) (authz.Principal, error) {
	token := tokenPrincipal(rec, rec.Scopes)
	member := rec.Member
	if member == nil {
		roles, status, found, pending, err := a.store.MemberSessionAuthority(ctx, rec.TenantID, rec.Subject)
		if err != nil {
			return authz.Principal{}, err
		}
		member = &store.TokenMember{Roles: roles, Status: status, Found: found, Pending: pending}
	}
	if member.Pending || (member.Found && member.Status != "active") {
		return authz.Principal{}, errors.New("api: member authority unavailable")
	}
	if !member.Found {
		return token, nil
	}
	return a.memberTokenPrincipal(ctx, rec, member.Roles)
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
