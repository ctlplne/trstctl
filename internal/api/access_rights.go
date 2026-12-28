// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// What a person may do, and what a withdrawal leaves them with, for work that runs after the
// request that asked for it, such as a recurring access review.

// ActorPrincipal is what subject may do now with the credential that asked: the access key
// keyID as it is now, or, for a sign-in in the console (keyID ""), the roles of their member
// record. A key that is gone, and a member who left, give nothing.
func (a *API) ActorPrincipal(ctx context.Context, tenantID, subject, keyID string) (authz.Principal, bool, error) {
	if keyID == "" {
		return a.MemberPrincipal(ctx, tenantID, subject)
	}
	key, err := a.store.GetAPIToken(ctx, tenantID, keyID)
	if store.IsNotFound(err) {
		return authz.Principal{}, false, nil
	}
	if err != nil {
		return authz.Principal{}, false, err
	}
	if key.RevokedAt != nil || (key.ExpiresAt != nil && !key.ExpiresAt.After(time.Now())) || key.Subject != subject {
		return authz.Principal{}, false, nil
	}
	principal, err := a.currentMemberTokenPrincipal(ctx, key)
	var refused *apiError
	if errors.As(err, &refused) {
		return authz.Principal{}, false, nil
	}
	return principal, err == nil, err
}

// MayWithdraw says why actor could not take the access that ref names away by hand, or ""
// when they could. It asks what the person's own request would be asked, and changes nothing.
func (a *API) MayWithdraw(ctx context.Context, tenantID string, actor authz.Principal, ref string) (string, error) {
	ctx = context.WithValue(ctx, principalCtxKey, actor)
	kind, id, _ := strings.Cut(ref, ":")
	if kind == "secret-member" {
		project, subject, _ := strings.Cut(id, ":")
		_, _, members, err := a.store.GetSecretProject(ctx, tenantID, project)
		if err != nil {
			return "", err
		}
		i := slices.IndexFunc(members, func(m store.SecretProjectMember) bool { return m.Subject == subject })
		manager, err := secretProjectMemberManagerFor(actor, authz.Scope{TenantID: tenantID}, project, members, "review")
		if err != nil || (i >= 0 && !manager.covers(members[i].Environments)) || !a.permitsActor(ctx, actor, manager.perm, ref) {
			return "you may not remove this member of project " + project, nil
		}
		return "", nil
	}
	need := withdrawalPermission(kind)
	if !a.permitsActor(ctx, actor, need, ref) {
		return "you do not hold " + string(need), nil
	}
	var err error
	switch kind {
	case "member":
		err = a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			return a.memberAdmission(actor, nil, true)(ctx, tx, tenantID, id)
		})
	case "member-role":
		role, subject, _ := strings.Cut(id, ":")
		member, readErr := a.store.GetTenantMember(ctx, tenantID, subject)
		if readErr != nil {
			return "", readErr
		}
		left := slices.DeleteFunc(slices.Clone(member.Roles), func(r string) bool { return r == role })
		if why, refusalErr := a.roleAssignmentRefusal(ctx, tenantID, actor, subject, left); refusalErr != nil || why != "" {
			return why, refusalErr
		}
		err = a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			return a.memberAdmission(actor, left, false)(ctx, tx, tenantID, subject)
		})
	case "token":
		key, readErr := a.store.GetAPIToken(ctx, tenantID, id)
		if store.IsNotFound(readErr) {
			return "", nil
		}
		if readErr != nil {
			return "", readErr
		}
		err = a.requireTokenRevocationAuthority(ctx, tenantID, key)
	}
	var refused *apiError
	if errors.As(err, &refused) {
		return refused.Error(), nil
	}
	return "", err
}

func withdrawalPermission(kind string) authz.Permission {
	switch kind {
	case "id":
		return authz.IdentitiesWrite
	case "pam-account":
		return authz.AccessTargetsWrite
	}
	return authz.AccessWrite
}

// signInRolesMayApply reports whether a member record that names no role would leave the
// person with the roles of a sign-in: an identity provider or a directory gives them then.
// Only the passphrase of this installation gives nothing on its own.
func (a *API) signInRolesMayApply(ctx context.Context, tenantID, subject string) (bool, error) {
	if a.auth == nil && a.signInSource == nil {
		return false, nil
	}
	_, _, bound, _, _, err := a.store.MemberSessionAuthorityWithSource(ctx, tenantID, subject)
	if err != nil || bound == "local" {
		return false, err
	}
	if a.signInSource != nil {
		state, err := a.signInSource.State(ctx, tenantID)
		if err != nil || state.Live != nil {
			return err == nil, err
		}
	}
	if a.auth == nil {
		return false, nil
	}
	sources := a.auth.LoginSources
	return len(sources) == 0 || slices.ContainsFunc(sources, func(s string) bool { return s != "local" }), nil
}

// sameRightsLeft names the roles that still give everything the role that goes gave.
func (a *API) sameRightsLeft(ctx context.Context, tenantID, role string, left []string) ([]string, error) {
	roles, err := a.resolveRoles(ctx, tenantID, append(slices.Clone(left), role))
	if err != nil {
		return nil, err
	}
	gone, ok := roles[role]
	if !ok || len(gone.Permissions) == 0 {
		return nil, nil
	}
	var gives []string
	for _, permission := range gone.Permissions {
		i := slices.IndexFunc(left, func(name string) bool { r, ok := roles[name]; return ok && r.Allows(permission) })
		if i < 0 {
			return nil, nil
		}
		if !slices.Contains(gives, left[i]) {
			gives = append(gives, left[i])
		}
	}
	return gives, nil
}
