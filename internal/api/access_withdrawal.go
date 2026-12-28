// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// One access of one holder, taken away and then checked, for callers outside
// this package. A reference names the access:
//
//	member:<subject>                    the person
//	member-role:<role>:<subject>        a role that the person holds
//	token:<id>                          an access key
//	id:<id>                             a machine identity
//	pam-account:<type>/<id>             a brokered account
//	secret-member:<project>:<subject>   a person in a secrets project
const secretMemberPrefix = "secret-member:"

// MemberPrincipal is what the member may do now by the roles their member record
// holds. It is for work that runs after the person asked for it: a member who
// left, or whose rights come only from sign-in claims, gets nothing.
func (a *API) MemberPrincipal(ctx context.Context, tenantID, subject string) (authz.Principal, bool, error) {
	member, err := a.store.GetTenantMember(ctx, tenantID, subject)
	if store.IsNotFound(err) {
		return authz.Principal{}, false, nil
	}
	if err != nil || member.Status != "active" {
		return authz.Principal{}, false, err
	}
	roles, err := a.resolveRoles(ctx, tenantID, member.Roles)
	if err != nil {
		return authz.Principal{}, false, err
	}
	p := authz.Principal{TenantID: tenantID, Subject: member.Subject}
	for _, name := range member.Roles {
		if role, ok := roles[name]; ok {
			p.Grants = append(p.Grants, authz.Grant{Role: role, Scope: authz.Scope{TenantID: tenantID}})
		}
	}
	return p, true, nil
}

// MemberRights reports which of the member's role names hold perm.
func (a *API) MemberRights(ctx context.Context, tenantID string, names []string, perm authz.Permission) ([]string, error) {
	roles, err := a.resolveRoles(ctx, tenantID, names)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range names {
		if role, ok := roles[name]; ok && role.Allows(perm) {
			out = append(out, name)
		}
	}
	return out, nil
}

// permitsActor is the permission check of a request for an actor who may not be
// the caller of one. An access-policy rule that needs facts of a request that is
// not there refuses, so work in the background never passes a rule that the same
// person's own request would fail.
func (a *API) permitsActor(ctx context.Context, actor authz.Principal, perm authz.Permission, ref string) bool {
	scope := authz.Scope{TenantID: actor.TenantID}
	if !actor.Can(perm, scope) {
		return false
	}
	method, path := withdrawalRoute(ref)
	r, err := http.NewRequestWithContext(ctx, method, path, nil)
	return err == nil && a.checkABAC(ctx, r, actor, perm, scope) == nil
}

// WithdrawAccess takes one access away with actor's rights of this moment,
// through the same path a person's own action takes. It reports whether the
// action went through; AccessGone says whether the access is really gone.
func (a *API) WithdrawAccess(ctx context.Context, tenantID string, actor authz.Principal, ref, reason, key string) (bool, string) {
	if actor.TenantID != tenantID || actor.Subject == "" || a.orch == nil {
		return false, "nobody with the right to take this away is acting"
	}
	// The event says whose rights took the access away, as a request's own event does. Who
	// removed a right is what keeps that person from deciding alone afterwards.
	ctx = events.ContextWithActor(context.WithValue(ctx, principalCtxKey, actor), events.Actor{Subject: actor.Subject})
	kind, id, _ := strings.Cut(ref, ":")
	if kind == "secret-member" {
		return a.withdrawProjectMember(ctx, tenantID, actor, id, reason)
	}
	need := withdrawalPermission(kind)
	if !a.permitsActor(ctx, actor, need, ref) {
		return false, actor.Subject + " does not hold " + string(need) + ", which taking this away needs"
	}
	if kind == "token" {
		token, err := a.store.GetAPIToken(ctx, tenantID, id)
		if store.IsNotFound(err) {
			return true, "trstctl no longer holds the key"
		}
		if err != nil {
			return false, "the access key could not be read"
		}
		if err := a.requireTokenRevocationAuthority(ctx, tenantID, token); err != nil {
			return false, ErrorDetail(err)
		}
	}
	if kind == "id" {
		// An identity that never had a certificate has nothing to revoke; it is
		// retired, which closes its claim.
		identity, err := a.store.GetIdentity(ctx, tenantID, id)
		if err == nil && orchestrator.State(identity.Status) == orchestrator.StateRequested {
			if _, _, err := a.executeIdentityTransition(ctx, tenantID, actor, id, transitionRequest{To: string(orchestrator.StateRetired)}, key); err != nil {
				return false, "retiring the identity was refused: " + ErrorDetail(err)
			}
			return true, "identity retired; it never had a certificate"
		}
	}
	item := store.NHIReviewItem{NHIID: ref, NHIKind: kind, DecisionBy: actor.Subject, DecisionReason: reason}
	status, detail := a.revokeReviewedCredentialWithKey(ctx, tenantID, "campaign", item, key)
	return status == store.NHIReviewRevocationRequested, detail
}

func (a *API) withdrawProjectMember(ctx context.Context, tenantID string, actor authz.Principal, id, reason string) (bool, string) {
	project, subject, _ := strings.Cut(id, ":")
	_, _, members, err := a.store.GetSecretProject(ctx, tenantID, project)
	if err != nil {
		return false, "the secrets project could not be read"
	}
	i := slices.IndexFunc(members, func(m store.SecretProjectMember) bool { return m.Subject == subject })
	if i < 0 {
		return true, "no longer a member of project " + project
	}
	scope := authz.Scope{TenantID: tenantID}
	manager, err := secretProjectMemberManagerFor(actor, scope, project, members, reason)
	if err != nil {
		return false, "only an administrator of project " + project + " who holds secrets:write, or, without one, a tenant administrator, removes a member; " + actor.Subject + " is neither"
	}
	if !manager.covers(members[i].Environments) || !a.permitsActor(ctx, actor, manager.perm, secretMemberPrefix+id) {
		return false, actor.Subject + " may not remove this member of project " + project + "; an administrator of the project does"
	}
	if err := a.orch.RevokeSecretProjectMember(ctx, tenantID, projections.SecretProjectMemberRevoked{Project: project, Subject: subject, RevokedBy: actor.Subject}); err != nil {
		return false, "the removal from project " + project + " was refused"
	}
	return true, "removed from project " + project
}

// AccessGone checks that the access a reference names no longer works, and says
// what was checked. It reads what the product reads when the access is used: the
// sign-in lookup for a key, the member record for a person or role, the broker
// for an account.
func (a *API) AccessGone(ctx context.Context, tenantID, ref string) (bool, string, error) {
	kind, id, _ := strings.Cut(ref, ":")
	switch kind {
	case "member":
		return a.personGone(ctx, tenantID, id)
	case "member-role":
		role, subject, _ := strings.Cut(id, ":")
		member, err := a.store.GetTenantMember(ctx, tenantID, subject)
		if store.IsNotFound(err) {
			return true, "the person has no member record, so holds no role", nil
		}
		if err != nil {
			return false, "", err
		}
		if member.Status != "active" {
			return true, "the person is removed", nil
		}
		if slices.Contains(member.Roles, role) {
			return false, "the member record still holds the role " + role, nil
		}
		if !namesRole(member.Roles) {
			may, err := a.signInRolesMayApply(ctx, tenantID, subject)
			if err != nil || may {
				return false, "the member record names no role now, so the roles of their sign-in apply, which can give more: " +
					"change their groups at the identity provider, or remove the person under People and roles", err
			}
		}
		still, err := a.sameRightsLeft(ctx, tenantID, role, member.Roles)
		if err != nil || len(still) > 0 {
			return false, "the member record does not hold the role " + role + ", but " + strings.Join(still, ", ") +
				" still gives the same rights: withdraw that role too", err
		}
		return true, "the member record does not hold the role " + role + "; a role that a sign-in provider grants is not part of this check", nil
	case "token":
		return a.keyRefused(ctx, tenantID, id)
	case "id":
		identity, err := a.store.GetIdentity(ctx, tenantID, id)
		if store.IsNotFound(err) {
			return true, "trstctl no longer holds the identity", nil
		}
		if err != nil {
			return false, "", err
		}
		if identity.Status == "revoked" || identity.Status == "retired" {
			return true, "the identity is " + identity.Status, nil
		}
		return false, "the identity is " + identity.Status, nil
	case "pam-account":
		return a.accountClosed(ctx, tenantID, id)
	case "secret-member":
		project, subject, _ := strings.Cut(id, ":")
		return a.projectAccessGone(ctx, tenantID, project, subject)
	}
	return false, "", fmt.Errorf("api: unknown access reference kind %q", kind)
}

func (a *API) keyRefused(ctx context.Context, tenantID, id string) (bool, string, error) {
	token, err := a.store.GetAPIToken(ctx, tenantID, id)
	if store.IsNotFound(err) {
		return true, "trstctl no longer holds the key", nil
	}
	if err != nil {
		return false, "", err
	}
	found, err := a.store.LookupAPITokenByHash(ctx, token.TokenHash)
	switch {
	case store.IsNotFound(err):
		return true, "the sign-in check refuses this key", nil
	case err != nil:
		return false, "", err
	case found.ExpiresAt != nil && !found.ExpiresAt.After(time.Now()):
		return true, "the sign-in check refuses this key: it expired", nil
	}
	return false, "the sign-in check still accepts this key", nil
}

func (a *API) personGone(ctx context.Context, tenantID, subject string) (bool, string, error) {
	member, err := a.store.GetTenantMember(ctx, tenantID, subject)
	if err != nil && !store.IsNotFound(err) {
		return false, "", err
	}
	if err == nil && member.Status == "active" {
		return false, "the member is still active", nil
	}
	accepted := 0
	for after := store.ZeroUUID; ; {
		keys, err := a.store.ListAPITokensPage(ctx, tenantID, after, subject, false, 200)
		if err != nil {
			return false, "", err
		}
		for _, key := range keys {
			gone, _, err := a.keyRefused(ctx, tenantID, key.ID)
			if err != nil {
				return false, "", err
			}
			if !gone {
				accepted++
			}
		}
		if len(keys) < 200 {
			break
		}
		after = keys[len(keys)-1].ID
	}
	if accepted > 0 {
		return false, fmt.Sprintf("the person is removed, and %d of their access keys are still accepted", accepted), nil
	}
	return true, "the person is removed and the sign-in check accepts none of their access keys", nil
}

func (a *API) accountClosed(ctx context.Context, tenantID, id string) (bool, string, error) {
	if a.pam == nil {
		return false, "the privileged-access broker is not running here, so it cannot be checked", nil
	}
	targetType, targetID, _ := strings.Cut(id, "/")
	target, err := a.pam.GetPAMTarget(ctx, tenantID, targetType, targetID)
	if store.IsNotFound(err) {
		return true, "the broker no longer holds the account", nil
	}
	if err != nil {
		return false, "", err
	}
	if target.Enabled {
		return false, "the account is enabled: a session can be opened", nil
	}
	now := time.Now().UTC()
	sessions, err := a.store.ListPAMSessionsOverlapping(ctx, tenantID, now, now.Add(time.Second), 5000)
	if err != nil {
		return false, "", err
	}
	open := 0
	for _, s := range sessions {
		if s.TargetType == targetType && s.TargetID == targetID && s.EndedAt == nil && s.ExpiresAt.After(now) {
			open++
		}
	}
	if open > 0 {
		return false, fmt.Sprintf("the account is disabled, and %d sessions on it are still open: end them under Privileged access", open), nil
	}
	return true, "the account is disabled, so the broker refuses a new session, and none is open", nil
}

func (a *API) projectAccessGone(ctx context.Context, tenantID, project, subject string) (bool, string, error) {
	_, envs, members, err := a.store.GetSecretProject(ctx, tenantID, project)
	if err != nil {
		return false, "", err
	}
	if slices.ContainsFunc(members, func(m store.SecretProjectMember) bool { return m.Subject == subject }) {
		return false, "still a member of project " + project, nil
	}
	restricted := 0
	for _, env := range envs {
		scope, err := a.store.SecretScopeFor(ctx, tenantID, project+"/"+env.Slug+"/x", subject)
		if err != nil {
			return false, "", err
		}
		if scope.Restricted && (scope.CanRead || scope.CanWrite) {
			return false, "environment " + env.Slug + " still opens to them", nil
		}
		if env.Restricted {
			restricted++
		}
	}
	if restricted == 0 && len(envs) > 0 {
		member, err := a.store.GetTenantMember(ctx, tenantID, subject)
		if err != nil && !store.IsNotFound(err) {
			return false, "", err
		}
		if err == nil && member.Status == "active" {
			holds, err := a.MemberRights(ctx, tenantID, member.Roles, authz.SecretsRead)
			if err != nil || len(holds) > 0 {
				return false, "not a member of project " + project + ", but no environment of it is restricted, so the role " +
					strings.Join(holds, ", ") + " still opens all of them: a project administrator restricts them, or withdraw that role", err
			}
		}
	}
	detail := fmt.Sprintf("not a member of project %s; its %d restricted environments refuse them", project, restricted)
	if restricted < len(envs) {
		detail += "; open environments still follow their organization role"
	}
	return true, detail, nil
}

// withdrawalRoute is the address of the operation that takes this access away by hand, so
// that a rule about an address holds in the background as it does for a person.
func withdrawalRoute(ref string) (method, path string) {
	kind, id, _ := strings.Cut(ref, ":")
	switch kind {
	case "member":
		return "POST", "/api/v1/access/members/" + id + "/offboard"
	case "member-role":
		_, subject, _ := strings.Cut(id, ":")
		return "PUT", "/api/v1/access/members/" + subject
	case "token":
		return "DELETE", "/api/v1/access/api-tokens/" + id
	case "id":
		return "POST", "/api/v1/identities/" + id + "/transitions"
	case "pam-account":
		return "POST", "/api/v1/access/targets/" + id + "/disable"
	case "secret-member":
		project, subject, _ := strings.Cut(id, ":")
		return "DELETE", "/api/v1/secrets/projects/" + project + "/members/" + subject
	}
	return "POST", "/api/v1/access/campaign-rounds"
}
