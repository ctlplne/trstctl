// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

func memberPrincipal(subject string, roles ...authz.Role) authz.Principal {
	p := authz.Principal{TenantID: "t1", Subject: subject}
	for _, r := range roles {
		p.Grants = append(p.Grants, authz.Grant{Role: r, Scope: authz.Scope{TenantID: "t1"}})
	}
	return p
}

// Whatever a person holds besides the project's admin role, the one decision
// every route takes lets only the project's administrators, or a tenant
// administrator for a project with none, change its members.
func TestSecretProjectMemberManagerIsTheProjectsAdministrators(t *testing.T) {
	builtin := authz.BuiltinRoles()
	// A role of the tenant's own, as a group or a custom role would give it.
	custom := authz.Role{Name: "team-lead", Permissions: []authz.Permission{authz.SecretsRead, authz.SecretsWrite, authz.AccessWrite, authz.AccessRoleAssign}}
	target := authz.Scope{TenantID: "t1"}
	withAdmin := []store.SecretProjectMember{
		{Subject: "pat", Role: store.SecretProjectRoleAdmin},
		{Subject: "dana", Role: store.SecretProjectRoleAdmin, Environments: []string{"stage"}},
		{Subject: "devon", Role: store.SecretProjectRoleDeveloper},
	}
	noAdmin := []store.SecretProjectMember{{Subject: "devon", Role: store.SecretProjectRoleDeveloper}}
	cases := []struct {
		name     string
		who      authz.Principal
		members  []store.SecretProjectMember
		reason   string
		status   int
		full     bool
		environs []string
	}{
		{"operator of another team", memberPrincipal("bob", builtin["operator"]), withAdmin, "", http.StatusForbidden, false, nil},
		{"operator, even with a reason", memberPrincipal("bob", builtin["operator"]), withAdmin, "x", http.StatusForbidden, false, nil},
		{"cli machine role", memberPrincipal("ci", builtin["cli"]), withAdmin, "", http.StatusForbidden, false, nil},
		{"access administrator", memberPrincipal("iam", authz.Role{Name: "iam", Permissions: []authz.Permission{authz.AccessWrite}}), withAdmin, "", http.StatusForbidden, false, nil},
		{"custom role or group with access and secrets", memberPrincipal("lead", custom), withAdmin, "", http.StatusForbidden, false, nil},
		{"machine login", memberPrincipal("jwt:orders-ci", authz.Role{Name: "m", Permissions: []authz.Permission{authz.SecretsRead, authz.SecretsWrite}}), withAdmin, "", http.StatusForbidden, false, nil},
		{"developer of the project", memberPrincipal("devon", builtin["operator"]), withAdmin, "", http.StatusForbidden, false, nil},
		{"tenant administrator while the project has an administrator", memberPrincipal("root", builtin["admin"]), withAdmin, "why", http.StatusForbidden, false, nil},
		{"administrator of the project", memberPrincipal("pat", authz.Role{Name: "s", Permissions: []authz.Permission{authz.SecretsWrite}}), withAdmin, "", 0, false, []string{}},
		{"administrator of one environment", memberPrincipal("dana", authz.Role{Name: "s", Permissions: []authz.Permission{authz.SecretsWrite}}), withAdmin, "", 0, false, []string{"stage"}},
		{"administrator holding only secrets:read", memberPrincipal("pat", authz.Role{Name: "r", Permissions: []authz.Permission{authz.SecretsRead}}), withAdmin, "", http.StatusForbidden, false, nil},
		{"operator, project without an administrator", memberPrincipal("bob", builtin["operator"]), noAdmin, "", http.StatusForbidden, false, nil},
		{"tenant administrator without a reason", memberPrincipal("root", builtin["admin"]), noAdmin, "  ", http.StatusBadRequest, false, nil},
		{"tenant administrator with a reason", memberPrincipal("root", builtin["admin"]), noAdmin, "the lead left", 0, true, nil},
		{"no subject", authz.Principal{TenantID: "t1"}, noAdmin, "", http.StatusUnauthorized, false, nil},
	}
	// An access key never holds "*": it lists the rights, and carries its
	// person's role names. This is what the console's new-key form makes.
	var every []authz.Permission
	for _, role := range builtin {
		for _, p := range role.Permissions {
			if p != authz.Wildcard {
				every = append(every, p)
			}
		}
	}
	keyOf := func(subject, role string, scopes ...authz.Permission) authz.Principal {
		return withMemberRoleNames(memberPrincipal(subject, authz.Role{Name: "api-token", Permissions: scopes}), []string{role})
	}
	cases = append(cases, cases[0], cases[0], cases[0])
	added := cases[len(cases)-3:]
	added[0].name, added[0].who, added[0].members, added[0].reason, added[0].status, added[0].full =
		"tenant administrator's access key", keyOf("root", "admin", every...), noAdmin, "the lead left", 0, true
	added[1].name, added[1].who, added[1].members, added[1].reason, added[1].status =
		"a narrow access key of an administrator", keyOf("root", "admin", authz.SecretsWrite), noAdmin, "x", http.StatusForbidden
	added[2].name, added[2].who, added[2].members, added[2].reason, added[2].status =
		"an operator's full access key", keyOf("bob", "operator", every...), noAdmin, "x", http.StatusForbidden
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := secretProjectMemberManagerFor(c.who, target, "pay", c.members, c.reason)
			if c.status != 0 {
				var apiErr *apiError
				if !errors.As(err, &apiErr) || apiErr.status != c.status {
					t.Fatalf("manager = %+v, %v; want status %d", got, err, c.status)
				}
				return
			}
			if err != nil || got.full != c.full || len(got.environments) != len(c.environs) {
				t.Fatalf("manager = %+v, %v; want full=%v environments=%v", got, err, c.full, c.environs)
			}
			if c.full && (got.via() != store.SecretProjectGrantTenantAdminException || got.reason != "the lead left") {
				t.Fatalf("an exception must carry its mark and reason: %+v", got)
			}
		})
	}
}

// A change set holds to the same rule: it changes a held project's members
// only as one of the project's administrators, and names the members of a
// project it creates.
func TestChangeSetMemberAuthorityFollowsTheProjectsAdministrators(t *testing.T) {
	builtin := authz.BuiltinRoles()
	held := changeSecretProjectCurrent{members: []store.SecretProjectMember{
		{Subject: "pat", Role: store.SecretProjectRoleAdmin}, {Subject: "devon", Role: store.SecretProjectRoleDeveloper},
	}}
	ctxFor := func(p authz.Principal) context.Context { return context.WithValue(t.Context(), principalCtxKey, p) }
	self := ChangeSecretProject{Slug: "pay", Members: []ChangeSecretProjectMember{{Subject: "bob", Role: store.SecretProjectRoleAdmin}}}
	same := ChangeSecretProject{Slug: "pay", Members: []ChangeSecretProjectMember{{Subject: "devon", Role: store.SecretProjectRoleDeveloper}}}
	drop := ChangeSecretProject{Slug: "pay", Members: []ChangeSecretProjectMember{{Subject: "devon", Role: ChangeSecretMemberNone}}}
	bob := memberPrincipal("bob", builtin["operator"])
	pat := memberPrincipal("pat", authz.Role{Name: "s", Permissions: []authz.Permission{authz.SecretsWrite}})
	if err := requireChangeSetMemberAuthority(ctxFor(bob), "t1", self, held); err == nil {
		t.Fatal("an operator of another team added themselves through a change set")
	}
	if err := requireChangeSetMemberAuthority(ctxFor(bob), "t1", drop, held); err == nil {
		t.Fatal("an operator of another team removed a member through a change set")
	}
	if err := requireChangeSetMemberAuthority(ctxFor(bob), "t1", same, held); err != nil {
		t.Fatalf("a change set that leaves members as they are needs no authority: %v", err)
	}
	if err := requireChangeSetMemberAuthority(ctxFor(pat), "t1", self, held); err != nil {
		t.Fatalf("the project's administrator is refused: %v", err)
	}
	if err := requireChangeSetMemberAuthority(ctxFor(bob), "t1", self, changeSecretProjectCurrent{}); err != nil {
		t.Fatalf("the author of a new project is refused: %v", err)
	}
}
