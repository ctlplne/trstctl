// SPDX-License-Identifier: BUSL-1.1

package authz_test

import (
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/authz"
)

func TestMCPToolsRequiresTenantGrantAndGivesNoDomainPermission(t *testing.T) {
	home := authz.Scope{TenantID: "tenant-a"}
	away := authz.Scope{TenantID: "tenant-b"}
	p := authz.Principal{TenantID: home.TenantID, Subject: "reader"}
	if p.Can(authz.MCPTools, home) {
		t.Fatal("no grant admitted to MCP")
	}
	grant := authz.Grant{Scope: away, Role: authz.Role{Permissions: []authz.Permission{authz.OwnersRead}}}
	p.Grants = []authz.Grant{grant}
	if p.Can(authz.MCPTools, home) || p.Can(authz.MCPTools, away) {
		t.Fatal("unrelated tenant grant admitted to MCP")
	}
	p.Grants[0].Scope = home
	if !p.Can(authz.MCPTools, home) || !p.Can(authz.OwnersRead, home) || p.Can(authz.GraphRead, home) || p.Can(authz.OwnersWrite, home) {
		t.Fatal("MCP dispatch changed effective permissions")
	}
	if !authz.IsComputed(authz.MCPTools) || slices.Contains(authz.CustomRoleVocabulary(), authz.MCPTools) {
		t.Fatal("MCP admission must remain computed and ungrantable")
	}
	for _, grantOnly := range []authz.Permission{"", authz.MCPTools, authz.ApprovalsReview, authz.SecretsSessionSelf} {
		p.Grants[0].Role.Permissions = []authz.Permission{grantOnly}
		if p.Can(authz.MCPTools, home) {
			t.Errorf("synthetic grant %q admitted to MCP", grantOnly)
		}
	}
	p.Grants[0].Role.Permissions = []authz.Permission{authz.OwnersRead}
	p.Subject = ""
	if p.Can(authz.MCPTools, home) {
		t.Fatal("empty subject admitted to MCP")
	}
}
