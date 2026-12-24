// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
)

// Membership of a restricted secrets project is for the project's own
// administrators to decide. A person who manages access for the tenant, an
// Operator of another team and a member of the project without the admin role
// can each try every way in, and none of them reads the project's secrets
// afterwards. A tenant administrator acts only for a project that has no
// administrator, with a reason that stays on the grant.
func TestServedSecretProjectMembershipIsForTheProjectsAdministrators(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	const tenant = "c0670001-0670-4670-8670-00000000c067"
	registerServedTenantID(t, h, tenant, "membership authority tenant")
	operatorScopes := []string{"secrets:read", "secrets:write", "access:write", "access:read", "access:role.assign", "access:bundle.run", "changes:write"}
	tenantAdmin := seedScopedTokenSubject(t, h.store, tenant, "ma-tenant-admin", "*")
	payAdmin := seedScopedTokenSubject(t, h.store, tenant, "ma-pay-admin", "secrets:read", "secrets:write")
	alice := seedScopedTokenSubject(t, h.store, tenant, "ma-alice", "secrets:read", "secrets:write")
	billAdmin := seedScopedTokenSubject(t, h.store, tenant, "ma-bill-admin", operatorScopes...)
	bob := seedScopedTokenSubject(t, h.store, tenant, "ma-bob", operatorScopes...)
	iam := seedScopedTokenSubject(t, h.store, tenant, "ma-iam", "access:write", "secrets:read")

	call := func(tok, method, path string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReq(t, h, method, path, tok, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	envs := []any{map[string]any{"slug": "dev"}, map[string]any{"slug": "prod", "restricted": true}}
	call(tenantAdmin, http.MethodPost, "/api/v1/secrets/projects", map[string]any{"slug": "pay", "environments": envs, "admins": []string{"ma-pay-admin"}}, http.StatusCreated)
	call(tenantAdmin, http.MethodPost, "/api/v1/secrets/projects", map[string]any{"slug": "bill", "environments": envs, "admins": []string{"ma-bill-admin"}}, http.StatusCreated)
	member := func(project, subject string) string {
		return "/api/v1/secrets/projects/" + project + "/members/" + subject
	}
	call(payAdmin, http.MethodPut, member("pay", "ma-alice"), map[string]any{"role": "developer", "environments": []string{"prod"}}, http.StatusOK)
	const name = "pay/prod/db/password"
	call(alice, http.MethodPost, "/api/v1/secrets/store", map[string]any{"name": name, "value": "pay-prod-value"}, http.StatusCreated)
	call(alice, http.MethodGet, "/api/v1/secrets/store/"+name, nil, http.StatusOK)

	denied := func(who, tok string) {
		t.Helper()
		for _, got := range [][]byte{
			call(tok, http.MethodGet, "/api/v1/secrets/store/"+name, nil, http.StatusNotFound),
		} {
			if strings.Contains(string(got), "pay-prod-value") {
				t.Fatalf("%s read the secret: %s", who, got)
			}
		}
	}

	// The members route: nobody but the project's administrators adds a
	// member, whatever else they hold, and every refusal leaves the secret
	// unreadable to them.
	for _, try := range []struct{ who, tok, subject string }{
		{"an operator of another team", bob, "ma-bob"}, {"an access administrator", iam, "ma-iam"}, {"another project's admin", billAdmin, "ma-bill-admin"},
	} {
		raw := call(try.tok, http.MethodPut, member("pay", try.subject), map[string]any{"role": "admin"}, http.StatusForbidden)
		if !strings.Contains(string(raw), "project_admin_required") {
			t.Fatalf("%s: refusal does not name the project's administrators: %s", try.who, raw)
		}
		call(try.tok, http.MethodDelete, member("pay", "ma-alice"), nil, http.StatusForbidden)
		denied(try.who, try.tok)
	}
	for _, self := range []struct{ tok, subject string }{{bob, "ma-bob"}, {iam, "ma-iam"}, {billAdmin, "ma-bill-admin"}} {
		call(self.tok, http.MethodPut, member("pay", self.subject), map[string]any{"role": "viewer"}, http.StatusForbidden)
		denied(self.subject, self.tok)
	}
	// A developer of the project does not manage it; the tenant administrator
	// does not either while the project has an administrator, reason or not.
	call(alice, http.MethodPut, member("pay", "ma-bob"), map[string]any{"role": "viewer"}, http.StatusForbidden)
	call(tenantAdmin, http.MethodPut, member("pay", "ma-bob"), map[string]any{"role": "viewer", "reason": "the team asked"}, http.StatusForbidden)
	call(tenantAdmin, http.MethodDelete, member("pay", "ma-alice")+"?reason=cleanup", nil, http.StatusForbidden)
	denied("the tenant administrator", bob)

	// A new project cannot be made over a held name, and its own members are
	// the ones it names.
	call(bob, http.MethodPost, "/api/v1/secrets/projects", map[string]any{"slug": "pay", "environments": envs, "admins": []string{"ma-bob"}}, http.StatusConflict)
	denied("bob after the conflict", bob)

	// A rename changes a display name and no membership.
	call(bob, http.MethodPost, "/api/v1/secrets/projects/pay/rename", map[string]any{"name": "Payments"}, http.StatusOK)
	denied("bob after the rename", bob)

	// Restores, promotions and the Vault-compatible routes read by the same
	// rule as the native route.
	call(bob, http.MethodPost, "/api/v1/secrets/projects/pay/restores/preview",
		map[string]any{"environment": "prod", "at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}, http.StatusForbidden)
	call(bob, http.MethodPost, "/api/v1/secrets/projects/pay/promotions/preview", map[string]any{"from": "prod", "to": "dev"}, http.StatusForbidden)
	vault := func(tok, method, path string) int {
		t.Helper()
		status, _ := secretsReq(t, h, method, path, tok, nil)
		return status
	}
	if got := vault(bob, http.MethodGet, "/v1/secret/data/"+name); got != http.StatusNotFound {
		t.Fatalf("Vault-compatible read by an operator of another team = %d, want 404", got)
	}

	// A bundle run for the member is a different subject: it carries the
	// permissions of the bundle and none of the member's project grants.
	bundle := call(bob, http.MethodPost, "/api/v1/access/bundles", map[string]any{
		"name": "ma-reader", "permissions": []string{"secrets:read"}, "audiences": []string{"ci"}, "max_run_ttl_seconds": 1800}, http.StatusCreated)
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(bundle, &created); err != nil || created.ID == "" {
		t.Fatalf("bundle: %v %s", err, bundle)
	}
	call(bob, http.MethodPost, "/api/v1/access/bundles/"+created.ID+"/grants", map[string]any{"principal_type": "machine", "principal": "ma-alice"}, http.StatusCreated)
	var run struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(call(bob, http.MethodPost, "/api/v1/access/runs", map[string]any{
		"principal": "ma-alice", "bundle_ids": []string{created.ID}, "ttl_seconds": 600}, http.StatusCreated), &run); err != nil || run.Token == "" {
		t.Fatalf("run: %v", err)
	}
	denied("a run minted for the member", run.Token)

	// An access key is for its own subject only.
	call(bob, http.MethodPost, "/api/v1/access/api-tokens", map[string]any{"subject": "ma-alice", "scopes": []string{"secrets:read"}}, http.StatusForbidden)

	// The project's administrator keeps full say, and the view tells each
	// caller whether it may change members.
	type view struct {
		CanManageMembers bool `json:"can_manage_members"`
		NeedsReason      bool `json:"member_change_needs_reason"`
	}
	read := func(tok, project string) view {
		t.Helper()
		var v view
		if err := json.Unmarshal(call(tok, http.MethodGet, "/api/v1/secrets/projects/"+project, nil, http.StatusOK), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := read(payAdmin, "pay"); !v.CanManageMembers || v.NeedsReason {
		t.Fatalf("the project's administrator sees %+v", v)
	}
	for who, tok := range map[string]string{"bob": bob, "iam": iam, "alice": alice, "the tenant administrator": tenantAdmin} {
		if v := read(tok, "pay"); v.CanManageMembers {
			t.Fatalf("%s sees that they may change members of a project with an administrator: %+v", who, v)
		}
	}
	call(payAdmin, http.MethodPut, member("pay", "ma-bob"), map[string]any{"role": "viewer", "environments": []string{"prod"}}, http.StatusOK)
	call(bob, http.MethodGet, "/api/v1/secrets/store/"+name, nil, http.StatusOK)
	call(payAdmin, http.MethodDelete, member("pay", "ma-bob"), nil, http.StatusOK)
	denied("bob after the revoke", bob)

	// A project from before this rule has members and no administrator. Its
	// members keep their access; access:write changes nothing there; a tenant
	// administrator acts for it with a reason, which stays on the grant.
	call(tenantAdmin, http.MethodPost, "/api/v1/secrets/projects", map[string]any{"slug": "old", "environments": envs}, http.StatusCreated)
	if err := h.srv.orch.GrantSecretProjectMember(t.Context(), tenant, projections.SecretProjectMemberGranted{
		Project: "old", Subject: "ma-alice", Role: "developer", GrantedBy: "ma-tenant-admin"}); err != nil {
		t.Fatal(err)
	}
	call(alice, http.MethodPost, "/api/v1/secrets/store", map[string]any{"name": "old/prod/key", "value": "old-value"}, http.StatusCreated)
	call(bob, http.MethodPut, member("old", "ma-bob"), map[string]any{"role": "viewer", "reason": "I need it"}, http.StatusForbidden)
	call(iam, http.MethodPut, member("old", "ma-iam"), map[string]any{"role": "viewer"}, http.StatusForbidden)
	call(bob, http.MethodGet, "/api/v1/secrets/store/old/prod/key", nil, http.StatusNotFound)
	call(alice, http.MethodGet, "/api/v1/secrets/store/old/prod/key", nil, http.StatusOK)
	if v := read(tenantAdmin, "old"); !v.CanManageMembers || !v.NeedsReason {
		t.Fatalf("the tenant administrator sees %+v for a project without an administrator", v)
	}
	call(tenantAdmin, http.MethodPut, member("old", "ma-pay-admin"), map[string]any{"role": "admin"}, http.StatusBadRequest)
	var granted struct {
		Members []struct {
			Subject    string `json:"subject"`
			GrantedVia string `json:"granted_via"`
			Reason     string `json:"reason"`
		} `json:"members"`
	}
	raw := call(tenantAdmin, http.MethodPut, member("old", "ma-pay-admin"), map[string]any{"role": "admin", "reason": "the team lead left"}, http.StatusOK)
	if err := json.Unmarshal(raw, &granted); err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, m := range granted.Members {
		if m.Subject == "ma-pay-admin" && m.GrantedVia == "tenant_admin_exception" && m.Reason == "the team lead left" {
			seen = true
		}
	}
	if !seen {
		t.Fatalf("the exception is not on the grant: %s", raw)
	}
	// Once the project has an administrator, the exception is over.
	call(tenantAdmin, http.MethodPut, member("old", "ma-bob"), map[string]any{"role": "viewer", "reason": "again"}, http.StatusForbidden)
	call(payAdmin, http.MethodPut, member("old", "ma-bob"), map[string]any{"role": "viewer"}, http.StatusOK)
}

// Somebody who leaves administers nothing: the memberships end with the offboarding, and a
// tenant administrator can then name another administrator for a project that lost its only one.
func TestServedOffboardingEndsSecretProjectMemberships(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	const tenant = "c0670002-0670-4670-8670-00000000c067"
	registerServedTenantID(t, h, tenant, "membership offboarding tenant")
	tenantAdmin := seedScopedTokenSubject(t, h.store, tenant, "mo-tenant-admin", "*")
	call := func(method, path string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReq(t, h, method, path, tenantAdmin, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	call(http.MethodPut, "/api/v1/access/members/mo-lead", map[string]any{"roles": []string{"secrets-developer"}, "display_name": "Lead"}, http.StatusOK)
	envs := []any{map[string]any{"slug": "prod", "restricted": true}}
	for _, slug := range []string{"solo", "other"} {
		call(http.MethodPost, "/api/v1/secrets/projects", map[string]any{"slug": slug, "environments": envs, "admins": []string{"mo-lead"}}, http.StatusCreated)
	}
	next := map[string]any{"role": "admin", "reason": "the lead left"}
	call(http.MethodPut, "/api/v1/secrets/projects/solo/members/mo-next", next, http.StatusForbidden)

	var answer struct {
		Ended struct {
			SecretProjects int `json:"secret_projects"`
		} `json:"ended"`
	}
	if raw := call(http.MethodPost, "/api/v1/access/members/mo-lead/offboard", map[string]any{"reason": "left"}, http.StatusOK); json.Unmarshal(raw, &answer) != nil || answer.Ended.SecretProjects != 2 {
		t.Fatalf("offboarding answered %s, want both memberships ended", raw)
	}
	if raw := call(http.MethodPut, "/api/v1/secrets/projects/solo/members/mo-next", next, http.StatusOK); !strings.Contains(string(raw), "tenant_admin_exception") || strings.Contains(string(raw), "mo-lead") {
		t.Fatalf("project after the handover: %s", raw)
	}
}
