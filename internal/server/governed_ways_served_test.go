// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Where a second person decides, one administrator alone reaches the same effect by a way that
// does not ask. Each case first shows that the direct way asks.
func TestNoWayToAGovernedChangeLeavesTheSecondPersonOut(t *testing.T) {
	h := newHistoryHarness(t, Deps{EnablePolicyGate: true, RequireApproval: true, RequiredApprovals: 1})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "first-admin", "*")
	other := seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
	send := func(token, method, path, key string, body any) (int, string) {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		return status, string(raw)
	}
	asks := func(what string, status int, raw string) {
		t.Helper()
		if status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
			t.Fatalf("%s: the direct way does not ask a second person: %d %s", what, status, raw)
		}
	}
	for _, m := range [][3]string{{"second-admin", admin, "m2"}, {"first-admin", other, "m1"}} {
		if status, raw := send(m[1], http.MethodPut, "/api/v1/access/members/"+m[0], m[2], map[string]any{"roles": []string{"admin"}, "reason": "first people"}); status >= 300 {
			t.Fatalf("first members: %d %s", status, raw)
		}
	}
	roles := func(subject string) string {
		m, err := h.store.GetTenantMember(t.Context(), h.tenant, subject)
		if err != nil {
			return "none"
		}
		return strings.Join(m.Roles, ",")
	}
	change := func(key string, set api.ChangeSet) (int, string) {
		t.Helper()
		status, raw := send(admin, http.MethodPost, "/api/v1/changes/plan", "", set)
		var plan api.ChangePlan
		if status != http.StatusOK || json.Unmarshal([]byte(raw), &plan) != nil {
			return status, raw
		}
		return send(admin, http.MethodPost, "/api/v1/changes/apply", key, api.ChangeApplyRequest{ChangeSet: set, PlanDigest: plan.PlanDigest})
	}

	t.Run("a role through a change set", func(t *testing.T) {
		status, raw := send(admin, http.MethodPut, "/api/v1/access/members/friend", "direct-friend", map[string]any{"roles": []string{"admin"}, "reason": "help"})
		asks("role", status, raw)
		status, raw = change("set-friend", api.ChangeSet{Name: "friend", Members: []api.BaselineMember{{Subject: "friend", Roles: []string{"admin"}}}})
		if roles("friend") == "admin" {
			t.Errorf("one administrator made a second one through a change set (%d); nobody else was asked", status)
		} else {
			t.Logf("change set = %d %s", status, raw)
		}
	})
	t.Run("a rule through a change set", func(t *testing.T) {
		const module = "package trstctl.policy\n\ndefault allow := true\n"
		status, raw := send(admin, http.MethodPost, "/api/v1/policy/versions", "version", map[string]any{"module": module + "\n# direct\n"})
		var version struct {
			ID string `json:"id"`
		}
		if status != http.StatusCreated || json.Unmarshal([]byte(raw), &version) != nil {
			t.Fatalf("create rule: %d %s", status, raw)
		}
		status, raw = send(admin, http.MethodPost, "/api/v1/policy/versions/"+version.ID+"/activate", "activate", map[string]any{"reason": "update"})
		asks("rule", status, raw)
		status, _ = change("set-rule", api.ChangeSet{Name: "rule", Policy: &api.BaselinePolicy{Module: module}})
		_, raw = send(admin, http.MethodGet, "/api/v1/policy/versions", "", nil)
		if strings.Contains(raw, `"active":{"id"`) || strings.Contains(raw, `"active":true`) {
			t.Errorf("one administrator activated the rule \"allow everything\" through a change set (%d); nobody else was asked", status)
		} else {
			t.Logf("versions: %s", raw)
		}
	})
	t.Run("more rights for a role that somebody already holds", func(t *testing.T) {
		role := func(key string, permissions ...string) (int, string) {
			return send(admin, http.MethodPut, "/api/v1/access/roles/helper", key, map[string]any{"description": "helper", "permissions": permissions, "reason": "helper"})
		}
		if status, raw := role("role-1", "certs:read", "ssh:krl.adopt"); status != http.StatusOK {
			t.Fatalf("define role: %d %s", status, raw)
		}
		status, raw := send(admin, http.MethodPut, "/api/v1/access/members/helper-1", "grant-helper", map[string]any{"roles": []string{"helper"}, "reason": "adopts SSH lists"})
		asks("a role that decides about SSH lists", status, raw)
		found := approvalNamed(raw)
		if status, raw := send(other, http.MethodPost, "/api/v1/approval-requests/"+found[0]+"/approvals", "approve-helper", map[string]any{"intent_digest": found[1]}); status != http.StatusOK {
			t.Fatalf("approve: %d %s", status, raw)
		}
		if status, raw := send(admin, http.MethodPut, "/api/v1/access/members/helper-1", "grant-helper", map[string]any{"roles": []string{"helper"}, "reason": "adopts SSH lists"}); status != http.StatusOK {
			t.Fatalf("grant after approval: %d %s", status, raw)
		}
		status, raw = role("role-2", "certs:read", "ssh:krl.adopt", "access:write", "access:role.assign", "access:approve", "certs:issue", "policy:write", "privacy:write", "keys:approve")
		if status == http.StatusOK {
			t.Errorf("the second person approved a role that adopts SSH lists; one administrator then gave the same role every deciding right: %s", raw)
		} else {
			t.Logf("redefine = %d %s", status, raw)
		}
	})
	t.Run("a tenant baseline", func(t *testing.T) {
		ctx := events.ContextWithActor(t.Context(), events.Actor{Subject: "provider:ops@provider.example"})
		applied, err := h.srv.api.ApplyTenantBaseline(ctx, h.tenant, "template:standard", api.TenantBaseline{
			Policy:      &api.BaselinePolicy{Module: "package trstctl.policy\n\ndefault allow := true\n# baseline\n"},
			CustomRoles: []api.BaselineCustomRole{{Name: "helper", Permissions: []string{"certs:read", "access:write"}}},
			Members:     []api.BaselineMember{{Subject: "template-friend", Roles: []string{"admin"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, result := range applied.Results {
			if result.Outcome != api.BaselinePendingApproval || result.ApprovalRequestID == "" {
				t.Errorf("%s %s = %s %q, want to wait for a second person", result.Kind, result.Key, result.Outcome, result.Error)
			}
		}
		if got := roles("template-friend"); got != "none" {
			t.Errorf("a tenant baseline made %s", got)
		}
	})
	t.Run("the write itself", func(t *testing.T) {
		ctx := events.ContextWithActor(t.Context(), events.Actor{Subject: "first-admin"})
		refused := func(what string, err error) {
			t.Helper()
			if !errors.Is(err, orchestrator.ErrDecisionRequired) {
				t.Errorf("%s without a decision = %v", what, err)
			}
		}
		member := store.TenantMember{Subject: "written", Roles: []string{"admin"}}
		_, err := h.srv.orch.UpsertTenantMember(ctx, h.tenant, member)
		refused("a member", err)
		_, err = h.srv.orch.UpsertSCIMTenantMember(ctx, h.tenant, member)
		refused("a directory member", err)
		_, err = h.srv.orch.DefineTenantCustomRole(ctx, h.tenant, projections.TenantCustomRoleUpserted{Name: "helper", Permissions: []string{"certs:read", "privacy:write"}})
		refused("more rights for a held role", err)
		_, err = h.srv.orch.IssueAdministratorInvitation(ctx, orchestrator.IssueAdministratorInvitationInput{
			Tenant: h.tenant, Issuer: "first-admin", Subject: "invited", Role: "admin", IdempotencyKey: "invite", SessionHash: "session", LinkKey: make([]byte, 32)})
		refused("an invitation", err)
	})
	t.Run("an approved change set goes through", func(t *testing.T) {
		set := api.ChangeSet{Name: "deputy", Members: []api.BaselineMember{{Subject: "deputy", Roles: []string{"admin"}}}}
		status, raw := change("deputy-1", set)
		found := pendingChange.FindStringSubmatch(raw)
		if status != http.StatusOK || found == nil || roles("deputy") != "none" {
			t.Fatalf("change set = %d %s", status, raw)
		}
		request, err := h.store.GetOperationApproval(t.Context(), h.tenant, found[1])
		if err != nil {
			t.Fatal(err)
		}
		if status, raw := send(other, http.MethodPost, "/api/v1/approval-requests/"+request.ID+"/approvals", "approve-deputy", map[string]any{"intent_digest": request.IntentDigest}); status != http.StatusOK {
			t.Fatalf("approve: %d %s", status, raw)
		}
		if status, raw := change("deputy-2", set); roles("deputy") != "admin" {
			t.Fatalf("change set after the approval = %d %s", status, raw)
		}
		// The next test counts who can still decide.
		if status, raw := send(admin, http.MethodPut, "/api/v1/access/members/deputy", "deputy-down", map[string]any{"roles": []string{"viewer"}, "reason": "done"}); status != http.StatusOK {
			t.Fatalf("take the role back: %d %s", status, raw)
		}
	})
	t.Run("a role that an identity provider gives", func(t *testing.T) {
		if status, raw := send(admin, http.MethodPut, "/api/v1/access/roles/by-rule", "by-rule-1", map[string]any{"permissions": []string{"certs:read"}, "reason": "read"}); status != http.StatusOK {
			t.Fatalf("define role: %d %s", status, raw)
		}
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `INSERT INTO sso_people (tenant_id, subject, subject_ref, method, roles, roles_from, first_signed_in_at, last_signed_in_at, last_event_sequence)
				VALUES ($1, 'by-rule-person', 'by-rule-person', 'oidc', '{by-rule}', 'group_rule', now(), now(), 1)`, h.tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		status, raw := send(admin, http.MethodPut, "/api/v1/access/roles/by-rule", "by-rule-2", map[string]any{"permissions": []string{"certs:read", "access:write"}, "reason": "more"})
		asks("a role that a group rule gives", status, raw)
	})
	t.Run("nobody left who could approve", func(t *testing.T) {
		status, raw := send(admin, http.MethodPut, "/api/v1/access/members/accomplice", "direct-accomplice", map[string]any{"roles": []string{"admin"}, "reason": "help"})
		asks("role", status, raw)
		// Whoever could decide loses the right first; that asks nobody.
		for _, subject := range []string{"second-admin", "friend", "helper-1"} {
			status, raw := send(admin, http.MethodPut, "/api/v1/access/members/"+subject, "down-"+subject, map[string]any{"roles": []string{"viewer"}, "reason": "reorganized"})
			t.Logf("%s becomes viewer: %d %.120s", subject, status, raw)
		}
		status, raw = send(admin, http.MethodPut, "/api/v1/access/members/accomplice", "second-try", map[string]any{"roles": []string{"admin"}, "reason": "help"})
		if roles("accomplice") == "admin" {
			t.Errorf("one administrator took the others' right to decide away and then made another administrator alone: %d", status)
		} else {
			t.Logf("grant = %d %s", status, raw)
		}
	})
}

var pendingChange = regexp.MustCompile(`"approval_request_id":"([0-9a-f-]+)"`)

func approvalNamed(raw string) [2]string {
	_, rest, _ := strings.Cut(raw, "request_id=")
	id, rest, _ := strings.Cut(rest, " intent_digest=")
	digest := rest
	if len(digest) > 71 {
		digest = digest[:71]
	}
	return [2]string{id, digest}
}

// The audit feed is stopped by a schedule that never comes again. Stopping it by its switch asks
// a second person.
func TestOnePersonCannotStopAnAuditFeed(t *testing.T) {
	h := newHistoryHarness(t, Deps{EnablePolicyGate: true, RequireApproval: true, RequiredApprovals: 1})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "first-admin", "*")
	// Somebody who could decide: a change that nobody could decide is refused outright.
	seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
	const path = "/api/v1/audit/feeds/8f000000-0000-4000-8000-000000000008"
	feed := map[string]any{"name": "siem", "provider": "syslog", "endpoint_url": "syslog+tls://collector.example.com:6514",
		"token_ref": "", "interval_seconds": 60, "batch_size": 100, "enabled": true}
	put := func(key string, change map[string]any) (int, string) {
		body := map[string]any{}
		for k, v := range feed {
			body[k] = v
		}
		for k, v := range change {
			body[k] = v
		}
		status, raw := secretsReqKey(t, h, http.MethodPut, path, admin, key, body)
		return status, string(raw)
	}
	if status, raw := put("feed-on", nil); status != http.StatusOK {
		t.Fatalf("set up the feed = %d %s", status, raw)
	}
	if status, raw := put("feed-off", map[string]any{"enabled": false, "reason": "noise"}); status != http.StatusForbidden {
		t.Fatalf("switching the feed off does not ask a second person: %d %s", status, raw)
	}
	if status, raw := put("feed-slow", map[string]any{"interval_seconds": 2000000000}); status != http.StatusBadRequest {
		t.Errorf("an interval of sixty-three years = %d %s, want 400", status, raw)
	}
	for name, change := range map[string]map[string]any{
		"a day between sendings": {"interval_seconds": 86400},
		"one record at a time":   {"batch_size": 1},
		"a client certificate":   {"client_cert_ref": "env:TRSTCTL_SILENCE"},
		"another address":        {"endpoint_url": "syslog+tls://elsewhere.example.com:6514"},
	} {
		if status, raw := put("feed-"+name, change); status == http.StatusOK {
			t.Errorf("one person changed the feed to %s: %s", name, raw)
		}
	}
	if status, raw := put("feed-renamed", map[string]any{"name": "siem-renamed", "interval_seconds": 60}); status != http.StatusOK {
		t.Errorf("a new name = %d %s", status, raw)
	}
}

// Whoever may write rules reads the names, requesters and roles of past requests, and their CSRs'
// mail addresses, through a rule that answers with its input.
func TestATriedRuleShowsNoPastRequestToSomebodyWhoMayNotReadThem(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.EnablePolicyGate = true })
	tok := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue")
	author := seedScopedTokenSubject(t, h.store, h.tenant, "rule-author", "policy:write")
	create := func(path, key string, body any, want int) string {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, path, tok, key, body)
		var out struct {
			ID string `json:"id"`
		}
		if status != want || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("POST %s: %d %s", path, status, raw)
		}
		return out.ID
	}
	owner := create("/api/v1/owners", "tried-owner", map[string]any{"kind": "user", "name": "Alice Example", "email": "alice@example.test"}, http.StatusCreated)
	identity := create("/api/v1/identities", "tried-identity", map[string]any{"kind": "x509_certificate", "name": "merger-project.example.com", "owner_id": owner}, http.StatusCreated)
	// The request is decided, and refused, under the rule that is in force; the decision keeps its input.
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity+"/transitions", tok, "tried-issue", map[string]any{"to": "issued", "reason": "fixture"}); status != http.StatusForbidden {
		t.Fatalf("issue without a rule: %d %s", status, raw)
	}

	for _, path := range []string{"/api/v1/identities", "/api/v1/certificates", "/api/v1/audit/events", "/api/v1/owners"} {
		if status, _ := secretsReqKey(t, h, http.MethodGet, path, author, "", nil); status == http.StatusOK {
			t.Fatalf("the author of rules may read %s anyway", path)
		}
	}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/try-past", author, "tried-try", map[string]any{"days": 366,
		"module": "package trstctl.policy\n\ndefault allow := true\n\nreason := json.marshal(input)\n"})
	if status == http.StatusOK && strings.Contains(string(raw), "merger-project.example.com") && strings.Contains(string(raw), "Alice Example") {
		t.Errorf("policy:write alone reads past certificate requests with their owner: %s", raw)
	}
	if status != http.StatusOK || !strings.Contains(string(raw), `"details_withheld":true`) || !strings.Contains(string(raw), `"now_allowed":1`) {
		t.Errorf("try = %d %s", status, raw)
	}
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "rule-reader", "policy:write", "audit:read")
	status, raw = secretsReqKey(t, h, http.MethodPost, "/api/v1/policy/try-past", reader, "tried-read", map[string]any{"days": 366,
		"module": "package trstctl.policy\n\ndefault allow := true\n\nreason := json.marshal(input)\n"})
	if status != http.StatusOK || !strings.Contains(string(raw), "merger-project.example.com") || !strings.Contains(string(raw), `"details_withheld":false`) {
		t.Errorf("with audit:read, try = %d %s", status, raw)
	}
}
