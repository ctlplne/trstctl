// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A second person agrees that somebody gets a role with one small right. The request names the
// role and not what it holds; while nobody holds it, one person may still change it.
func TestServedAnApprovalOfARoleGrantIsForWhatTheRoleAllowed(t *testing.T) {
	h, first, second, send := twoAdministrators(t)
	define := func(key string, permissions ...string) (int, string) {
		return send(first, http.MethodPut, "/api/v1/access/roles/helper", key, map[string]any{"permissions": permissions, "reason": "helper"})
	}
	grant := func(person, key string) (int, string) {
		return send(first, http.MethodPut, "/api/v1/access/members/"+person, key, map[string]any{"roles": []string{"helper"}, "reason": "adopts SSH lists"})
	}
	all := []string{"certs:read", "ssh:krl.adopt", "access:read", "access:write", "access:role.assign", "access:approve", "certs:issue", "policy:write", "privacy:write", "keys:approve"}
	if status, raw := define("role-1", "certs:read", "ssh:krl.adopt"); status != http.StatusOK {
		t.Fatalf("define: %d %s", status, raw)
	}
	status, raw := grant("puppet", "grant-puppet")
	if status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
		t.Fatalf("the grant does not ask: %d %s", status, raw)
	}
	found := approvalNamed(raw)
	_, list := send(second, http.MethodGet, "/api/v1/approval-requests?status=pending", "", nil)
	if !strings.Contains(list, "certs:read, ssh:krl.adopt") {
		t.Errorf("the second person does not read what the role allows: %s", list)
	}
	if status, raw := send(second, http.MethodPost, "/api/v1/approval-requests/"+found[0]+"/approvals", "approve", map[string]any{"intent_digest": found[1]}); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, raw)
	}
	status, raw = define("role-2", all...)
	t.Logf("one person changes the approved role: %d %.300s", status, raw)
	status, raw = grant("puppet", "grant-puppet")
	t.Logf("the approved grant: %d %.300s", status, raw)
	role, err := h.store.GetTenantCustomRole(t.Context(), h.tenant, "helper")
	if err != nil {
		t.Fatal(err)
	}
	if memberStateOf(t, h, "puppet") == "active:helper" && slices.Contains(role.Permissions, "access:write") {
		t.Errorf("the second person approved a role that adopts SSH lists; puppet holds %v", role.Permissions)
	}
	// What the role allows now is a new request.
	if status, raw = grant("puppet", "grant-puppet"); status != http.StatusForbidden || !strings.Contains(raw, "approval_required") || approvalNamed(raw)[0] == found[0] {
		t.Errorf("the changed role is not asked about again: %d %s", status, raw)
	}
}

// An invitation gives its role when it is accepted, so its approval is for what the role
// allowed when it was asked for too.
func TestServedAnApprovalOfAnInvitationIsForWhatTheRoleAllowed(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{deps: func(d *Deps) { d.EnablePolicyGate, d.RequireApproval, d.RequiredApprovals = true, true, 1 }})
	if status, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); status != http.StatusOK {
		t.Fatalf("claim = %d %s", status, body)
	}
	tenant := c.soleTenant(t)
	second := seedScopedTokenSubject(t, c.h.store, tenant, "second-admin", "*")
	if _, err := orchestrator.NewOrchestrator(c.h.log, c.h.store, nil).UpsertTenantMember(t.Context(), tenant, store.TenantMember{Subject: "second-admin", Roles: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	issuer := newJar()
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: issuer}); status != http.StatusOK {
		t.Fatalf("issuer login=%d", status)
	}
	site, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Idempotency-Key": "invite-helper"}
	for _, cookie := range issuer.Cookies(site) {
		if cookie.Name == "trstctl_csrf" {
			headers["X-CSRF-Token"] = cookie.Value
		}
	}
	token := seedScopedToken(t, c.h.store, tenant, "*")
	define := func(key string, permissions ...string) {
		t.Helper()
		status, body := doBearer(t, c.h.ts, http.MethodPut, "/api/v1/access/roles/helper", token, key, map[string]any{"permissions": permissions, "reason": "helper"})
		if status != http.StatusOK {
			t.Fatalf("define = %d %s", status, body)
		}
	}
	invite := func() (int, string) {
		t.Helper()
		status, raw, _ := c.post(t, "/auth/local/invitations", map[string]any{"username": "pat.jones", "role": "helper", "reason": "approves requests"},
			postOpts{jar: issuer, headers: headers})
		return status, string(raw)
	}
	define("begin", "certs:read", "access:approve")
	status, raw := invite()
	if status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
		t.Fatalf("the invitation does not ask: %d %s", status, raw)
	}
	found := approvalNamed(raw)
	if status, body := secretsReqKey(t, c.h, http.MethodPost, "/api/v1/approval-requests/"+found[0]+"/approvals", second, "approve", map[string]any{"intent_digest": found[1]}); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, body)
	}
	// Nobody holds the role yet, so one person may change it.
	define("widen", "certs:read", "access:approve", "access:write", "access:role.assign")
	if status, raw = invite(); status != http.StatusForbidden || !strings.Contains(raw, "approval_required") || approvalNamed(raw)[0] == found[0] {
		t.Errorf("the changed role is not asked about again: %d %s", status, raw)
	}
}
