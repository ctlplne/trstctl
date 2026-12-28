// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// regulatedPeople is an installation under regulated governance with one administrator, and
// a way to add more.
func regulatedPeople(t *testing.T) (h *servedHarness, first string, send func(token, method, path, key string, body any) (int, string)) {
	t.Helper()
	h = newHistoryHarness(t, Deps{EnablePolicyGate: true, RequireApproval: true, RequiredApprovals: 1,
		RegulatedGovernance: true})
	first = seedScopedTokenSubject(t, h.store, h.tenant, "first-admin", "*")
	send = func(token, method, path, key string, body any) (int, string) {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		return status, string(raw)
	}
	return h, first, send
}

// A change that needs other people is refused at once while there are too few, with what to
// do; System health and a waiting request say how many people can decide.
func TestServedNoRequestWaitsForPeopleWhoDoNotExist(t *testing.T) {
	h, first, send := regulatedPeople(t)
	const feed = "/api/v1/audit/feeds/8f000000-0000-4000-8000-00000000009a"
	body := map[string]any{"name": "siem", "provider": "syslog", "endpoint_url": "syslog+tls://collector.example.com:6514",
		"token_ref": "", "interval_seconds": 60, "batch_size": 100, "enabled": true}
	if status, raw := send(first, http.MethodPut, feed, "on", body); status != http.StatusOK {
		t.Fatalf("feed: %d %s", status, raw)
	}
	body["enabled"], body["reason"] = false, "repair"
	// Regulated governance asks two people besides the requester.
	status, raw := send(first, http.MethodPut, feed, "off", body)
	if status != http.StatusConflict || !strings.Contains(raw, "Give 2 more person(s) the admin role") || strings.Contains(raw, "approval_required") {
		t.Fatalf("a request that nobody can decide = %d %s", status, raw)
	}
	_, list := send(first, http.MethodGet, "/api/v1/approval-requests?status=pending", "", nil)
	if strings.Contains(list, "audit_feed") {
		t.Fatalf("the refused change waits: %s", list)
	}
	status, raw = send(first, http.MethodGet, "/api/v1/platform/system", "", nil)
	if status != http.StatusOK || !strings.Contains(raw, "2 more administrators are needed for") {
		t.Fatalf("system health = %d %s", status, raw)
	}
	second := seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
	if status, raw = send(first, http.MethodPut, feed, "off-short", body); status != http.StatusConflict || !strings.Contains(raw, "only 1 can (second-admin)") {
		t.Fatalf("with one other administrator = %d %s", status, raw)
	}
	seedScopedTokenSubject(t, h.store, h.tenant, "third-admin", "*")
	status, raw = send(first, http.MethodPut, feed, "off-again", body)
	if status != http.StatusForbidden || !strings.Contains(raw, "approval_required") {
		t.Fatalf("with two other administrators = %d %s", status, raw)
	}
	_, list = send(second, http.MethodGet, "/api/v1/approval-requests?status=pending", "", nil)
	var page struct {
		Items []struct {
			Count *int     `json:"deciders_count"`
			Who   []string `json:"deciders"`
		} `json:"items"`
	}
	if json.Unmarshal([]byte(list), &page) != nil || len(page.Items) != 1 || page.Items[0].Count == nil || *page.Items[0].Count != 2 ||
		!slices.Equal(page.Items[0].Who, []string{"second-admin", "third-admin"}) {
		t.Fatalf("the waiting request does not say who can decide it: %s", list)
	}
}

// Somebody who gets a role by a change does not count as one of its approvers.
func TestServedWhoGainsByAChangeDoesNotApproveIt(t *testing.T) {
	h, first, send := regulatedPeople(t)
	second := seedScopedTokenSubject(t, h.store, h.tenant, "second-admin", "*")
	third := seedScopedTokenSubject(t, h.store, h.tenant, "third-admin", "*")
	fourth := seedScopedTokenSubject(t, h.store, h.tenant, "fourth-admin", "*")
	// The first two colleagues can be added while too few others could approve it.
	for _, name := range []string{"third-admin", "fourth-admin"} {
		if status, raw := send(first, http.MethodPut, "/api/v1/access/members/"+name, name, map[string]any{"roles": []string{"admin"}, "reason": "colleague"}); status != http.StatusOK {
			t.Fatalf("colleague %s: %d %s", name, status, raw)
		}
	}
	// second-admin decides through a key and is the person who is to get the role.
	status, raw := send(first, http.MethodPut, "/api/v1/access/members/second-admin", "grant", map[string]any{"roles": []string{"admin"}, "reason": "on call"})
	found := approvalNamed(raw)
	if status != http.StatusForbidden || found[0] == "" {
		t.Fatalf("the grant does not ask: %d %s", status, raw)
	}
	approve := func(token, key string) (int, string) {
		return send(token, http.MethodPost, "/api/v1/approval-requests/"+found[0]+"/approvals", key, map[string]any{"intent_digest": found[1]})
	}
	if status, raw := approve(second, "own-gain"); status != http.StatusForbidden || !strings.Contains(raw, "your approval does not count") {
		t.Fatalf("the person who gets the role approved it: %d %s", status, raw)
	}
	for key, token := range map[string]string{"third": third, "fourth": fourth} {
		if status, raw := approve(token, key); status != http.StatusOK {
			t.Fatalf("another administrator: %d %s", status, raw)
		}
	}
}
