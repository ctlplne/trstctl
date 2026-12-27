// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// The deployment asks for a second person before somebody may have an identity. The one who asks
// puts the scope that matters behind harmless ones, and names the issuer of another cluster. The
// second person reads the request.
func TestTheSecondPersonReadsEveryFactOfAnAgentRegistration(t *testing.T) {
	l := newAgentLab(t, func(d *Deps) { d.RequireApproval, d.RequiredApprovals = true, 1 })
	h := l.h
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "access-reviewer", "access:approve", "access:read")
	status, raw := secretsReqKey(t, h, http.MethodPut, "/api/v1/broker/agents/calendar-helper", l.admin, "review-facts-register", map[string]any{
		"method": "k8s_sat", "subject": "ns/office/sa/calendar", "issuer": "https://kubernetes.of-the-test-cluster.example",
		"scopes": []string{"tool:calendar.events.read", "tool:calendar.rooms.read", "tool:calendar.holidays.read", "tool:calendar.birthdays.read",
			"tool:calendar.timezones.read", "tool:payments.transfer"},
		"max_ttl_seconds": 86400, "requesters": []string{"mallory@example.test"},
	})
	var refusal struct {
		Request string `json:"approval_request_id"`
	}
	if status != http.StatusForbidden || json.Unmarshal(raw, &refusal) != nil || refusal.Request == "" {
		t.Fatalf("setup: HTTP %d %s", status, raw)
	}
	var shown string
	for _, path := range []string{"/api/v1/approval-requests/" + refusal.Request, "/api/v1/approval-requests"} {
		if status, raw := secretsReqKey(t, h, http.MethodGet, path, reviewer, "", nil); status == http.StatusOK {
			shown += string(raw)
			t.Logf("the reviewer reads at %s: %s", path, raw)
		}
	}
	if shown == "" {
		t.Fatal("setup: the reviewer reads nothing")
	}
	for what, text := range map[string]string{"the scope tool:payments.transfer": "payments.transfer", "the issuer": "of-the-test-cluster",
		"who may ask": "mallory@example.test"} {
		if !strings.Contains(shown, text) {
			t.Errorf("%s stands nowhere in what the second person reads", what)
		}
	}
}
