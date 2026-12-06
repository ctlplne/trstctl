// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/ticketintake"
)

// C0480: a change approved in ServiceNow approves the trstctl request only
// when ServiceNow names an approver who is not the ticket's opener or
// requester and not the request's requester. Otherwise the request waits, and
// the tickets beside it in the same read are still decided.
func TestC0480ServedTicketApprovalNeedsAnIndependentApprover(t *testing.T) {
	ids := []string{"c0480a", "c0480b", "c0480c", "c0480d"}
	sn := &p13ServiceNow{approvals: map[string]string{}, numbers: map[string]string{}, subjects: map[string]string{},
		// a: approved with no approver row (an auto-approving workflow).
		// b: approved only by the person who opened the ticket.
		// c: approved only by the request's requester, under another letter case.
		// d: approved by the requester and by the change manager.
		approvers: map[string][]string{"c0480a": {}, "c0480b": {"opener@example.test"}, "c0480c": {"Dana@Example.test"},
			"c0480d": {"dana@example.test", "cab.manager@example.test"}},
		requesters: map[string]string{"c0480b": "opener@example.test"}}
	tickets := make([]ticketintake.Ticket, 0, len(ids))
	for i, id := range ids {
		sn.approvals[id], sn.numbers[id], sn.subjects[id] = "approved", "CHG048000"+string(rune('1'+i)), id+".example.test"
		tickets = append(tickets, ticketintake.Ticket{SourceRef: id, Subject: id + ".example.test", Profile: "tls-server", Requester: "dana@example.test"})
	}
	stand := httptest.NewTLSServer(sn.handler(t))
	t.Cleanup(stand.Close)
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{relay.KindTicketStatus}, withIsolatedTenant)
	ctx := t.Context()
	const tokenName = "c0480-intake-token" // #nosec G101 -- the name of a test-only secret, not a credential (CWE-798)
	sealed, err := h.srv.sealTenantSecretForTest(ctx, h.tenant, tokenName, []byte("servicenow-intake-token"))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSecretFixture(t, h.store, h.tenant, tokenName, sealed)
	tok := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "secrets:read", "certs:issue")
	if status, out := secretsReqKey(t, h.servedHarness, http.MethodPut, "/api/v1/issuance-requests/intake-schedule", tok, "c0480-intake",
		map[string]any{"system": "servicenow", "name": "changes", "instance_url": stand.URL, "token_ref": "secret://" + tokenName,
			"sn_table": "change_request", "subject_field": "u_subject", "profile_field": "u_profile", "requester_field": "requested_by",
			"interval_seconds": 3600, "enabled": true}); status != http.StatusOK {
		t.Fatalf("configure intake: %d %s", status, out)
	}
	sched, found, err := h.store.GetTicketIntakeSchedule(ctx, h.tenant, "servicenow", "changes")
	if err != nil || !found {
		t.Fatalf("schedule: %v %v", found, err)
	}
	intent := ticketSyncIntent(sched)
	expected := len(ids)
	if _, err := h.srv.ingestTicketReport(ctx, h.tenant, "c0480-sync-1", intent, ticketintake.SyncReport{
		Schedule: "changes", System: "servicenow", SweepID: intent.SweepID, ObservedAt: time.Now().UTC(),
		SourceRefs: ids, ReadCount: len(ids), ExpectedCount: &expected, Complete: true, Tickets: tickets}); err != nil {
		t.Fatal(err)
	}
	h.srv.dispatchTicketStatusJob(ctx, h.tenant, sched)
	channel := &sshCollectionServedChannel{t: t, h: h}
	if count, err := relay.RunOnce(ctx, channel, stand.Client(), 1, 120); err != nil || count != 1 {
		t.Fatalf("production relay = %d %v", count, err)
	}
	for id, why := range map[string]string{"c0480a": "no approver", "c0480b": "only the ticket's opener as approver", "c0480c": "only the requester as approver"} {
		request, found, err := h.store.IssuanceRequestByTicket(ctx, h.tenant, "change_request:"+id)
		if err != nil || !found {
			t.Fatalf("request %s: %v %v", id, found, err)
		}
		if request.Status != "requested" {
			t.Errorf("a change with %s decided the request: %s by %q", why, request.Status, request.DecidedBy)
		}
	}
	request, found, err := h.store.IssuanceRequestByTicket(ctx, h.tenant, "change_request:c0480d")
	if err != nil || !found {
		t.Fatalf("request d: %v %v", found, err)
	}
	if request.Status != "approved" || request.DecidedBy != "servicenow:change_request:CHG0480004 (approved by cab.manager@example.test)" {
		t.Fatalf("the independently approved change = %s by %q", request.Status, request.DecidedBy)
	}
}
