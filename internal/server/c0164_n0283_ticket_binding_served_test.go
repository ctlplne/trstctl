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

// C0164: an approval read after the ticket's subject was edited does not
// approve the request opened with the original subject; the request is denied
// so a fresh ticket is needed.
func TestC0164ApprovalOfAnEditedTicketDoesNotApproveTheSnapshot(t *testing.T) {
	sn := &p13ServiceNow{approvals: map[string]string{"c0164a": "approved"}, numbers: map[string]string{"c0164a": "CHG0164001"},
		subjects: map[string]string{"c0164a": "edited-after-intake.example.test"}}
	stand := httptest.NewTLSServer(sn.handler(t))
	t.Cleanup(stand.Close)
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{relay.KindTicketStatus})
	ctx := t.Context()
	const tokenName = "c0164-intake-token" // #nosec G101 -- the name of a test-only secret, not a credential (CWE-798)
	sealed, err := h.srv.sealTenantSecretForTest(ctx, h.tenant, tokenName, []byte("servicenow-intake-token"))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSecretFixture(t, h.store, h.tenant, tokenName, sealed)
	tok := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "secrets:read", "certs:issue")
	if status, out := secretsReqKey(t, h.servedHarness, http.MethodPut, "/api/v1/issuance-requests/intake-schedule", tok, "c0164-intake",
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
	expected := 1
	if _, err := h.srv.ingestTicketReport(ctx, h.tenant, "c0164-sync", intent, ticketintake.SyncReport{
		Schedule: "changes", System: "servicenow", SweepID: intent.SweepID, ObservedAt: time.Now().UTC(),
		SourceRefs: []string{"c0164a"}, ReadCount: 1, ExpectedCount: &expected, Complete: true,
		Tickets: []ticketintake.Ticket{{SourceRef: "c0164a", Subject: "original.example.test", Profile: "tls-server", Requester: "dana@example.test"}},
	}); err != nil {
		t.Fatal(err)
	}
	h.srv.dispatchTicketStatusJob(ctx, h.tenant, sched)
	channel := &sshCollectionServedChannel{t: t, h: h}
	if count, err := relay.RunOnce(ctx, channel, stand.Client(), 1, 120); err != nil || count != 1 {
		t.Fatalf("production relay = %d %v", count, err)
	}
	got, found, err := h.store.IssuanceRequestByTicket(ctx, h.tenant, "change_request:c0164a")
	if err != nil || !found {
		t.Fatalf("request: %v %v", found, err)
	}
	if got.Status == "approved" || got.Status != "denied" {
		t.Fatalf("an edited ticket's approval left the request %q, want denied", got.Status)
	}
}

// N0283: a ServiceNow requester that did not resolve to a mailbox is not an
// identity the separation-of-duties check can use.
func TestN0283UnresolvedServiceNowRequesterIsNotAnIdentity(t *testing.T) {
	mapped := ticketintake.SyncIntent{System: ticketintake.SystemServiceNow, RequesterField: "opened_by"}
	for _, tc := range []struct {
		name   string
		intent ticketintake.SyncIntent
		ticket ticketintake.Ticket
		want   bool
	}{
		{"display name", mapped, ticketintake.Ticket{Requester: "Smith, John"}, true},
		{"sys_id", mapped, ticketintake.Ticket{Requester: "6816f79cc0a8016401c5a33be04be441"}, true},
		{"blank", mapped, ticketintake.Ticket{}, true},
		{"resolved mailbox", mapped, ticketintake.Ticket{Requester: "john@example.test", RequesterEmail: "john@example.test"}, false},
		{"mailbox value", mapped, ticketintake.Ticket{Requester: "john@example.test"}, false},
		{"unmapped", ticketintake.SyncIntent{System: ticketintake.SystemServiceNow}, ticketintake.Ticket{}, false},
		{"jira", ticketintake.SyncIntent{System: ticketintake.SystemJira, RequesterField: "reporter"}, ticketintake.Ticket{Requester: "Alice"}, false},
	} {
		if got := ticketRequesterUnresolved(tc.intent, tc.ticket); got != tc.want {
			t.Errorf("%s: unresolved = %v, want %v", tc.name, got, tc.want)
		}
	}
}
