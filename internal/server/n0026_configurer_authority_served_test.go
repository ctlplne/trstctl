// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/ticketintake"
)

// N0026: an instance the schedule names decides issuance requests only while
// the principal who configured the schedule still holds certs:issue.
func TestN0026ServedStatusDecisionNeedsTheConfigurersIssueAuthority(t *testing.T) {
	sn := &p13ServiceNow{approvals: map[string]string{"a1b2c3": "requested"},
		numbers: map[string]string{"a1b2c3": "CHG0040001"}, subjects: map[string]string{"a1b2c3": "payments.example.test"}}
	stand := httptest.NewTLSServer(sn.handler(t))
	t.Cleanup(stand.Close)
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{relay.KindTicketStatus})
	ctx := t.Context()
	const tokenName = "n0026-intake-token" // #nosec G101 -- the name of a test-only secret, not a credential (CWE-798)
	sealed, err := h.srv.sealTenantSecretForTest(ctx, h.tenant, tokenName, []byte("servicenow-intake-token"))
	if err != nil {
		t.Fatal(err)
	}
	seedApplicationSecretFixture(t, h.store, h.tenant, tokenName, sealed)
	tok := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "secrets:read", "certs:issue")
	if status, out := secretsReqKey(t, h.servedHarness, http.MethodPut, "/api/v1/issuance-requests/intake-schedule", tok, "n0026-intake",
		map[string]any{"system": "servicenow", "name": "changes", "instance_url": stand.URL, "token_ref": "secret://" + tokenName,
			"sn_table": "change_request", "subject_field": "u_subject", "profile_field": "u_profile", "requester_field": "requested_by",
			"interval_seconds": 3600, "enabled": true}); status != http.StatusOK {
		t.Fatalf("configure intake: %d %s", status, out)
	}
	sched, found, err := h.store.GetTicketIntakeSchedule(ctx, h.tenant, "servicenow", "changes")
	if err != nil || !found || sched.ConfiguredBy == "" {
		t.Fatalf("schedule: %v %v %+v", found, err, sched)
	}
	intent := ticketSyncIntent(sched)
	expected := 1
	if _, err := h.srv.ingestTicketReport(ctx, h.tenant, "n0026-sync-1", intent, ticketintake.SyncReport{
		Schedule: "changes", System: "servicenow", SweepID: intent.SweepID, ObservedAt: time.Now().UTC(),
		SourceRefs: []string{"a1b2c3"}, ReadCount: 1, ExpectedCount: &expected, Complete: true,
		Tickets: []ticketintake.Ticket{{SourceRef: "a1b2c3", Subject: "payments.example.test", Profile: "tls-server", Requester: "dana@example.test"}}}); err != nil {
		t.Fatal(err)
	}
	// The configurer keeps secrets:read but loses certs:issue.
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE api_tokens SET scopes = array_remove(scopes, 'certs:issue') WHERE tenant_id = $1 AND subject = $2`, h.tenant, sched.ConfiguredBy)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sn.mu.Lock()
	sn.approvals["a1b2c3"] = "approved"
	sn.mu.Unlock()
	h.srv.dispatchTicketStatusJob(ctx, h.tenant, sched)
	channel := &sshCollectionServedChannel{t: t, h: h}
	if count, err := relay.RunOnce(ctx, channel, stand.Client(), 1, 120); err != nil || count != 1 {
		t.Fatalf("production relay = %d %v", count, err)
	}
	request, found, err := h.store.IssuanceRequestByTicket(ctx, h.tenant, "change_request:a1b2c3")
	if err != nil || !found {
		t.Fatalf("request: %v %v", found, err)
	}
	if request.Status != "requested" {
		t.Fatalf("ServiceNow approved while the configurer lacked certs:issue, request is %s decided by %q", request.Status, request.DecidedBy)
	}
}
