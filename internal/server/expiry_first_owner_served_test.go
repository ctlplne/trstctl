// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/store"
)

// A team receipt is not evidence that anyone has accepted responsibility.
func firstOwnerWarning(t *testing.T, enabled bool) (responseFixture, store.NotificationOutboxRecord) {
	t.Helper()
	f := setupExpiryAssignment(t, enabled, false)
	if f.cert.OwnerID != nil {
		t.Fatal("expected a certificate without an owner")
	}
	f.run(t)
	team := f.notice(t, "expiry:"+f.cert.ID)
	var alert notify.Alert
	if json.Unmarshal(team.Payload, &alert) != nil || alert.OwnerID != "" || alert.Response != nil ||
		alert.CertificateID != f.cert.ID || alert.Serial != f.cert.Serial || team.DeliveredAt == nil ||
		strings.Contains(alert.Detail, "No eligible personal contact") != enabled {
		t.Fatal("unexpected first warning or personal contact status")
	}
	if len(f.relay.envelopes) != 1 {
		t.Fatal("expected a single team warning")
	}
	if got := (<-f.relay.envelopes).recipients; len(got) != 1 || got[0] != "<"+responseTeam+">" {
		t.Fatal("warning did not reach the team")
	}
	return f, team
}

func TestServedExpiryFirstOwnerAfterTeamWarning(t *testing.T) {
	f, team := firstOwnerWarning(t, true)
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("unassigned certificate repeated its warning")
	}
	f.reassign(t, f.ownerID)
	f.restart(t)
	start := time.Now()
	ready := make(chan struct{})
	done := make(chan error, 2)
	for range 2 {
		go func() {
			<-ready
			_, err := f.h.srv.runLifecycleAlertsOnce(t.Context())
			done <- err
		}()
	}
	close(ready)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	f.run(t)
	personal := f.checkFollowup(t, "expiry-person:"+f.cert.ID, responseOwner)
	var a notify.Alert
	if json.Unmarshal(personal.Payload, &a) != nil || a.OwnerID != f.ownerID || a.Response == nil ||
		a.Response.Ownership == nil || a.Response.Ownership.Sequence == 0 || a.Response.Position != 0 ||
		strings.Contains(string(personal.Payload), "@") || personal.ExpiryDue == nil ||
		!personal.ExpiryDue.After(start) || !personal.ExpiryDue.Equal(a.Response.DueAt) {
		t.Fatal("missing fresh independent deadline, private contact or assignment binding")
	}
	f.respond(t, personal, "robin", "accept", "wrong-first-owner", http.StatusForbidden)
	f.respond(t, personal, "alex", "accept", "first-owner", http.StatusForbidden)
	f.respond(t, personal, "robin", "handoff", "wrong-first-pass", http.StatusForbidden)
	if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: "alex", DisplayName: "alex", Email: responseOwner, Roles: []string{"operator"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	// Changing a member invalidates their old link. Escalation still works.
	f.respond(t, personal, "alex", "accept", "rebound-first-owner", http.StatusForbidden)
	f.advance(t, personal.ExpiryDue.Add(time.Second))
	after := f.notice(t, personal.IdempotencyKey)
	if after.NextNoticeID == nil {
		t.Fatal("new personal request did not escalate after its deadline")
	}
	follow, err := f.h.store.GetNotificationOutbox(t.Context(), f.h.tenant, *after.NextNoticeID)
	if err != nil {
		t.Fatal(err)
	}
	backup := f.checkFollowup(t, follow.IdempotencyKey, responseBackup)
	f.respond(t, backup, "robin", "accept", "first-backup", http.StatusOK)
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	f.run(t)
	f.checkResponse(t, backup, "accepted", "robin")
	still := f.notice(t, team.IdempotencyKey)
	if still.ID != team.ID || still.DeliveredAt == nil || !still.DeliveredAt.Equal(*team.DeliveredAt) ||
		string(still.Payload) != string(team.Payload) || len(f.relay.envelopes) != 0 {
		t.Fatal("first owner assignment changed or resent an existing delivery")
	}
}

func TestServedExpiryFirstOwnerPreservesPendingWork(t *testing.T) {
	f, team := firstOwnerWarning(t, true)
	if _, err := outboxgc.New(f.h.store, time.Nanosecond).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.notice(t, team.IdempotencyKey).ID != team.ID {
		t.Fatal("collection discarded the unresolved warning")
	}
	f.reassign(t, f.transferOwner(t))
	f.run(t)
	// Robin is the first assigned owner here, not the backup for Alex.
	notice := f.notice(t, "expiry-person:"+f.cert.ID)
	if notice.Status != "sent" || notice.DeliveredAt == nil || len(f.relay.envelopes) != 1 {
		t.Fatal("missing new owner mail")
	}
	capture := <-f.relay.envelopes
	if len(capture.recipients) != 1 || capture.recipients[0] != "<"+responseBackup+">" {
		t.Fatal("incorrect first owner SMTP envelope")
	}
	msg, err := mail.ReadMessage(strings.NewReader(capture.message))
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := msg.Header.AddressList("To")
	if err != nil || len(addresses) != 1 || addresses[0].Address != responseBackup {
		t.Fatal("incorrect first owner To address")
	}
	body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil || !strings.Contains(string(body), f.cert.Serial) || !strings.Contains(string(body), responseName) ||
		!strings.Contains(string(body), "You own this certificate") || strings.Contains(string(body), responseTeam) {
		t.Fatal("email must identify the exact certificate and name the first recipient as its owner")
	}
	receipts, err := f.h.store.ListNotificationDeliveryReceipts(t.Context(), f.h.tenant, notice.Destination, crypto.SHA256Hex([]byte(notice.IdempotencyKey)), crypto.SHA256Hex(notice.Payload))
	if err != nil || len(receipts) != 1 || receipts[0].OutboxID == nil || *receipts[0].OutboxID != notice.ID {
		t.Fatal("first assigned owner has no distinct receipt")
	}
	f.respond(t, notice, "robin", "accept", "first-direct-accept", http.StatusOK)
	f.run(t)
	f.checkResponse(t, notice, "accepted", "robin")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("accepted request repeated")
	}
}

func TestServedExpiryFirstOwnerRespectsDisabledNotices(t *testing.T) {
	f, _ := firstOwnerWarning(t, false)
	f.reassign(t, f.ownerID)
	f.run(t)
	f.restart(t) // enabling now cannot create a request for an old group-only warning
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("retroactive personal delivery despite a group-only warning")
	}
}

func TestServedExpiryFirstOwnerRequiresLiveAttestationAndMembership(t *testing.T) {
	f, _ := firstOwnerWarning(t, true)
	id := servedCreateID(t, f.h, f.admin, "missing-attestation", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "Robin", "email": responseBackup, "application_id": "orders",
		"service": "orders", "environment": "drill", "business_unit": "commerce",
	})
	f.reassign(t, id)
	newOwner := f
	newOwner.ownerID = id
	newOwner.checkExpiryReadiness(t, "review_required", false, false)
	f.run(t)
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
	if err != nil || len(rows) != 1 || len(f.relay.envelopes) != 0 {
		t.Fatal("unattested owner received a request")
	}
	if code, _ := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/owners/"+id+"/attest", f.admin, "late-attest", map[string]any{}); code != http.StatusOK {
		t.Fatalf("attest first owner: %d", code)
	}
	newOwner.checkExpiryReadiness(t, "checked", true, false)
	if _, err := f.h.srv.runLifecycleAlertsOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	if first.ExpiryDue == nil || first.DeliveredAt != nil {
		t.Fatal("attestation should enable a queued, timed request")
	}
	f.offboard(t, "robin")
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	held := f.notice(t, first.IdempotencyKey)
	if held.LastError != "notification_expiry_contact_changed" || held.DeliveredAt != nil || len(f.relay.envelopes) != 0 {
		t.Fatal("offboarded owner retained access to first delivery")
	}
	f.respond(t, held, "review", "accept", "non-responder-accept", http.StatusForbidden)
	f.respond(t, held, "robin", "accept", "departed-accept", http.StatusUnauthorized)
	// Even an authenticated request already past HTTP admission must
	// recheck current membership under the command lock.
	err = f.h.srv.orch.RespondToExpiry(t.Context(), f.h.tenant, held.ID, f.h.srv.notifications.ExpiryOwners(), "robin", false)
	if !errors.Is(err, orchestrator.ErrExpiryResponder) {
		t.Fatalf("offboarded responder reached the decision: %v", err)
	}
	if row := f.notice(t, held.IdempotencyKey); row.Decision != "" || row.ExpiryDue == nil {
		t.Fatal("denied response consumed the timer or recorded a decision")
	}
}
