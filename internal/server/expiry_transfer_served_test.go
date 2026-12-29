// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A direct certificate transfer used to leave the former responder's
// Accept and Hand off buttons live until the next expiry sweep.
func TestServedExpiryTransferStopsOfferingFormerOwnerActions(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	token := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "alex", "notifications:read", "notifications:write")
	id := fmt.Sprint(shownOutboxID(f.h.tenant, first.ID))
	type notice struct {
		ID       string `json:"id"`
		Response struct {
			Assigned bool   `json:"assigned_to_you"`
			State    string `json:"state"`
			Deadline string `json:"due_at"`
		} `json:"response"`
	}
	check := func(want bool, state string) {
		t.Helper()
		for _, path := range []string{"/api/v1/notifications/" + id, "/api/v1/notifications?order=desc"} {
			status, body := secretsReq(t, f.h, http.MethodGet, path, token, nil)
			if status != http.StatusOK {
				t.Fatalf("notification read returned %d", status)
			}
			var row notice
			if path == "/api/v1/notifications/"+id {
				if err := json.Unmarshal(body, &row); err != nil {
					t.Fatal(err)
				}
			} else {
				var page struct {
					Items []notice `json:"items"`
				}
				if err := json.Unmarshal(body, &page); err != nil {
					t.Fatal(err)
				}
				for _, candidate := range page.Items {
					if candidate.ID == id {
						row = candidate
					}
				}
			}
			if row.ID != id || row.Response.Assigned != want || row.Response.State != state || row.Response.Deadline == "" {
				t.Errorf("notification %s: state=%q assigned=%t, want %s assigned=%t with original deadline", path, row.Response.State, row.Response.Assigned, state, want)
			}
		}
	}
	check(true, "waiting")
	replacement := f.transferOwner(t)
	f.reassign(t, replacement)
	check(false, "changed")
	f.respond(t, first, "alex", "accept", "old-owner-accept", http.StatusForbidden)
	f.respond(t, first, "alex", "handoff", "old-owner-pass", http.StatusForbidden)
	f.respond(t, first, "robin", "accept", "new-owner-old-notice", http.StatusForbidden)
	// Catch up on a new process, before the original deadline. No new
	// certificate, threshold change or request from the user is needed.
	f.restart(t)
	f.run(t)
	check(false, "changed")
	fresh := f.transferReceipt(t, first, replacement, responseBackup)
	if fresh.ExpiryDue == nil || !fresh.ExpiryDue.After(*first.ExpiryDue) {
		t.Fatal("replacement did not receive an independent deadline")
	}
	f.respond(t, fresh, "alex", "accept", "old-owner-new-notice", http.StatusForbidden)
	f.respond(t, fresh, "robin", "accept", "replacement-accept", http.StatusOK)
	f.advance(t, fresh.ExpiryDue.Add(time.Second))
	f.checkResponse(t, fresh, "accepted", "robin")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("accepted transfer sent duplicate mail")
	}
}

func TestServedExpiryTransferReconfirmNativeOwner(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	// This owner came from the certificate itself. No explicit inventory
	// override existed when the first request went out.
	f.reassign(t, f.ownerID)
	f.run(t)
	unchanged := f.notice(t, first.IdempotencyKey)
	if unchanged.ExpiryTransferred || unchanged.Decision != "" || first.ExpiryDue == nil || unchanged.ExpiryDue == nil ||
		!first.ExpiryDue.Equal(*unchanged.ExpiryDue) || len(f.relay.envelopes) != 0 {
		t.Fatal("confirming the original owner must not start a new response window")
	}
	f.respond(t, first, "alex", "accept", "confirmed-original", http.StatusOK)
}

func (f responseFixture) transferReceipt(t *testing.T, first store.NotificationOutboxRecord, owner, address string) store.NotificationOutboxRecord {
	t.Helper()
	changed := f.notice(t, first.IdempotencyKey)
	if changed.Decision != "changed" || changed.NextNoticeID == nil || changed.ExpiryDue != nil || string(changed.Payload) != string(first.Payload) {
		t.Fatalf("transfer did not retire and link old notice: decision=%q linked=%v", changed.Decision, changed.NextNoticeID != nil)
	}
	row, err := f.h.store.GetNotificationOutbox(t.Context(), f.h.tenant, *changed.NextNoticeID)
	if err != nil {
		t.Fatal(err)
	}
	var a notify.Alert
	if json.Unmarshal(row.Payload, &a) != nil || a.OwnerID != owner || a.CertificateID != f.cert.ID || a.Response == nil ||
		a.Recipient == nil || a.Recipient.Kind != "certificate_owner" || a.Response.Position != 0 ||
		strings.Contains(string(row.Payload), "@") || row.ID == first.ID || row.ResponderRef == "" {
		t.Fatal("replacement notice has wrong owner, identity, contact or exposed private data")
	}
	return f.checkFollowup(t, row.IdempotencyKey, address)
}

func (f responseFixture) transferOwner(t *testing.T) string {
	t.Helper()
	replacement := servedCreateID(t, f.h, f.admin, "transfer-robin", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "Robin", "email": responseBackup, "application_id": "orders", "service": "orders", "environment": "drill", "business_unit": "commerce",
	})
	if code, _ := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/owners/"+replacement+"/attest", f.admin, "transfer-attest", map[string]any{}); code != http.StatusOK {
		t.Fatalf("attest replacement: %d", code)
	}
	return replacement
}

func (f responseFixture) reassign(t *testing.T, replacement string) {
	t.Helper()
	if _, err := f.h.srv.orch.AssignOwnership(t.Context(), f.h.tenant, replacement, []string{"certificate/" + f.cert.ID}, "transfer the on-call rotation", "review"); err != nil {
		t.Fatal(err)
	}
}

// Acknowledging an incident is a decision by one person, not permanent
// coverage for every future owner of that certificate.
func TestServedExpiryTransferAfterAcceptance(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "accepted-first", http.StatusOK)
	f.checkResponse(t, first, "accepted", "alex")
	f.reassign(t, f.ownerID)
	f.advance(t, first.ExpiryDue.Add(time.Second))
	if len(f.relay.envelopes) != 0 {
		t.Fatal("confirming the owner restarted an accepted incident")
	}
	f.checkResponse(t, first, "accepted", "alex")
	replacement := f.transferOwner(t)
	f.reassign(t, replacement)
	f.checkResponse(t, first, "changed", "alex")
	f.respond(t, first, "alex", "handoff", "former-owner-after-accept", http.StatusForbidden)
	f.restart(t)
	f.run(t)
	if n := len(f.relay.envelopes); n != 1 {
		t.Fatalf("after acceptance and reassignment got %d fresh deliveries, want exactly one for the replacement", n)
	}
	fresh := f.transferReceipt(t, first, replacement, responseBackup)
	f.respond(t, fresh, "alex", "accept", "departed-responder", http.StatusForbidden)
	f.respond(t, fresh, "robin", "accept", "incoming-responder", http.StatusOK)
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.advance(t, fresh.ExpiryDue.Add(time.Second))
	f.checkResponse(t, fresh, "accepted", "robin")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("repeat sweep or replay duplicated an accepted transfer")
	}

	// The projected decision now points at a new notice. Verify the log
	// still proves who accepted first, why it moved, and who took over.
	var decisions []store.ExpiryDecision
	if err := f.h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.TenantID != f.h.tenant || e.Type != projections.EventExpiryResponse {
			return nil
		}
		var d store.ExpiryDecision
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return err
		}
		if d.CertificateID == f.cert.ID {
			decisions = append(decisions, d)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 3 || decisions[0].State != "accepted" || decisions[0].ActorRef != first.ResponderRef || decisions[0].NoticeKey != first.IdempotencyKey ||
		decisions[1].State != "changed" || decisions[1].ActorRef != "" || decisions[1].NoticeKey != first.IdempotencyKey || decisions[1].NextKey != fresh.IdempotencyKey ||
		decisions[2].State != "accepted" || decisions[2].NoticeKey != fresh.IdempotencyKey || decisions[2].ActorRef != fresh.ResponderRef {
		t.Fatal("missing or misattributed acceptance and transfer history")
	}
}

// A transfer can occur before anyone clicks Accept. If the new owner is
// still waiting for attestation, the original deadline must not drop the case.
func TestServedExpiryPendingTransferWaitsForAttestation(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	replacement := servedCreateID(t, f.h, f.admin, "pending-owner", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "Incoming", "email": responseBackup, "application_id": "orders", "service": "orders", "environment": "drill", "business_unit": "commerce",
	})
	f.reassign(t, replacement)
	f.run(t)
	f.respond(t, first, "alex", "accept", "past-respondent", http.StatusForbidden)
	f.respond(t, first, "robin", "accept", "incoming-old-link", http.StatusForbidden)
	f.checkResponse(t, first, "changed", "")
	f.advance(t, first.ExpiryDue.Add(time.Second))
	if len(f.relay.envelopes) != 0 {
		t.Fatal("unverified replacement or previous backup was contacted")
	}
	prior := f.notice(t, first.IdempotencyKey)
	if prior.Decision != "changed" || prior.NextNoticeID != nil || prior.ExpiryDue != nil {
		t.Fatal("retired link must stay closed while the replacement is unverified")
	}
	if _, err := outboxgc.New(f.h.store, time.Nanosecond).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.notice(t, first.IdempotencyKey).ID != first.ID {
		t.Fatal("collection lost the pending transfer")
	}
	f.restart(t)
	if code, _ := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/owners/"+replacement+"/attest", f.admin, "verify-incoming", map[string]any{}); code != http.StatusOK {
		t.Fatalf("attest replacement: %d", code)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	for range 2 {
		go func() { <-start; _, err := f.h.srv.runLifecycleAlertsOnce(t.Context()); done <- err }()
	}
	close(start)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	f.run(t)
	if n := len(f.relay.envelopes); n != 1 {
		t.Fatalf("pending transfer after attestation sent %d messages, want one request for the incoming owner", n)
	}
	fresh := f.transferReceipt(t, first, replacement, responseBackup)
	f.respond(t, fresh, "alex", "accept", "former-responder", http.StatusForbidden)
	f.respond(t, fresh, "robin", "accept", "new-responder", http.StatusOK)
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.checkResponse(t, fresh, "accepted", "robin")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("replay duplicated the new request")
	}
}

func TestServedExpiryAcceptedTransferWaitsForAttestation(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "before-late-transfer", http.StatusOK)
	replacement := servedCreateID(t, f.h, f.admin, "late-owner", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "On-call", "email": responseBackup, "application_id": "orders", "service": "orders", "environment": "drill", "business_unit": "commerce",
	})
	f.reassign(t, replacement)
	f.run(t)
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("unattested owner received a new request")
	}
	f.checkResponse(t, first, "changed", "alex")
	if prior := f.notice(t, first.IdempotencyKey); prior.Decision != "accepted" || prior.NextNoticeID != nil || prior.ExpiryDue != nil {
		t.Fatal("an unverified assignment discarded or forwarded the previous acceptance")
	}
	if code, _ := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/owners/"+replacement+"/attest", f.admin, "late-approval", map[string]any{}); code != http.StatusOK {
		t.Fatalf("attest replacement: %d", code)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := f.h.srv.runLifecycleAlertsOnce(t.Context())
			done <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	f.run(t)

	fresh := f.transferReceipt(t, first, replacement, responseBackup)
	f.respond(t, fresh, "robin", "accept", "after-late-transfer", http.StatusOK)
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("competing sweeps repeated a transfer")
	}
}

// Once all contacts missed the deadline, the team alert directs the operator
// to assign a responder. That change must create a fresh, personal decision
// even when the new owner was the last backup on the exhausted list.
func TestServedExpiryTransferAfterExhaustion(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	original := f.notice(t, "expiry-person:"+f.cert.ID)
	f.advance(t, original.ExpiryDue.Add(time.Second))
	backup := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.advance(t, backup.ExpiryDue.Add(time.Second))
	final := f.checkFollowup(t, "expiry-unanswered:"+f.cert.ID, responseTeam)
	f.checkResponse(t, backup, "exhausted", "")
	f.reassign(t, f.ownerID)
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("reconfirming the same owner repeated the unanswered request")
	}
	replacement := f.transferOwner(t)
	f.reassign(t, replacement)
	f.restart(t)
	f.run(t)
	if n := len(f.relay.envelopes); n != 1 {
		t.Fatalf("after exhaustion and reassignment got %d fresh deliveries, want exactly one for the new owner", n)
	}
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	var next store.NotificationOutboxRecord
	for _, row := range rows {
		if row.Destination == notify.DestinationExpiryOwner && row.ExpiryDue != nil {
			if next.ID != 0 {
				t.Fatal("duplicate personal deadline")
			}
			next = row
		}
	}
	var a notify.Alert
	if next.ID == 0 || next.ID == backup.ID || json.Unmarshal(next.Payload, &a) != nil || a.CertificateID != f.cert.ID || a.OwnerID != replacement || a.Response == nil || a.Response.Position != 0 || a.Response.AssignmentRef(f.h.tenant) == "" || strings.Contains(string(next.Payload), "@") {
		t.Fatal("missing independent request for new assignment")
	}
	f.checkFollowup(t, next.IdempotencyKey, responseBackup)
	prior := f.notice(t, backup.IdempotencyKey)
	if prior.Decision != "exhausted" || prior.NextNoticeID == nil || *prior.NextNoticeID != final.ID || string(f.notice(t, final.IdempotencyKey).Payload) != string(final.Payload) {
		t.Fatal("assignment rewrote the previous team's alert history")
	}
	f.respond(t, backup, "robin", "accept", "stale-exhausted", http.StatusForbidden)
	f.respond(t, next, "alex", "accept", "other-caller", http.StatusForbidden)
	f.respond(t, next, "robin", "accept", "new-owner-confirmation", http.StatusOK)
	f.reassign(t, replacement)
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.checkResponse(t, next, "accepted", "robin")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("duplicate after reconfirmation or replay")
	}
}

// A new binding is not itself authority to address the replacement.
// Wait for live attestation and then let competing sweeps claim it once.
func TestServedExpiryExhaustionWaitsForAttestedReplacement(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.advance(t, first.ExpiryDue.Add(time.Second))
	backup := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.advance(t, backup.ExpiryDue.Add(time.Second))
	f.checkFollowup(t, "expiry-unanswered:"+f.cert.ID, responseTeam)
	replacement := servedCreateID(t, f.h, f.admin, "late-owner", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "On-call", "email": responseBackup, "application_id": "orders", "service": "orders", "environment": "drill", "business_unit": "commerce",
	})
	f.reassign(t, replacement)
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("unattested owner received a new request")
	}
	if code, _ := secretsReqKey(t, f.h, http.MethodPost, "/api/v1/owners/"+replacement+"/attest", f.admin, "late-approval", map[string]any{}); code != http.StatusOK {
		t.Fatalf("attest replacement: %d", code)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			_, err := f.h.srv.runLifecycleAlertsOnce(t.Context())
			done <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	f.run(t)
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	var key string
	for _, row := range rows {
		if row.ExpiryDue != nil {
			if key != "" {
				t.Fatal("competing workers scheduled two personal requests")
			}
			key = row.IdempotencyKey
		}
	}
	if key == "" {
		t.Fatal("attestation did not resume the replacement request")
	}
	fresh := f.checkFollowup(t, key, responseBackup)
	f.advance(t, fresh.ExpiryDue.Add(time.Second))
	exhausted := f.notice(t, key)
	if exhausted.Decision != "exhausted" || exhausted.NextNoticeID == nil {
		t.Fatal("new owner inherited a previous terminal decision")
	}
	warning, err := f.h.store.GetNotificationOutbox(t.Context(), f.h.tenant, *exhausted.NextNoticeID)
	if err != nil {
		t.Fatal(err)
	}
	if warning.IdempotencyKey == "expiry-unanswered:"+f.cert.ID {
		t.Fatal("reused an old team warning")
	}
	f.checkFollowup(t, warning.IdempotencyKey, responseTeam)
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("missed deadlines automatically restarted the same chain")
	}
}

func TestServedExpiryTransferRoundTrip(t *testing.T) {
	f := setupWritableResponder(t)
	f.reassign(t, f.ownerID)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.reassign(t, f.ownerID)
	f.run(t)
	f.checkResponse(t, first, "waiting", "")
	again := f.notice(t, first.IdempotencyKey)
	if len(f.relay.envelopes) != 0 || first.ExpiryDue == nil || again.ExpiryDue == nil || !first.ExpiryDue.Equal(*again.ExpiryDue) {
		t.Fatal("reconfirming ownership reset the deadline or repeated delivery")
	}
	// The certificate goes away and comes back before the next sweep.
	// Comparing owner IDs alone would revive the earlier action and mail.
	f.reassign(t, f.transferOwner(t))
	f.reassign(t, f.ownerID)
	f.respond(t, first, "alex", "accept", "retired-owner-link", http.StatusForbidden)
	err := f.h.srv.notifications.DispatchMessage(t.Context(), notify.DeliveryMessage{TenantID: f.h.tenant, Destination: first.Destination, IdempotencyKey: first.IdempotencyKey, Payload: first.Payload, OutboxID: first.ID})
	if err == nil || len(f.relay.envelopes) != 0 {
		t.Fatal("a superseded message remained deliverable")
	}
	f.run(t)
	fresh := f.transferReceipt(t, first, f.ownerID, responseOwner)
	f.respond(t, fresh, "alex", "handoff", "fresh-backup", http.StatusOK)
	f.run(t)
	forward := f.notice(t, fresh.IdempotencyKey)
	if forward.NextNoticeID == nil {
		t.Fatal("no link to replacement backup")
	}
	next, err := f.h.store.GetNotificationOutbox(t.Context(), f.h.tenant, *forward.NextNoticeID)
	if err != nil {
		t.Fatal(err)
	}
	backup := f.checkFollowup(t, next.IdempotencyKey, responseBackup)
	f.respond(t, backup, "robin", "accept", "backup-accepts", http.StatusOK)
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.checkResponse(t, first, "changed", "")
	f.checkResponse(t, fresh, "handed_off", "alex")
	f.checkResponse(t, backup, "accepted", "robin")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("projection replay resent a transfer")
	}
}
