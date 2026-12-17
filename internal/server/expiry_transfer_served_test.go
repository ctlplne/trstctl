// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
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
