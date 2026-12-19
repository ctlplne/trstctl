// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/webhook"
	"trstctl.com/trstctl/internal/store"
)

func TestServedExpiryInterimLegacyTeamWebhookPrivacy(t *testing.T) {
	secret := []byte("synthetic-coverage-fixture")
	sink := newServedWebhookSink(t, secret)
	d := notify.NewDispatcher(webhook.New(sink.URL(), secret, webhook.WithHTTPClient(sink.Client())))
	for _, assigned := range []bool{false, true} {
		alert := notify.Alert{TenantID: "tenant-a", Kind: notify.KindCertificateExpiry, CertificateID: "test-leaf", Subject: responseName, EscalationRecipients: []notify.AlertRecipient{{Kind: "approver", Email: responseApprover, Subject: "review", Roles: []string{"admin"}}}}
		if assigned {
			alert.OwnerID = "direct"
		}
		payload, err := json.Marshal(alert)
		if err != nil {
			t.Fatal(err)
		}
		before := crypto.SHA256Hex(payload)
		if err = d.DispatchMessage(t.Context(), notify.DeliveryMessage{TenantID: alert.TenantID, Destination: notify.DestinationExpiry, IdempotencyKey: "expiry:" + before, Payload: payload}); err != nil {
			t.Fatal(err)
		}
		got := sink.LastAlert()
		if got.CertificateID != alert.CertificateID || got.Subject != responseName || crypto.SHA256Hex(payload) != before {
			t.Fatal("lost evidence or changed original alert")
		}
		if assigned && (len(got.EscalationRecipients) != 1 || got.EscalationRecipients[0].Email != responseApprover) {
			t.Fatal("removed assigned escalation")
		}
		if !assigned && len(got.EscalationRecipients) != 0 {
			t.Fatal("unassigned certificate disclosed unrelated staff in the webhook")
		}
	}
}

const interimPath = "/api/v1/ownership/expiry-coverage"

type interimView struct {
	Responder string `json:"responder_id"`
	Revision  string `json:"revision"`
}

func interimUpdate(t *testing.T, f responseFixture, action, id, rev, key string, want int) interimView {
	t.Helper()
	body := map[string]any{"action": action, "responder_id": id, "previous_revision": rev}
	code, b := secretsReqKey(t, f.h, http.MethodPut, interimPath, f.admin, key, body)
	if code != want {
		t.Fatalf("updating interim coverage: got %d, want %d", code, want)
	}
	var v interimView
	if want == 200 && (json.Unmarshal(b, &v) != nil || v.Responder != id || v.Revision == "" || strings.Contains(string(b), "@")) {
		t.Fatal("expected saved revision and responder ID without contact details")
	}
	return v
}

func eligibleInterim(t *testing.T, f responseFixture) {
	t.Helper()
	if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: "alex", DisplayName: "alex", Email: responseOwner, Roles: []string{"operator"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
}

func TestServedExpiryInterimLateCoverageAndPermanentAssignment(t *testing.T) {
	f, team := firstOwnerWarning(t, true)
	eligibleInterim(t, f)
	v := interimUpdate(t, f, "assign", f.ownerID, "", "cover", 200)
	if got := interimUpdate(t, f, "assign", f.ownerID, "", "cover", 200); got != v {
		t.Fatal("replay changed the responder revision")
	}
	f.restart(t)
	f.run(t)
	first := f.checkFollowup(t, "expiry-person:"+f.cert.ID, responseOwner)
	var a notify.Alert
	if json.Unmarshal(first.Payload, &a) != nil || a.Response == nil || a.Response.Ownership == nil || !strings.Contains(a.Detail, "interim") || strings.Contains(a.Detail, "You own") || strings.Contains(string(first.Payload), "@") || first.ExpiryDue == nil {
		t.Fatal("expected one private, time-bound interim request without claiming ownership")
	}
	cert, err := f.h.store.GetCertificate(t.Context(), f.h.tenant, f.cert.ID)
	if err != nil || cert.OwnerID != nil {
		t.Fatal("interim coverage hid the missing permanent assignment")
	}
	f.respond(t, first, "robin", "accept", "wrong", 403)
	f.respond(t, first, "alex", "accept", "right", 200)
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	f.restart(t)
	f.run(t)
	f.checkResponse(t, first, "accepted", "alex")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("replay repeated delivery")
	}
	permanent := f.transferOwner(t)
	f.reassign(t, permanent)
	f.respond(t, first, "alex", "handoff", "previous", 403)
	f.run(t)
	fresh := f.transferReceipt(t, first, permanent, responseBackup)
	f.respond(t, fresh, "robin", "accept", "permanent", 200)
	f.advance(t, fresh.ExpiryDue.Add(time.Second))
	f.checkResponse(t, fresh, "accepted", "robin")
	if len(f.relay.envelopes) != 0 || string(f.notice(t, team.IdempotencyKey).Payload) != string(team.Payload) {
		t.Fatal("changed or repeated an existing receipt")
	}
}

func TestServedExpiryInterimRequiresAuthorityAndWorkingPair(t *testing.T) {
	f := setupExpiryAssignment(t, true, false)
	write := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "review", "owners:write", "owners:read")
	code, _ := secretsReqKey(t, f.h, http.MethodPut, interimPath, write, "forbidden", map[string]any{"action": "assign", "responder_id": f.ownerID})
	if code != 403 {
		t.Fatalf("owner editor alone returned %d", code)
	}
	interimUpdate(t, f, "assign", f.ownerID, "", "viewer", 422)
	eligibleInterim(t, f)
	interimUpdate(t, f, "assign", f.transferOwner(t), "", "no-backup", 422)
	v := interimUpdate(t, f, "assign", f.ownerID, "", "eligible", 200)
	interimUpdate(t, f, "clear", "", "", "outdated", 409)
	code, b := secretsReq(t, f.h, http.MethodGet, interimPath, f.admin, nil)
	var got interimView
	if code != 200 || json.Unmarshal(b, &got) != nil || got != v {
		t.Fatalf("read after stale change returned %d or a different assignment", code)
	}
	interimUpdate(t, f, "clear", "", v.Revision, "clear", 200)
	f.run(t)
	if n := len(f.relay.envelopes); n != 1 {
		t.Fatalf("disabled coverage sent %d messages", n)
	}
	if got := (<-f.relay.envelopes).recipients; len(got) != 1 || got[0] != "<"+responseTeam+">" {
		t.Fatal("expected only team delivery")
	}
}

// The private notice must identify the interim responder, while the
// team receipt must preserve the fact that the certificate is unassigned.
func checkInitialInterim(t *testing.T, f responseFixture) {
	t.Helper()
	if n := len(f.relay.envelopes); n != 2 {
		t.Fatalf("got %d messages for the team and interim responder", n)
	}
	seen := map[string]bool{}
	for range 2 {
		capture := <-f.relay.envelopes
		msg, err := mail.ReadMessage(strings.NewReader(capture.message))
		if err != nil {
			t.Fatal(err)
		}
		to, err := msg.Header.AddressList("To")
		if err != nil || len(to) != 1 || len(capture.recipients) != 1 || capture.recipients[0] != "<"+to[0].Address+">" || seen[to[0].Address] {
			t.Fatal("wrong or duplicate recipient")
		}
		seen[to[0].Address] = true
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil || !strings.Contains(string(body), responseName) || !strings.Contains(string(body), f.cert.Serial) {
			t.Fatal("missing certificate evidence")
		}
		if to[0].Address == responseOwner && (!strings.Contains(string(body), "interim responder") || strings.Contains(string(body), "You own") || strings.Contains(string(body), responseTeam)) {
			t.Fatal("unclear interim mail or leaked group contact")
		}
	}
	if !seen[responseOwner] || !seen[responseTeam] {
		t.Fatal("expected only team and interim responder")
	}
	for _, key := range []string{"expiry:", "expiry-person:"} {
		row := f.notice(t, key+f.cert.ID)
		receipts, err := f.h.store.ListNotificationDeliveryReceipts(t.Context(), f.h.tenant, row.Destination, crypto.SHA256Hex([]byte(row.IdempotencyKey)), crypto.SHA256Hex(row.Payload))
		if err != nil || row.Status != "sent" || len(receipts) != 1 || receipts[0].OutboxID == nil || *receipts[0].OutboxID != row.ID || receipts[0].Channel != "email" {
			t.Fatal("missing independent delivery receipt")
		}
		var a notify.Alert
		if json.Unmarshal(row.Payload, &a) != nil || a.CertificateID != f.cert.ID || strings.Contains(string(row.Payload), "@") {
			t.Fatal("incorrect or exposed recipient")
		}
		if key == "expiry:" && (a.Recipient != nil || a.Response != nil || a.OwnerID != "") {
			t.Fatal("the group receipt claims a permanent owner")
		}
		if key == "expiry-person:" && (a.Recipient == nil || a.OwnerID != f.ownerID || a.Response == nil || a.Response.Ownership == nil || !a.Response.Ownership.Interim || receipts[0].RoutingSource != "named_recipient") {
			t.Fatal("missing interim response binding")
		}
	}
}

func TestServedExpiryInterimDeadlineThenSamePersonOwnsCertificate(t *testing.T) {
	f := setupExpiryAssignment(t, true, false)
	eligibleInterim(t, f)
	v := interimUpdate(t, f, "assign", f.ownerID, "", "assign", 200)
	f.run(t)
	checkInitialInterim(t, f)
	original := f.notice(t, "expiry-person:"+f.cert.ID)
	if original.ExpiryDue == nil {
		t.Fatal("no deadline")
	}
	if got := interimUpdate(t, f, "assign", f.ownerID, v.Revision, "confirm", 200); got != v {
		t.Fatal("reconfirming coverage restarted the response window")
	}
	f.advance(t, original.ExpiryDue.Add(time.Second))
	row := f.notice(t, original.IdempotencyKey)
	if row.NextNoticeID == nil {
		t.Fatal("missed interim deadline did not alert backup")
	}
	next, err := f.h.store.GetNotificationOutbox(t.Context(), f.h.tenant, *row.NextNoticeID)
	if err != nil {
		t.Fatal(err)
	}
	backup := f.checkFollowup(t, next.IdempotencyKey, responseBackup)
	var alert notify.Alert
	if json.Unmarshal(backup.Payload, &alert) != nil || !strings.Contains(alert.Detail, "interim backup") || strings.Contains(alert.Detail, "You own") {
		t.Fatal("backup was not told that permanent ownership is missing")
	}
	f.respond(t, backup, "robin", "accept", "accept-backup", 200)
	permanent := f.transferOwner(t)
	f.reassign(t, permanent)
	f.respond(t, backup, "robin", "handoff", "old-backup", 403)
	f.run(t)
	fresh := f.transferReceipt(t, backup, permanent, responseBackup)
	if json.Unmarshal(fresh.Payload, &alert) != nil || strings.Contains(alert.Detail, "interim") {
		t.Fatal("permanent owner still shown as temporary")
	}
	f.respond(t, fresh, "robin", "accept", "accept-permanent", 200)
}

func TestServedExpiryInterimShowsUnassignedThroughExhaustion(t *testing.T) {
	f := setupExpiryAssignment(t, true, false)
	eligibleInterim(t, f)
	interimUpdate(t, f, "assign", f.ownerID, "", "cover-exhaust", 200)
	f.run(t)
	checkInitialInterim(t, f)
	checkOwner := func(row store.NotificationOutboxRecord, want string) {
		t.Helper()
		code, raw := secretsReq(t, f.h, http.MethodGet, fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(f.h.tenant, row.ID)), f.admin, nil)
		var view notify.Alert
		if code != http.StatusOK || json.Unmarshal(raw, &view) != nil || view.CertificateID != f.cert.ID {
			t.Fatal("could not read the same certificate alert")
		}
		if view.OwnerID != want || (want == "" && (view.OwnerName != "" || view.OwnerEmail != "" || len(view.EscalationRecipients) != 0)) {
			t.Error("alert presents a temporary responder as the permanent certificate owner")
		}
	}
	advance := func(row store.NotificationOutboxRecord, email string) store.NotificationOutboxRecord {
		t.Helper()
		if row.ExpiryDue == nil {
			t.Fatal("no reply deadline")
		}
		f.advance(t, row.ExpiryDue.Add(time.Second))
		after := f.notice(t, row.IdempotencyKey)
		if after.NextNoticeID == nil {
			t.Fatal("no followup after the deadline")
		}
		next, err := f.h.store.GetNotificationOutbox(t.Context(), f.h.tenant, *after.NextNoticeID)
		if err != nil {
			t.Fatal(err)
		}
		return f.checkFollowup(t, next.IdempotencyKey, email)
	}
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	checkOwner(first, "")
	backup := advance(first, responseBackup)
	checkOwner(backup, "")
	team := advance(backup, responseTeam)
	checkOwner(team, "")
	var warning notify.Alert
	if json.Unmarshal(team.Payload, &warning) != nil || warning.OwnerID != "" || !strings.Contains(warning.Detail, "no permanent owner") || strings.Contains(warning.Detail, "Contact the current owner") {
		t.Error("final group warning misstates ownership")
	}
	f.checkResponse(t, backup, "exhausted", "")
	f.restart(t)
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("restart repeated an exhausted notice")
	}
	permanent := f.transferOwner(t)
	f.reassign(t, permanent)
	f.run(t)
	// The personal backup links to the final team notice. The new owner
	// starts an independent chain after that immutable team receipt.
	prior := f.notice(t, backup.IdempotencyKey)
	if prior.NextNoticeID == nil || *prior.NextNoticeID != team.ID || string(f.notice(t, team.IdempotencyKey).Payload) != string(team.Payload) {
		t.Fatal("changed the original escalation history")
	}
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, team.ID, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Destination != notify.DestinationExpiryOwner || rows[0].ExpiryDue == nil {
		t.Fatal("expected exactly one new personal request after permanent assignment")
	}
	fresh := f.checkFollowup(t, rows[0].IdempotencyKey, responseBackup)
	var message notify.Alert
	if json.Unmarshal(fresh.Payload, &message) != nil || message.Response == nil || message.Response.Ownership == nil || message.Response.Ownership.Interim || message.Response.Position != 0 || fresh.IdempotencyKey != "expiry-reassigned:"+f.cert.ID+":"+message.Response.AssignmentRef(f.h.tenant) {
		t.Fatal("new request was not bound to the new permanent assignment")
	}
	checkOwner(fresh, permanent)
	checkOwner(first, "")
	f.respond(t, fresh, "robin", "accept", "after-interim-exhaustion", 200)
}

func TestServedExpiryInterimClearedShiftCannotReuseOldLink(t *testing.T) {
	f := setupExpiryAssignment(t, true, false)
	eligibleInterim(t, f)
	v := interimUpdate(t, f, "assign", f.ownerID, "", "assign", 200)
	f.run(t)
	checkInitialInterim(t, f)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	cleared := interimUpdate(t, f, "clear", "", v.Revision, "clear", 200)
	f.respond(t, first, "alex", "accept", "old-after-clear", 403)
	f.run(t)
	if n := len(f.relay.envelopes); n != 0 {
		t.Fatalf("delivered %d personal alerts during a gap", n)
	}
	v2 := interimUpdate(t, f, "assign", f.ownerID, cleared.Revision, "reactivate", 200)
	if v2.Revision == v.Revision {
		t.Fatal("reused an obsolete shift")
	}
	f.respond(t, first, "alex", "accept", "old-after-restore", 403)
	f.restart(t)
	f.run(t)
	fresh := f.transferReceipt(t, first, f.ownerID, responseOwner)
	f.respond(t, fresh, "alex", "accept", "new-shift", 200)
}

func TestServedExpiryInterimDoesNotDisplaceAssignedOwner(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	before := f.notice(t, "expiry-person:"+f.cert.ID)
	v := interimUpdate(t, f, "assign", f.ownerID, "", "coverage", 200)
	f.run(t)
	interimUpdate(t, f, "clear", "", v.Revision, "disable", 200)
	f.restart(t)
	f.run(t)
	after := f.notice(t, before.IdempotencyKey)
	if after.ExpiryTransferred || after.NextNoticeID != nil || len(f.relay.envelopes) != 0 || !after.ExpiryDue.Equal(*before.ExpiryDue) {
		t.Fatal("interim coverage interfered with a permanent assignment")
	}
	f.respond(t, after, "alex", "accept", "owner-unchanged", 200)
}
