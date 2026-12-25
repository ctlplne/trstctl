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

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	responseOwner    = "alex@drill.example"
	responseBackup   = "robin@drill.example"
	responseApprover = "review@drill.example"
	responseTeam     = "platform@drill.example"
	responseName     = "orders-expiring.drill.example"
)

type responseFixture struct {
	h       *servedHarness
	relay   *p15SMTPRelay
	cert    store.Certificate
	ownerID string
	admin   string
}

func setupExpiryResponse(t *testing.T, enabled bool) responseFixture {
	t.Helper()
	return setupExpiryAssignment(t, enabled, true)
}

func setupExpiryAssignment(t *testing.T, enabled, assigned bool) responseFixture {
	t.Helper()
	relay := startSMTPRelayCapture(t, make(chan smtpCapture, 8))
	cfg := config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: relay.addr, From: "alerts@drill.example", To: []string{responseTeam}, NamedRecipients: true, CertificateOwnerNotices: enabled, NamedRecipientDomains: []string{"drill.example"}}}
	channels, err := notificationChannelsFromConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleAlertBefore = 7 * 24 * time.Hour
		d.NotificationChannels = channels
		d.CertificateOwnerNotices = cfg.Email.CertificateOwnerNotices
	})
	for _, person := range []struct{ subject, email, role string }{{"alex", responseOwner, "viewer"}, {"robin", responseBackup, "operator"}, {"review", responseApprover, "admin"}} {
		if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, store.TenantMember{Subject: person.subject, DisplayName: person.subject, Email: person.email, Roles: []string{person.role}, Source: "manual"}); err != nil {
			t.Fatal(err)
		}
	}
	tok := seedScopedTokenSubject(t, h.store, h.tenant, "review", "owners:read", "owners:write", "notifications:read", "notifications:write")
	owner := servedCreateID(t, h, tok, "drill-owner", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "Alex", "email": responseOwner, "application_id": "orders", "service": "orders", "environment": "drill", "business_unit": "commerce", "escalation_chain": []string{"robin"},
	})
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/owners/"+owner+"/attest", tok, "drill-attest", map[string]any{})
	var decision struct {
		Current bool `json:"ownership_current"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &decision) != nil || !decision.Current {
		t.Fatalf("attest owner = %d current=%v", status, decision.Current)
	}
	initialOwner := owner
	if !assigned {
		initialOwner = ""
	}
	cert := signedNotificationCertificate(t, h, initialOwner, responseName, 5*24*time.Hour)
	return responseFixture{h, relay, cert, owner, tok}
}

func (f responseFixture) run(t *testing.T) {
	t.Helper()
	if _, err := f.h.srv.RunLifecycleOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (f responseFixture) checkMail(t *testing.T, team, owner, backup int) {
	t.Helper()
	f.checkDelivery(t, team, owner, backup, team+owner+backup, 0)
}

// A held personal message must keep its owner binding but have no receipt.
// A second scan sends no new mail and must preserve all existing receipts.
func (f responseFixture) checkDelivery(t *testing.T, team, owner, backup, wantSent, wantHeld int) {
	t.Helper()
	counts := map[string]int{}
	for len(f.relay.envelopes) > 0 {
		capture := <-f.relay.envelopes
		msg, err := mail.ReadMessage(strings.NewReader(capture.message))
		if err != nil {
			t.Fatal(err)
		}
		to, err := msg.Header.AddressList("To")
		if err != nil || len(to) != 1 {
			t.Fatalf("invalid recipient count %d", len(to))
		}
		address := to[0].Address
		switch address {
		case responseTeam, responseOwner, responseBackup:
		default:
			t.Fatal("unexpected mailbox")
		}
		if len(capture.recipients) != 1 || capture.recipients[0] != "<"+address+">" {
			t.Fatal("SMTP envelope does not match the single intended recipient")
		}
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil || !strings.Contains(string(body), responseName) || !strings.Contains(string(body), f.cert.Serial) {
			t.Fatal("notice did not identify the exact expiring certificate")
		}
		if address != responseTeam && (strings.Contains(string(body), responseApprover) || strings.Contains(string(body), responseTeam)) {
			t.Fatal("personal notice copied unrelated contacts")
		}
		counts[address]++
	}
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	sent, prior, held := 0, 0, 0
	for _, row := range rows {
		var alert notify.Alert
		if err := json.Unmarshal(row.Payload, &alert); err != nil {
			t.Fatal(err)
		}
		if alert.CertificateID != f.cert.ID {
			continue
		}
		if row.Status == "sent" {
			sent++
			receipts, err := f.h.store.ListNotificationDeliveryReceipts(t.Context(), f.h.tenant, row.Destination, crypto.SHA256Hex([]byte(row.IdempotencyKey)), crypto.SHA256Hex(row.Payload))
			if err != nil || len(receipts) != 1 || receipts[0].OutboxID == nil || *receipts[0].OutboxID != row.ID || receipts[0].Channel != "email" {
				t.Fatal("missing distinct email receipt bound to this outbox entry")
			}
			switch row.Destination {
			case notify.DestinationExpiry:
				if row.IdempotencyKey != "expiry:"+f.cert.ID || alert.Recipient != nil {
					t.Fatal("team expiry identity changed")
				}
			case notify.DestinationExpiryOwner:
				status, body := secretsReq(t, f.h, http.MethodGet, fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(f.h.tenant, row.ID)), f.admin, nil)
				var detail struct {
					Deliveries []struct {
						ID     string `json:"id"`
						Source string `json:"routing_source"`
					} `json:"deliveries"`
				}
				if status != http.StatusOK || json.Unmarshal(body, &detail) != nil || len(detail.Deliveries) != 1 || detail.Deliveries[0].Source != "named_recipient" || detail.Deliveries[0].ID != receipts[0].ID || strings.Contains(string(body), "@drill.example") {
					t.Fatalf("notification detail failed to retain a private named receipt (HTTP %d): %s", status, body)
				}
				if row.IdempotencyKey != "expiry-person:"+f.cert.ID || alert.Recipient == nil || alert.Recipient.Subject == "" || strings.Contains(string(row.Payload), "@") || len(alert.EscalationRecipients) != 0 || receipts[0].RoutingSource != "named_recipient" {
					t.Fatal("personal delivery has no binding or exposed contact data")
				}
			default:
				t.Fatal("unexpected expiry route")
			}
		} else {
			held++
			receipts, err := f.h.store.ListNotificationDeliveryReceipts(t.Context(), f.h.tenant, row.Destination, crypto.SHA256Hex([]byte(row.IdempotencyKey)), crypto.SHA256Hex(row.Payload))
			if err != nil || len(receipts) != 0 || row.Destination != notify.DestinationExpiryOwner || row.LastError != "notification_expiry_contact_changed" || row.DeliveredAt != nil {
				t.Fatalf("invalid held delivery, status=%s reason=%s receipts=%d", row.Status, row.LastError, len(receipts))
			}
		}
		if alert.OwnerID == f.ownerID {
			prior++
		}
	}
	t.Logf("expiry evidence: matching messages marked sent=%d with owner metadata=%d, SMTP team=%d primary=%d backup=%d unrelated approver=%d", sent, prior, counts[responseTeam], counts[responseOwner], counts[responseBackup], counts[responseApprover])
	if sent != wantSent || held != wantHeld || prior != wantSent+wantHeld {
		t.Fatalf("wrong delivery counts, sent=%d held=%d owner references=%d", sent, held, prior)
	}
	if counts[responseTeam] != team || counts[responseOwner] != owner || counts[responseBackup] != backup || counts[responseApprover] != 0 || len(counts) > 3 {
		t.Fatalf("incorrect delivery, want team=%d primary=%d backup=%d approver=0", team, owner, backup)
	}
}

func (f responseFixture) expiryReadiness(t *testing.T, token string) map[string]any {
	t.Helper()
	status, body := secretsReq(t, f.h, http.MethodGet, "/api/v1/owners/"+f.ownerID, token, nil)
	var got struct {
		Route map[string]any `json:"expiry_readiness"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &got) != nil {
		t.Fatalf("get owner returned %d", status)
	}
	return got.Route
}

func (f responseFixture) checkExpiryReadiness(t *testing.T, status string, primary, backup bool) {
	t.Helper()
	got := f.expiryReadiness(t, f.admin)
	if len(got) != 3 || got["status"] != status || got["primary_eligible"] != primary || got["backup_eligible"] != backup {
		t.Fatalf("personal expiry eligibility should report only status and flags, want %s primary=%t backup=%t", status, primary, backup)
	}
}

// Losing access after accepting a warning cannot leave the case with a
// responder who can no longer act. A role update that preserves both grants
// must not page somebody else.
func TestServedExpiryAcceptedAccessLoss(t *testing.T) {
	f := setupWritableResponder(t)
	setRoles := func(subject, email string, roles ...string) {
		t.Helper()
		if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: subject, DisplayName: subject, Email: email, Roles: roles, Source: "manual"}); err != nil {
			t.Fatal(err)
		}
	}
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "first-owner", http.StatusOK)
	recorded := f.notice(t, first.IdempotencyKey)
	if recorded.DecidedAt == nil {
		t.Fatal("acceptance needs a timestamp")
	}
	setRoles("alex", responseOwner, "admin")
	f.run(t)
	f.checkResponse(t, first, "accepted", "alex")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("a valid role change started a second response")
	}
	setRoles("alex", responseOwner, "viewer")
	f.restart(t)
	f.run(t)
	if n := len(f.relay.envelopes); n != 1 {
		t.Fatalf("after acceptance and loss of write access got %d messages, want one for the backup", n)
	}
	backup := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.checkResponse(t, first, "escalated", "")
	assertHistory := func() {
		t.Helper()
		status, body := secretsReq(t, f.h, http.MethodGet, fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(f.h.tenant, first.ID)), f.admin, nil)
		var detail struct {
			Response struct {
				Accepted time.Time `json:"accepted_at"`
			} `json:"response"`
		}
		if status != http.StatusOK || json.Unmarshal(body, &detail) != nil || !detail.Response.Accepted.Equal(*recorded.DecidedAt) {
			t.Fatal("lost the previous responder's acceptance time")
		}
	}
	assertHistory()
	f.respond(t, backup, "robin", "accept", "backup-takes-over", http.StatusOK)
	f.checkResponse(t, backup, "accepted", "robin")
	setRoles("robin", responseBackup, "viewer")
	f.run(t)
	if len(f.relay.envelopes) != 1 {
		t.Fatal("lost backup permission did not reach the team exactly once")
	}
	capture := <-f.relay.envelopes
	if len(capture.recipients) != 1 || capture.recipients[0] != "<"+responseTeam+">" {
		t.Fatal("access loss sent to the wrong mailbox")
	}
	message, err := mail.ReadMessage(strings.NewReader(capture.message))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	if err != nil || !strings.Contains(string(body), f.cert.Serial) || !strings.Contains(string(body), "can no longer respond") || strings.Contains(string(body), "Nobody accepted") {
		t.Fatal("the final alert must explain lost responder access, not a missed deadline")
	}
	f.checkResponse(t, backup, "exhausted", "")
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	assertHistory()
	f.run(t)
	if len(f.relay.envelopes) != 0 {
		t.Fatal("duplicate mail after access loss")
	}
}

func TestServedExpiryAcceptedOffboard(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "before-departure", http.StatusOK)
	f.offboard(t, "alex")
	f.run(t)
	if n := len(f.relay.envelopes); n != 1 {
		t.Fatalf("after offboarding got %d messages, want one for the backup", n)
	}
	f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.checkResponse(t, first, "escalated", "")
}

func TestServedExpiryAcceptedRoleChange(t *testing.T) {
	f := setupWritableResponder(t)
	define := func(perms ...string) {
		t.Helper()
		if _, err := f.h.srv.orch.DefineTenantCustomRole(t.Context(), f.h.tenant, projections.TenantCustomRoleUpserted{Name: "responders", Permissions: perms}); err != nil {
			t.Fatal(err)
		}
	}
	define("notifications:read", "notifications:write")
	if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: "alex", DisplayName: "alex", Email: responseOwner, Roles: []string{"responders"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "before-role-change", http.StatusOK)
	define("notifications:read")
	f.run(t)
	if n := len(f.relay.envelopes); n != 1 {
		t.Fatalf("after removing response permission from a custom role got %d messages, want one for the backup", n)
	}
	f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.checkResponse(t, first, "escalated", "")
}

// An email route is not permission to act. Recheck the next person's
// current grants at the handoff, including after an acceptance.
func TestServedExpiryHandoffRequiresResponderRights(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	ctx := t.Context()
	tenant := f.h.tenant
	setRoles := func(roles ...string) {
		t.Helper()
		if _, err := f.h.srv.orch.UpsertTenantMember(ctx, tenant, store.TenantMember{Subject: "robin", DisplayName: "robin", Email: responseBackup, Roles: roles, Source: "manual"}); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(key, state, actor string) {
		t.Helper()
		body := f.respond(t, first, "alex", "handoff", key, http.StatusConflict)
		if !strings.Contains(string(body), "notification permissions") || strings.Contains(string(body), "robin") || strings.Contains(string(body), responseBackup) {
			t.Fatal("expected an actionable, non-identifying backup refusal")
		}
		f.checkResponse(t, first, state, actor)
		if err := f.h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if len(f.relay.envelopes) != 0 {
			t.Fatal("refused handoff sent email")
		}
		row := f.notice(t, first.IdempotencyKey)
		if row.NextNoticeID != nil || (state == "waiting" && (row.ExpiryDue == nil || !row.ExpiryDue.Equal(*first.ExpiryDue))) || (state == "accepted" && row.ExpiryDue != nil) {
			t.Fatal("refused handoff moved the existing request")
		}
	}
	setRoles("viewer")
	reject("viewer-while-open", "waiting", "")
	f.respond(t, first, "alex", "accept", "owner-accepted", http.StatusOK)
	reject("viewer-after-accept", "accepted", "alex")
	define := func(name string, perms ...string) {
		t.Helper()
		if _, err := f.h.srv.orch.DefineTenantCustomRole(ctx, tenant, projections.TenantCustomRoleUpserted{Name: name, Permissions: perms}); err != nil {
			t.Fatal(err)
		}
	}
	define("backup-reply", "notifications:write")
	setRoles("backup-reply")
	reject("cannot-read", "accepted", "alex")
	define("backup-read", "notifications:read")
	setRoles("backup-reply", "backup-read")
	define("backup-reply", "notifications:read")
	reject("revoked-custom-grant", "accepted", "alex")
	define("backup-reply", "notifications:write")
	f.respond(t, first, "alex", "handoff", "permissions-restored", http.StatusOK)
	f.respond(t, first, "alex", "handoff", "permissions-restored", http.StatusOK)
	f.checkResponse(t, first, "handed_off", "alex")
	if err := f.h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	next := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.respond(t, next, "robin", "accept", "can-now-accept", http.StatusOK)
	f.checkResponse(t, next, "accepted", "robin")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("repeated handoff sent duplicate email")
	}
}

func TestServedExpiryHandoffDuringBackupRoleChange(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "owner-accepted", http.StatusOK)
	payload, err := json.Marshal(projections.TenantMemberUpserted{Subject: "robin", Roles: []string{"viewer"}, Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	roleEvent := events.Event{ID: uuid.NewString(), Type: projections.EventTenantMemberUpserted, TenantID: f.h.tenant, SchemaVersion: 1, Time: time.Now().UTC().Truncate(time.Microsecond), Data: payload}
	if _, created, err := f.h.store.ClaimTenantMemberUpsertCommand(t.Context(), f.h.tenant, "robin", roleEvent, true); err != nil || !created {
		t.Fatalf("role change pending=%t err=%v", created, err)
	}
	f.respond(t, first, "alex", "handoff", "backup-change-in-progress", http.StatusConflict)
	f.checkResponse(t, first, "accepted", "alex")
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.notice(t, first.IdempotencyKey).NextNoticeID != nil || len(f.relay.envelopes) != 0 {
		t.Fatal("pending role change allowed transfer")
	}
}

// A contact stored in the directory is not evidence that a live member
// can be addressed. Compare the read-only check with the real SMTP relay.
func TestServedExpiryContactReadinessFollowsMembership(t *testing.T) {
	f := setupExpiryResponse(t, true)
	status, body := secretsReq(t, f.h, http.MethodGet, "/api/v1/owners", f.admin, nil)
	var directory struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &directory) != nil || len(directory.Items) == 0 {
		t.Fatal("missing owner directory")
	}
	found := false
	for _, entry := range directory.Items {
		if _, ok := entry["expiry_readiness"]; ok {
			t.Fatal("directory exposed recipient eligibility")
		}
		var id string
		if err := json.Unmarshal(entry["id"], &id); err != nil {
			t.Fatal("owner entry lacks identifier")
		}
		found = found || id == f.ownerID
	}
	if !found {
		t.Fatal("expected test owner in directory")
	}
	for _, scope := range [][]string{{"owners:read"}, {"owners:read", "notifications:read"}, {"owners:read", "owners:write"}} {
		if f.expiryReadiness(t, seedScopedToken(t, f.h.store, f.h.tenant, scope...)) != nil {
			t.Fatal("owner lookup disclosed private routing state to a restricted account")
		}
	}
	f.checkExpiryReadiness(t, "checked", true, true)
	f.offboard(t, "alex")
	f.checkExpiryReadiness(t, "checked", false, true)
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.relay.envelopes) != 0 {
		t.Fatal("a readiness check caused delivery")
	}
	f.run(t)
	f.checkMail(t, 1, 0, 1)
}

// An address that can receive mail need not belong to a member who can
// accept the request. Assess the first backup in order, not any later admin.
func TestServedExpirySeparatesMailAndResponderRoles(t *testing.T) {
	f := setupExpiryResponse(t, true)
	check := func(token string) map[string]string {
		t.Helper()
		code, raw := secretsReq(t, f.h, http.MethodGet, "/api/v1/owners/"+f.ownerID, token, nil)
		var record struct {
			Access map[string]string `json:"expiry_response_access"`
		}
		if code != 200 || json.Unmarshal(raw, &record) != nil {
			t.Fatalf("read owner status %d", code)
		}
		return record.Access
	}
	scope := []string{"owners:read", "owners:write", "notifications:read", "access:read"}
	inspector := seedScopedTokenSubject(t, f.h.store, f.h.tenant, "review", scope...)
	for _, scopes := range [][]string{scope[:3], {"access:read", "owners:read", "notifications:read"}, {"owners:read", "owners:write", "access:read"}} {
		if check(seedScopedTokenSubject(t, f.h.store, f.h.tenant, "review", scopes...)) != nil {
			t.Fatal("membership check exposed without all scopes")
		}
	}
	status, body := secretsReq(t, f.h, http.MethodGet, "/api/v1/owners", inspector, nil)
	if status != http.StatusOK || strings.Contains(string(body), "expiry_response_access") {
		t.Fatal("bulk directory exposed responder access")
	}
	expect := func(primary, backup string) {
		t.Helper()
		got := check(inspector)
		if len(got) != 2 || got["primary"] != primary || got["next_backup"] != backup {
			t.Errorf("want primary %s and backup %s, got %d fields and matching answers %t %t", primary, backup, len(got), got["primary"] == primary, got["next_backup"] == backup)
		}
	}
	f.checkExpiryReadiness(t, "checked", true, true)
	expect("missing", "granted")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("permission preview sent mail")
	}
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	r := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, r, "alex", "accept", "viewer-rejected-after-preview", http.StatusForbidden)
	f.checkResponse(t, r, "waiting", "")
	ctx := t.Context()
	tenant := f.h.tenant
	define := func(perms ...string) {
		t.Helper()
		if _, err := f.h.srv.orch.DefineTenantCustomRole(ctx, tenant, projections.TenantCustomRoleUpserted{Name: "response-duty", Permissions: perms}); err != nil {
			t.Fatal(err)
		}
	}
	define("notifications:write")
	if _, err := f.h.srv.orch.UpsertTenantMember(ctx, tenant, store.TenantMember{Subject: "robin", DisplayName: "robin", Email: responseBackup, Roles: []string{"response-duty"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	expect("missing", "missing")
	define("notifications:write", "notifications:read")
	expect("missing", "granted")
	if r.ExpiryDue == nil {
		t.Fatal("no response deadline")
	}
	f.restart(t)
	f.advance(t, *r.ExpiryDue)
	next := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.checkResponse(t, r, "escalated", "")
	define("notifications:read")
	expect("missing", "missing")
	f.respond(t, next, "robin", "accept", "backup-permission-removed", http.StatusForbidden)
	f.checkResponse(t, next, "waiting", "")
	define("notifications:read", "notifications:write")
	expect("missing", "granted")
	f.respond(t, next, "robin", "accept", "backup-authorized", http.StatusOK)
	f.checkResponse(t, next, "accepted", "robin")
	f.offboard(t, "alex")
	expect("unavailable", "granted")
	if len(f.relay.envelopes) != 0 {
		t.Fatal("role refresh sent more mail")
	}
}

func TestServedExpiryReachesVerifiedPersonOnce(t *testing.T) {
	f := setupExpiryResponse(t, true)
	f.checkExpiryReadiness(t, "checked", true, true)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	f.run(t)
	f.checkDelivery(t, 0, 0, 0, 2, 0)
}

func TestServedExpiryApproverSettingAloneNeverMailsOwner(t *testing.T) {
	f := setupExpiryResponse(t, false)
	f.checkExpiryReadiness(t, "disabled", false, false)
	f.run(t)
	f.checkMail(t, 1, 0, 0)
}

func (f responseFixture) offboard(t *testing.T, subject string) {
	t.Helper()
	if _, _, err := f.h.srv.orch.OffboardTenantMember(t.Context(), f.h.tenant, subject, "expiry drill"); err != nil {
		t.Fatal(err)
	}
}

func TestServedExpiryUsesFirstEligibleBackup(t *testing.T) {
	f := setupExpiryResponse(t, true)
	f.offboard(t, "alex")
	f.run(t)
	f.checkMail(t, 1, 0, 1)
}

func TestServedExpiryAmbiguousOwnerUsesBackup(t *testing.T) {
	f := setupExpiryResponse(t, true)
	if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: "second", DisplayName: "Second", Email: strings.ToUpper(responseOwner), Roles: []string{"viewer"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	f.checkExpiryReadiness(t, "checked", false, true)
	f.run(t)
	f.checkMail(t, 1, 0, 1)
}

func TestServedExpiryWarnsTeamWithoutEligibleMember(t *testing.T) {
	f := setupExpiryResponse(t, true)
	f.offboard(t, "alex")
	f.offboard(t, "robin")
	f.checkExpiryReadiness(t, "checked", false, false)
	f.run(t)
	f.checkMail(t, 1, 0, 0)
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.IdempotencyKey == "expiry:"+f.cert.ID && strings.Contains(string(r.Payload), "No eligible personal contact") {
			return
		}
	}
	t.Fatal("missing owner gap was not visible to team")
}

func TestServedExpiryOffboardAfterQueueBlocksOldDelivery(t *testing.T) {
	f := setupExpiryResponse(t, true)
	if _, err := f.h.srv.RunLifecycleOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.offboard(t, "alex")
	f.assertHeld(t)
}

func TestServedExpiryReassignmentCannotRedirectQueuedMail(t *testing.T) {
	f := setupExpiryResponse(t, true)
	if _, err := f.h.srv.RunLifecycleOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	id := servedCreateID(t, f.h, f.admin, "drill-replacement", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "Robin", "email": responseBackup, "application_id": "orders", "service": "orders", "environment": "drill", "business_unit": "commerce",
	})
	if _, err := f.h.srv.orch.AssignOwnership(t.Context(), f.h.tenant, id, []string{"certificate/" + f.cert.ID}, "drill handoff", "review"); err != nil {
		t.Fatal(err)
	}
	f.assertHeld(t)
}

func (f responseFixture) assertHeld(t *testing.T) {
	t.Helper()
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.checkDelivery(t, 1, 0, 0, 1, 1)
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.IdempotencyKey != "expiry-person:"+f.cert.ID {
			continue
		}
		if r.Status == "sent" || r.LastError != "notification_expiry_contact_changed" {
			t.Fatalf("stale contact status %s last error %s", r.Status, r.LastError)
		}
		err := f.h.srv.notifications.DispatchMessage(t.Context(), notify.DeliveryMessage{TenantID: f.h.tenant, Destination: r.Destination, IdempotencyKey: r.IdempotencyKey, Payload: r.Payload, OutboxID: r.ID})
		if err == nil {
			t.Fatal("retry should fail closed")
		}
		f.checkDelivery(t, 0, 0, 0, 1, 1)
		return
	}
	t.Fatal("missing held personal entry")
}

func TestServedExpiryRefusesOutOfPolicyBackup(t *testing.T) {
	f := setupExpiryResponse(t, true)
	f.offboard(t, "alex")
	if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: "robin", DisplayName: "Robin", Email: "robin@external.drill.example", Roles: []string{"operator"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	f.checkExpiryReadiness(t, "checked", false, false)
	f.run(t)
	f.checkMail(t, 1, 0, 0)
}
