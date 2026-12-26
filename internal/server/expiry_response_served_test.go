// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/store"
)

func (f responseFixture) notice(t *testing.T, key string) store.NotificationOutboxRecord {
	t.Helper()
	rows, err := f.h.store.ListNotificationOutboxPage(t.Context(), f.h.tenant, 0, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.IdempotencyKey == key {
			return r
		}
	}
	t.Fatal("expected notice missing")
	return store.NotificationOutboxRecord{}
}

func (f responseFixture) respond(t *testing.T, row store.NotificationOutboxRecord, subject, action, key string, want int) []byte {
	t.Helper()
	token := seedScopedTokenSubject(t, f.h.store, f.h.tenant, subject, "notifications:read", "notifications:write")
	path := fmt.Sprintf("/api/v1/notifications/%d/%s", shownOutboxID(f.h.tenant, row.ID), action)
	status, body := secretsReqKey(t, f.h, http.MethodPost, path, token, key, map[string]any{})
	if status != want {
		t.Fatalf("%s by %s returned %d, want %d", action, subject, status, want)
	}
	return body
}

func (f responseFixture) checkResponse(t *testing.T, row store.NotificationOutboxRecord, state, actor string) {
	t.Helper()
	status, body := secretsReq(t, f.h, http.MethodGet, fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(f.h.tenant, row.ID)), f.admin, nil)
	var detail struct {
		Response struct {
			State string `json:"state"`
			Actor string `json:"actor"`
			DueAt string `json:"due_at"`
		} `json:"response"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &detail) != nil || detail.Response.State != state || detail.Response.Actor != actor || detail.Response.DueAt == "" {
		t.Fatalf("HTTP %d response=%+v, want state %s actor %q with deadline", status, detail.Response, state, actor)
	}
}

func TestServedExpiryAcceptanceIsPersonal(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	r := f.notice(t, "expiry-person:"+f.cert.ID)
	if r.Destination != notify.DestinationExpiryOwner {
		t.Fatal("missing personal route")
	}
	f.respond(t, r, "review", "read", "only-read", 200)
	f.checkResponse(t, r, "waiting", "")
	f.respond(t, r, "review", "accept", "wrong-accept", 403)
	f.respond(t, r, "robin", "accept", "premature-accept", 403)
	f.respond(t, r, "alex", "accept", "accept-by-alex", 200)
	f.respond(t, r, "alex", "accept", "accept-by-alex", 200)
	f.checkResponse(t, r, "accepted", "alex")
	f.respond(t, r, "review", "accept", "accept-by-alex", 409)
	f.respond(t, f.notice(t, "expiry:"+f.cert.ID), "alex", "accept", "team-accept", 409)
}

func (f responseFixture) advance(t *testing.T, at time.Time) {
	t.Helper()
	if _, err := f.h.srv.runLifecycleAlertsAt(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (f responseFixture) checkFollowup(t *testing.T, key, email string) store.NotificationOutboxRecord {
	t.Helper()
	row := f.notice(t, key)
	if row.Status != "sent" || row.DeliveredAt == nil || len(f.relay.envelopes) != 1 {
		t.Fatalf("followup status=%s deliveries=%d", row.Status, len(f.relay.envelopes))
	}
	capture := <-f.relay.envelopes
	if len(capture.recipients) != 1 || capture.recipients[0] != "<"+email+">" {
		t.Fatal("incorrect SMTP envelope")
	}
	msg, err := mail.ReadMessage(strings.NewReader(capture.message))
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := msg.Header.AddressList("To")
	if err != nil || len(addresses) != 1 || addresses[0].Address != email {
		t.Fatal("followup To address mismatch")
	}
	body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil || !strings.Contains(string(body), f.cert.Serial) || !strings.Contains(string(body), responseName) {
		t.Fatal("missing certificate identity on followup")
	}
	if email == responseBackup && (!strings.Contains(string(body), "next responder") || strings.Contains(string(body), responseTeam)) {
		t.Fatal("incorrect personal escalation content")
	}
	namesOwner := strings.Contains(string(body), "owner Alex") || strings.Contains(string(body), "no permanent owner")
	if email == responseTeam && (strings.Contains(string(body), f.ownerID) || !namesOwner) {
		t.Fatalf("the final warning must name the owner, or say that there is none, and never show a record ID: %s", body)
	}
	if email == responseTeam && !strings.Contains(string(body), "Nobody accepted") {
		t.Fatal("no final alert for an unanswered chain")
	}
	if email == responseTeam && !strings.Contains(string(body), "Nobody accepted the latest request before its deadline.") {
		t.Fatal("the final warning must refer to the latest request, even if a previous responder accepted before handing off")
	}
	receipts, err := f.h.store.ListNotificationDeliveryReceipts(t.Context(), f.h.tenant, row.Destination, crypto.SHA256Hex([]byte(row.IdempotencyKey)), crypto.SHA256Hex(row.Payload))
	if err != nil || len(receipts) != 1 || receipts[0].OutboxID == nil || *receipts[0].OutboxID != row.ID {
		t.Fatal("followup has no independent delivery receipt")
	}
	t.Logf("receiver=%s, distinct envelope, To, serial and receipt verified", row.Destination)
	return row
}

// Start a new server with the same event log and database. No earlier
// dispatcher or in-memory timer is reachable by the new scheduler.
func (f *responseFixture) restart(t *testing.T) {
	t.Helper()
	previous := f.h
	previous.ts.Close()
	channels, err := notificationChannelsFromConfig(config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: f.relay.addr, From: "alerts@drill.example", To: []string{responseTeam}, NamedRecipients: true, CertificateOwnerNotices: true, NamedRecipientDomains: []string{"drill.example"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Build(t.Context(), Deps{Store: previous.store, Log: previous.log, Signer: previous.signer, SignAuthorizer: previous.authz, CACertFile: previous.caFile, KEK: previous.kek, LifecycleAlertBefore: 7 * 24 * time.Hour, NotificationChannels: channels, CertificateOwnerNotices: true})
	if err != nil {
		t.Fatal(err)
	}
	cleanupServedServer(t, srv)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	f.h = &servedHarness{srv: srv, ts: ts, tenant: previous.tenant, caPEM: srv.CACertPEM(), log: previous.log, store: previous.store, signer: previous.signer, authz: previous.authz, caFile: previous.caFile, kek: previous.kek}
}

func TestServedExpirySilenceSurvivesRestart(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	if first.ExpiryDue == nil || first.ExpiryDue.Sub(first.CreatedAt) < 23*time.Hour || first.ExpiryDue.Sub(first.CreatedAt) > 25*time.Hour {
		t.Fatal("missing or wrong response deadline")
	}
	f.respond(t, first, "review", "read", "shared-inbox-read", 200)
	f.restart(t)
	f.advance(t, first.ExpiryDue.Add(-time.Second))
	if len(f.relay.envelopes) != 0 {
		t.Fatal("escalated early")
	}
	f.advance(t, *first.ExpiryDue)
	backup := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.checkResponse(t, first, "escalated", "")
	f.checkResponse(t, backup, "waiting", "")
	f.respond(t, first, "alex", "accept", "too-late", 409)
	f.respond(t, backup, "alex", "accept", "prior-recipient", 403)
	f.respond(t, backup, "robin", "accept", "backup-accept", 200)
	f.checkResponse(t, backup, "accepted", "robin")
	f.advance(t, backup.ExpiryDue.Add(time.Second))
	if len(f.relay.envelopes) != 0 {
		t.Fatal("escalated an accepted case")
	}
	f.checkResponse(t, backup, "accepted", "robin")
}

func TestServedExpiryHandoffAndExhaustion(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "accepted", 200)
	f.respond(t, first, "alex", "handoff", "manual-handoff", 200)
	f.respond(t, first, "alex", "handoff", "manual-handoff", 200)
	f.checkResponse(t, first, "handed_off", "alex")
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	backup := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.respond(t, backup, "robin", "handoff", "cannot-skip-last", 409)
	f.checkResponse(t, backup, "waiting", "")
	f.advance(t, backup.ExpiryDue.Add(time.Second))
	f.checkFollowup(t, "expiry-unanswered:"+f.cert.ID, responseTeam)
	f.checkResponse(t, backup, "exhausted", "")
	f.advance(t, backup.ExpiryDue.Add(2*time.Minute))
	if len(f.relay.envelopes) != 0 {
		t.Fatal("repeated the final warning")
	}
}

func TestServedExpiryFormerOwnerDenied(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.offboard(t, "alex")
	f.respond(t, first, "alex", "accept", "former-owner", 401)
	if err := f.h.srv.orch.RespondToExpiry(t.Context(), f.h.tenant, first.ID, f.h.srv.notifications.ExpiryOwners(), "alex", false); !errors.Is(err, orchestrator.ErrExpiryResponder) {
		t.Fatalf("stale principal accepted: %v", err)
	}
	f.advance(t, first.ExpiryDue.Add(time.Second))
	f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
}

// A viewer must never gain decision rights from being copied on an alert.
func TestServedExpiryViewerCannotAccept(t *testing.T) {
	f := setupExpiryResponse(t, true)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	r := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, r, "alex", "accept", "viewer-denied", 403)
	f.respond(t, r, "alex", "handoff", "viewer-refused", 403)
	f.checkResponse(t, r, "waiting", "")
}

func setupWritableResponder(t *testing.T) responseFixture {
	t.Helper()
	f := setupExpiryResponse(t, true)
	if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: "alex", DisplayName: "alex", Email: responseOwner, Roles: []string{"operator"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestServedExpiryDecisionSurvivesProjectionRebuild(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "renew-accept", 200)
	f.respond(t, first, "alex", "handoff", "renew-transfer", 200)
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	backup := f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
	f.respond(t, backup, "robin", "accept", "renew-second", 200)
	if err := f.h.srv.proj.Rebuild(t.Context(), f.h.log); err != nil {
		t.Fatal(err)
	}
	f.checkResponse(t, first, "handed_off", "alex")
	f.checkResponse(t, backup, "accepted", "robin")
	if err := f.h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.relay.envelopes) != 0 {
		t.Fatal("rebuilding decisions repeated delivery")
	}
}

func TestServedExpiryDeadlineProtectsOutstandingMail(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	if _, err := outboxgc.New(f.h.store, time.Nanosecond).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.store.GetNotificationOutbox(t.Context(), f.h.tenant, f.notice(t, "expiry-person:"+f.cert.ID).ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.store.GetNotificationOutbox(t.Context(), "11111111-2222-4333-8444-555555555555", first.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross tenant lookup: %v", err)
	}
	f.checkResponse(t, first, "waiting", "")
}

func TestServedExpiryConcurrentDecision(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	ready := make(chan struct{})
	replies := make(chan error, 2)
	ctx := t.Context()
	o := f.h.srv.orch
	owners := f.h.srv.notifications.ExpiryOwners()
	go func() { <-ready; replies <- o.RespondToExpiry(ctx, f.h.tenant, first.ID, owners, "alex", false) }()
	go func() { <-ready; replies <- o.EscalateExpiryResponses(ctx, f.h.tenant, owners, *first.ExpiryDue) }()
	close(ready)
	for range 2 {
		if err := <-replies; err != nil && !errors.Is(err, orchestrator.ErrExpiryState) {
			t.Fatal(err)
		}
	}
	f.advance(t, *first.ExpiryDue)
	switch row := f.notice(t, first.IdempotencyKey); row.Decision {
	case "accepted":
		if len(f.relay.envelopes) != 0 {
			t.Fatal("dispatched after acceptance")
		}
		f.checkResponse(t, first, "accepted", "alex")
	case "escalated":
		f.checkFollowup(t, "expiry-backup:"+f.cert.ID+":1", responseBackup)
		f.checkResponse(t, first, "escalated", "")
	default:
		t.Fatal("race did not yield a single decision")
	}
}

// Test a principal that passed HTTP admission just as offboarding started.
// The transaction holding the offboard lock must get to finish first.
func TestServedExpiryDecisionRespectsOffboardLock(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	row := f.notice(t, "expiry-person:"+f.cert.ID)
	err := f.h.store.WithTenant(t.Context(), f.h.tenant, func(tx pgx.Tx) error {
		if err := f.h.store.LockTenantMemberSubjectTx(t.Context(), tx, f.h.tenant, "alex"); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := f.h.srv.orch.RespondToExpiry(ctx, f.h.tenant, row.ID, f.h.srv.notifications.ExpiryOwners(), "alex", false)
		if !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("decision did not wait for the offboard transaction: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.checkResponse(t, row, "waiting", "")
	f.respond(t, row, "alex", "accept", "after-lock", 200)
	f.checkResponse(t, row, "accepted", "alex")
}

func TestServedExpiryHidesMailboxDisplayName(t *testing.T) {
	f := setupWritableResponder(t)
	if _, err := f.h.srv.orch.UpsertTenantMember(t.Context(), f.h.tenant, store.TenantMember{Subject: "alex", DisplayName: responseOwner, Email: responseOwner, Roles: []string{"operator"}, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	row := f.notice(t, "expiry-person:"+f.cert.ID)
	if row.Responder != "" {
		t.Fatal("personal address used as responder display name")
	}
	body := f.respond(t, row, "alex", "accept", "masked-name", 200)
	if strings.Contains(string(body), responseOwner) {
		t.Fatal("personal address in decision response")
	}
	f.checkResponse(t, row, "accepted", "")
}
