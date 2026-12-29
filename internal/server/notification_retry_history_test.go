// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A delayed reminder can be in the queue after the current warning has
// changed. It must stay visible without reopening delivery or losing the
// decision on the original alert.
func TestServedInactiveReopeningStopsBeforeDelivery(t *testing.T) {
	f := setupWritableResponder(t)
	f.run(t)
	f.checkMail(t, 1, 1, 0)
	first := f.notice(t, "expiry-person:"+f.cert.ID)
	f.respond(t, first, "alex", "accept", "accept-before-old-notice", http.StatusOK)
	ctx := t.Context()
	var a notify.Alert
	if err := json.Unmarshal(first.Payload, &a); err != nil || a.Recipient == nil {
		t.Fatal("personal notice missing")
	}
	a.Response = nil
	a.ThresholdDays = nil
	keys := []string{notify.ExpiryReopeningPrefix + "old-review", notify.ExpiryTeamReopeningPrefix + f.cert.ID + ":old-review"}
	for n, key := range keys {
		destination := notify.DestinationExpiryOwner
		if n == 1 {
			destination = notify.DestinationExpiry
			a.Recipient = nil
		}
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.h.store.WithTenant(ctx, f.h.tenant, func(tx pgx.Tx) error {
			_, err := f.h.srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: f.h.tenant, Destination: destination, IdempotencyKey: key, Payload: data})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	for n, key := range keys {
		row := f.notice(t, key)
		if row.LastError != "notification_expiry_reopening_inactive" || row.Attempts != 1 || row.Status != store.NotificationCanceled || row.DeliveredAt != nil {
			t.Fatalf("obsolete reminder %d state=%s attempts=%d error=%q", n, row.Status, row.Attempts, row.LastError)
		}
		body := f.respond(t, row, "review", "requeue", "retry-closed-"+strconv.Itoa(n), http.StatusConflict)
		if !bytes.Contains(body, []byte("no longer current")) {
			t.Fatal("manual retry refused without latest-decision guidance")
		}
		if again := f.notice(t, key); again.Attempts != 1 || again.Status != store.NotificationCanceled || again.HasRetryHistory {
			t.Fatal("rejected retry changed history")
		}
	}
	if err := f.h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.relay.envelopes) != 0 || f.notice(t, first.IdempotencyKey).Decision != "accepted" {
		t.Fatal("stopped reminder sent or changed original decision")
	}
}

func TestServedRetryNeedsAuditBeforeQueueReset(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write")
	var id int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,attempts,last_error,status)
 VALUES($1,'notification.expiry',$2,'audit-outage-retry',10,'notification_receiver_not_configured','failed') RETURNING id`, h.tenant, []byte(`{"kind":"certificate.expiry"}`)).Scan(&id)
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.log.Close(); err != nil {
		t.Fatal(err)
	}
	route := "/api/v1/notifications/" + strconv.FormatInt(shownOutboxID(h.tenant, id), 10) + "/requeue"
	code, body := secretsReqKey(t, h, http.MethodPost, route, token, "retry-during-audit-outage", nil)
	row, err := h.store.GetNotificationOutbox(ctx, h.tenant, id)
	if err != nil || row.OutboxStatus != "failed" || row.Attempts != 10 || row.HasRetryHistory {
		t.Fatal("missing audit log allowed retry")
	}
	if code != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("retry history")) {
		t.Fatalf("expected actionable refusal while retry history unavailable, got HTTP %d", code)
	}
}

// Two identical failures can occur on the same row. An old retry must never
// unlock the second one. The HTTP result and the event each have their own replay path.
func TestServedNotificationRetryHistory(t *testing.T) {
	ctx := t.Context()
	ch := &flakyNotificationChannel{}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.NotificationChannels = []notify.Notifier{ch} })
	first := seedScopedTokenSubject(t, h.store, h.tenant, "on-call", "notifications:read", "notifications:write")
	second := seedScopedTokenSubject(t, h.store, h.tenant, "backup", "notifications:read", "notifications:write")
	reader := seedScopedTokenSubject(t, h.store, h.tenant, "observer", "notifications:read", "audit:read")
	body, err := json.Marshal(notify.Alert{Kind: notify.KindCertificateExpiry, TenantID: h.tenant, Subject: "private-retry.example.test", Severity: notify.AlertSeverityCritical, CertificateID: "retry-history"})
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		var e error
		id, e = h.srv.outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: h.tenant, Destination: notify.DestinationExpiry, Payload: body, IdempotencyKey: "private-receiver-key"})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	masked := strconv.FormatInt(shownOutboxID(h.tenant, id), 10)
	route := "/api/v1/notifications/" + masked + "/requeue"
	fail := func() {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			tag, e := tx.Exec(ctx, `UPDATE outbox SET status='failed',attempts=10,last_error='notification_destination_blocked'
 WHERE tenant_id=$1 AND id=$2 AND status='pending' AND delivered_at IS NULL`, h.tenant, id)
			if e == nil && tag.RowsAffected() != 1 {
				t.Error("expected a pending notification")
			}
			return e
		}); err != nil {
			t.Fatal(err)
		}
	}
	retry := func(token, key string, want int) []byte {
		t.Helper()
		code, b := secretsReqKey(t, h, http.MethodPost, route, token, key, nil)
		if code != want {
			t.Fatalf("retry HTTP %d, expected %d", code, want)
		}
		return b
	}
	check := func(state string, attempts int) {
		t.Helper()
		row, e := h.store.GetNotificationOutbox(ctx, h.tenant, id)
		if e != nil || row.OutboxStatus != state || row.Attempts != attempts {
			t.Fatalf("queue state=%s attempts=%d error=%v", row.OutboxStatus, row.Attempts, e)
		}
	}
	history := func(actors ...string) []events.Event {
		t.Helper()
		var found []events.Event
		if err := h.log.Replay(ctx, 0, func(e events.Event) error {
			if e.TenantID == h.tenant && e.Type == "notification.retry.requested" {
				found = append(found, e)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if len(found) != len(actors) {
			t.Fatalf("got %d attributed retry events, want %d", len(found), len(actors))
		}
		for i, e := range found {
			var p struct {
				ID       string `json:"notification_id"`
				Attempts int    `json:"previous_attempts"`
				Failure  string `json:"failure_class"`
			}
			if json.Unmarshal(e.Data, &p) != nil || p.ID != masked || p.Attempts != 10 || p.Failure != "notification_destination_blocked" || e.Time.IsZero() || e.Actor == nil || e.Actor.Subject != actors[i] {
				t.Fatalf("retry %d missing operator, time, exact notice or prior failure", i)
			}
			for _, private := range []string{"private-retry.example.test", "private-receiver-key", "original-command", "second-command"} {
				if bytes.Contains(e.Data, []byte(private)) {
					t.Error("retry exposed request or delivery contents")
				}
			}
		}
		return found
	}
	fail()
	retry(reader, "reader", http.StatusForbidden)
	check("failed", 10)
	history()
	initial := retry(first, "original-command", http.StatusOK)
	if !bytes.Contains(initial, []byte(`"has_retry_history":true`)) {
		t.Fatal("retry missing audit history marker")
	}
	check("pending", 0)
	previous := history("on-call")[0]
	retry(second, "different-command-while-pending", http.StatusOK)
	history("on-call")
	fail()
	if got := retry(first, "original-command", http.StatusOK); !bytes.Equal(initial, got) {
		t.Fatal("replayed response changed")
	}
	retry(second, "original-command", http.StatusConflict)
	if err := projections.New(h.store).Apply(ctx, previous); err != nil {
		t.Fatal(err)
	}
	check("failed", 10)
	retry(second, "second-command", http.StatusOK)
	records := history("on-call", "backup")
	if records[0].ID == records[1].ID {
		t.Fatal("different retries shared an event")
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	check("delivered", 1)
	retry(second, "already-sent", http.StatusConflict)
	for _, e := range records {
		if err := projections.New(h.store).Apply(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	check("delivered", 1)
	if ch.deliveries() != 1 {
		t.Fatalf("unexpected delivery count %d", ch.deliveries())
	}
	history("on-call", "backup")
	code, view := secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?type=notification.retry.requested&q="+url.QueryEscape(`"notification_id":"`+masked+`"`), reader, nil)
	var page struct {
		Count int `json:"count"`
	}
	if code != http.StatusOK || json.Unmarshal(view, &page) != nil || page.Count != 2 || !bytes.Contains(view, []byte(masked)) || !bytes.Contains(view, []byte("on-call")) || !bytes.Contains(view, []byte("backup")) {
		t.Fatalf("incomplete audit response, HTTP %d count=%d", code, page.Count)
	}
	code, view = secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?type=notification.retry.requested&q="+url.QueryEscape(`"notification_id":"`+masked+"0"+`"`), reader, nil)
	if code != http.StatusOK || json.Unmarshal(view, &page) != nil || page.Count != 0 {
		t.Fatal("audit returned a neighbouring notification")
	}
	code, _ = secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?type=notification.retry.requested", first, nil)
	if code != http.StatusForbidden {
		t.Fatalf("retry permission granted audit access: %d", code)
	}
}
