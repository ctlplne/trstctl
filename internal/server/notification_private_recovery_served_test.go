// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Configured HTTP is a scheme choice. It grants no right to dial a
// private address. Preserve the actual warnings through both restarts.
func TestServedPrivateSlackRecovery(t *testing.T) {
	ctx := t.Context()
	received := make(chan string, 16)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			Text string `json:"text"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/local-receiver-marker" || json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&msg) != nil || msg.Text == "" {
			t.Error("invalid Slack request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case received <- msg.Text:
		default:
			t.Error("unexpected duplicate deliveries")
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(sink.Close)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.LifecycleAlertBefore = 7 * 24 * time.Hour })
	token := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "notifications:read", "notifications:write")
	owner := servedCreateID(t, h, token, "private-operator", "/api/v1/owners", map[string]any{"kind": "user", "name": "Cleo", "email": "cleo@drill.example"})
	cert := signedNotificationCertificate(t, h, owner, responseName, 5*24*time.Hour)
	const addr = "edge.drill.example:443"
	// Exercise the production event and alert path with a synthetic mismatch.
	// Listener verification itself has a separate real TLS fixture.
	err := h.srv.orch.RecordEndpointVerification(ctx, h.tenant, projections.EndpointVerificationObserved{
		EndpointID: "edge-drill", Address: addr, Vantage: "local", Reached: true, ObservedAt: time.Now().UTC(),
		ExpectedFingerprint: cert.Fingerprint, ObservedFingerprint: strings.Repeat("1", 64), Mismatch: "fingerprint",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := responseFixture{h: h, cert: cert, ownerID: owner, admin: token}
	f.run(t)
	alerts := func() map[string]store.NotificationOutboxRecord {
		t.Helper()
		rows, err := h.store.ListNotificationOutboxPage(ctx, h.tenant, 0, 100, "")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]store.NotificationOutboxRecord{}
		for _, row := range rows {
			if row.Destination == notify.DestinationExpiry || row.Destination == notify.DestinationVerification {
				if _, seen := got[row.Destination]; seen {
					t.Fatal("duplicate original notification")
				}
				got[row.Destination] = row
			}
		}
		if len(got) != 2 {
			t.Fatalf("got %d notifications, want both", len(got))
		}
		return got
	}
	first := alerts()
	drain := func() {
		t.Helper()
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	exhaust := func(reason string) {
		t.Helper()
		for range 10 {
			// Advance due times for these two pending records only. The worker
			// still owns the attempt count, terminal state and receipt.
			if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE outbox SET next_attempt_at=now()
					WHERE tenant_id=$1 AND status='pending' AND delivered_at IS NULL
					AND idempotency_key IN ($2,$3)`, h.tenant, first[notify.DestinationExpiry].IdempotencyKey, first[notify.DestinationVerification].IdempotencyKey)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			drain()
		}
		for kind, row := range alerts() {
			if row.ID != first[kind].ID || row.Attempts != 10 || row.OutboxStatus != "failed" || row.LastError != reason || row.DeliveredAt != nil {
				t.Fatalf("%s after refusal: id stable=%v attempts=%d status=%s class=%s", kind, row.ID == first[kind].ID, row.Attempts, row.OutboxStatus, row.LastError)
			}
			status, body := secretsReq(t, h, http.MethodGet, fmt.Sprintf("/api/v1/notifications/%d", shownOutboxID(h.tenant, row.ID)), token, nil)
			if status != http.StatusOK || !strings.Contains(string(body), reason) || strings.Contains(string(body), "local-receiver-marker") || strings.Contains(string(body), sink.URL) {
				t.Fatalf("%s did not report a safe reason, status %d", kind, status)
			}
		}
		if len(received) != 0 {
			t.Fatal("delivery before address grant")
		}
		t.Logf("two notices, 10 attempts each, class %s, no receiver requests", reason)
	}
	restart := func(allowed string) {
		t.Helper()
		env := map[string]string{
			"TRSTCTL_NOTIFICATIONS_SLACK_ENABLED":             "true",
			"TRSTCTL_NOTIFICATIONS_SLACK_WEBHOOK_URL":         sink.URL + "/local-receiver-marker",
			"TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_INSECURE_HTTP": "true",
			"TRSTCTL_NOTIFICATIONS_SLACK_ALLOW_PRIVATE_CIDRS": allowed,
		}
		cfg, err := config.Load(func(key string) string { return env[key] })
		if err != nil {
			t.Fatal(err)
		}
		channels, err := notificationChannelsFromConfig(cfg.Notifications, nil)
		if err != nil || len(channels) != 1 {
			t.Fatalf("channel count=%d, error=%v", len(channels), err)
		}
		h.ts.Close()
		srv, err := Build(ctx, Deps{Store: h.store, Log: h.log, Signer: h.signer, SignAuthorizer: h.authz, CACertFile: h.caFile, KEK: h.kek, LifecycleAlertBefore: 7 * 24 * time.Hour, NotificationChannels: channels})
		if err != nil {
			t.Fatal(err)
		}
		cleanupServedServer(t, srv)
		h.srv = srv
		h.ts = httptest.NewServer(srv.Handler())
		t.Cleanup(h.ts.Close)
	}
	retry := func(phase string) {
		t.Helper()
		for kind, row := range first {
			route := fmt.Sprintf("/api/v1/notifications/%d/requeue", shownOutboxID(h.tenant, row.ID))
			for range 2 {
				status, _ := secretsReqKey(t, h, http.MethodPost, route, token, phase+"-"+kind, map[string]any{})
				if status != http.StatusOK {
					t.Fatalf("retry %s returned %d", kind, status)
				}
			}
		}
	}
	// Without a channel nothing fails: the notices wait and use up no attempt.
	const noChannel = "notification_receiver_not_configured"
	for range 12 {
		if err := h.srv.outbox.WakeNoReceiverWaits(ctx); err != nil {
			t.Fatal(err)
		}
		drain()
	}
	for kind, row := range alerts() {
		if row.OutboxStatus != "pending" || row.Attempts != 0 || row.LastError != noChannel || row.DeliveredAt != nil {
			t.Fatalf("%s without a channel: attempts=%d status=%s class=%s", kind, row.Attempts, row.OutboxStatus, row.LastError)
		}
	}
	// A channel in the settings wakes them at the start. Its address is not allowed yet.
	restart("")
	h.srv.wakeWaitingNotices(ctx)
	drain()
	for kind, row := range alerts() {
		if row.Attempts != 1 || row.LastError != "notification_destination_blocked" {
			t.Fatalf("%s after the start with a channel: attempts=%d class=%s", kind, row.Attempts, row.LastError)
		}
	}
	exhaust("notification_destination_blocked")
	restart("127.0.0.1/32")
	retry("granted")
	drain()
	drain()
	f.run(t)
	for kind, row := range alerts() {
		if row.ID != first[kind].ID || row.Status != "sent" || row.DeliveredAt == nil || row.Attempts != 1 {
			t.Fatalf("unexpected final %s state %s attempts=%d", kind, row.Status, row.Attempts)
		}
		receipts, err := h.store.ListNotificationDeliveryReceipts(ctx, h.tenant, row.Destination, crypto.SHA256Hex([]byte(row.IdempotencyKey)), crypto.SHA256Hex(row.Payload))
		if err != nil || len(receipts) != 1 || receipts[0].OutboxID == nil || *receipts[0].OutboxID != row.ID || receipts[0].Channel != "slack" {
			t.Fatalf("incorrect receipts for %s", kind)
		}
	}
	if len(received) != 2 {
		t.Fatalf("got %d deliveries, want one of each", len(received))
	}
	expiry, verification := 0, 0
	for range 2 {
		text := <-received
		if strings.Contains(text, cert.Serial) && strings.Contains(text, responseName) {
			expiry++
		}
		if strings.Contains(text, addr) && strings.Contains(text, "wrong certificate") {
			verification++
		}
	}
	if expiry != 1 || verification != 1 {
		t.Fatalf("got %d expiry and %d verification messages", expiry, verification)
	}
	t.Log("same two notices after restart, one Slack receipt each, no duplicate after repeated requeues and next sweep")
}
