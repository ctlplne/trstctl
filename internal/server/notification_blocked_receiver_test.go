// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/webhook"
	"trstctl.com/trstctl/internal/orchestrator"
)

func TestNotificationPolicyBlockedReceiverStaysUnsentWithSafeReason(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	reader := seedScopedToken(t, h.store, h.tenant, "notifications:read")
	key := []byte("receiver-policy-test-fixture")
	sink := newServedWebhookSink(t, key)
	// Exercise the real channel's default outbound policy. The local receiver
	// is an intentionally disallowed destination and must never see the alert.
	h.srv.notifications.Register(webhook.New(sink.URL()+"/private-route-marker", key))
	// Bind the test to the registered server channel so it reaches the
	// transport's refusal, independently of the stale-destination check.
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindNotificationChannelTest, TenantID: h.tenant, Subject: "blocked.served.test", TargetChannel: "webhook", TestChannelBinding: notify.ServerChannelBinding})
	if err != nil {
		t.Fatal(err)
	}
	const id = "blocked-receiver-regression"
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := h.srv.outbox.Enqueue(t.Context(), tx, orchestrator.Entry{TenantID: h.tenant, Destination: notify.DestinationTest, IdempotencyKey: id, Payload: payload})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/notifications", reader, nil)
	if code != http.StatusOK || bytes.Contains(body, []byte("private-route-marker")) || bytes.Contains(body, []byte(sink.URL())) || bytes.Contains(body, key) {
		t.Fatal("missing inbox response or sensitive receiver data in the inbox")
	}
	var response struct {
		Items []struct {
			Key       string `json:"idempotency_key"`
			Status    string `json:"status"`
			LastError string `json:"last_error"`
			Delivered string `json:"delivered_at"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	for _, row := range response.Items {
		if row.Key != id {
			continue
		}
		if row.LastError != "notification_destination_blocked" || (row.Status != "pending" && row.Status != "dead") || row.Delivered != "" || sink.Accepted() != 0 {
			t.Fatalf("incorrect policy refusal, delivery state or receipt, status %s", row.Status)
		}
		return
	}
	t.Fatal("alert missing from inbox")
}

// An approval button in Slack satisfies a standalone Slack approval. It must
// not hide a second, explicitly required notification destination.
func TestApprovalDeliveryRespectsRequiredChannels(t *testing.T) {
	for _, tc := range []struct {
		name     string
		required bool
		extra    bool
	}{
		{"standalone Slack", false, false},
		{"required route with no channels", true, false},
		{"required route with an unrelated channel", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			channels := notify.NewDispatcher()
			if tc.extra {
				channels.Register(webhook.New("https://unused.example.invalid", []byte("test-fixture")))
			}
			if tc.required {
				channels.SetDefaultRoutingPolicy(notify.RoutingPolicy{DefaultChannels: []string{"email"}})
			}
			calls := 0
			d := issuanceDispatcher{notifications: channels, slackApprovals: func(context.Context, string, notify.Alert) (bool, error) {
				calls++
				return true, nil
			}}
			raw, err := json.Marshal(notify.Alert{Kind: notify.KindApprovalRequest, TenantID: "t1", Subject: "Approval"})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Deliver(t.Context(), orchestrator.Message{TenantID: "t1", Destination: notify.DestinationApproval, IdempotencyKey: "approval-001", Payload: raw})
			if calls != 1 {
				t.Fatal("Slack app must receive the approval")
			}
			if !tc.required {
				if err != nil {
					t.Fatalf("standalone Slack approval failed: %v", err)
				}
				return
			}
			var classified interface{ SafeDeliveryClass() string }
			if !errors.As(err, &classified) || classified.SafeDeliveryClass() != "notification_receiver_not_configured" || orchestrator.IsDefiniteNoEffect(err) || !orchestrator.IsReceiverReplied(err) {
				t.Fatalf("required receiver must remain outstanding after Slack accepted: %T", err)
			}
		})
	}
}

func TestNotificationBlockedBeforeSendDoesNotTripReceiverCircuit(t *testing.T) {
	key := []byte("receiver-policy-test-fixture")
	sink := newServedWebhookSink(t, key)
	d := issuanceDispatcher{notifications: notify.NewDispatcher(webhook.New(sink.URL(), key))}
	raw, err := json.Marshal(notify.Alert{Kind: notify.KindCertificateExpiry, TenantID: "t1", Subject: "Expiry"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Deliver(t.Context(), orchestrator.Message{TenantID: "t1", Destination: notify.DestinationExpiry, IdempotencyKey: "policy-001", Payload: raw})
	if !orchestrator.IsDefiniteNoEffect(err) || sink.Accepted() != 0 {
		t.Fatalf("local refusal counted as receiver failure: %T", err)
	}
}

func TestTenantSlackAirGapRefusalKeepsReceiverHealthy(t *testing.T) {
	guard, err := egress.NewGuard(egress.Config{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.EgressGuard = guard })
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:write", "notifications:read")
	code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels", tok, "air-gap-channel", map[string]any{
		"id": "slack", "channel_type": "slack", "label": "On call", "enabled": true,
		"endpoint_url": "https://blocked.example.test/private-route-marker",
	})
	if code != http.StatusCreated {
		t.Fatalf("configure channel: HTTP %d", code)
	}
	const key = "air-gap-expiry"
	raw, err := json.Marshal(notify.Alert{Kind: notify.KindCertificateExpiry, TenantID: h.tenant, Subject: "orders.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := h.srv.outbox.Enqueue(t.Context(), tx, orchestrator.Entry{
			TenantID: h.tenant, Destination: notify.DestinationExpiry, IdempotencyKey: key, Payload: raw,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Run past the circuit threshold. Policy refused the operation locally.
	// There is no evidence of a receiver outage and no delivery to acknowledge.
	trips := guard.Trips()
	const attempts = 6
	for range attempts {
		if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
			tag, err := tx.Exec(t.Context(), `UPDATE outbox SET next_attempt_at=now()
				WHERE tenant_id=$1 AND idempotency_key=$2 AND status='pending' AND delivered_at IS NULL`, h.tenant, key)
			if err == nil && tag.RowsAffected() != 1 {
				return errors.New("expected exactly one pending alert")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	code, body := secretsReq(t, h, http.MethodGet, "/api/v1/notifications", tok, nil)
	if code != http.StatusOK || bytes.Contains(body, []byte("private-route-marker")) || bytes.Contains(body, []byte("blocked.example.test")) {
		t.Fatal("notification list unavailable or contains a private receiver URL")
	}
	var inbox struct {
		Items []struct {
			Key       string `json:"idempotency_key"`
			Status    string `json:"status"`
			LastError string `json:"last_error"`
			Delivered string `json:"delivered_at"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &inbox); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, row := range inbox.Items {
		if row.Key == key {
			found++
			if row.LastError != "notification_destination_blocked" || row.Status != "pending" || row.Delivered != "" {
				t.Error("expected an undelivered notification with a safe policy refusal")
			}
		}
	}
	if got := guard.Trips() - trips; found != 1 || got != attempts {
		t.Errorf("got %d matching alerts and %d actual guard refusals, want 1 and %d", found, got, attempts)
	}
	for _, circuit := range h.srv.outbox.CircuitStates() {
		if circuit.TenantID == h.tenant && circuit.State != orchestrator.CircuitClosed {
			t.Error("local policy refusal tripped the receiver circuit")
		}
	}
}
