// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A channel with notices that wait after a failed attempt shows up with how often it failed, how
// many wait, since when and why. Another tenant's notices and a notice that was delivered do not.
func TestNotificationChannelHealthCountsWaitingNotices(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedAgentJobTenant(t, ctx, s, tenantA)
	seedAgentJobTenant(t, ctx, s, tenantB)
	insert := func(tenant, key, status string, attempts int, channel string) {
		t.Helper()
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, status, attempts, last_error, last_error_facts)
			 VALUES ($1, 'notification.expiry', '{}', $2, $3, $4, 'notification_mail_unreachable',
			        jsonb_build_array(jsonb_build_object('channel', $5::text, 'class', 'notification_mail_unreachable', 'target', 'smtp.example.test:25', 'detail', 'SMTP 421'),
			                          jsonb_build_object('channel', 'slack', 'class', 'notification_channel_refused', 'detail', 'HTTP 503')))`,
				tenant, key, status, attempts, channel)
			return err
		}); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	insert(tenantA, "a1", "pending", 2, "email")
	insert(tenantA, "a2", "pending", 4, "email")
	insert(tenantA, "a3", "delivered", 5, "email")
	insert(tenantB, "b1", "pending", 9, "email")

	got, err := s.NotificationChannelHealth(ctx, tenantA)
	if err != nil || len(got) != 2 {
		t.Fatalf("health: %+v %v", got, err)
	}
	// Each failed channel has its own entry: the second fact of every row belongs to slack.
	if got[1].Channel != "slack" || got[1].Class != "notification_channel_refused" || got[1].Detail != "HTTP 503" || got[1].Waiting != 2 {
		t.Fatalf("slack's own health: %+v", got[1])
	}
	h := got[0]
	if h.Channel != "email" || h.Failures != 4 || h.Waiting != 2 || h.Target != "smtp.example.test:25" || h.Detail != "SMTP 421" ||
		h.Class != "notification_mail_unreachable" || h.Since.IsZero() || h.LastDeliveredAt != nil {
		t.Fatalf("unexpected health: %+v", h)
	}

	// The channel delivers again. What waited or was given up before that says nothing about it now;
	// a notice from after it that fails does.
	outboxID := int64(1)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyNotificationDeliveryRecordedTx(ctx, tx, store.NotificationDeliveryReceipt{TenantID: tenantA, ID: "notification.delivery:works-again",
			Destination: "notification.expiry", NotificationKeyDigest: "k", PayloadDigest: "p", Channel: "email", OutboxID: &outboxID, Attempts: 1,
			DeliveredAt: time.Now().UTC().Add(time.Minute)})
	}); err != nil {
		t.Fatal(err)
	}
	if got, err = s.NotificationChannelHealth(ctx, tenantA); err != nil || len(got) != 1 || got[0].Channel != "slack" {
		t.Fatalf("after a delivery the mail channel still counts as failing: %+v %v", got, err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET created_at = now() + interval '2 minutes' WHERE tenant_id = $1 AND idempotency_key = 'a2'`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, err = s.NotificationChannelHealth(ctx, tenantA); err != nil || len(got) != 2 {
		t.Fatalf("a notice that fails after the last delivery does not count: %+v %v", got, err)
	}

	// One person's address that the mail server refuses is not a failing channel.
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET last_error_facts = jsonb_build_array(jsonb_build_object('channel', 'email', 'class', $2::text)) WHERE tenant_id = $1`,
			tenantB, store.NotificationMailRecipientRefused)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, err = s.NotificationChannelHealth(ctx, tenantB); err != nil || len(got) != 0 {
		t.Fatalf("a refused address counts as a failing channel: %+v %v", got, err)
	}
}
