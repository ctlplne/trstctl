// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type noReceiver struct{}

func (noReceiver) Error() string             { return "no channel" }
func (noReceiver) SafeDeliveryClass() string { return "notification_receiver_not_configured" }

// A notice with no channel has not failed. It waits without using up attempts, goes
// out when a channel is added, and ends as failed after orchestrator.NoReceiverLifetime.
func TestANoticeWithoutAChannelWaitsAndEndsAfterTwoWeeks(t *testing.T) {
	const dest = "notification.alert"
	s := newStore(t)
	mustRegisterTenant(t, s, tenantA)
	clock := time.Now().UTC()
	ob := orchestrator.NewOutbox(s, orchestrator.WithNow(func() time.Time { return clock }))
	id := enqueue(t, s, ob, orchestrator.Entry{TenantID: tenantA, Destination: dest, IdempotencyKey: "waits", Payload: []byte(`{}`)})
	scope := orchestrator.DestinationScope{IncludeDestinations: []string{dest}}
	attempt := func() {
		t.Helper()
		_, err := ob.DispatchOneScoped(t.Context(), orchestrator.HandlerFunc(func(context.Context, orchestrator.Message) error {
			return orchestrator.WaitForReceiver(orchestrator.DefiniteNoEffect(noReceiver{}))
		}), scope)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Ten attempts were the whole budget; thirty waits do not touch it.
	for range 30 {
		clock = clock.Add(11 * time.Minute)
		attempt()
		if row := readOutageRow(t, s, id); row.status != "pending" || row.attempts != 0 || row.lastError != "notification_receiver_not_configured" {
			t.Fatalf("a notice with no channel is %+v, want it pending with no attempt used", row)
		}
	}

	// Adding a channel makes it due at once.
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return s.ApplyNotificationChannelUpsertedTx(t.Context(), tx, store.NotificationChannel{
			TenantID: tenantA, ID: "c1", ChannelType: "webhook", Label: "ops", Enabled: true,
		})
	}); err != nil {
		t.Fatal(err)
	}
	var due time.Time
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT next_attempt_at FROM outbox WHERE tenant_id=$1 AND id=$2`, tenantA, id).Scan(&due)
	}); err != nil {
		t.Fatal(err)
	}
	if due.After(time.Now().Add(time.Minute)) {
		t.Fatalf("a channel was added and the notice is not due until %s", due)
	}

	clock = clock.Add(orchestrator.NoReceiverLifetime)
	attempt()
	if row := readOutageRow(t, s, id); row.status != "failed" || row.lastError != store.NotificationNoChannelExpired {
		t.Fatalf("after two weeks without a channel the notice is %+v, want failed with %s", row, store.NotificationNoChannelExpired)
	}
}
