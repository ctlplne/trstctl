// SPDX-License-Identifier: BUSL-1.1

package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/notify"
)

func TestNotificationReceiverPolicyRefusalAndRecovery(t *testing.T) {
	email := &capturingNotifier{name: "email"}
	hook := &capturingNotifier{name: "webhook", err: fmt.Errorf("sensitive transport detail: %w", netsec.ErrSSRFBlocked)}
	ledger := newMemoryDeliveryLedger()
	dispatcher := notify.NewDispatcher(email, hook)
	dispatcher.SetDeliveryReceiptLedger(ledger)
	raw, err := json.Marshal(notify.Alert{Kind: notify.KindRenewalFailed, TenantID: "t1", IdentityID: "website", OwnerEmail: "owner@example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	msg := notify.DeliveryMessage{TenantID: "t1", Destination: notify.DestinationRenewalFailure, IdempotencyKey: "renew-web", Payload: raw, OutboxID: 42, Attempts: 1}
	err = dispatcher.DispatchMessage(context.Background(), msg)
	var classified interface{ SafeDeliveryClass() string }
	if !errors.As(err, &classified) || classified.SafeDeliveryClass() != "notification_destination_blocked" || !notify.IsSettled(err) {
		t.Fatalf("missing safe destination refusal or settlement, got %T", err)
	}
	if strings.Contains(err.Error(), "sensitive transport detail") {
		t.Fatal("endpoint details escaped dispatcher")
	}
	if notify.AllDestinationsBlockedBeforeSend(err) {
		t.Fatal("a successful sibling delivery cannot be classified as no request sent")
	}
	if len(ledger.receipts) != 1 || len(email.got) != 1 || len(hook.got) != 1 {
		t.Fatal("missing independent receipt for the working channel")
	}
	hook.err = nil
	msg.Attempts++
	if err := dispatcher.DispatchMessage(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	if len(ledger.receipts) != 2 || len(email.got) != 1 || len(hook.got) != 2 {
		t.Fatal("recovery must retry only the missing delivery")
	}
}

func TestNotificationPolicyRefusalDoesNotHideAnAmbiguousPeer(t *testing.T) {
	raw, err := json.Marshal(notify.Alert{Kind: notify.KindRenewalFailed, TenantID: "t1", IdentityID: "website"})
	if err != nil {
		t.Fatal(err)
	}
	blocked := &capturingNotifier{name: "webhook", err: netsec.ErrSSRFBlocked}
	ambiguous := &capturingNotifier{name: "email", err: errors.New("receiver failed")}
	dispatcher := notify.NewDispatcher(blocked, ambiguous)
	err = dispatcher.DispatchMessage(context.Background(), notify.DeliveryMessage{TenantID: "t1", Destination: notify.DestinationRenewalFailure, IdempotencyKey: "mixed", Payload: raw, OutboxID: 43, Attempts: 1})
	var classified interface{ SafeDeliveryClass() string }
	if err == nil || notify.IsSettled(err) || errors.As(err, &classified) {
		t.Fatal("one blocked receiver cannot classify the outcome of a different receiver")
	}
}

func TestMissingNamedNotificationReceiverIsActionable(t *testing.T) {
	raw, err := json.Marshal(notify.Alert{Kind: notify.KindNotificationChannelTest, TenantID: "t1", TargetChannel: "opsgenie"})
	if err != nil {
		t.Fatal(err)
	}
	dispatcher := notify.NewDispatcher(&capturingNotifier{name: "email"})
	err = dispatcher.DispatchMessage(context.Background(), notify.DeliveryMessage{TenantID: "t1", Destination: notify.DestinationTest, IdempotencyKey: "named", Payload: raw, OutboxID: 44, Attempts: 1})
	var classified interface{ SafeDeliveryClass() string }
	if !errors.As(err, &classified) || classified.SafeDeliveryClass() != "notification_receiver_not_configured" || !notify.IsSettled(err) {
		t.Fatalf("missing named receiver lost its delivery class: %T", err)
	}
}

func TestIncompleteNotificationRouteNamesMissingReceiver(t *testing.T) {
	raw, err := json.Marshal(notify.Alert{Kind: notify.KindRenewalFailed, TenantID: "t1", Severity: notify.AlertSeverityCritical})
	if err != nil {
		t.Fatal(err)
	}
	hook := &capturingNotifier{name: "webhook"}
	dispatcher := notify.NewDispatcher(hook)
	dispatcher.SetDefaultRoutingPolicy(notify.RoutingPolicy{DefaultChannels: []string{"webhook", "pagerduty"}})
	err = dispatcher.DispatchMessage(context.Background(), notify.DeliveryMessage{TenantID: "t1", Destination: notify.DestinationRenewalFailure, IdempotencyKey: "incomplete", Payload: raw, OutboxID: 45, Attempts: 1})
	var classified interface{ SafeDeliveryClass() string }
	if !errors.As(err, &classified) || classified.SafeDeliveryClass() != "notification_receiver_not_configured" || !notify.IsSettled(err) || len(hook.got) != 0 {
		t.Fatalf("incomplete route was not rejected safely before delivery: %T", err)
	}
}
