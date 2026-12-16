// SPDX-License-Identifier: BUSL-1.1

package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptrace"
	"net/url"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/opsgenie"
	"trstctl.com/trstctl/internal/notify/pagerduty"
	"trstctl.com/trstctl/internal/notify/siem"
	"trstctl.com/trstctl/internal/notify/slack"
	"trstctl.com/trstctl/internal/notify/sms"
	"trstctl.com/trstctl/internal/notify/teams"
	"trstctl.com/trstctl/internal/notify/webhook"
)

func TestHTTPChannelsRedactAirGapRefusal(t *testing.T) {
	guard, err := egress.NewGuard(egress.Config{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	client := guard.Client(0)
	const endpoint = "https://blocked.example.test/private-route-marker"
	pager, err := pagerduty.New([]byte("test-pager"), pagerduty.WithEndpoint(endpoint), pagerduty.WithHTTPClient(client))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pager.Close)
	ops, err := opsgenie.New([]byte("test-ops"), opsgenie.WithEndpoint(endpoint), opsgenie.WithHTTPClient(client))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ops.Close)
	for _, ch := range []notify.Notifier{
		pager, ops,
		siem.New(endpoint, nil, siem.WithHTTPClient(client)),
		slack.New(endpoint, slack.WithHTTPClient(client)),
		sms.New(endpoint, "test", []string{"+12025550123"}, nil, sms.WithHTTPClient(client)),
		teams.New(endpoint, teams.WithHTTPClient(client)),
		webhook.New(endpoint, []byte("test-hook"), webhook.WithHTTPClient(client)),
	} {
		t.Run(ch.Name(), func(t *testing.T) {
			ctx, trace := netsec.TraceSend(t.Context())
			before := guard.Trips()
			err := ch.Notify(ctx, notify.Alert{Kind: notify.KindCertificateExpiry, TenantID: "t1", Subject: "orders.example.test"})
			if guard.Trips() != before+1 || !errors.Is(err, netsec.ErrHTTPPolicyBlocked) || !trace.BeforeSend(err) {
				t.Fatalf("expected a classified local refusal, got %T", err)
			}
			if strings.Contains(err.Error(), "blocked.example.test") || strings.Contains(err.Error(), "private-route-marker") {
				t.Fatal("policy refusal disclosed the receiver URL")
			}
		})
	}
}

func TestAirGapRefusalPreservesEvidenceOfEarlierWrites(t *testing.T) {
	ctx, trace := netsec.TraceSend(t.Context())
	source := &url.Error{Op: "Post", URL: "https://blocked.example.test/private-route-marker", Err: fmt.Errorf("%w: blocked.example.test", egress.ErrBlocked)}
	refusal := notify.RedactedPolicyRefusal(source)
	if refusal != netsec.ErrHTTPPolicyBlocked || !trace.BeforeSend(refusal) {
		t.Fatal("want a URL-free refusal before the first write")
	}
	// A redirect can be refused after a previous host received the request.
	httptrace.ContextClientTrace(ctx).WroteHeaders()
	if trace.BeforeSend(refusal) {
		t.Fatal("a later refusal erased a previous write")
	}
	source.Err = errors.New("egress blocked")
	if notify.RedactedPolicyRefusal(source) != nil {
		t.Fatal("untrusted error text classified as local policy")
	}
}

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
