// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

type failingChannel struct {
	name, target string
	err          error
}

func (f failingChannel) Name() string                               { return f.name }
func (f failingChannel) Notify(context.Context, notify.Alert) error { return f.err }

type relayDown struct{ target string }

func (relayDown) Error() string             { return "dial tcp: connection refused to a secret-looking address" }
func (relayDown) SafeDeliveryClass() string { return "notification_mail_unreachable" }
func (e relayDown) DeliveryTarget() string  { return e.target }

type refusal struct{}

func (refusal) Error() string   { return "answer body that must not be kept" }
func (refusal) HTTPStatus() int { return 503 }

// A notice that fails through a real dispatcher leaves the facts of every failed channel on its
// outbox row and the channel, host and port in the log, and nothing the receiver said.
func TestFailedNotificationKeepsEachChannelsFacts(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)
	outbox := orchestrator.NewOutbox(st, orchestrator.WithMaxAttempts(5))
	payload, _ := json.Marshal(notify.Alert{Kind: notify.KindCertificateExpiry, TenantID: tenantA, Subject: "cn=site"})
	enqueue(t, st, outbox, orchestrator.Entry{TenantID: tenantA, Destination: notify.DestinationExpiry, IdempotencyKey: "facts", Payload: payload})
	dispatcher := notify.NewDispatcher(
		failingChannel{name: "email", err: relayDown{target: "smtp.example.test:25"}},
		failingChannel{name: "slack", err: refusal{}},
	)
	handler := orchestrator.HandlerFunc(func(ctx context.Context, m orchestrator.Message) error {
		return dispatcher.DispatchMessage(ctx, notify.DeliveryMessage{TenantID: m.TenantID, Destination: m.Destination, IdempotencyKey: m.IdempotencyKey, Payload: m.Payload, OutboxID: m.ID, Attempts: m.Attempts})
	})
	if _, err := outbox.Dispatch(ctx, handler); err != nil {
		t.Fatal(err)
	}
	var class string
	var raw []byte
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT last_error, last_error_facts FROM outbox WHERE tenant_id = $1 AND idempotency_key = 'facts'`, tenantA).Scan(&class, &raw)
	}); err != nil {
		t.Fatal(err)
	}
	var facts []struct{ Channel, Class, Target, Detail string }
	if err := json.Unmarshal(raw, &facts); err != nil || len(facts) != 2 {
		t.Fatalf("facts %s: %v", raw, err)
	}
	if class != "notification_mail_unreachable" || facts[0].Channel != "email" || facts[0].Target != "smtp.example.test:25" ||
		facts[1].Channel != "slack" || facts[1].Class != "notification_channel_refused" || facts[1].Detail != "HTTP 503" {
		t.Fatalf("class %q facts %+v", class, facts)
	}
	line := logged.String()
	if !strings.Contains(line, "channel=email") || !strings.Contains(line, "target=smtp.example.test:25") || !strings.Contains(line, "class=notification_mail_unreachable") {
		t.Fatalf("log line does not name the channel, host and class: %s", line)
	}
	if strings.Contains(line+string(raw), "secret-looking") || strings.Contains(line+string(raw), "must not be kept") {
		t.Fatal("the receiver's words reached the log or the row")
	}
}
