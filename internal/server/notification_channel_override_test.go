// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/tenantview"
)

// Exercise real API admission, stored overrides and the outbox worker. Neither
// destination has a network transport. A shared delivery must never stand in
// for testing the workspace's own Slack destination.
func TestServedNotificationChannelOverride(t *testing.T) {
	shared := &namedFlakyNotificationChannel{name: "slack"}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.NotificationChannels = []notify.Notifier{shared} })
	var mu sync.Mutex
	var paths []string
	h.srv.notificationTenantChannels.SetHTTPClient(&http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Hostname() != "notifications.example.test" || req.Method != "POST" {
			return nil, errors.New("unexpected synthetic destination")
		}
		var msg struct{ Text string }
		if json.NewDecoder(req.Body).Decode(&msg) != nil || msg.Text == "" {
			return nil, errors.New("missing Slack text")
		}
		mu.Lock()
		paths = append(paths, req.URL.Path)
		mu.Unlock()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write", "secrets:read")
	const root = "/api/v1/notification-channels"
	write := func(method, path, key string, body map[string]any, want int) {
		t.Helper()
		status, _ := secretsReqKey(t, h, method, root+path, tok, key, body)
		if status != want {
			t.Fatalf("%s got HTTP %d want %d", key, status, want)
		}
	}
	channel := func(path string, enabled bool) map[string]any {
		return map[string]any{
			"id": "slack", "label": "Workspace only", "channel_type": "slack", "endpoint_url": "https://notifications.example.test/" + path, "enabled": enabled,
		}
	}
	count := func(sharedCount int, want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if got := shared.deliveries(); got != sharedCount || strings.Join(paths, ",") != strings.Join(want, ",") {
			t.Errorf("shared deliveries=%d, workspace deliveries=%v, want %d and %v", got, paths, sharedCount, want)
		}
	}
	write(http.MethodPost, "", "private-add", channel("one", true), 201)
	checkFallback := func(want bool) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, root+"/slack", tok, nil)
		var view struct {
			Source   string
			Enabled  bool
			Fallback *bool `json:"server_fallback_configured"`
		}
		if status != 200 || json.Unmarshal(body, &view) != nil || view.Source != "tenant" || view.Enabled != want || view.Fallback == nil || !*view.Fallback || strings.Contains(string(body), "notifications.example.test") {
			t.Fatal("missing workspace state or shared fallback disclosure")
		}
	}
	checkFallback(true)
	write(http.MethodPost, "/slack/test", "private-test", map[string]any{"subject": "workspace check"}, 202)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	count(0, "/one")
	// Ordinary delivery, a scheduled report and a second tenant must resolve
	// using their own effective destinations, just like the test route.
	send := func(tenant, kind, target, subject string) error {
		data, err := json.Marshal(notify.Alert{TenantID: tenant, Kind: kind, TargetChannel: target, Subject: subject})
		if err != nil {
			t.Fatal(err)
		}
		return h.srv.notifications.Dispatch(t.Context(), data)
	}
	if err := send(h.tenant, notify.KindRenewalFailed, "", "renewal"); err != nil {
		t.Fatal(err)
	}
	if err := send(h.tenant, notify.KindComplianceReportReady, "slack", "report"); err != nil {
		t.Fatal(err)
	}
	count(0, "/one", "/one", "/one")
	write(http.MethodPut, "/slack", "disable", channel("one", false), 200)
	checkFallback(false)
	write(http.MethodPost, "/slack/test", "disabled-test", map[string]any{"subject": "disabled"}, 409)
	if err := send(h.tenant, notify.KindRenewalFailed, "", "disabled"); err == nil {
		t.Error("disabled tenant channel fell through to shared destination")
	}
	count(0, "/one", "/one", "/one")
	const other = "aabbccdd-1234-4000-8000-000000000002"
	registerServedTenantID(t, h, other, "Other workspace")
	if err := send(other, notify.KindRenewalFailed, "", "other workspace"); err != nil {
		t.Fatal(err)
	}
	count(1, "/one", "/one", "/one")
	write(http.MethodDelete, "/slack", "remove", nil, 204)
	write(http.MethodPost, "/slack/test", "process-test", map[string]any{"subject": "deployment check"}, 202)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	count(2, "/one", "/one", "/one")

	// Pause after the outbox append. Replays cannot substitute a new owner or
	// a different workspace revision for the destination the operator tested.
	queued := func(key string) notify.DeliveryMessage {
		t.Helper()
		write(http.MethodPost, "/slack/test", key, map[string]any{"subject": key}, 202)
		rows, err := h.store.ListNotificationOutboxPageWithOrder(t.Context(), h.tenant, 0, 1, "", true)
		if err != nil || len(rows) != 1 {
			t.Fatalf("read queued test: %v, rows=%d", err, len(rows))
		}
		row := rows[0]
		var a notify.Alert
		if json.Unmarshal(row.Payload, &a) != nil || !strings.Contains(a.Subject, key) || a.TestChannelBinding == "" || strings.Contains(string(row.Payload), "notifications.example.test") {
			t.Fatal("expected a bound channel test without a stored URL")
		}
		return notify.DeliveryMessage{TenantID: h.tenant, Destination: row.Destination, IdempotencyKey: row.IdempotencyKey, Payload: row.Payload, OutboxID: row.ID, Attempts: 1}
	}
	reject := func(message notify.DeliveryMessage) {
		t.Helper()
		err := h.srv.notifications.DispatchMessage(t.Context(), message)
		if err == nil || !strings.Contains(err.Error(), "queue a new test") {
			t.Fatalf("unverified channel test was not held: %v", err)
		}
		count(2, "/one", "/one", "/one")
	}
	original := queued("shared-before-create")
	write(http.MethodPost, "", "add-again", channel("two", true), 201)
	reject(original)
	pending := queued("before-edit")
	write(http.MethodPut, "/slack", "edit", channel("three", true), 200)
	reject(pending)
	removed := queued("before-delete")
	write(http.MethodDelete, "/slack", "remove-again", nil, 204)
	reject(removed)
	// A retained command from before binding cannot prove which channel was selected.
	var legacy notify.Alert
	if err := json.Unmarshal(removed.Payload, &legacy); err != nil {
		t.Fatal(err)
	}
	legacy.TestChannelBinding = ""
	var err error
	removed.Payload, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	reject(removed)
	// None of the queued tests selected this new workspace revision.
	write(http.MethodPost, "", "recreate", channel("four", true), 201)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows, err := h.store.ListNotificationOutboxPageWithOrder(t.Context(), h.tenant, 0, 3, "", true)
	if err != nil || len(rows) != 3 {
		t.Fatalf("read held tests: %v, rows=%d", err, len(rows))
	}
	for _, row := range rows {
		if row.LastError != "notification_test_destination_changed" || row.DeliveredAt != nil {
			t.Errorf("changed test status=%s error=%q delivered=%v", row.Status, row.LastError, row.DeliveredAt != nil)
		}
		if row.Status != "dead" || row.Attempts != 1 {
			t.Errorf("obsolete test should stop at first destination mismatch, got %s after %d attempts", row.Status, row.Attempts)
		}
		id := strconv.FormatInt(tenantview.MaskID(h.tenant, tenantview.OutboxID, row.ID), 10)
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notifications/"+id+"/requeue", tok, "obsolete-"+id, nil)
		if status != http.StatusConflict || !strings.Contains(string(body), "new test") {
			t.Errorf("manual retry of obsolete test returned %d without recovery guidance", status)
		}
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	count(2, "/one", "/one", "/one")
}
