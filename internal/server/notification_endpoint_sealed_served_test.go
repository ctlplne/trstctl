// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
)

// C0294: a Slack incoming-webhook URL is the credential. The event, the audit
// search that returns it and the read-model column hold only scheme and host;
// the full URL is sealed under the tenant key and the delivery still reaches it.
func TestServedSlackWebhookURLIsSealedInEventAuditAndReadModelC0294(t *testing.T) {
	const hookPath = "/services/T0C0294AA/B0C0294BB/xoxbSecretWebhookToken0294"
	var mu sync.Mutex
	var gotPaths []string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		gotPaths = append(gotPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(sink.Close)

	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	h.srv.notificationTenantChannels.SetHTTPClient(&http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Hostname() != "hooks.example.test" {
			return nil, errors.New("unexpected host " + req.URL.Hostname())
		}
		localURL, err := url.Parse(sink.URL + req.URL.Path)
		if err != nil {
			return nil, err
		}
		local := req.Clone(req.Context())
		local.URL = localURL
		local.Host = localURL.Host
		return sink.Client().Do(local)
	})})
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write", "audit:read")

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels", tok, "c0294-create", map[string]any{
		"id": "slack", "channel_type": "slack", "label": "Ops", "endpoint_url": "https://hooks.example.test" + hookPath, "enabled": true,
	})
	if status != http.StatusCreated {
		t.Fatalf("create slack channel: %d %s", status, body)
	}

	// The event payload holds no webhook path, only the redacted endpoint and a sealed value.
	found := 0
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.TenantID != h.tenant || e.Type != projections.EventNotificationChannelUpserted {
			return nil
		}
		found++
		if bytes.Contains(e.Data, []byte("xoxbSecretWebhookToken0294")) || bytes.Contains(e.Data, []byte("T0C0294AA")) {
			t.Fatalf("event payload holds the webhook path: %s", e.Data)
		}
		var pl projections.NotificationChannelUpserted
		if err := json.Unmarshal(e.Data, &pl); err != nil {
			return err
		}
		if pl.EndpointURL != "https://hooks.example.test/…" || len(pl.EndpointURLSealed) == 0 {
			t.Fatalf("payload endpoint = %q sealed=%d bytes, want the redacted host and a sealed value", pl.EndpointURL, len(pl.EndpointURLSealed))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if found != 1 {
		t.Fatalf("channel upsert events = %d, want 1", found)
	}

	// An audit:read holder sees no secret in audit search.
	status, body = secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?limit=500", tok, nil)
	if status != http.StatusOK {
		t.Fatalf("audit events = %d %s", status, body)
	}
	if !strings.Contains(string(body), projections.EventNotificationChannelUpserted) {
		t.Fatalf("audit search did not return the channel event: %s", body)
	}
	if strings.Contains(string(body), "xoxbSecretWebhookToken0294") || strings.Contains(string(body), "T0C0294AA") {
		t.Fatal("audit search returned the Slack webhook URL secret")
	}

	// The read model keeps the redacted column and the sealed value.
	row, err := h.store.GetNotificationChannel(t.Context(), h.tenant, "slack")
	if err != nil {
		t.Fatal(err)
	}
	if row.EndpointURL != "https://hooks.example.test/…" || len(row.EndpointURLSealed) == 0 {
		t.Fatalf("read model endpoint = %q sealed=%d", row.EndpointURL, len(row.EndpointURLSealed))
	}

	// A read-then-write-back update sends the redacted endpoint it was shown;
	// the channel keeps its sealed webhook URL rather than the redacted one.
	status, body = secretsReqKey(t, h, http.MethodPut, "/api/v1/notification-channels/slack", tok, "c0294-rename", map[string]any{
		"channel_type": "slack", "label": "Ops renamed", "endpoint_url": row.EndpointURL, "enabled": true,
	})
	if status != http.StatusOK {
		t.Fatalf("write back the redacted endpoint: %d %s", status, body)
	}

	// Delivery still reaches the full URL.
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/slack/test", tok, "c0294-test", map[string]any{"subject": "C0294", "severity": "critical"})
	if status != http.StatusAccepted {
		t.Fatalf("test slack channel: %d %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotPaths) != 1 || gotPaths[0] != hookPath {
		t.Fatalf("delivered paths = %v, want exactly %s", gotPaths, hookPath)
	}
}
