// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/slack"
)

// A restart must be able to resume a refused test at the original address.
// A new URL for the same shared Slack channel must never inherit the test.
func TestServedNotificationTestBindsSharedDestination(t *testing.T) {
	var attempts atomic.Int32
	prepare := func(path string) (*servedHarness, notify.Alert, []byte) {
		t.Helper()
		kek, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x34}, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(kek.Destroy)
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			attempts.Add(1)
			if r.URL.Path != path {
				return nil, errors.New("unexpected synthetic receiver")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})}
		ch := slack.New("https://notifications.example.test"+path, slack.WithHTTPClient(client))
		h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
			d.KEK = kek
			d.NotificationChannels = []notify.Notifier{ch}
		})
		tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write")
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/slack/test", tok, "deployment-test", map[string]any{"subject": "server channel test"})
		if status != http.StatusAccepted || bytes.Contains(body, []byte(path)) {
			t.Fatalf("test admission failed or exposed address, status=%d", status)
		}
		rows, err := h.store.ListNotificationOutboxPageWithOrder(t.Context(), h.tenant, 0, 1, "", true)
		if err != nil || len(rows) != 1 {
			t.Fatalf("queued tests=%d err=%v", len(rows), err)
		}
		var a notify.Alert
		payload := rows[0].Payload
		if json.Unmarshal(payload, &a) != nil || a.TestChannelBinding == "" || bytes.Contains(payload, []byte(path)) || bytes.Contains(body, []byte(a.TestChannelBinding)) {
			t.Fatal("missing binding or disclosed test destination")
		}
		return h, a, payload
	}
	_, original, payload := prepare("/first-secret")
	changed, other, _ := prepare("/other-secret")
	err := changed.srv.notifications.Dispatch(t.Context(), payload)
	if err == nil || !strings.Contains(err.Error(), "queue a new test") || attempts.Load() != 0 || original.TestChannelBinding == other.TestChannelBinding {
		t.Fatalf("a changed shared endpoint inherited a queued test: attempts=%d err=%v", attempts.Load(), err)
	}
	same, restarted, _ := prepare("/first-secret")
	if original.TestChannelBinding != restarted.TestChannelBinding {
		t.Fatal("unchanged destination lost its revision across startup")
	}
	if err := same.srv.notifications.Dispatch(t.Context(), payload); err != nil || attempts.Load() != 1 {
		t.Fatalf("unchanged destination attempts=%d err=%v", attempts.Load(), err)
	}
}
