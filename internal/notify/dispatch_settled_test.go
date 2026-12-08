// SPDX-License-Identifier: BUSL-1.1

package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/notify"
)

// httpNotifier posts to url under the channel context, as a real channel does.
type httpNotifier struct {
	name, url string
}

func (h httpNotifier) Name() string { return h.name }
func (h httpNotifier) Notify(ctx context.Context, _ notify.Alert) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return notify.Settled(errors.New("receiver returned an error status"))
	}
	return nil
}

func settledMessage(t *testing.T, key string) notify.DeliveryMessage {
	t.Helper()
	payload, _ := json.Marshal(notify.Alert{Kind: notify.KindUnexpectedIssuance, TenantID: "t1", Subject: "cn=" + key})
	return notify.DeliveryMessage{TenantID: "t1", Destination: notify.DestinationCTLog, IdempotencyKey: key, Payload: payload, OutboxID: 1, Attempts: 1}
}

func TestDispatchMessageSettlesOnlyWhenNothingCanBePending(t *testing.T) {
	status500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer status500.Close()
	reset := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	}))
	defer reset.Close()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "http://" + l.Addr().String()
	_ = l.Close()

	for _, tc := range []struct {
		name     string
		channels []notify.Notifier
		settled  bool
	}{
		{"an error status settles", []notify.Notifier{httpNotifier{name: "a", url: status500.URL}}, true},
		{"a refused connection settles", []notify.Notifier{httpNotifier{name: "a", url: dead}}, true},
		{"a reset after the write stays uncertain", []notify.Notifier{httpNotifier{name: "a", url: reset.URL}}, false},
		{"one uncertain channel keeps the whole attempt uncertain",
			[]notify.Notifier{httpNotifier{name: "a", url: status500.URL}, httpNotifier{name: "b", url: reset.URL}}, false},
		{"a reply plus a refused connection settles",
			[]notify.Notifier{httpNotifier{name: "a", url: status500.URL}, httpNotifier{name: "b", url: dead}}, true},
		{"a non-HTTP failure with no evidence stays uncertain",
			[]notify.Notifier{&capturingNotifier{name: "x", err: errors.New("opaque")}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := notify.NewDispatcher(tc.channels...)
			d.SetDeliveryReceiptLedger(newMemoryDeliveryLedger())
			err := d.DispatchMessage(t.Context(), settledMessage(t, tc.name))
			if err == nil {
				t.Fatal("expected a failure")
			}
			if got := notify.IsSettled(err); got != tc.settled {
				t.Fatalf("settled=%v want %v (%v)", got, tc.settled, err)
			}
		})
	}
}
