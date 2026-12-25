// SPDX-License-Identifier: BUSL-1.1

package notify_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

type statusFailure struct{ code int }

func (e statusFailure) Error() string   { return "receiver refused" }
func (e statusFailure) HTTPStatus() int { return e.code }

// A fan-out that fails says which channel failed, at which host and port, and at which step, from a
// closed class. Neither the address's path nor the answer reaches the facts.
func TestDispatchFailureNamesChannelStepAndTarget(t *testing.T) {
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer refused.Close()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := l.Addr().String()
	_ = l.Close()
	for _, tc := range []struct {
		name       string
		channel    notify.Notifier
		class      string
		targetHost string
		detail     string
	}{
		{"connection refused", httpNotifier{name: "webhook", url: "http://" + deadAddr + "/secret-token-path"}, store.NotificationChannelUnreachable, deadAddr, ""},
		{"name not found", httpNotifier{name: "webhook", url: "http://relay.invalid:8443/secret-token-path"}, store.NotificationChannelNameNotFound, "relay.invalid:8443", ""},
		{"receiver refusal with its code", &capturingNotifier{name: "slack", err: statusFailure{code: 403}}, store.NotificationChannelSignInRefused, "", "HTTP 403"},
		{"other status", &capturingNotifier{name: "slack", err: statusFailure{code: 503}}, store.NotificationChannelRefused, "", "HTTP 503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := notify.NewDispatcher(tc.channel)
			d.SetDeliveryReceiptLedger(newMemoryDeliveryLedger())
			err := d.DispatchMessage(t.Context(), settledMessage(t, tc.name))
			facts, ok := notify.ChannelFailureFacts(err)
			if !ok {
				t.Fatalf("no failure facts in %v", err)
			}
			if facts.Class != tc.class || facts.Detail != tc.detail {
				t.Fatalf("class %q detail %q, want %q %q", facts.Class, facts.Detail, tc.class, tc.detail)
			}
			if facts.Target != tc.targetHost {
				t.Fatalf("target %q, want %q", facts.Target, tc.targetHost)
			}
			if strings.Contains(facts.Target+facts.Detail, "secret-token-path") {
				t.Fatal("the path of the address reached the facts")
			}
			var classed interface{ SafeDeliveryClass() string }
			if !errors.As(err, &classed) || classed.SafeDeliveryClass() != tc.class {
				t.Fatalf("the error does not carry class %q", tc.class)
			}
		})
	}
}

type recordingNotifier struct {
	name string
	mu   sync.Mutex
	got  []notify.Alert
}

func (r *recordingNotifier) Name() string { return r.name }
func (r *recordingNotifier) Notify(_ context.Context, a notify.Alert) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, a)
	return nil
}

// On the third failure in a row another channel carries the report, once. Where there is no other
// channel nothing is sent.
func TestThirdFailureIsReportedThroughAnotherChannel(t *testing.T) {
	other := &recordingNotifier{name: "slack"}
	failing := &capturingNotifier{name: "email", err: statusFailure{code: 503}}
	d := notify.NewDispatcher(failing, other)
	d.SetDeliveryReceiptLedger(newMemoryDeliveryLedger())
	for attempt := 1; attempt <= 4; attempt++ {
		msg := settledMessage(t, "report")
		msg.Attempts = attempt
		_ = d.DispatchMessage(t.Context(), msg)
	}
	var reports int
	for _, a := range other.got {
		if a.Kind == notify.KindChannelFailing {
			reports++
			if !strings.Contains(a.Detail, "email") || !strings.Contains(a.Detail, "HTTP 503") {
				t.Fatalf("the report does not name the channel and the code: %q", a.Detail)
			}
		}
	}
	if reports != 1 {
		t.Fatalf("%d reports through the other channel, want 1", reports)
	}
}

// refusedRecipient is a mail server that knows the relay but not one person's address.
type refusedRecipient struct{}

func (refusedRecipient) Error() string             { return "550" }
func (refusedRecipient) SafeDeliveryClass() string { return store.NotificationMailRecipientRefused }

// An outage with many waiting notices is one report. A channel that delivered again and then fails
// is a new outage, and one refused address is none.
func TestAnOutageIsReportedOnceHoweverManyNoticesWait(t *testing.T) {
	other := &recordingNotifier{name: "slack"}
	failing := &capturingNotifier{name: "email", err: statusFailure{code: 503}}
	d := notify.NewDispatcher(failing, other)
	d.SetDeliveryReceiptLedger(newMemoryDeliveryLedger())
	reports := func() (n int) {
		for _, a := range other.got {
			if a.Kind == notify.KindChannelFailing {
				n++
			}
		}
		return n
	}
	third := func(key string) {
		t.Helper()
		msg := settledMessage(t, key)
		msg.Attempts = 3
		_ = d.DispatchMessage(t.Context(), msg)
	}
	for _, key := range []string{"a", "b", "c", "d"} {
		third(key)
	}
	if got := reports(); got != 1 {
		t.Fatalf("%d reports for one outage with four waiting notices, want 1", got)
	}
	failing.err = nil
	third("e")
	failing.err = statusFailure{code: 503}
	third("f")
	if got := reports(); got != 2 {
		t.Fatalf("%d reports after the channel worked and failed again, want 2", got)
	}
	failing.err = nil
	third("g")
	failing.err = refusedRecipient{}
	third("h")
	if got := reports(); got != 2 {
		t.Fatalf("%d reports; an address that the mail server refused is no outage", got)
	}
}
