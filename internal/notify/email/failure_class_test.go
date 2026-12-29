// SPDX-License-Identifier: BUSL-1.1

package email_test

import (
	"errors"
	"net"
	"net/textproto"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
	"trstctl.com/trstctl/internal/store"
)

func deliveryClass(err error) string {
	var classified interface{ SafeDeliveryClass() string }
	if errors.As(err, &classified) {
		return classified.SafeDeliveryClass()
	}
	return ""
}

// A failed mail names where the exchange stopped in one closed class, and the
// relay's own words are not part of it.
func TestSMTPFailureHasAClosedClass(t *testing.T) {
	relay := func(t *testing.T, replyTo string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			wire := textproto.NewConn(conn)
			_ = wire.PrintfLine("220 fixture")
			_, _ = wire.ReadLine() // EHLO
			_ = wire.PrintfLine("250 ok")
			_, _ = wire.ReadLine() // MAIL
			_ = wire.PrintfLine("250 ok")
			_, _ = wire.ReadLine() // RCPT
			_ = wire.PrintfLine("%s", replyTo)
		}()
		return l.Addr().String()
	}
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	refusedAddr := closed.Addr().String()
	_ = closed.Close()
	for name, tc := range map[string]struct {
		addr func(*testing.T) string
		want string
	}{
		"connection refused": {func(*testing.T) string { return refusedAddr }, store.NotificationMailUnreachable},
		"name not found":     {func(*testing.T) string { return "relay.invalid:25" }, store.NotificationMailNameNotFound},
		"recipient refused":  {func(t *testing.T) string { return relay(t, "550 secret mailbox name is unknown") }, store.NotificationMailRecipientRefused},
	} {
		t.Run(name, func(t *testing.T) {
			err := email.New(tc.addr(t), "alerts@example.test", []string{"qa@example.test"}).Notify(t.Context(), notify.Alert{Subject: "x"})
			if got := deliveryClass(err); got != tc.want {
				t.Fatalf("class %q, want %q (err=%v)", got, tc.want, err)
			}
			var target interface{ DeliveryTarget() string }
			if !errors.As(err, &target) || target.DeliveryTarget() == "" {
				t.Fatalf("the failure does not name the relay's host and port: %v", err)
			}
			var detail interface{ DeliveryDetail() string }
			if tc.want == store.NotificationMailRecipientRefused && (!errors.As(err, &detail) || detail.DeliveryDetail() != "SMTP 550") {
				t.Fatalf("the relay's reply code is not carried: %v", err)
			}
		})
	}
}
