// SPDX-License-Identifier: BUSL-1.1

package email_test

import (
	"io"
	"net"
	"net/textproto"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
)

// A relay's reply to the message transaction settles the delivery, and so does
// any failure before the DATA payload was written. A drop after the payload
// started leaves the outcome unknown: the relay may have queued the message.
func TestSMTPFailureSettlesOnlyWhenNothingCanBePending(t *testing.T) {
	for _, tc := range []struct {
		name string
		// failAt names the step that goes wrong: "mail", "rcpt", "dataReply",
		// "dropAfterBody", "refuseAfterBody".
		failAt      string
		wantSettled bool
	}{
		{"drop before MAIL completes", "mail", true},
		{"recipient refused", "rcpt", true},
		{"relay refuses the finished message", "refuseAfterBody", true},
		{"connection dropped after the body was sent", "dropAfterBody", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				wire := textproto.NewConn(conn)
				_ = wire.PrintfLine("220 fixture")
				read := func() string { line, _ := wire.ReadLine(); return line }
				read() // EHLO
				_ = wire.PrintfLine("250 ok")
				read() // MAIL
				if tc.failAt == "mail" {
					return // drop without a reply
				}
				_ = wire.PrintfLine("250 ok")
				read() // RCPT
				if tc.failAt == "rcpt" {
					_ = wire.PrintfLine("550 no such user")
					return
				}
				_ = wire.PrintfLine("250 ok")
				read() // DATA
				_ = wire.PrintfLine("354 go")
				_, _ = io.ReadAll(wire.DotReader())
				if tc.failAt == "refuseAfterBody" {
					_ = wire.PrintfLine("554 refused")
				}
			}()
			err = email.New(l.Addr().String(), "alerts@example.test", []string{"qa@example.test"}).Notify(t.Context(), notify.Alert{Subject: "x"})
			if err == nil {
				t.Fatal("expected a failure")
			}
			if got := notify.IsSettled(err); got != tc.wantSettled {
				t.Fatalf("settled=%v want %v (err=%v)", got, tc.wantSettled, err)
			}
		})
	}
	t.Run("connection refused settles", func(t *testing.T) {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := l.Addr().String()
		_ = l.Close()
		err := email.New(addr, "alerts@example.test", []string{"qa@example.test"}).Notify(t.Context(), notify.Alert{Subject: "x"})
		if err == nil || !notify.IsSettled(err) {
			t.Fatalf("a refused connection sent nothing and must settle: %v", err)
		}
	})
}
