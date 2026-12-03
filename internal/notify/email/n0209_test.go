// SPDX-License-Identifier: BUSL-1.1

package email

import (
	"context"
	"strings"
	"testing"
)

// N0209: with TLS required, a relay whose EHLO reply carries no STARTTLS (as
// after an on-path strip) is refused before MAIL FROM; the default still sends.
func TestN0209RequireTLSRefusesRelayWithoutSTARTTLS(t *testing.T) {
	relay := startUTF8Relay(t, false)
	sender := &realSender{addr: relay.addr, requireTLS: true}
	err := sender.Send(context.Background(), "a@example.test", []string{"b@example.test"}, []byte("Subject: x\r\n\r\nbody\r\n"))
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("Send = %v, want a STARTTLS refusal", err)
	}
	if strings.Contains(relay.seen(), "MAIL FROM") {
		t.Fatal("the message was offered over cleartext")
	}
	if rs := RequireTLS(NewRelaySender("relay.example.test:25", "", nil)).(*realSender); !rs.requireTLS {
		t.Fatal("RequireTLS did not apply to a non-loopback relay")
	}
	if rs := RequireTLS(NewRelaySender("127.0.0.1:25", "", nil)).(*realSender); rs.requireTLS {
		t.Fatal("RequireTLS applied to a loopback relay")
	}
}
