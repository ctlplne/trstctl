// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// The served outbox must mark exactly the audited call-bounded destinations, so
// their receiver-pending markers release when the handler returns, and nothing
// that reaches a receiver outside the process.
func TestServedOutboxMarksAuditedCallBoundedDestinations(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	if h.srv.outbox == nil {
		t.Fatal("served server has no outbox")
	}
	seen := map[string]bool{}
	for _, d := range callBoundedOutboxDestinations {
		seen[d.Destination] = true
		if d.Reason == "" {
			t.Errorf("%s: a call-bounded destination needs a reason", d.Destination)
		}
		if !h.srv.outbox.IsCallBounded(d.Destination) {
			t.Errorf("served outbox does not mark %q call-bounded", d.Destination)
		}
	}
	for _, want := range []string{"ca.issue", "ca.renew"} {
		if !seen[want] {
			t.Errorf("%q is missing from the audited call-bounded set", want)
		}
	}
	for _, remote := range []string{
		"external-ca.issue", "connector.deploy", "notification.alert", "revocation.publish",
		"secret-sync.target", "transparency.submit",
	} {
		if h.srv.outbox.IsCallBounded(remote) {
			t.Errorf("%q reaches a receiver outside the process and must not be call-bounded", remote)
		}
	}
}
