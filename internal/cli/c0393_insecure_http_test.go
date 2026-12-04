// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"strings"
	"testing"
)

// C0393: a cleartext control-plane URL is refused unless the host is loopback
// or the operator opts in by name.
func TestC0393CleartextServerURLNeedsLoopbackOrOptIn(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:8443", "http://[::1]:8443", "http://localhost:8080", "https://ctl.example.test", ""} {
		if err := requireSecureServerURL(u, false); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range []string{"http://ctl.example.test", "http://10.1.2.3:8080", "HTTP://ctl.example.test"} {
		err := requireSecureServerURL(u, false)
		if err == nil || !strings.Contains(err.Error(), "--allow-insecure-http") {
			t.Errorf("%q accepted or unhelpful: %v", u, err)
		}
		if requireSecureServerURL(u, true) != nil {
			t.Errorf("%q still refused with the opt-in", u)
		}
	}
}
