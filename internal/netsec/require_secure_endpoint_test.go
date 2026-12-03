// SPDX-License-Identifier: BUSL-1.1

package netsec

import "testing"

// C0196: the scheme rule a CA-pinned client must also obey.
func TestRequireSecureEndpointC0196(t *testing.T) {
	for _, ok := range []string{"https://trstctl.example.test", "http://127.0.0.1:8443", "http://localhost:8080"} {
		if err := RequireSecureEndpoint(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://trstctl.example.test", "http://10.0.0.5:8080", "ftp://x.test", "trstctl.example.test", ""} {
		if err := RequireSecureEndpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
