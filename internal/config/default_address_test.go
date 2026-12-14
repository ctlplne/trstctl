// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

func TestControlPlaneListensLocallyUntilOperatorSelectsAnAddress(t *testing.T) {
	for _, tc := range []struct{ configured, want string }{
		{"", "127.0.0.1:8443"}, {":8443", ":8443"}, {"127.0.0.1:9443", "127.0.0.1:9443"}, {"[::1]:9443", "[::1]:9443"},
	} {
		cfg, err := Load(func(name string) string {
			if name == "TRSTCTL_SERVER_ADDR" {
				return tc.configured
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.Addr != tc.want {
			t.Errorf("listener for %q = %q, want %q", tc.configured, cfg.Server.Addr, tc.want)
		}
		if cfg.Server.TLS.Mode != TLSInternal {
			t.Error("switching the listen address must preserve HTTPS")
		}
	}
}
