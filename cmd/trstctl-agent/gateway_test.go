// SPDX-License-Identifier: BUSL-1.1

package main

import "testing"

func TestValidateGatewayListenRefusesAddressesThatCannotListen(t *testing.T) {
	for _, ok := range []string{"", "127.0.0.1:8443", "[::1]:8443", "gateway.example:443", ":8443"} {
		if err := validateGatewayListen(ok); err != nil {
			t.Errorf("validateGatewayListen(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"notanaddress", "host:", "host:0", "host:99999", "host:http", "127.0.0.1"} {
		if err := validateGatewayListen(bad); err == nil {
			t.Errorf("validateGatewayListen(%q) accepted an address that cannot listen", bad)
		}
	}
}

func TestGatewayHostsNamesTheListenHostOnlyWhenSpecific(t *testing.T) {
	if got := gatewayHosts("0.0.0.0:8443", ""); len(got) != 0 {
		t.Fatalf("wildcard listen address named hosts %v", got)
	}
	if got := gatewayHosts("gw.example:8443", ""); len(got) != 1 || got[0] != "gw.example" {
		t.Fatalf("hosts = %v", got)
	}
	if got := gatewayHosts("0.0.0.0:8443", "a.example, b.example"); len(got) != 2 {
		t.Fatalf("hosts = %v", got)
	}
}
