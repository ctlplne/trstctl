// SPDX-License-Identifier: BUSL-1.1
package config

import (
	"strings"
	"testing"
)

// C0124: a federation peer's tenant list is validated, so a blank or repeated
// entry is refused at startup instead of silently changing what is imported.
func TestC0124FederationPeerTenantListIsValidated(t *testing.T) {
	base := func(tenants ...string) *Config {
		return &Config{Federation: Federation{Enabled: true, ClusterID: "west", Peers: []FederationPeer{{
			ID: "east", NATSURL: "nats://127.0.0.1:4222", AllowPlaintextDev: true, Tenants: tenants,
		}}}}
	}
	refused := func(c *Config) bool {
		for _, err := range validateFederationConfig(c) {
			if strings.Contains(err.Error(), "tenants") {
				return true
			}
		}
		return false
	}
	if refused(base("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222")) {
		t.Fatal("a list of distinct tenant ids was refused")
	}
	for name, c := range map[string]*Config{
		"blank":    base("11111111-1111-1111-1111-111111111111", ""),
		"padded":   base(" 11111111-1111-1111-1111-111111111111"),
		"repeated": base("11111111-1111-1111-1111-111111111111", "11111111-1111-1111-1111-111111111111"),
	} {
		if !refused(c) {
			t.Fatalf("%s tenant entry was accepted", name)
		}
	}
}
