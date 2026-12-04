// SPDX-License-Identifier: BUSL-1.1
package azureiam

import (
	"encoding/json"
	"testing"
)

// N0130: a tenant-chosen ca_pem never anchors trust for Microsoft's public
// origins and needs the private-endpoint opt-in elsewhere.
func TestN0130TenantCAPEMRefused(t *testing.T) {
	const pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	for name, mutate := range map[string]func(*Config){
		"default origins":            func(c *Config) {},
		"opt-in but default origins": func(c *Config) { c.AllowPrivateEndpoint = true },
		"no opt-in private origin": func(c *Config) {
			c.GraphEndpoint, c.ARMEndpoint = "https://graph.corp.example", "https://arm.corp.example"
		},
	} {
		cfg := goodConfig()
		cfg.CAPEM = pem
		mutate(&cfg)
		raw, _ := json.Marshal(cfg)
		if _, err := DecodeConfig(raw); err == nil {
			t.Fatalf("%s: ca_pem admitted", name)
		}
	}
}
