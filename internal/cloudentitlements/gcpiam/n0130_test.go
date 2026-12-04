// SPDX-License-Identifier: BUSL-1.1
package gcpiam

import (
	"encoding/json"
	"strings"
	"testing"
)

// N0130: a tenant-chosen ca_pem never anchors trust for the googleapis.com
// origins and needs the private-endpoint opt-in elsewhere.
func TestN0130TenantCAPEMRefused(t *testing.T) {
	base := Config{Project: "owned-project", ServiceAccounts: []string{"orders@owned-project.iam.gserviceaccount.com"}, TokenFileRef: strings.Join([]string{"env", "OWNED_GCP_READER"}, ":"), CAPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}
	for name, mutate := range map[string]func(*Config){
		"default origins":            func(*Config) {},
		"opt-in but default origins": func(c *Config) { c.AllowPrivateEndpoint = true },
	} {
		cfg := base
		mutate(&cfg)
		raw, _ := json.Marshal(cfg)
		if _, err := DecodeConfig(raw); err == nil {
			t.Fatalf("%s: ca_pem admitted", name)
		}
	}
}
